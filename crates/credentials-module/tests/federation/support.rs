//! The two-vault test harness: a callosum stand-in on loopback, two vaults' connections
//! to it, and independent fake clocks.
//!
//! Federation tests need three things the ordinary in-process fixtures do not give:
//!
//! - a **stand-in for callosum**, which authenticates each vault, stamps the principal
//!   and harness it chose for a forwarded call, answers or forwards on a route, and
//!   records every ledger row (so a plaintext scan can look through it);
//! - **two vaults** that are separate vaults, each with its own connection file and its
//!   own data directory;
//! - **independent clocks** per vault, so a cooldown, a cache cap or a clock offset can
//!   be tested by moving one vault's time and not the other's.
//!
//! The stand-in speaks the real subc wire (the handshake, `route.open` on channel 0 and
//! request frames on the route channel) because the outbound client under test does:
//! a fixture that answered a simplified protocol would prove nothing about the client.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use claustrum_daemon::test_access::federation::{
    OutboundClient, RouteCall, CONSUMER_FACING_DEADLINE,
};
use credentials_core::test_support::TestTempDir;
use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};

/// The harness callosum stamps on its own calls, the only one a vault treats as
/// callosum rather than as a forwarded call from another computer. A stand-in that
/// sends any other harness would be testing a channel the vault refuses.
pub const CALLOSUM_SELF_HARNESS: &str = "callosum-self";

/// The module id a federation test routes at. The stand-in answers any method a test
/// configured for this target, whatever route or channel the request arrived on.
pub const TARGET_MODULE: &str = "claustrum";

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(3);

/// Inspect a call that must still be pending, without giving virtual time a chance
/// to auto-advance. Positive completion checks need [`wait_for_signal`] instead.
/// At a deadline boundary, pass the pinned operation future, not its `JoinHandle`:
/// a pending handle may only mean that the spawned caller has not run yet.
pub async fn poll_once<F: std::future::Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        })
    })
    .await
}

/// Poll a signal while keeping the paused runtime runnable. The stand-in runs on
/// another runtime and uses real sockets: letting this runtime go idle can advance
/// virtual time past a deadline before the socket reader gets a scheduler turn.
/// Wall time only bounds a broken wait; a ready signal always ends it immediately.
/// The bound is generous because some signals follow synced database writes, which take
/// seconds when a build server runs many test programs at once.
pub async fn poll_until_ready<F: std::future::Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let started = std::time::Instant::now();
    loop {
        if let Some(result) = poll_once(future.as_mut()).await {
            return Some(result);
        }
        if started.elapsed() >= Duration::from_secs(60) {
            return None;
        }
        tokio::task::yield_now().await;
    }
}

/// Wait for a socket reply or stand-in event without spending any paused-time
/// budget. Unlike a single poll, this allows the task delivering it to run.
pub async fn wait_for_signal<F: std::future::Future>(future: F) -> F::Output {
    poll_until_ready(future)
        .await
        .expect("signal did not arrive within the wall-clock hang guard")
}

/// Wait for an observable stand-in or store state, using the same bounded,
/// clock-preserving wait as socket replies.
pub async fn wait_until(mut observed: impl FnMut() -> bool) {
    wait_for_signal(std::future::poll_fn(|_| {
        if observed() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }))
    .await;
}

/// Wait for completion before spending the budget. Only advance to diagnose a
/// failed wait: advancing after success could time out a concurrent call whose
/// reply is still being delivered.
pub async fn resolved_before_deadline<T: std::fmt::Debug>(
    mut call: tokio::task::JoinHandle<T>,
) -> T {
    if let Some(before) = poll_until_ready(&mut call).await {
        return before.expect("call panicked");
    }
    tokio::time::advance(CONSUMER_FACING_DEADLINE + Duration::from_millis(1)).await;
    let after = poll_until_ready(&mut call).await;
    call.abort();
    panic!("call had not resolved before the explicit deadline advance; after advance: {after:?}")
}

/// Drive a held call past its budget and inspect it without an unbounded await.
pub async fn resolved_after_advance<T>(mut call: tokio::task::JoinHandle<T>, by: Duration) -> T {
    tokio::time::advance(by).await;
    let result = poll_until_ready(&mut call).await;
    call.abort();
    result
        .expect("call still pending after the explicit deadline advance")
        .expect("call panicked")
}

// ---------------------------------------------------------------------------------
// Fake clocks
// ---------------------------------------------------------------------------------

/// A fake clock with a wall time and a monotonic instant that move only when a test
/// moves them. Each vault in a two-vault test gets its own, so a wall-clock offset
/// between the two is a test decision rather than an accident of scheduling.
#[derive(Debug, Clone)]
pub struct FakeClock {
    inner: Arc<Mutex<FakeClockInner>>,
}

#[derive(Debug)]
struct FakeClockInner {
    wall_ms: i64,
    mono_ms: u64,
    /// How far the wall clock jumped past the monotonic one, kept as evidence that a
    /// test moved them apart on purpose.
    wall_offset_ms: i64,
}

impl FakeClock {
    /// A clock at a fixed wall time and a zero monotonic instant.
    pub fn at(wall_ms: i64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeClockInner {
                wall_ms,
                mono_ms: 0,
                wall_offset_ms: 0,
            })),
        }
    }

    pub fn wall_ms(&self) -> i64 {
        self.lock().wall_ms
    }

    pub fn mono_ms(&self) -> u64 {
        self.lock().mono_ms
    }

    /// Move both clocks forward together, as real time would.
    pub fn advance(&self, ms: i64) {
        let mut inner = self.lock();
        inner.wall_ms += ms;
        inner.mono_ms = inner.mono_ms.saturating_add(ms.max(0) as u64);
    }

    /// Move only the machine's wall clock, leaving its monotonic clock alone: the shape
    /// of a clock correction, and the only way to test an offset between two vaults.
    pub fn set_wall_offset(&self, offset_ms: i64) {
        let mut inner = self.lock();
        let current = inner.wall_offset_ms;
        inner.wall_ms += offset_ms - current;
        inner.wall_offset_ms = offset_ms;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeClockInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// ---------------------------------------------------------------------------------
// The callosum stand-in
// ---------------------------------------------------------------------------------

/// A member as callosum knows it: the fingerprint in its id, the harness it stamps on
/// that member's forwarded calls, and its current pairing id.
#[derive(Debug, Clone)]
pub struct StandInMember {
    pub member_id: String,
}

impl StandInMember {
    /// A member whose id is the canonical `fed-computer:<32 lowercase hex>`.
    pub fn new(fingerprint_hex: &str) -> Self {
        assert_eq!(fingerprint_hex.len(), 32, "a member fingerprint is 32 hex");
        Self {
            member_id: format!("fed-computer:{}", fingerprint_hex.to_ascii_lowercase()),
        }
    }

    /// The harness callosum stamps on this member's forwarded calls.
    pub fn harness(&self) -> String {
        self.member_id.clone()
    }
}

/// What the stand-in saw, in the order it happened.
#[derive(Debug, Clone, PartialEq)]
pub enum Ledger {
    /// A vault opened a route to `target`; `identity` is the `route.open` body.
    RouteOpen { target: String, identity: Value },
    /// A vault sent a request on an open route.
    Request {
        target: String,
        method: String,
        params: Value,
    },
    /// The stand-in answered with an error, naming the code it used.
    Refused { target: String, code: String },
    /// A vault's connection ended (a restart, or an ordinary shutdown).
    Closed { target: String },
}

/// Whether the vault's production management catalogue declares an op a query or a
/// mutate. Callosum keeps no reply body for a query and records a mutate's outcome in
/// its serving ledger, so the kind says where a reply body may end up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Query,
    Mutate,
}

/// One reply body the stand-in sent back on a route, kept in test memory only (never
/// written anywhere), so a test can check what a reply carried and what callosum would
/// have been handed to keep.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutedReply {
    /// The route's target, as the ledger names it.
    pub target: String,
    pub method: String,
    /// The method's kind in the vault's production catalogue; `None` for a method the
    /// catalogue does not declare (callosum's own lookups, say).
    pub kind: Option<OpKind>,
    /// The `result` body of the `Response` frame.
    pub body: Value,
}

/// The vault's production management catalogue: every operation its manifest declares,
/// with its kind, in declaration order.
///
/// The catalogue is built by the daemon's private `fn manifest` in its `src/lib.rs`, so it
/// is read from that source: each `ManagementOperation { .. }`
/// between the manifest's `operations: vec![` and its `config_schema:`. A name written
/// as a constant is resolved from that file's own `const` lines, from
/// `src/callosum_fleet.rs` for `callosum_fleet::` constants, or, for the
/// `federation::ingress::` constants, from the library this test links. Anything the
/// reader cannot resolve fails the test rather than being guessed.
/// Resolve a `callosum_fleet::NAME` operation constant from that module's source.
fn callosum_fleet_constant(name: &str) -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../claustrum-daemon/src/callosum_fleet.rs");
    let source = std::fs::read_to_string(&path).expect("read src/callosum_fleet.rs");
    let marker = format!("const {name}: &str = \"");
    let at = source
        .find(&marker)
        .unwrap_or_else(|| panic!("callosum_fleet.rs declares no `const {name}: &str`"))
        + marker.len();
    let close = source[at..].find('"').expect("closing quote");
    source[at..at + close].to_string()
}

pub fn production_catalogue() -> &'static [(String, OpKind)] {
    static CATALOGUE: std::sync::OnceLock<Vec<(String, OpKind)>> = std::sync::OnceLock::new();
    CATALOGUE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../claustrum-daemon/src/lib.rs");
        let source = std::fs::read_to_string(&path).expect("read claustrum-daemon/src/lib.rs");
        parse_catalogue(&source)
    })
}

/// The kind the production catalogue declares for `method`, if it declares it.
pub fn catalogue_kind(method: &str) -> Option<OpKind> {
    production_catalogue()
        .iter()
        .find(|(name, _)| name == method)
        .map(|(_, kind)| *kind)
}

fn parse_catalogue(source: &str) -> Vec<(String, OpKind)> {
    use claustrum_daemon::test_access::federation::ingress;
    let start = source
        .find("operations: manage_phone::with_operations(vec![")
        .or_else(|| source.find("operations: vec!["))
        .expect("the manifest lists its operations");
    let end = start
        + source[start..]
            .find("config_schema:")
            .expect("the operations list ends before config_schema");
    let region = &source[start..end];
    let library_constants = [
        ("OP_REMOTE_TOKEN", ingress::OP_REMOTE_TOKEN),
        ("OP_REPORT_AUTH_FAILURE", ingress::OP_REPORT_AUTH_FAILURE),
        ("OP_REPORT_CONDITION", ingress::OP_REPORT_CONDITION),
        ("OP_CLEAR_CONDITION", ingress::OP_CLEAR_CONDITION),
        ("OP_TRANSFER_DELIVER", ingress::OP_TRANSFER_DELIVER),
        ("OP_SECRET_USE", ingress::OP_SECRET_USE),
        ("OP_SECRET_TARGETS", ingress::OP_SECRET_TARGETS),
        ("OP_SECRET_SSH_SIGN", ingress::OP_SECRET_SSH_SIGN),
        (
            "OP_SECRET_REQUEST_FLOW_APPROVAL",
            ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
        ),
        (
            "OP_SECRET_REVOKE_FLOW_GRANTS",
            ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
        ),
        ("OP_SECRET_GRANT_STATES", ingress::OP_SECRET_GRANT_STATES),
        ("OP_LOGIN_MOVE_READY", ingress::OP_LOGIN_MOVE_READY),
        ("OP_LOGIN_MOVE_TAKE", ingress::OP_LOGIN_MOVE_TAKE),
        ("OP_LOGIN_MOVE_CANCEL", ingress::OP_LOGIN_MOVE_CANCEL),
    ];
    let main_constant = |name: &str| -> String {
        let marker = format!("\nconst {name}: &str = \"");
        let at = source
            .find(&marker)
            .unwrap_or_else(|| panic!("main.rs declares no `const {name}: &str`"))
            + marker.len();
        let close = source[at..].find('"').expect("closing quote");
        source[at..at + close].to_string()
    };
    let entries: Vec<&str> = region.split("ManagementOperation {").skip(1).collect();
    let mut catalogue = Vec::new();
    for entry in entries {
        let name_at = entry.find("name: ").expect("an operation names itself") + 6;
        let name_text = entry[name_at..]
            .split(',')
            .next()
            .expect("name field")
            .trim();
        let name = if let Some(literal) = name_text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix("\".into()"))
        {
            literal.to_string()
        } else if let Some(path) = name_text.strip_suffix(".to_string()") {
            match path.strip_prefix("federation::ingress::") {
                Some(constant) => library_constants
                    .iter()
                    .find(|(known, _)| *known == constant)
                    .unwrap_or_else(|| panic!("unknown ingress constant {constant}"))
                    .1
                    .to_string(),
                None => main_constant(path),
            }
        } else if let Some(constant) = name_text
            .strip_prefix("callosum_fleet::")
            .and_then(|rest| rest.strip_suffix(".into()"))
        {
            callosum_fleet_constant(constant)
        } else {
            panic!("cannot read the operation name `{name_text}`");
        };
        let kind = if entry.contains("kind: ManagementOperationKind::Query") {
            OpKind::Query
        } else if entry.contains("kind: ManagementOperationKind::Mutate") {
            OpKind::Mutate
        } else {
            panic!("operation {name} declares no kind");
        };
        assert!(
            catalogue.iter().all(|(seen, _)| *seen != name),
            "operation {name} is declared twice"
        );
        catalogue.push((name, kind));
    }
    // `manage_phone::with_operations` appends the phone's `manage.*` mutations, each
    // named by a `manage.` constant in that file.
    if region.starts_with("operations: manage_phone::with_operations(") {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../claustrum-daemon/src/manage_phone.rs");
        let manage = std::fs::read_to_string(&path).expect("read src/manage_phone.rs");
        for line in manage.lines() {
            let name = line
                .strip_prefix("pub(crate) const ")
                .and_then(|rest| rest.split_once(": &str = \""))
                .and_then(|(_, value)| value.strip_suffix("\";"))
                .filter(|name| name.starts_with("manage."));
            if let Some(name) = name {
                assert!(
                    catalogue.iter().all(|(seen, _)| seen != name),
                    "operation {name} is declared twice"
                );
                catalogue.push((name.to_string(), OpKind::Mutate));
            }
        }
    }
    catalogue
}

/// Who records a route reply: the stand-in's state, and the route and method the reply
/// answers.
#[derive(Clone)]
struct ReplyNote {
    state: Arc<Mutex<StandInState>>,
    target: String,
    method: String,
}

impl ReplyNote {
    fn record(&self, body: &Value) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .routed_replies
            .push(RoutedReply {
                target: self.target.clone(),
                method: self.method.clone(),
                kind: catalogue_kind(&self.method),
                body: body.clone(),
            });
    }
}

/// The one reply the stand-in returns for a method.
#[derive(Debug, Clone)]
pub enum Reply {
    /// Start a held discovery watch with a full initial snapshot.
    Watch(Value),
    SilentWatch,
    /// A successful reply body.
    Ok(Value),
    /// A permanent callosum refusal class, as `fed_not_exposed` and friends arrive.
    Permanent(String),
    /// A retry-safe or outcome-unknown refusal class.
    RetrySafe(String),
    /// Accept the request and never answer it: the stand-in's shape of a stalled
    /// delivery, which only a deadline can end.
    Stall,
    /// Accept the request, then drop the connection: the shape of a silent restart
    /// from the caller's side.
    Drop,
    /// Reply after this delay. Used with [`Reply::Ok`] for a delayed-in-transit reply.
    Delayed(Duration, Box<Reply>),
    /// Refuse with an `Error` frame on the request's own route channel, the way the
    /// target of a route (callosum answering `paired_devices_read`, say) refuses a
    /// request it received.
    RouteRefusal(String),
    /// Send a subscription error on its route or on channel zero, retaining the
    /// supplied body so tests can check structured terminal details.
    SubscriptionError {
        channel_zero: bool,
        body: Value,
    },
    /// Compute the reply from the request's params, on a task of its own. This is how
    /// a test puts a real home vault behind the stand-in: the handler calls the home
    /// and returns what it answered, so the requester's fetch crosses a real route.
    Handler(Responder),
    /// Accept the request, signal [`Held::arrived`], and answer only when the test
    /// calls [`Held::release`]. This is how a test orders its steps against an
    /// outstanding call without sleeping: it knows the call is in flight, and it
    /// decides when it ends.
    Hold(Held),
}

/// A request the stand-in holds until the test releases it. See [`Reply::Hold`].
#[derive(Clone)]
pub struct Held {
    inner: Arc<HeldInner>,
}

struct HeldInner {
    arrived: tokio::sync::watch::Sender<bool>,
    release: tokio::sync::watch::Sender<Option<Reply>>,
    answered: tokio::sync::watch::Sender<bool>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held(..)")
    }
}

impl Default for Held {
    fn default() -> Self {
        Self::new()
    }
}

impl Held {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(HeldInner {
                arrived: tokio::sync::watch::channel(false).0,
                release: tokio::sync::watch::channel(None).0,
                answered: tokio::sync::watch::channel(false).0,
            }),
        }
    }

    /// Wait until the stand-in has received the held request.
    pub async fn arrived(&self) {
        let mut arrived = self.inner.arrived.subscribe();
        wait_for_signal(arrived.wait_for(|arrived| *arrived))
            .await
            .expect("the arrival signal stays open");
    }

    /// Answer the held request with `reply` (an `Ok` body or a refusal).
    pub fn release(&self, reply: Reply) {
        self.inner.release.send_replace(Some(reply));
    }

    /// Wait until the released reply is being sent: signalled just before the stand-in
    /// writes it, so a call can never resolve from this reply before the signal.
    pub async fn answered(&self) {
        let mut answered = self.inner.answered.subscribe();
        wait_for_signal(answered.wait_for(|answered| *answered))
            .await
            .expect("the answer signal stays open");
    }

    /// An early failure must not leave the test waiting for a request that can no
    /// longer arrive. The arrival wait also keeps a paused clock from auto-advancing.
    pub async fn arrived_before<F: std::future::Future + Unpin>(&self, call: &mut F) {
        tokio::select! {
            biased;
            () = self.arrived() => {}
            _ = call => panic!("call completed before the held request arrived"),
        }
    }

    pub async fn answered_before<T>(&self, call: &mut tokio::task::JoinHandle<T>) {
        tokio::select! {
            biased;
            () = self.answered() => {}
            _ = call => panic!("call completed before the held reply was sent"),
        }
    }

    fn note_arrival(&self) {
        self.inner.arrived.send_replace(true);
    }

    async fn released(&self) -> Option<Reply> {
        let mut release = self.inner.release.subscribe();
        release
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|reply| reply.clone())
    }
}

/// The future a [`Responder`] returns.
pub type ResponderFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send>>;

/// A reply computed from a request's params. See [`Reply::Handler`].
#[derive(Clone)]
pub struct Responder(pub Arc<dyn Fn(Value) -> ResponderFuture + Send + Sync>);

/// Compute a [`Responder`]'s reply on `test_runtime`, the runtime of the test that
/// installed the handler, and wait for it from the stand-in.
///
/// The stand-in calls handlers on its own real-time runtime. A home bounds each op
/// with a 1.5 s budget on Tokio's clock, so a home answering there spends that budget
/// in wall time, and a loaded machine can run it out mid-op and get
/// `home_unavailable`. Run on the test's runtime, the home's budget follows the test's
/// clock: on a paused runtime it moves only when the test advances time, like the
/// requester's own budget.
///
/// Capture `test_runtime` with `tokio::runtime::Handle::current()` where the test
/// installs the handler, not inside the handler, which runs on the stand-in.
///
/// If `answer` panics, or the test's runtime shuts down (the test ended) before it
/// finishes, the request is left unanswered ([`Reply::Stall`]), as a handler that
/// never answers leaves it.
pub async fn answer_on_test_runtime(
    test_runtime: &tokio::runtime::Handle,
    answer: impl std::future::Future<Output = Reply> + Send + 'static,
) -> Reply {
    test_runtime.spawn(answer).await.unwrap_or(Reply::Stall)
}

pub fn reexport_manifest_watch_frame(home_frame: Frame) -> Frame {
    let header = home_frame.header;
    // Callosum fed-reexport-watch-v1.0 §8.9 drops a Response body on completion.
    // relayed_module_error_body preserves ordinary errors; reserved_module_error_body
    // wraps fed_ codes so a module cannot impersonate a federation refusal.
    match header.ty {
        FrameType::Response => watch_frame(header.channel, header.epoch, header.corr, None),
        FrameType::Error => {
            let body: Value = serde_json::from_slice(&home_frame.body).unwrap();
            let Some(code) = body["code"]
                .as_str()
                .filter(|code| code.starts_with("fed_"))
            else {
                return home_frame;
            };
            #[derive(serde::Serialize)]
            struct Detail<'a> {
                code: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                message: Option<&'a str>,
            }
            #[derive(serde::Serialize)]
            struct ReservedError<'a> {
                code: &'a str,
                message: &'a str,
                detail: Detail<'a>,
            }
            let wrapped = ReservedError {
                code: "executor_error",
                message: "module used a reserved federation error code",
                detail: Detail {
                    code,
                    message: body["message"].as_str(),
                },
            };
            Frame::build(
                FrameType::Error,
                Flags::new(false, Priority::Interactive, false),
                header.channel,
                header.epoch,
                header.corr,
                serde_json::to_vec(&wrapped).unwrap(),
            )
            .unwrap()
        }
        _ => home_frame,
    }
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Responder(..)")
    }
}

/// The stand-in for callosum, for one test.
pub struct SharedCallosumStandIn {
    connection: PathBuf,
    ledger: Arc<Mutex<Vec<Ledger>>>,
    state: Arc<Mutex<StandInState>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
    // Disconnects when the stand-in thread exits; see the `Drop` impl.
    exited: Mutex<std::sync::mpsc::Receiver<()>>,
    port: u16,
}

/// A refusal class as the stand-in writes it: the code alone, with the class derived
/// from the code the way the federation spec's table derives it.
pub fn refusal_class(code: &str) -> &'static str {
    match code {
        "fed_not_exposed" | "fed_unknown_module" | "fed_bad_call" => "permanent",
        "fed_busy"
        | "fed_ledger_full"
        | "fed_target_unavailable"
        | "fed_internal"
        | "fed_partition"
        | "fed_deadline"
        | "fed_shutdown" => "retry_safe",
        _ if code.starts_with("fed_payload_") => "permanent",
        _ => "retry_safe",
    }
}

#[derive(Debug, Default)]
struct StandInState {
    cancelled_watches: usize,
    catalog_modules: Vec<Value>,
    catalog_reads: usize,
    held_opens: HashMap<String, Held>,
    gated_opens: HashMap<String, Held>,
    stray_errors: HashMap<String, String>,
    /// Replies keyed by `(target module, method)`. A method with no entry is refused
    /// as `fed_unknown_module`, so a test cannot accidentally prove a call was
    /// answered.
    replies: HashMap<(String, String), Reply>,
    /// The pairing id `callosum.paired_devices_read` reports per member, and `None`
    /// (an unpaired member) when absent.
    pairings: HashMap<String, Option<String>>,
    /// The announced transfer key per member, as `callosum.peer_keys_read` reports it.
    peer_keys: HashMap<String, String>,
    /// Member harnesses presented on forwarded calls, in arrival order. A call that
    /// carries no harness is recorded as the empty string.
    harnesses: Vec<String>,
    /// One command line per accepted connection, in accept order. A connection that
    /// has ended stops receiving, so a command sent to it is simply refused.
    connections: Vec<tokio::sync::mpsc::UnboundedSender<Command>>,
    /// `(target module, channel)` for every route the stand-in opened, in order.
    route_channels: Vec<(String, u16)>,
    /// Every successful reply body sent on a route, in the order it was sent.
    routed_replies: Vec<RoutedReply>,
}

/// What a test asks a live connection to do, outside any request it sent.
#[derive(Debug)]
enum Command {
    WatchFrame {
        target: String,
        kind: FrameType,
        body: Value,
        sent: tokio::sync::oneshot::Sender<usize>,
    },
    WatchSnapshot {
        body: Option<Value>,
        sent: tokio::sync::oneshot::Sender<usize>,
    },
    /// Send a route `Goodbye` for every route open to `target`, leaving the connection
    /// open, and report how many were sent once they are written.
    GoodbyeRoutes {
        target: String,
        sent: tokio::sync::oneshot::Sender<usize>,
    },
    /// End the connection from the stand-in's side (a channel-0 `Goodbye` first when
    /// `goodbye` is set, then closing the write side), and report when the client has
    /// closed its side too.
    Close {
        goodbye: bool,
        closed: tokio::sync::oneshot::Sender<()>,
    },
}

/// How long a stand-in command may take before a test reports it hung. Generous: it
/// only ever ends a broken test, never a passing one.
const COMMAND_HANG_GUARD: Duration = Duration::from_secs(10);

impl SharedCallosumStandIn {
    pub fn set_catalog_modules(&self, modules: Vec<Value>) {
        self.state.lock().unwrap().catalog_modules = modules;
    }

    /// How often `catalog.list` was asked for.
    #[allow(dead_code, reason = "only some of the test binaries count it")]
    pub fn catalog_reads(&self) -> usize {
        self.state.lock().unwrap().catalog_reads
    }

    /// Send data or a terminal reply to the held watches on one home's routes.
    pub async fn watch_frame(&self, target: &str, kind: FrameType, body: Value) -> usize {
        let mut count = 0;
        for connection in self.live_connections() {
            let (sent, reply) = tokio::sync::oneshot::channel();
            if connection
                .send(Command::WatchFrame {
                    target: target.into(),
                    kind,
                    body: body.clone(),
                    sent,
                })
                .is_ok()
            {
                count += wait_for_signal(reply).await.unwrap_or(0);
            }
        }
        count
    }

    /// Publish a full snapshot on held watches, or close them with StreamEnd.
    pub async fn watch_snapshot(&self, body: Option<Value>) -> usize {
        let mut count = 0;
        for connection in self.live_connections() {
            let (sent, reply) = tokio::sync::oneshot::channel();
            if connection
                .send(Command::WatchSnapshot {
                    body: body.clone(),
                    sent,
                })
                .is_ok()
            {
                count += wait_for_signal(reply).await.unwrap_or(0);
            }
        }
        count
    }

    pub fn cancelled_watches(&self) -> usize {
        self.state.lock().unwrap().cancelled_watches
    }

    pub fn stray_error_before(&self, method: &str, code: &str) {
        self.state
            .lock()
            .unwrap()
            .stray_errors
            .insert(method.into(), code.into());
    }
    pub fn hold_open(&self, target: &str, held: Held) {
        self.state
            .lock()
            .unwrap()
            .held_opens
            .insert(target.into(), held);
    }

    /// Pause before the stand-in accepts a route, then complete normal route setup.
    pub fn gate_open(&self, target: &str, gate: Held) {
        self.state
            .lock()
            .unwrap()
            .gated_opens
            .insert(target.into(), gate);
    }

    /// Close every route open to `target_module` with a route `Goodbye`, on every live
    /// connection, the way subc drains a route whose far end (callosum, say) went
    /// away. The connections stay open. Returns how many routes it closed, after
    /// attempting to write each `Goodbye`.
    pub async fn goodbye_routes(&self, target_module: &str) -> usize {
        let mut replies = Vec::new();
        for connection in self.live_connections() {
            let (sent, reply) = tokio::sync::oneshot::channel();
            let command = Command::GoodbyeRoutes {
                target: target_module.to_string(),
                sent,
            };
            if connection.send(command).is_ok() {
                replies.push(reply);
            }
        }
        let mut closed = 0;
        for reply in replies {
            closed += tokio::time::timeout(COMMAND_HANG_GUARD, reply)
                .await
                .expect("the stand-in sent its route goodbyes")
                .unwrap_or(0);
        }
        closed
    }

    /// End every live connection from the stand-in's side, with a channel-0 `Goodbye`
    /// first when `goodbye` is set. Returns once each client has closed its own side
    /// in turn, which is the client's proof that its reader saw the connection end.
    pub async fn close_connections(&self, goodbye: bool) {
        let mut waits = Vec::new();
        for connection in self.live_connections() {
            let (closed, wait) = tokio::sync::oneshot::channel();
            if connection.send(Command::Close { goodbye, closed }).is_ok() {
                waits.push(wait);
            }
        }
        assert!(!waits.is_empty(), "no live connection to close");
        for wait in waits {
            let _ = tokio::time::timeout(COMMAND_HANG_GUARD, wait)
                .await
                .expect("the client never closed its side of the ended connection");
        }
    }

    /// How many connections the stand-in has accepted and authenticated.
    pub fn connections(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .connections
            .len()
    }

    /// The channel each route opened to `target_module` was given, in order.
    pub fn route_channels(&self, target_module: &str) -> Vec<u16> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .route_channels
            .iter()
            .filter(|(target, _)| target == target_module)
            .map(|(_, channel)| *channel)
            .collect()
    }

    fn live_connections(&self) -> Vec<tokio::sync::mpsc::UnboundedSender<Command>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .connections
            .iter()
            .filter(|connection| !connection.is_closed())
            .cloned()
            .collect()
    }

    /// A successful round trip on the same connection orders the reader after all
    /// previously written frames. Run this setup with time unpaused, so a broken
    /// round trip can still end at its own deadline instead of pinning virtual time.
    pub async fn reply_fence(&self, client: &OutboundClient) {
        self.answer(TARGET_MODULE, "test.reply_fence", Reply::Ok(Value::Null));
        client
            .call(
                "test-reply-fence",
                RouteCall {
                    target: subc_protocol::RouteTarget::ManagementSurface {
                        module_id: "test-fence".into(),
                    },
                    prelude: None,
                    request: json!({ "method": "test.reply_fence" }),
                },
                CONSUMER_FACING_DEADLINE,
            )
            .await
            .expect("the reader must reach the reply fence");
        tokio::task::yield_now().await;
    }
    /// Start a stand-in answering on loopback with its own connection file under
    /// `root`.
    pub async fn start(root: &Path) -> Self {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let key = vec![7u8; 32];
        let daemon_id = [11u8; 16];
        let connection = root.join("callosum-subc-connection.json");
        connection_file::write_atomic(
            &connection,
            &ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![Endpoint {
                    host: "127.0.0.1".into(),
                    port,
                }],
                key: key.clone(),
                daemon_id,
                pid: std::process::id(),
                daemon_ver: "callosum-stand-in".into(),
            },
        )
        .expect("connection file");

        let ledger = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(Mutex::new(StandInState::default()));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (exiting, exited) = std::sync::mpsc::channel::<()>();
        let thread_ledger = Arc::clone(&ledger);
        let thread_state = Arc::clone(&state);
        let join = std::thread::spawn(move || {
            // Dropped after the runtime below, when this thread is done.
            let _exiting = exiting;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                let mut stopped = stopped;
                let mut next_connection = 0u64;
                loop {
                    let accepted = tokio::select! {
                        _ = &mut stopped => break,
                        accepted = listener.accept() => accepted,
                    };
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    next_connection += 1;
                    let ledger = Arc::clone(&thread_ledger);
                    let state = Arc::clone(&thread_state);
                    let key = key.clone();
                    let daemon_id = daemon_id;
                    tokio::spawn(async move {
                        serve_one(stream, &key, &daemon_id, next_connection, ledger, state).await;
                    });
                }
            });
        });

        Self {
            connection,
            ledger,
            state,
            stop: Some(stop),
            join: Some(join),
            exited: Mutex::new(exited),
            port,
        }
    }

    /// The connection file a vault under test points its outbound client at.
    pub fn connection_file(&self) -> &Path {
        &self.connection
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Answer `method` on `target_module` with `reply`, replacing any earlier answer.
    pub fn answer(&self, target_module: &str, method: &str, reply: Reply) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replies
            .insert((target_module.to_string(), method.to_string()), reply);
    }

    /// Forget every answer, so the next call to a method is refused.
    pub fn forget_answers(&self) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replies
            .clear();
    }

    /// Record `member` as paired (`Some(id)`) or unpaired (`None`).
    pub fn set_pairing(&self, member: &str, pairing_id: Option<&str>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pairings
            .insert(member.to_string(), pairing_id.map(str::to_string));
    }

    /// Announce `key` as `member`'s transfer public key.
    pub fn announce_peer_key(&self, member: &str, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .peer_keys
            .insert(member.to_string(), key.to_string());
    }

    /// Every successful reply body this stand-in sent on a route, with its op's kind in
    /// the production catalogue, in the order sent. Held in test memory only.
    pub fn routed_replies(&self) -> Vec<RoutedReply> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .routed_replies
            .clone()
    }

    /// Every ledger row this stand-in wrote.
    pub fn ledger(&self) -> Vec<Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The methods a route to `target_module` asked for, in order.
    pub fn methods(&self, target_module: &str) -> Vec<String> {
        self.ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::Request { target, method, .. } if target == target_module => Some(method),
                _ => None,
            })
            .collect()
    }

    /// The harnesses presented on forwarded calls opened against `target_module`.
    pub fn harnesses(&self, target_module: &str) -> Vec<String> {
        self.ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::RouteOpen { target, identity } if target == target_module => identity
                    .get("identity")
                    .and_then(|identity| identity.get("harness"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                _ => None,
            })
            .collect()
    }

    /// Every `route.open` body received for `target_module`, in order.
    pub fn opens(&self, target_module: &str) -> Vec<Value> {
        self.ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::RouteOpen { target, identity } if target == target_module => Some(identity),
                _ => None,
            })
            .collect()
    }

    /// True when a request for `method` reached the stand-in.
    pub fn saw_method(&self, method: &str) -> bool {
        self.ledger()
            .into_iter()
            .any(|row| matches!(row, Ledger::Request { method: seen, .. } if seen == method))
    }

    /// The reply the stand-in is configured with, cloned so the caller can match it
    /// without holding the lock across an await.
    fn reply_for(&self, target_module: &str, method: &str) -> Option<Reply> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replies
            .get(&(target_module.to_string(), method.to_string()))
            .cloned()
    }

    fn pairing(&self, member: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pairings
            .get(member)
            .cloned()
            .flatten()
    }

    fn peer_key(&self, member: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .peer_keys
            .get(member)
            .cloned()
    }

    fn note_harness(&self, harness: &str) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .harnesses
            .push(harness.to_string());
    }

    fn note(&self, row: Ledger) {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(row);
    }

    /// Simulate a silent restart: listen again on the same port with the same key and
    /// daemon id, so a vault reconnects into a daemon that knows nothing about its old
    /// routes. The old accept loop keeps answering on its existing connections; a
    /// caller whose binding was dropped by the restart reconnects here.
    pub async fn restart_silently(&self) {
        self.forget_answers();
        self.drop_bindings_hint();
    }

    /// Tell the caller's stand-in copy that route bindings it cached are gone. The
    /// stand-in keeps them per connection, so nothing crosses here; the method exists
    /// so a test that means "the daemon forgot" says so in one place.
    fn drop_bindings_hint(&self) {}
}

impl Drop for SharedCallosumStandIn {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(join) = self.join.take() else {
            return;
        };
        // The stand-in thread drops its sender as it exits, so a disconnect
        // means the join below returns at once. A thread that never exits
        // would otherwise hang the test in teardown with no message.
        let exited = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        match exited.recv_timeout(COMMAND_HANG_GUARD) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // A second panic during unwinding would abort the whole test binary.
                if !std::thread::panicking() {
                    panic!("the Callosum stand-in did not stop within {COMMAND_HANG_GUARD:?}");
                }
            }
            _ => {
                let _ = join.join();
            }
        }
    }
}

/// Serve one vault's connection: the handshake, then `route.open`/requests until the
/// connection ends.
async fn serve_one(
    mut stream: tokio::net::TcpStream,
    key: &[u8],
    daemon_id: &[u8; 16],
    _connection: u64,
    ledger: Arc<Mutex<Vec<Ledger>>>,
    state: Arc<Mutex<StandInState>>,
) {
    if authenticate_server(
        &mut stream,
        key,
        daemon_id,
        "callosum-stand-in",
        HANDSHAKE_DEADLINE,
    )
    .await
    .is_err()
    {
        return;
    }
    let next_channel = AtomicU64::new(9);
    let mut open_routes: HashMap<u16, (String, String, Value)> = HashMap::new();
    // The epoch each open route was handed, so a route `Goodbye` names the right one.
    let mut route_epochs: HashMap<u16, u32> = HashMap::new();
    // Routes the stand-in closed with a route `Goodbye`: channel -> (target, epoch).
    // Like subc, it drops a request on a closed route without answering, and hands the
    // channel number to the next route opened to the same target, at a later epoch.
    let mut closed_routes: HashMap<u16, (String, u32)> = HashMap::new();
    // Requests a test answered with `Reply::Stall`: recorded and never replied to.
    let mut stalled: Vec<(u16, u32, u64)> = Vec::new();
    let mut watches = HashMap::<(u16, u64), u32>::new();
    // Tests waiting for this connection to end after `close_connections`.
    let mut closing: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
    let (command_sender, mut commands) = tokio::sync::mpsc::unbounded_channel();
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .connections
        .push(command_sender);
    // A delayed reply is answered from its own task, so two tasks may write to the
    // socket at once; the split writer keeps their frames from interleaving.
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    // Frames are read on a task of their own and handed over a channel, so the loop
    // below can wait for a frame and a test's command at once without abandoning a
    // half-read frame.
    let (frame_sender, mut frames) = tokio::sync::mpsc::channel(64);
    let read_task = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_frame(&mut reader).await {
            if frame_sender.send(frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        let frame = tokio::select! {
            frame = frames.recv() => match frame {
                Some(frame) => frame,
                None => break,
            },
            Some(command) = commands.recv() => {
                match command {
                    Command::WatchFrame { target, kind, body, sent } => {
                        let selected: Vec<_> = watches.iter().filter(|((channel, _), _)| {
                            open_routes.get(channel).is_some_and(|(on, _, _)| on == &target)
                        }).map(|(key, epoch)| (*key, *epoch)).collect();
                        let mut count = 0;
                        for ((channel, corr), epoch) in selected {
                            let frame = if kind == FrameType::Response && target.starts_with("fed:") {
                                watch_frame(channel, epoch, corr, None)
                            } else {
                                Frame::build(kind, Flags::new(false, Priority::Interactive, false),
                                    channel, epoch, corr, serde_json::to_vec(&body).unwrap()).unwrap()
                            };
                            if write_frame(&mut *writer.lock().await, &frame).await.is_ok() { count += 1; }
                            if kind != FrameType::StreamData { watches.remove(&(channel, corr)); }
                        }
                        let _ = sent.send(count);
                    }
                    Command::WatchSnapshot { body, sent } => {
                        let mut count = 0;
                        for (&(channel, corr), &epoch) in &watches {
                            let frame = watch_frame(channel, epoch, corr, body.as_ref());
                            if write_frame(&mut *writer.lock().await, &frame).await.is_ok() { count += 1; }
                        }
                        if body.is_none() { watches.clear(); }
                        let _ = sent.send(count);
                    }
                    Command::GoodbyeRoutes { target, sent } => {
                        let channels: Vec<u16> = open_routes
                            .iter()
                            .filter(|(_, (open_target, _, _))| *open_target == target)
                            .map(|(channel, _)| *channel)
                            .collect();
                        for channel in &channels {
                            watches.retain(|(on, _), _| on != channel);
                            open_routes.remove(channel);
                            let epoch = route_epochs.remove(channel).unwrap_or(1);
                            closed_routes.insert(*channel, (target.clone(), epoch));
                            let goodbye = goodbye_frame(*channel, epoch);
                            let _ = write_frame(&mut *writer.lock().await, &goodbye).await;
                        }
                        let _ = sent.send(channels.len());
                    }
                    Command::Close { goodbye, closed } => {
                        if goodbye {
                            let _ = write_frame(&mut *writer.lock().await, &goodbye_frame(0, 0))
                                .await;
                        }
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut *writer.lock().await)
                            .await;
                        // Keep reading: the connection ends when the client closes its
                        // side, which is what the waiting test is told.
                        closing.push(closed);
                    }
                }
                continue;
            }
        };
        if frame.header.ty == FrameType::Cancel {
            if watches
                .remove(&(frame.header.channel, frame.header.corr))
                .is_some()
            {
                state.lock().unwrap().cancelled_watches += 1;
            }
            continue;
        }
        if frame.header.ty == FrameType::Goodbye {
            for (target, _, _) in open_routes.values() {
                push(
                    &ledger,
                    Ledger::Closed {
                        target: target.clone(),
                    },
                );
            }
            break;
        }
        let Ok(body) = serde_json::from_slice::<Value>(&frame.body) else {
            continue;
        };
        if frame.header.ty != FrameType::Request {
            continue;
        }
        if frame.header.channel == 0 {
            match body.get("op").and_then(Value::as_str) {
                Some("catalog.list") => {
                    let modules = {
                        let mut state = state.lock().unwrap();
                        state.catalog_reads += 1;
                        state.catalog_modules.clone()
                    };
                    let reply = Frame::build(
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&json!({
                            "generation": 1,
                            "modules": modules,
                            "subc_ops": [],
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    let _ = write_frame(&mut *writer.lock().await, &reply).await;
                }
                Some("route.open") => {
                    let target = body
                        .get("target")
                        .and_then(|target| target.get("module_id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let harness = body
                        .get("identity")
                        .and_then(|identity| identity.get("harness"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    // Decide whether this open is held or gated before recording it, as
                    // `serve_one` does for requests: a test that waits for the open in the
                    // ledger and then holds or gates the same target must not change how
                    // the open it just saw is answered.
                    let (held, gate) = {
                        let mut state = state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let held = state.held_opens.get(&target).cloned();
                        let gate = if held.is_none() {
                            state.gated_opens.remove(&target)
                        } else {
                            None
                        };
                        (held, gate)
                    };
                    push(
                        &ledger,
                        Ledger::RouteOpen {
                            target: target.clone(),
                            identity: body.clone(),
                        },
                    );
                    state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .harnesses
                        .push(harness.clone());
                    if let Some(held) = held {
                        hold_reply(
                            held,
                            frame.header.channel,
                            frame.header.epoch,
                            frame.header.corr,
                            Arc::clone(&writer),
                            None,
                        );
                        continue;
                    }
                    if let Some(gate) = gate {
                        gate.note_arrival();
                        assert!(matches!(gate.released().await, Some(Reply::Ok(_))));
                    }
                    let reopened = closed_routes
                        .iter()
                        .filter(|(_, (closed_target, _))| *closed_target == target)
                        .map(|(channel, (_, epoch))| (*channel, *epoch))
                        .min();
                    let (channel, epoch) = match reopened {
                        Some((channel, epoch)) => {
                            closed_routes.remove(&channel);
                            (channel, epoch + 1)
                        }
                        None => (next_channel.fetch_add(1, Ordering::Relaxed) as u16, 1),
                    };
                    state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .route_channels
                        .push((target.clone(), channel));
                    route_epochs.insert(channel, epoch);
                    open_routes.insert(channel, (target, harness, body.clone()));
                    let reply = response_on_channel(
                        0,
                        0,
                        frame.header.corr,
                        json!({ "route_channel": channel, "route_epoch": epoch }),
                    );
                    let _ = write_frame(&mut *writer.lock().await, &reply).await;
                }
                // A vault on the registration channel presents its claim before it opens
                // a route.
                Some("claim.present") => {
                    let reply = Frame::build(
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&subc_control::ClaimPresentReply::new()).unwrap(),
                    )
                    .unwrap();
                    let _ = write_frame(&mut *writer.lock().await, &reply).await;
                }
                _ => {
                    let reply =
                        error_frame(frame.header.corr, "fed_bad_call", "unknown control op");
                    let _ = write_frame(&mut *writer.lock().await, &reply).await;
                }
            }
            continue;
        }

        // A request on a route the stand-in closed is dropped unanswered, as subc drops
        // a frame on a dead route: only a client that reopens the route gets a reply.
        if closed_routes.contains_key(&frame.header.channel) {
            continue;
        }

        // A request on a route answers from the replies a test scripted for the module
        // it reasons about. The ledger keeps the route's own target, so a test that
        // asserts about `route.open` bodies sees what went over the wire.
        let ledger_target = open_routes
            .get(&frame.header.channel)
            .map(|(target, _, _)| target.clone())
            .unwrap_or_else(|| TARGET_MODULE.to_string());
        let target = TARGET_MODULE.to_string();
        let method = body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let note = ReplyNote {
            state: Arc::clone(&state),
            target: ledger_target.clone(),
            method: method.clone(),
        };
        let params = body.get("params").cloned().unwrap_or(Value::Null);
        // Choose the reply before recording the request. A test that waits for a
        // request in the ledger and then scripts a new answer for the same method
        // (say, a watch reopen that should stall) must not change the answer to the
        // request it just saw: that request was already answered with the old script.
        let reply = {
            let state = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .replies
                .get(&(target, method.clone()))
                .cloned()
                .or_else(|| callosum_lookup_reply(&state, &method))
        };
        push(
            &ledger,
            Ledger::Request {
                target: ledger_target.clone(),
                method: method.clone(),
                params: params.clone(),
            },
        );
        let stray = state.lock().unwrap().stray_errors.get(&method).cloned();
        if let Some(code) = stray {
            let stray = error_frame(u64::MAX, &code, "uncorrelated refusal");
            let _ = write_frame(&mut *writer.lock().await, &stray).await;
        }
        let Some(reply) = reply else {
            push(
                &ledger,
                Ledger::Refused {
                    target: ledger_target.clone(),
                    code: "fed_unknown_module".into(),
                },
            );
            let reply = error_frame(frame.header.corr, "fed_unknown_module", "no such method");
            let _ = write_frame(&mut *writer.lock().await, &reply).await;
            continue;
        };
        match reply {
            Reply::Watch(body) => {
                watches.insert(
                    (frame.header.channel, frame.header.corr),
                    frame.header.epoch,
                );
                let reply = watch_frame(
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    Some(&body),
                );
                let _ = write_frame(&mut *writer.lock().await, &reply).await;
            }
            Reply::SilentWatch => {
                watches.insert(
                    (frame.header.channel, frame.header.corr),
                    frame.header.epoch,
                );
            }
            Reply::Ok(body) => {
                note.record(&body);
                // Callosum treats a home watch Response as clean completion and
                // drops its body instead of forwarding it to the origin.
                let reply = if method == "fixture.watch" && ledger_target.starts_with("fed:") {
                    watch_frame(
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        None,
                    )
                } else {
                    response_on_channel(
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        body,
                    )
                };
                let _ = write_frame(&mut *writer.lock().await, &reply).await;
            }
            Reply::Permanent(code) | Reply::RetrySafe(code) => {
                push(
                    &ledger,
                    Ledger::Refused {
                        target: ledger_target.clone(),
                        code: code.clone(),
                    },
                );
                let reply = error_frame(frame.header.corr, &code, "callosum refused the call");
                let _ = write_frame(&mut *writer.lock().await, &reply).await;
            }
            Reply::RouteRefusal(code) => {
                push(
                    &ledger,
                    Ledger::Refused {
                        target: ledger_target.clone(),
                        code: code.clone(),
                    },
                );
                let reply = route_error_frame(
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    &code,
                );
                let _ = write_frame(&mut *writer.lock().await, &reply).await;
            }
            Reply::SubscriptionError { channel_zero, body } => {
                let reply = Frame::build(
                    FrameType::Error,
                    Flags::new(false, Priority::Interactive, false),
                    if channel_zero {
                        0
                    } else {
                        frame.header.channel
                    },
                    if channel_zero { 0 } else { frame.header.epoch },
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
                let _ = write_frame(&mut *writer.lock().await, &reply).await;
            }
            Reply::Stall => {
                // Hold this request's reply: only the caller's deadline ends that call.
                // The connection keeps serving every other request, because a stalled
                // call is one call's problem and not the connection's.
                stalled.push((frame.header.channel, frame.header.epoch, frame.header.corr));
            }
            Reply::Drop => {
                push(
                    &ledger,
                    Ledger::Closed {
                        target: ledger_target.clone(),
                    },
                );
                break;
            }
            Reply::Hold(held) => {
                hold_reply(
                    held,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    Arc::clone(&writer),
                    Some(note),
                );
            }
            Reply::Handler(responder) => {
                // The handler may take as long as the home it stands for; answering
                // from a task of its own keeps every other request on this
                // connection moving meanwhile.
                let channel = frame.header.channel;
                let epoch = frame.header.epoch;
                let corr = frame.header.corr;
                let writer = Arc::clone(&writer);
                tokio::spawn(async move {
                    let mut reply = (responder.0)(params).await;
                    if let Reply::Delayed(delay, inner) = reply {
                        tokio::time::sleep(delay).await;
                        reply = *inner;
                    }
                    let answer = match reply {
                        Reply::Hold(held) => {
                            hold_reply(held, channel, epoch, corr, writer, Some(note));
                            return;
                        }
                        Reply::Ok(body) => {
                            note.record(&body);
                            response_on_channel(channel, epoch, corr, body)
                        }
                        Reply::RouteRefusal(code) => route_error_frame(channel, epoch, corr, &code),
                        Reply::Permanent(code) | Reply::RetrySafe(code) => {
                            error_frame(corr, &code, "callosum refused the routed request")
                        }
                        // Stall (or anything else): never answered, so only the
                        // caller's deadline ends the call.
                        _ => return,
                    };
                    write_frame(&mut *writer.lock().await, &answer).await.ok();
                });
            }
            Reply::Delayed(delay, inner) => {
                // Answer on a task of its own, so a slow reply holds up that call and
                // nothing else.
                let channel = frame.header.channel;
                let epoch = frame.header.epoch;
                let corr = frame.header.corr;
                let target = ledger_target.clone();
                let writer = Arc::clone(&writer);
                let ledger = Arc::clone(&ledger);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let answer = match *inner {
                        Reply::Ok(body) => {
                            note.record(&body);
                            response_on_channel(channel, epoch, corr, body)
                        }
                        Reply::Permanent(code) | Reply::RetrySafe(code) => {
                            push(
                                &ledger,
                                Ledger::Refused {
                                    target,
                                    code: code.clone(),
                                },
                            );
                            error_frame(corr, &code, "delayed refusal")
                        }
                        Reply::RouteRefusal(code) => route_error_frame(channel, epoch, corr, &code),
                        _ => error_frame(corr, "fed_bad_call", "a delay wraps a refusal"),
                    };
                    write_frame(&mut *writer.lock().await, &answer).await.ok();
                });
            }
        }
    }
    // Nothing replies to a held request once the connection is gone.
    stalled.clear();
    read_task.abort();
    for closed in closing {
        let _ = closed.send(());
    }
}

/// A `Goodbye` frame: on a route channel it closes that route, on channel 0 the whole
/// connection. It is a pure header frame, so it carries no body.
fn goodbye_frame(channel: u16, epoch: u32) -> Frame {
    Frame::build(
        FrameType::Goodbye,
        Flags::new(false, Priority::Passive, false),
        channel,
        epoch,
        0,
        Vec::new(),
    )
    .expect("goodbye frame")
}

fn watch_frame(channel: u16, epoch: u32, corr: u64, body: Option<&Value>) -> Frame {
    Frame::build(
        if body.is_some() {
            FrameType::StreamData
        } else {
            FrameType::StreamEnd
        },
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body.map_or_else(Vec::new, |body| serde_json::to_vec(body).unwrap()),
    )
    .unwrap()
}

fn hold_reply(
    held: Held,
    channel: u16,
    epoch: u32,
    corr: u64,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<tokio::net::TcpStream>>>,
    // Records the reply when it answers a route request; a held `route.open` is a
    // control reply and passes `None`.
    note: Option<ReplyNote>,
) {
    held.note_arrival();
    tokio::spawn(async move {
        let answer = match held.released().await {
            Some(Reply::Ok(body)) => {
                if let Some(note) = &note {
                    note.record(&body);
                }
                response_on_channel(channel, epoch, corr, body)
            }
            Some(Reply::RouteRefusal(code)) => route_error_frame(channel, epoch, corr, &code),
            Some(Reply::Permanent(code) | Reply::RetrySafe(code)) => {
                error_frame(corr, &code, "held refusal")
            }
            _ => return,
        };
        // Signal before writing, not after: once the frame is on the wire the client can
        // resolve the call before this task runs again, and `answered_before` would then
        // read a call this reply completed as one that completed without it. A call that
        // finishes before this signal therefore really did finish some other way.
        held.inner.answered.send_replace(true);
        write_frame(&mut *writer.lock().await, &answer)
            .await
            .expect("write held reply");
    });
}

/// A `Response` frame carrying `body` as `{"result": body}`.
fn response_on_channel(channel: u16, epoch: u32, corr: u64, body: Value) -> Frame {
    Frame::build(
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        serde_json::to_vec(&json!({ "result": body })).expect("json"),
    )
    .expect("frame")
}

/// An `Error` frame on a route channel: how a route's target refuses a request.
fn route_error_frame(channel: u16, epoch: u32, corr: u64, code: &str) -> Frame {
    Frame::build(
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        serde_json::to_vec(&json!({ "code": code, "message": "refused" })).expect("json"),
    )
    .expect("frame")
}

/// Callosum's own lookups, answered from the pairings and keys a test recorded when
/// no reply was scripted for them.
///
/// The shapes are callosum's current ones, not yet checked against the vector files
/// callosum publishes for them (tag `paired-devices-vectors-v1.4`): `paired_devices_read` lists `{class, fingerprint, pairing_id}`
/// sorted by fingerprint plus the 1.3 `self` member; `peer_keys_read` lists every
/// admitted peer with its `key_record`.
fn callosum_lookup_reply(state: &StandInState, method: &str) -> Option<Reply> {
    match method {
        "callosum.paired_devices_read" => {
            let mut devices: Vec<Value> = state
                .pairings
                .iter()
                .filter_map(|(member, pairing)| {
                    let pairing = pairing.as_ref()?;
                    let (class, fingerprint) = member.strip_prefix("fed-")?.split_once(':')?;
                    Some(json!({
                        "class": class,
                        "fingerprint": fingerprint,
                        "pairing_id": pairing,
                    }))
                })
                .collect();
            devices.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
            Some(Reply::Ok(json!({
                "devices": devices,
                "self": { "static_public_key_hex": "ab".repeat(32) },
            })))
        }
        "callosum.peer_keys_read" => {
            let mut peers: Vec<Value> = state
                .peer_keys
                .iter()
                .filter_map(|(member, key)| {
                    let (_, fingerprint) = member.split_once(':')?;
                    Some(json!({
                        "fingerprint": fingerprint,
                        "machine_id": format!("machine-{fingerprint}"),
                        "key_record": { "keys": {
                            "vault_transfer_x25519": { "pub": key, "version": "1" },
                        } },
                        "registry_platform": "linux",
                    }))
                })
                .collect();
            peers.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
            Some(Reply::Ok(json!({ "peers": peers })))
        }
        _ => None,
    }
}

fn push(ledger: &Arc<Mutex<Vec<Ledger>>>, row: Ledger) {
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(row);
}

fn error_frame(corr: u64, code: &str, message: &str) -> Frame {
    Frame::build(
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&json!({ "code": code, "message": message })).expect("json"),
    )
    .expect("frame")
}

// ---------------------------------------------------------------------------------
// Two vaults
// ---------------------------------------------------------------------------------

/// One member's vault as a test sees it: its data directory, its own connection file,
/// its own outbound client (pointed at the stand-in) and its own fake clock.
pub struct VaultFixture {
    pub member: StandInMember,
    pub data_dir: PathBuf,
    pub connection_file: PathBuf,
    pub clock: FakeClock,
    pub outbound: claustrum_daemon::test_access::federation::OutboundClient,
}

impl VaultFixture {
    /// A vault that has not been started: a data directory, a clock, and an outbound
    /// client aimed at `callosum`. A test that needs a live daemon starts one against
    /// these paths; a test of the client alone calls through `outbound`.
    pub fn new(
        root: &Path,
        name: &str,
        fingerprint_hex: &str,
        callosum: &SharedCallosumStandIn,
    ) -> Self {
        let data_dir = root.join(name);
        std::fs::create_dir_all(&data_dir).expect("vault data dir");
        // Each vault gets its own copy of the stand-in's connection file path: one
        // vault's restart must not move the other's target.
        let connection_file = data_dir.join("subc-connection.json");
        std::fs::copy(callosum.connection_file(), &connection_file).expect("connection file copy");
        Self {
            member: StandInMember::new(fingerprint_hex),
            data_dir,
            connection_file: connection_file.clone(),
            clock: FakeClock::at(1_760_000_000_000),
            outbound: claustrum_daemon::test_access::federation::OutboundClient::for_daemon(
                connection_file,
                "claustrum",
                Some("harness-launch-nonce"),
            ),
        }
    }

    /// The store path this vault would use, laid out as the daemon names it.
    pub fn store_path(&self) -> PathBuf {
        self.data_dir.join("store.db")
    }
}

/// Two vaults, `b` calling `a`'s home, sharing one callosum stand-in.
pub struct TwoVaults {
    pub callosum: SharedCallosumStandIn,
    pub a: VaultFixture,
    pub b: VaultFixture,
}

impl TwoVaults {
    /// Build the pair under `root`, each with its own fake clock.
    pub async fn new(root: &Path) -> Self {
        let callosum = SharedCallosumStandIn::start(root).await;
        let a = VaultFixture::new(
            root,
            "vault-a",
            "aa11bb22cc33dd44ee55ff6600112233",
            &callosum,
        );
        let b = VaultFixture::new(
            root,
            "vault-b",
            "11223344556677889900112233445566",
            &callosum,
        );
        Self { callosum, a, b }
    }

    /// The A vault's member id, which B's remote read names as the home.
    pub fn home_member(&self) -> &str {
        &self.a.member.member_id
    }

    /// The B vault's member id.
    pub fn requester_member(&self) -> &str {
        &self.b.member.member_id
    }
}

/// The static public key of a stand-in computer, and the fingerprint Callosum derives
/// from it, both as lowercase hex.
pub fn computer_identity(index: usize) -> (String, String) {
    let key = format!("{:064x}", index + 1);
    let body = serde_json::json!({"self": {"static_public_key_hex": key}, "devices": []});
    let claustrum_daemon::test_access::federation::Lookup::Found(member) =
        claustrum_daemon::test_access::federation::decode_self_member(&body)
    else {
        panic!("a stand-in static key has a member id");
    };
    let fingerprint = member.strip_prefix("fed-computer:").unwrap().to_owned();
    (key, fingerprint)
}

static TEMP_ROOTS: AtomicU64 = AtomicU64::new(0);

/// A fresh directory for one test, unique across processes. Same shape as
/// `tests/common/mod.rs`'s `tmp_root`, so two federation test files running at once
/// cannot adopt each other's vault. The counter keeps two tests in one process apart
/// when they read the same clock value; the clock alone collided on Linux CI.
pub fn temp_root(tag: &str) -> TestTempDir {
    let n = TEMP_ROOTS.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    TestTempDir::new(format!(
        "ck-fed-{tag}-{}-{n}-{nanos:09}",
        std::process::id()
    ))
}

/// A member's vault endpoint as callosum names it: `fed:<fp>:claustrum`, derived from
/// the member id.
pub fn fed_provider_name(member_id: &str) -> String {
    let fingerprint = member_id.strip_prefix("fed-computer:").unwrap_or(member_id);
    format!("fed:{fingerprint}:claustrum")
}

// ---------------------------------------------------------------------------------
// An in-process home vault
// ---------------------------------------------------------------------------------

/// A fake provider for the home's refresh engine: counts upstream calls, mints a
/// fresh access token each time, and can be made slow or made to fail.
pub struct FakeProvider {
    name: String,
    calls: Arc<AtomicU64>,
    delay: Arc<Mutex<Duration>>,
    failing: Arc<AtomicBool>,
    refusing: Arc<AtomicBool>,
    pinned_now: Arc<AtomicI64>,
    token_life_ms: Arc<AtomicI64>,
}

#[async_trait::async_trait]
impl credentials_core::refresh_adapters::RefreshAdapter for FakeProvider {
    fn name(&self) -> &str {
        &self.name
    }

    /// As the provider's own adapter decides, so that a one-year Claude token isn't renewed.
    fn renewal(
        &self,
        credential: &credentials_core::oauth::OAuthCredential,
    ) -> credentials_core::refresh_adapters::Renewal {
        credentials_core::refresh_adapters::registered_refresh_adapters(Default::default())
            .iter()
            .find(|adapter| adapter.name() == self.name)
            .map_or(
                credentials_core::refresh_adapters::Renewal::Renewable,
                |adapter| adapter.renewal(credential),
            )
    }

    async fn refresh(
        &self,
        _credential: &credentials_core::oauth::OAuthCredential,
        _http: &dyn credentials_core::refresh_adapters::HttpTransport,
    ) -> Result<
        credentials_core::refresh_adapters::RefreshedTokens,
        credentials_core::refresh_adapters::RefreshError,
    > {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let delay = *self.delay.lock().unwrap_or_else(|p| p.into_inner());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(credentials_core::refresh_adapters::RefreshError::Transport(
                "the fake provider was told to fail".into(),
            ));
        }
        if self.refusing.load(Ordering::SeqCst) {
            return Err(
                credentials_core::refresh_adapters::RefreshError::InvalidGrant(
                    "the fake provider was told to refuse".into(),
                ),
            );
        }
        Ok(credentials_core::refresh_adapters::RefreshedTokens {
            access_token: format!("access-refreshed-{call}").into(),
            refresh_token: format!("refresh-rotated-{call}").into(),
            expires_at_ms: Some(
                now_or_pinned(&self.pinned_now) + self.token_life_ms.load(Ordering::SeqCst),
            ),
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

/// The home's HTTP transport: never used, because the fake provider makes no request.
struct NoHttp;

#[async_trait::async_trait]
impl credentials_core::refresh_adapters::HttpTransport for NoHttp {
    async fn post(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<
        credentials_core::refresh_adapters::HttpResponse,
        credentials_core::refresh_adapters::RefreshError,
    > {
        Err(credentials_core::refresh_adapters::RefreshError::Transport(
            "no http in the federation tests".into(),
        ))
    }

    async fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
    ) -> Result<
        credentials_core::refresh_adapters::HttpResponse,
        credentials_core::refresh_adapters::RefreshError,
    > {
        Err(credentials_core::refresh_adapters::RefreshError::Transport(
            "no http in the federation tests".into(),
        ))
    }
}

pub fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// The time that a test pinned, or the real time while it is zero.
fn now_or_pinned(pinned: &AtomicI64) -> i64 {
    match pinned.load(Ordering::SeqCst) {
        0 => wall_ms(),
        at => at,
    }
}

/// The adapter names the fake provider registers under: every shape the home tests
/// serve refreshes through it, so a refresh never leaves the process.
pub const FAKE_ADAPTERS: [&str; 6] = [
    "anthropic",
    "openai",
    "antigravity",
    "meta",
    "xai",
    "google",
];

/// A home vault's store and engine, opened in-process over `data_dir`, with the fake
/// provider standing in for every adapter in [`FAKE_ADAPTERS`].
pub struct HomeStore {
    pub store: Arc<credentials_core::store::EncryptedStore>,
    pub engine: Arc<credentials_core::engine::RefreshEngine>,
    pub upstream_calls: Arc<AtomicU64>,
    pub upstream_delay: Arc<Mutex<Duration>>,
    pub upstream_failing: Arc<AtomicBool>,
    pub upstream_refusing: Arc<AtomicBool>,
    /// The time that the home and its provider measure a token's life on. Zero is real time.
    /// The store still stamps its rows with real time.
    pub pinned_now: Arc<AtomicI64>,
    /// How long a token that the fake provider issues lives: one hour unless a test sets it.
    pub token_life_ms: Arc<AtomicI64>,
}

impl HomeStore {
    /// Open (migrating on first use) the store under `data_dir` with a fixed key, so
    /// opening it again is a restart of the same vault.
    pub fn open(data_dir: &Path) -> Self {
        Self::open_inner(data_dir, None)
    }

    /// [`Self::open`] with the refresh engine on `clock` instead of the machine's, so a
    /// test can move the home's report cooldown without moving anything else.
    pub fn open_with_engine_clock(
        data_dir: &Path,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self::open_inner(data_dir, Some(clock))
    }

    fn open_inner(data_dir: &Path, clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>) -> Self {
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&descriptor).expect("open sqlite");
        credentials_core::store::EncryptedStore::migrate(&sqlite).expect("migrate");
        let store = Arc::new(
            credentials_core::store::EncryptedStore::open(
                sqlite,
                credentials_core::key::MasterKey::from_bytes([42; 32]),
            )
            .expect("open store"),
        );
        let upstream_calls = Arc::new(AtomicU64::new(0));
        let upstream_delay = Arc::new(Mutex::new(Duration::ZERO));
        let upstream_failing = Arc::new(AtomicBool::new(false));
        let upstream_refusing = Arc::new(AtomicBool::new(false));
        let pinned_now = Arc::new(AtomicI64::new(0));
        let token_life_ms = Arc::new(AtomicI64::new(3_600_000));
        let adapters: Vec<Arc<dyn credentials_core::refresh_adapters::RefreshAdapter>> =
            FAKE_ADAPTERS
                .iter()
                .map(|name| {
                    Arc::new(FakeProvider {
                        name: name.to_string(),
                        calls: Arc::clone(&upstream_calls),
                        delay: Arc::clone(&upstream_delay),
                        failing: Arc::clone(&upstream_failing),
                        refusing: Arc::clone(&upstream_refusing),
                        pinned_now: Arc::clone(&pinned_now),
                        token_life_ms: Arc::clone(&token_life_ms),
                    })
                        as Arc<dyn credentials_core::refresh_adapters::RefreshAdapter>
                })
                .collect();
        let mut engine = credentials_core::engine::RefreshEngine::new(
            Arc::clone(&store),
            adapters,
            Arc::new(NoHttp),
        )
        .with_expiry_clock({
            let pinned_now = Arc::clone(&pinned_now);
            Arc::new(move || now_or_pinned(&pinned_now))
        });
        if let Some(clock) = clock {
            engine = engine.with_clock(clock);
        }
        let engine = Arc::new(engine);
        Self {
            store,
            engine,
            upstream_calls,
            upstream_delay,
            upstream_failing,
            upstream_refusing,
            pinned_now,
            token_life_ms,
        }
    }

    /// How many times the fake provider was asked to refresh.
    pub fn upstream_calls(&self) -> u64 {
        self.upstream_calls.load(Ordering::SeqCst)
    }

    /// Make every refresh fail from now on, or succeed again.
    pub fn fail_upstream(&self, failing: bool) {
        self.upstream_failing.store(failing, Ordering::SeqCst);
    }

    /// Refuse every login for good from now on, as a provider does after it ended the login.
    pub fn refuse_upstream(&self) {
        self.upstream_refusing.store(true, Ordering::SeqCst);
    }

    /// Make every later refresh take `delay`.
    pub fn slow_upstream(&self, delay: Duration) {
        *self
            .upstream_delay
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = delay;
    }
}
