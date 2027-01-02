//! The vault's outbound client: the one place this daemon is a *consumer* of subc
//! instead of a provider.
//!
//! The consuming vault calls the vault that homes a credential (or asks callosum about
//! a peer) on the management surface. It does that over its own authenticated
//! connection to subc, never over the inbound connection the supervisor holds open to
//! this module: the inbound frame loop is read by one task and answered on two egress
//! lanes that deliberately serve health replies first, so a request initiated there
//! could not wait without either blocking the health probe or inventing a third lane.
//! Each call therefore awaits its own connection's reply, and the caller's deadline is
//! the only thing that bounds the wait.
//!
//! Every call carries a deadline, and each one is below the deadline of whoever waits
//! on it: the Rust consumer client gives up on a `get_scoped` reply after 3 s
//! (`CREDENTIAL_READ_TIMEOUT`, `crates/claustrum-client/src/lib.rs`) and the CLI waits
//! 15 s for `admin.op` (`route_client.rs`). If the vault's own call outlived those, the
//! consumer would see a transport timeout instead of the vault's definite refusal.
//!
//! A binding is a cache entry, not a fixture. A missed deadline or a `Goodbye` on its
//! route channel drops it, and a binding never outlives the connection it was opened
//! on, so the next call opens a fresh route. A restarted subc or
//! callosum is silent about the old route (frames on a dead epoch are dropped without
//! an error, see `docs/wire-contract-v1.md` §9), and this is what turns that silence
//! into one transient failure followed by a success instead of a vault restart.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize as _;
use serde_json::{json, Value};
use subc_client_rs::registration::{ClaimError, ClaimMinter};
use subc_control::{
    ClaimMintReply, ClaimMintRequest, ClaimPresentReply, ClaimPresentRequest, ClaimPurpose,
    ConsumerIdentity,
};
use subc_protocol::claim::ClaimRateLimitedDetail;
use subc_protocol::{
    error_codes, BindIdentity, ErrorBody, Flags, Frame, FrameType, Priority, RouteTarget,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, Semaphore};

/// A consumer-facing forwarded call (B's remote read, B's forwarded report) must
/// finish end to end in this long, because the Rust client gives the reply frame 3 s.
pub const CONSUMER_FACING_DEADLINE: Duration = Duration::from_millis(2_500);

/// How long a vault whose secret home is another member keeps trying one forwarded
/// secret call (`secret.use` and the two flow ops), retries included. The local sender
/// waits for the reply as a consumer read does, so this is the consumer-facing
/// deadline. It is also far below the home's release-receipt lifetime
/// (`SECRET_RELEASE_RECEIPT_LIFETIME_MS`, 10 minutes): every retry of one call reaches
/// the home while the receipt for its nonce still exists, so a nonce is never answered
/// afresh after the home has swept its receipt.
pub const SECRET_FORWARD_DEADLINE: Duration = CONSUMER_FACING_DEADLINE;

/// The home handles each federation op within this long, which keeps its work inside
/// the requester's 2.5 s budget with room for the round trip.
pub const HOME_OP_DEADLINE: Duration = Duration::from_millis(1_500);

/// One admin op may make several outbound calls (a key lookup then a delivery, a
/// pairing lookup then a fetch). They share this single budget, and the CLI's 15 s
/// reply wait leaves the operator a definite answer well before it expires.
pub const ADMIN_OP_BUDGET: Duration = Duration::from_secs(10);

const CONNECT_DEADLINE: Duration = Duration::from_secs(3);

/// How many undelivered frames one held subscription may queue. A subscriber that
/// falls this far behind loses the subscription instead of growing the queue: every
/// caller reopens a lost subscription with a full read, so nothing is missed.
pub const SUBSCRIPTION_BUFFER: usize = 64;

/// Sends claim mints and operator confirmations on the module's own control lane
/// while the frame loop continues answering probes and configuration traffic.
#[derive(Clone)]
pub struct RegistrationClaims(Arc<RegistrationClaimsInner>);

struct RegistrationClaimsInner {
    session: Mutex<ClaimSession>,
    closed: Notify,
    // Config delivery uses the low correlation range on this same control lane.
    next_corr: std::sync::atomic::AtomicU64,
    /// Whether the service can keep a question at this computer.
    asks_here: AtomicBool,
}

struct ClaimSession {
    writer: Option<mpsc::Sender<Frame>>,
    pending: HashMap<u64, oneshot::Sender<Frame>>,
}

impl RegistrationClaims {
    pub fn new(writer: mpsc::Sender<Frame>) -> Self {
        Self(Arc::new(RegistrationClaimsInner {
            session: Mutex::new(ClaimSession {
                writer: Some(writer),
                pending: HashMap::new(),
            }),
            closed: Notify::new(),
            next_corr: std::sync::atomic::AtomicU64::new(1 << 63),
            asks_here: AtomicBool::new(false),
        }))
    }

    /// Take over what the service announced when it accepted this connection.
    pub fn note_capabilities(&self, announced: &[String]) {
        let asks_here = announced
            .iter()
            .any(|capability| capability == crate::desktop_confirm::ANSWER_AT_CAPABILITY);
        self.0.asks_here.store(asks_here, Ordering::Relaxed);
    }

    /// Put one `operator.confirm` request to the service. Dropping the future withdraws
    /// the question.
    async fn ask_operator(
        &self,
        request: Value,
    ) -> Result<Value, crate::desktop_confirm::ConfirmFailure> {
        use crate::desktop_confirm::ConfirmFailure;
        // Match the SDK's deadline for the daemon prompt, including queueing the request.
        let reply = tokio::time::timeout(
            crate::desktop_confirm::OPERATOR_CONFIRM_DEADLINE,
            self.control_call(&request, true),
        )
        .await
        .map_err(|_| ConfirmFailure::Unavailable("timeout"))?
        .map_err(|_| ConfirmFailure::Unavailable("provider_error"))?;
        if reply.header.ty == FrameType::Error {
            let refused = serde_json::from_slice::<ErrorBody>(&reply.body)
                .map_err(|_| ConfirmFailure::Unavailable("provider_error"))?;
            return Err(ConfirmFailure::Refused(refused));
        }
        serde_json::from_slice(&reply.body)
            .map_err(|_| ConfirmFailure::Unavailable("provider_error"))
    }

    /// The SDK keeps a process-wide reference. Release egress and wake pending
    /// requests when the owner stops reading, even if the writer is still draining.
    pub fn close(&self) {
        let mut session = self.0.session.lock().unwrap();
        session.writer = None;
        session.pending.clear();
        self.0.closed.notify_waiters();
    }

    /// Consume only replies to requests sent on this lane, not config traffic.
    pub fn dispatch(&self, frame: &Frame) -> bool {
        if frame.header.channel != 0
            || frame.header.epoch != 0
            || !matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return false;
        }
        let pending = self
            .0
            .session
            .lock()
            .unwrap()
            .pending
            .remove(&frame.header.corr);
        if let Some(pending) = pending {
            let _ = pending.send(frame.clone());
            true
        } else {
            false
        }
    }

    async fn control_call(&self, body: &Value, cancel_on_drop: bool) -> Result<Frame, ClaimError> {
        let corr = self.0.next_corr.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = oneshot::channel();
        let writer = {
            let mut session = self.0.session.lock().unwrap();
            let writer = session.writer.clone().ok_or(ClaimError::Unavailable)?;
            session.pending.insert(corr, tx);
            writer
        };
        let mut waiter = ClaimWaiter {
            claims: self,
            corr,
            cancel: None,
        };
        tokio::select! {
            biased;
            reply = &mut rx => return reply.map_err(|_| ClaimError::Unavailable),
            sent = writer.send(control_frame(corr, body)) => sent.map_err(|_| ClaimError::Unavailable)?,
        }
        if cancel_on_drop {
            waiter.cancel = Some(writer.clone());
        }
        tokio::select! {
            biased;
            reply = rx => reply.map_err(|_| ClaimError::Unavailable),
            () = writer.closed() => Err(ClaimError::Unavailable),
        }
    }

    async fn wait_to_retry(&self, delay: Duration) -> Result<(), ClaimError> {
        let closed = self.0.closed.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        let writer = self
            .0
            .session
            .lock()
            .unwrap()
            .writer
            .clone()
            .ok_or(ClaimError::Unavailable)?;
        tokio::select! {
            biased;
            () = closed => Err(ClaimError::Unavailable),
            () = writer.closed() => Err(ClaimError::Unavailable),
            () = tokio::time::sleep(delay) => Ok(()),
        }
    }

    async fn bind_consumer(
        &self,
        stream: &mut TcpStream,
        budget: tokio::time::Instant,
    ) -> Result<(), OutboundError> {
        tokio::time::timeout_at(budget, async {
            let claim = self
                .mint(ClaimMintRequest::new(ClaimPurpose::SelfConnection))
                .await
                .map_err(|_| claim_failure())?
                .claim;
            let body = serde_json::to_value(ClaimPresentRequest::new(claim))
                .map_err(|_| claim_failure())?;
            write_frame(stream, &control_frame(1, &body))
                .await
                .map_err(|_| claim_failure())?;
            let reply = read_frame(stream)
                .await
                .map_err(|_| claim_failure())?
                .ok_or_else(claim_failure)?;
            if reply.header.channel != 0
                || reply.header.epoch != 0
                || reply.header.corr != 1
                || reply.header.ty != FrameType::Response
            {
                return Err(claim_failure());
            }
            serde_json::from_slice::<ClaimPresentReply>(&reply.body)
                .map_err(|_| claim_failure())?;
            Ok(())
        })
        .await
        .map_err(|_| claim_failure())?
    }
}

#[async_trait::async_trait]
impl ClaimMinter for RegistrationClaims {
    async fn mint(&self, request: ClaimMintRequest) -> Result<ClaimMintReply, ClaimError> {
        let body = serde_json::to_value(request).map_err(|_| ClaimError::Protocol)?;
        // Both the SDK and the vault's outbound client bound the entire mint,
        // including any delay the daemon requests before a retry.
        loop {
            let reply = self.control_call(&body, false).await?;
            if reply.header.ty == FrameType::Response {
                return serde_json::from_slice(&reply.body).map_err(|_| ClaimError::Protocol);
            }
            let error: ErrorBody =
                serde_json::from_slice(&reply.body).map_err(|_| ClaimError::Protocol)?;
            if error.code != error_codes::CLAIM_RATE_LIMITED {
                return Err(ClaimError::Refused { code: error.code });
            }
            let delay: ClaimRateLimitedDetail =
                serde_json::from_value(error.detail.ok_or(ClaimError::Protocol)?)
                    .map_err(|_| ClaimError::Protocol)?;
            self.wait_to_retry(Duration::from_millis(delay.retry_after_ms))
                .await?;
        }
    }
}

impl RegistrationClaims {
    async fn confirm_body(
        &self,
        request: &subc_protocol::session::OperatorConfirmRequest,
        asked_over: Option<crate::desktop_confirm::AskedOver>,
    ) -> Result<subc_protocol::session::OperatorConfirmReply, crate::desktop_confirm::ConfirmFailure>
    {
        use crate::desktop_confirm::ConfirmFailure;
        let broken = || ConfirmFailure::Unavailable("provider_error");
        let mut body = serde_json::to_value(request).map_err(|_| broken())?;
        if let Some(asked_over) = asked_over {
            // The pinned protocol crate has no field for it yet.
            body["asked_over"] = serde_json::to_value(asked_over).map_err(|_| broken())?;
        }
        let reply = self.ask_operator(body).await?;
        let parsed = subc_protocol::session::OperatorConfirmReply::deserialize(&reply)
            .map_err(|_| broken())?;
        if Some(reply) != serde_json::to_value(&parsed).ok() {
            return Err(broken());
        }
        Ok(parsed)
    }
}

#[async_trait::async_trait]
impl crate::desktop_confirm::OperatorConfirmation for RegistrationClaims {
    async fn confirm(
        &self,
        request: subc_protocol::session::OperatorConfirmRequest,
    ) -> Result<subc_protocol::session::OperatorConfirmReply, crate::desktop_confirm::ConfirmFailure>
    {
        self.confirm_body(&request, None).await
    }

    async fn confirm_asked_over(
        &self,
        request: subc_protocol::session::OperatorConfirmRequest,
        asked_over: crate::desktop_confirm::AskedOver,
    ) -> Result<subc_protocol::session::OperatorConfirmReply, crate::desktop_confirm::ConfirmFailure>
    {
        self.confirm_body(&request, Some(asked_over)).await
    }

    async fn confirm_here(
        &self,
        request: Value,
    ) -> Result<Value, crate::desktop_confirm::ConfirmFailure> {
        if !self.0.asks_here.load(Ordering::Relaxed) {
            return Err(crate::desktop_confirm::ConfirmFailure::Unavailable(
                "unsupported_service",
            ));
        }
        self.ask_operator(request).await
    }
}

fn claim_failure() -> OutboundError {
    // Do not include daemon-supplied bodies: they may contain the bearer claim.
    OutboundError::Unavailable("consumer claim binding unavailable".into())
}

struct ClaimWaiter<'a> {
    claims: &'a RegistrationClaims,
    corr: u64,
    cancel: Option<mpsc::Sender<Frame>>,
}

impl Drop for ClaimWaiter<'_> {
    fn drop(&mut self) {
        let pending = self
            .claims
            .0
            .session
            .lock()
            .unwrap()
            .pending
            .remove(&self.corr);
        if let (Some(_), Some(writer)) = (pending, &self.cancel) {
            if let Ok(frame) = Frame::build(
                FrameType::Cancel,
                Flags::new(false, Priority::Interactive, false),
                0,
                0,
                self.corr,
                Vec::new(),
            ) {
                let _ = writer.try_send(frame);
            }
        }
    }
}

/// What an outbound call can fail with, in the terms the federation surfaces speak.
#[derive(Clone, PartialEq, Eq)]
pub enum OutboundError {
    /// Nothing usable answered in time, or the connection died under the call. The
    /// binding is already dropped; the next call reopens.
    Unavailable(String),
    /// The daemon or broker answered with a definite refusal, not a timeout.
    Refused { code: String, message: String },
    /// The target module refused the request on the route it received it on.
    ModuleRefused {
        code: String,
        message: String,
        /// The Error frame's own JSON body, never a success reply.
        refusal: Option<Value>,
    },
}

impl fmt::Debug for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message) => f.debug_tuple("Unavailable").field(message).finish(),
            Self::Refused { code, message } => f
                .debug_struct("Refused")
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::ModuleRefused { code, .. } => f
                .debug_struct("ModuleRefused")
                .field("code", code)
                .finish_non_exhaustive(),
        }
    }
}

impl OutboundError {
    /// True for transport uncertainty or a refusal outside the permanent Callosum
    /// classes. A frame-level refusal says nothing about the credential itself.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Unavailable(_) => true,
            Self::Refused { code, .. } | Self::ModuleRefused { code, .. } => {
                !is_permanent_callosum_class(code)
            }
        }
    }

    /// The refusal reason, or an explanation of why no answer arrived. Log the code
    /// for a module refusal rather than its free-form reason.
    pub fn message(&self) -> &str {
        match self {
            Self::Unavailable(message) => message,
            Self::Refused { message, .. } | Self::ModuleRefused { message, .. } => message,
        }
    }
}

/// A failure paired with the connection that caused it, inside the client only: the
/// reader task condemns one connection as a unit, and `call` retires exactly that
/// link, never a newer one a concurrent call has already established.
#[derive(Debug, Clone)]
struct LinkFailure {
    error: OutboundError,
    dead: Option<Arc<Link>>,
}

impl From<OutboundError> for LinkFailure {
    /// A failure that leaves the connection healthy: only this call's binding is stale.
    fn from(error: OutboundError) -> Self {
        failure(error)
    }
}

/// A failure that leaves the connection healthy: only this call's binding is stale.
fn failure(error: OutboundError) -> LinkFailure {
    LinkFailure { error, dead: None }
}

/// One request to make on a route.
#[derive(Clone)]
pub struct RouteCall<T = Value> {
    /// The `route.open` target. The client, not the caller, builds the control body
    /// so the consumer identity is attached in exactly one place and no call site can
    /// forget it.
    pub target: RouteTarget,
    /// The channel-0 control request that resolves the route's target module, if the
    /// caller needs one before it can name a target (a peer fingerprint resolved to a
    /// module id, for example). Sent over the same connection, before the route opens.
    pub prelude: Option<Value>,
    /// The data-plane request body. The frame's own channel, epoch and correlation id
    /// are filled in by the client.
    pub request: T,
}

impl std::fmt::Debug for RouteCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut redacted;
        let request = if self.request.pointer("/params/action_url").is_some() {
            redacted = self.request.clone();
            redacted["params"]["action_url"] = json!("[redacted]");
            &redacted
        } else {
            &self.request
        };
        f.debug_struct("RouteCall")
            .field("target", &self.target)
            .field("prelude", &self.prelude)
            .field("request", request)
            .finish()
    }
}

/// A resolved binding the client reuses across calls until something breaks it.
#[derive(Debug, Clone)]
struct Binding {
    channel: u16,
    epoch: u32,
    /// The [`Link::id`] of the connection the route was opened on. A route belongs to
    /// one connection, so a binding is never sent on any other.
    link: u64,
    /// The channel's [`Link::route_closures`] count when the route opened. A higher
    /// count means the daemon has closed this route since, even if it has handed the
    /// same channel number to a newer route.
    closures: u64,
}

/// One opening of a route. Two are equal only if they name the same one, whatever numbers the
/// daemon gave it, so a caller can tell that a route was opened anew since it last looked.
#[derive(Debug, Clone)]
pub struct RouteOpening(std::sync::Weak<Binding>);

impl PartialEq for RouteOpening {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

impl Eq for RouteOpening {}

/// The outbound client. Cheap to clone; every clone shares one connection, one
/// binding cache and one request id space.
#[derive(Clone)]
pub struct OutboundClient {
    inner: Arc<Inner>,
}

/// The multiplexed connection a client currently holds.
///
/// One connection carries many calls at once, so neither a slow call nor a failed one
/// can hold another up:
///
/// - the [`Link::write`] lock is taken only while a frame is encoded onto the socket,
///   never across a wait;
/// - a single reader task owns the read half and hands each reply to the call waiting
///   for its correlation id, so a call's wait is its own and nobody else's;
/// - a call that misses its deadline withdraws only its own waiter and drops only its
///   own binding, leaving the connection and every other call alone.
///
/// The daemon can end one route or the whole connection, and the reader tells the two
/// apart:
///
/// - A `Goodbye` on a route channel closes that route alone. subc sends one per route
///   when the far end of the route goes away (a callosum restart, say) and keeps the
///   connection open. The reader fails only the calls waiting on that channel, counts
///   the closure in [`Link::route_closures`], and keeps reading. A cached binding
///   saved under an earlier count is rejected on reuse, so the next call on that
///   route opens it again.
/// - A `Goodbye` on channel 0, EOF, an IO error or a frame that cannot be read ends the
///   connection. The reader sets [`Link::closed`], fails every pending call, closes its
///   write side so the daemon can release the connection, and stops.
///
/// A closed link is never used again, whether or not a call was in flight to see it
/// die: the client treats a closed link as absent and dials a new one. A call that
/// registers its waiter after the reader has already failed the pending ones sees the
/// flag and fails at once, rather than writing into a socket nobody reads and waiting
/// out its whole deadline.
struct Link {
    /// Names the link in its `Debug` output, so a log line can say which one died, and
    /// ties each [`Binding`] to the connection its route was opened on.
    id: u64,
    write: AsyncMutex<tokio::io::WriteHalf<TcpStream>>,
    waiters: std::sync::Mutex<HashMap<WaiterKey, oneshot::Sender<Result<Frame, String>>>>,
    streams: std::sync::Mutex<HashMap<WaiterKey, StreamSender>>,
    /// Set by the reader before it fails the pending calls and stops. Nothing reads
    /// replies on a closed link, so nothing may be sent on it.
    closed: AtomicBool,
    /// How many route `Goodbye`s the reader has seen on each channel. subc may reuse a
    /// channel number for a later route, so a closure is counted rather than recorded
    /// as a yes/no: a binding is live only while the count is still the one it was
    /// opened under.
    route_closures: std::sync::Mutex<HashMap<u16, u64>>,
}

impl Link {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn closures(&self, channel: u16) -> u64 {
        self.route_closures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&channel)
            .copied()
            .unwrap_or(0)
    }

    /// True when `binding` was opened on this connection and its route has not been
    /// closed since.
    fn holds(&self, binding: &Binding) -> bool {
        binding.link == self.id && binding.closures == self.closures(binding.channel)
    }
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The write half is a live socket and the waiter map holds call state; neither
        // belongs in a log line. The id is enough to say which link died.
        f.debug_struct("Link")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a pending reply is matched on. A control reply arrives on channel 0; a route
/// reply arrives on the channel (and therefore the binding) its request went to, so a
/// reply for a channel the call no longer holds cannot be mistaken for its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WaiterKey {
    Control(u64),
    Route(u16, u64),
}

type StreamSender = mpsc::Sender<Result<Frame, String>>;

/// One frame delivered to a held subscription, keeping terminal replies distinct
/// from a clean stream end so callers can decide whether to retry or reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionEvent {
    Data(Value),
    End,
    Response(Value),
    Error {
        code: String,
        message: String,
        detail: Option<Value>,
    },
}

/// A held routed subscription. It owns only its correlation id, never the link's reader.
pub struct Subscription {
    link: Arc<Link>,
    key: WaiterKey,
    binding: Arc<Binding>,
    replies: mpsc::Receiver<Result<Frame, String>>,
}

impl Subscription {
    pub async fn next(&mut self) -> Result<Option<Value>, OutboundError> {
        match self.next_event().await? {
            SubscriptionEvent::Data(body) => Ok(Some(body)),
            SubscriptionEvent::End
            | SubscriptionEvent::Response(_)
            | SubscriptionEvent::Error { .. } => Ok(None),
        }
    }

    /// Read a data or terminal event. A lost route or connection is an error, not
    /// a clean end: it does not say whether the far side ended the subscription or
    /// withdrew access, so a caller must not treat it as either.
    pub async fn next_event(&mut self) -> Result<SubscriptionEvent, OutboundError> {
        match self.replies.recv().await {
            Some(Ok(frame)) => match frame.header.ty {
                FrameType::StreamData | FrameType::Response => {
                    let body: Value = serde_json::from_slice(&frame.body).map_err(|e| {
                        OutboundError::Unavailable(format!("decode subscription body: {e}"))
                    })?;
                    let body = body.get("result").cloned().unwrap_or(body);
                    Ok(if frame.header.ty == FrameType::StreamData {
                        SubscriptionEvent::Data(body)
                    } else {
                        SubscriptionEvent::Response(body)
                    })
                }
                FrameType::StreamEnd => Ok(SubscriptionEvent::End),
                FrameType::Error => {
                    let body = serde_json::from_slice::<Value>(&frame.body).ok();
                    let (code, message) = refusal_reason(body.as_ref());
                    Ok(SubscriptionEvent::Error {
                        code,
                        message,
                        detail: body.and_then(|value| value.get("detail").cloned()),
                    })
                }
                ty => Err(OutboundError::Unavailable(format!(
                    "unexpected subscription frame: {ty:?}"
                ))),
            },
            None => Err(OutboundError::Unavailable(
                "the subscription channel closed".into(),
            )),
            Some(Err(why)) => Err(OutboundError::Unavailable(why)),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.link
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
        let WaiterKey::Route(channel, corr) = self.key else {
            return;
        };
        let link = Arc::clone(&self.link);
        let epoch = self.binding.epoch;
        // Cancelling a watch must not close the shared connection or block shutdown.
        tokio::spawn(async move {
            if let Ok(frame) = Frame::build(
                FrameType::Cancel,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                corr,
                Vec::new(),
            ) {
                let _ = tokio::time::timeout(CONNECT_DEADLINE, async {
                    if !link.is_closed() {
                        let _ = write_frame(&mut *link.write.lock().await, &frame).await;
                    }
                })
                .await;
            }
        });
    }
}

/// THRESHOLD: how many routes this client opens at once; the others wait for their turn.
/// The daemon refuses a ninth on one connection. Two stay free for opens whose caller gave
/// up, which the daemon still counts until they settle.
const MAX_OPENS_AT_ONCE: usize = 6;

#[cfg(test)]
type SubscribeHook = Box<dyn FnOnce(&Link) + Send>;

struct Inner {
    connection_file: std::path::PathBuf,
    consumer_identity: Option<ConsumerIdentity>,
    registration_claims: Option<RegistrationClaims>,
    /// The current link. The lock is held only while a link is read, installed or
    /// retired, never across a call: callers clone the `Arc` out and wait on their own
    /// oneshot.
    connection: AsyncMutex<Option<Arc<Link>>>,
    /// Guards the "connect if absent" step so two concurrent calls cannot both dial.
    /// Held only for the handshake, which is bounded by its own deadline.
    connector: AsyncMutex<()>,
    bindings: Mutex<HashMap<String, Arc<Binding>>>,
    peer_keys: Mutex<Option<WatchedPeerKeys>>,
    peer_key_updates: watch::Sender<()>,
    opens: Semaphore,
    next_corr: std::sync::atomic::AtomicU64,
    /// Runs between a subscription taking its binding and registering its stream,
    /// so a test can close the connection at exactly that point.
    #[cfg(test)]
    subscribe_hook: Mutex<Option<SubscribeHook>>,
}

struct WatchedPeerKeys {
    link: std::sync::Weak<Link>,
    stream: WaiterKey,
    body: Arc<Value>,
}

impl std::fmt::Debug for OutboundClient {
    // `ConsumerIdentity` already redacts the launch nonce in its own `Debug`, and the
    // connection is not printed at all: it is a live socket, not state.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundClient")
            .field("consumer_identity", &self.inner.consumer_identity)
            .finish_non_exhaustive()
    }
}

impl OutboundClient {
    /// A channel-registered owner binds each new consumer connection with a fresh
    /// single-use claim. Route opens on that connection must not send a nonce identity.
    pub fn for_registration_channel(
        connection_file: impl Into<std::path::PathBuf>,
        claims: RegistrationClaims,
    ) -> Self {
        Self::build(connection_file.into(), None, Some(claims))
    }

    /// Build the client a supervised daemon uses. `consumer_identity` is built from the
    /// module id and the launch nonce the daemon already read at startup, so a peer
    /// daemon can attest this vault rather than trusting a claim in the request body.
    pub fn for_daemon(
        connection_file: impl Into<std::path::PathBuf>,
        module_id: &str,
        launch_nonce: Option<&str>,
    ) -> Self {
        let consumer_identity = launch_nonce.map(|launch_nonce| ConsumerIdentity {
            module_id: module_id.to_string(),
            launch_nonce: launch_nonce.to_string(),
        });
        Self::new(connection_file, consumer_identity)
    }

    /// Build the client from an explicit identity, including `None` for a caller that
    /// has no launch nonce to present (an unsupervised run, or a test).
    pub fn new(
        connection_file: impl Into<std::path::PathBuf>,
        consumer_identity: Option<ConsumerIdentity>,
    ) -> Self {
        Self::build(connection_file.into(), consumer_identity, None)
    }

    fn build(
        connection_file: std::path::PathBuf,
        consumer_identity: Option<ConsumerIdentity>,
        registration_claims: Option<RegistrationClaims>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                connection_file,
                consumer_identity,
                registration_claims,
                connection: AsyncMutex::new(None),
                connector: AsyncMutex::new(()),
                bindings: Mutex::new(HashMap::new()),
                peer_keys: Mutex::new(None),
                peer_key_updates: watch::channel(()).0,
                opens: Semaphore::new(MAX_OPENS_AT_ONCE),
                next_corr: std::sync::atomic::AtomicU64::new(1),
                #[cfg(test)]
                subscribe_hook: Mutex::new(None),
            }),
        }
    }

    #[allow(dead_code, reason = "fed by the daemon's hub binding task")]
    pub fn set_watched_peer_keys(&self, subscription: &Subscription, body: Option<Arc<Value>>) {
        let mut keys = self
            .inner
            .peer_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let changed = keys.as_ref().map(|keys| &keys.body) != body.as_ref();
        *keys = body.map(|body| WatchedPeerKeys {
            link: Arc::downgrade(&subscription.link),
            stream: subscription.key,
            body,
        });
        if changed {
            self.inner.peer_key_updates.send_replace(());
        }
    }

    /// Wake readers of the Connected Devices roster when the existing key feed changes.
    pub fn subscribe_peer_key_updates(&self) -> watch::Receiver<()> {
        self.inner.peer_key_updates.subscribe()
    }

    pub fn watched_peer_keys(&self) -> Option<Arc<Value>> {
        let keys = self
            .inner
            .peer_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let keys = keys.as_ref()?;
        let link = keys.link.upgrade()?;
        if link.is_closed()
            || !link
                .streams
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&keys.stream)
        {
            return None;
        }
        Some(Arc::clone(&keys.body))
    }

    /// The identity this client presents on every `route.open`, for tests and for
    /// logging that never prints the nonce.
    pub fn consumer_identity(&self) -> Option<&ConsumerIdentity> {
        self.inner.consumer_identity.as_ref()
    }

    /// Forget every cached binding. Nothing calls this in normal operation: a broken
    /// binding is dropped where it breaks. It exists so a test can prove a stale
    /// binding is what fails, rather than the connection underneath it.
    pub fn drop_bindings(&self) {
        self.inner
            .bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// The opening of this route that the next call uses if the route is still open then.
    /// `None` when that call opens it.
    pub fn route_opening(&self, route_key: &str) -> Option<RouteOpening> {
        self.inner
            .bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(route_key)
            .map(|binding| RouteOpening(Arc::downgrade(binding)))
    }

    /// Inspect pending replies on the live link without changing its lifecycle.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn pending_waiter_count_for_test(&self) -> Option<usize> {
        let connection = self.inner.connection.lock().await;
        connection.as_ref().map(|link| {
            link.waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len()
        })
    }

    /// Keep the link slot busy while a caller exercises its own cancellation or deadline.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn with_connection_slot_held_for_test<T>(
        &self,
        check: impl std::future::Future<Output = T>,
    ) -> T {
        let _slot = self.inner.connection.lock().await;
        check.await
    }

    /// Run one call, bounded by `deadline`.
    ///
    /// Returns the reply frame's body on `Response` and `Err` with the daemon's reason
    /// on an `Error` frame — a refusal from the peer is an answer, not a transport
    /// failure, so the caller classifies it. Everything else (no connection, no reply
    /// in time, the connection dying) is [`OutboundError::Unavailable`].
    ///
    /// A failure or cancellation withdraws this call's own waiter and drops this
    /// call's own binding, except when the target module answered with a refusal.
    /// It never tears down a connection another call is using: only the reader task
    /// does that, and only when a frame proves the connection itself is gone.
    pub async fn call(
        &self,
        route_key: &str,
        call: RouteCall,
        deadline: Duration,
    ) -> Result<Value, OutboundError> {
        self.call_decoded(
            route_key,
            call,
            deadline,
            || true,
            |raw| {
                let body: Value = serde_json::from_slice(raw.expose()).map_err(|error| {
                    OutboundError::Unavailable(format!("decode reply: {error}"))
                })?;
                Ok(body.get("result").cloned().unwrap_or(body))
            },
        )
        .await
        .map(|body| body.expect("unguarded call is not skipped"))
    }

    /// Return the original Response body, leaving JSON validation (including duplicate
    /// member checks) to the caller. Refusals and unanswered calls match [`Self::call`].
    pub async fn call_raw(
        &self,
        route_key: &str,
        call: RouteCall,
        deadline: Duration,
    ) -> Result<credentials_core::secret::SecretBytes, OutboundError> {
        self.call_raw_when(route_key, call, deadline, || true)
            .await
            .map(|body| body.expect("unguarded call is not skipped"))
    }

    /// Serialize a typed request directly, without copying secret fields into a JSON value.
    pub async fn call_serialized(
        &self,
        route_key: &str,
        call: RouteCall<impl serde::Serialize>,
        deadline: Duration,
    ) -> Result<credentials_core::secret::SecretBytes, OutboundError> {
        self.call_decoded(route_key, call, deadline, || true, Ok)
            .await
            .map(|body| body.expect("unguarded call is not skipped"))
    }

    /// Like [`Self::call_raw`], but `None` means the request was not sent.
    /// `allow_send` runs with the link writer held just before writing the frame;
    /// it must not block or attempt to acquire that writer.
    pub async fn call_raw_when(
        &self,
        route_key: &str,
        call: RouteCall,
        deadline: Duration,
        allow_send: impl FnOnce() -> bool,
    ) -> Result<Option<credentials_core::secret::SecretBytes>, OutboundError> {
        self.call_decoded(route_key, call, deadline, allow_send, Ok)
            .await
    }

    async fn call_decoded<T>(
        &self,
        route_key: &str,
        call: RouteCall<impl serde::Serialize>,
        deadline: Duration,
        allow_send: impl FnOnce() -> bool,
        decode: impl FnOnce(credentials_core::secret::SecretBytes) -> Result<T, OutboundError>,
    ) -> Result<Option<T>, OutboundError> {
        let budget = tokio::time::Instant::now() + deadline;
        let mut binding = BindingRegistration {
            client: self,
            route_key,
            used: Mutex::new(None),
            completed: false,
        };
        match self
            .call_inner(route_key, &call, budget, &binding.used, allow_send)
            .await
            .and_then(|raw| raw.map(decode).transpose().map_err(failure))
        {
            Ok(reply) => {
                binding.completed = true;
                Ok(reply)
            }
            Err(failure) => {
                if !matches!(failure.error, OutboundError::ModuleRefused { .. }) {
                    binding.drop_used();
                }
                binding.completed = true;
                if let Some(dead) = failure.dead.as_ref() {
                    self.retire(dead, budget).await;
                }
                Err(failure.error)
            }
        }
    }

    /// The channel-0 `route.open` body for `target`, carrying this client's consumer
    /// identity so the daemon stamps the vault's principal on the route bind.
    fn open_body(&self, target: &RouteTarget) -> Value {
        let mut body = json!({
            "op": "route.open",
            "target": target,
            "identity": bind_identity(),
        });
        if let Some(identity) = self.inner.consumer_identity.as_ref() {
            body["consumer_identity"] = json!({
                "module_id": identity.module_id,
                "launch_nonce": identity.launch_nonce,
            });
        }
        body
    }

    /// Forget `binding` if it is still the one cached for `route_key`. A call that
    /// fails late must not evict a binding a concurrent call has opened since.
    fn drop_binding(&self, route_key: &str, binding: &Arc<Binding>) {
        let mut bindings = self
            .inner
            .bindings
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if bindings
            .get(route_key)
            .is_some_and(|current| Arc::ptr_eq(current, binding))
        {
            bindings.remove(route_key);
        }
    }

    pub fn invalidate_subscription(&self, route_key: &str, subscription: &Subscription) {
        self.drop_binding(route_key, &subscription.binding);
    }

    fn next_corr(&self) -> u64 {
        self.inner
            .next_corr
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// The live link, dialing one if the client has none yet.
    async fn link(&self, budget: tokio::time::Instant) -> Result<Arc<Link>, OutboundError> {
        if let Some(link) = self.current_link().await {
            return Ok(link);
        }
        // Two calls arriving on an idle client must not both dial: the second waits
        // for the first's handshake, still inside its own budget.
        let _dialing = tokio::time::timeout_at(budget, self.inner.connector.lock())
            .await
            .map_err(|_| OutboundError::Unavailable("no time to connect".into()))?;
        if let Some(link) = self.current_link().await {
            return Ok(link);
        }
        let connect_budget = remaining(budget, || {
            OutboundError::Unavailable("no time to connect".into())
        })?;
        let mut stream = connect(&self.inner.connection_file, connect_budget).await?;
        if let Some(claims) = &self.inner.registration_claims {
            // Bind before installing the reader or sending route.open. A failed
            // mint/presentation drops the socket, never downgrades it to anonymous.
            claims.bind_consumer(&mut stream, budget).await?;
        }
        let link = self.install(stream).await;
        Ok(link)
    }

    /// The live link, or `None` when there is none or the one held has closed. A closed
    /// link is dropped here, so its socket is released even if no call ever saw it die.
    async fn current_link(&self) -> Option<Arc<Link>> {
        let mut slot = self.inner.connection.lock().await;
        if slot.as_ref().is_some_and(|link| link.is_closed()) {
            *slot = None;
        }
        slot.clone()
    }

    /// Split a freshly handshaken socket from its read half and start the reader task.
    async fn install(&self, stream: TcpStream) -> Arc<Link> {
        let (read_half, write_half) = tokio::io::split(stream);
        let link = Arc::new(Link {
            id: self.next_corr(),
            write: tokio::sync::Mutex::new(write_half),
            waiters: std::sync::Mutex::new(HashMap::new()),
            streams: std::sync::Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            route_closures: std::sync::Mutex::new(HashMap::new()),
        });
        let reader_link = Arc::clone(&link);
        tokio::spawn(async move {
            read_replies(read_half, reader_link).await;
        });
        *self.inner.connection.lock().await = Some(Arc::clone(&link));
        link
    }

    /// Forget `dead` if it is still the live link, so the next call dials a new one.
    ///
    /// The wait is bounded by this call's own budget. The only thing it can wait on is
    /// another caller's one `lock()` acquisition or a dialer's handshake, and the
    /// handshake has its own deadline, so a bounded wait here is never open-ended.
    async fn retire(&self, dead: &Arc<Link>, budget: tokio::time::Instant) {
        if let Ok(mut slot) = tokio::time::timeout_at(budget, self.inner.connection.lock()).await {
            if slot
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, dead))
            {
                *slot = None;
            }
        }
    }

    /// Ask the daemon itself, without opening a route to another module.
    pub async fn control_request(
        &self,
        body: &Value,
        timeout: Duration,
    ) -> Result<Value, OutboundError> {
        let body = self.control_request_raw(body, timeout).await?;
        serde_json::from_slice(body.expose()).map_err(|error| {
            OutboundError::Unavailable(format!("decode control response: {error}"))
        })
    }

    /// Return the original response bytes for a control operation with its own decoder.
    pub async fn control_request_raw(
        &self,
        body: &Value,
        timeout: Duration,
    ) -> Result<credentials_core::secret::SecretBytes, OutboundError> {
        let budget = tokio::time::Instant::now() + timeout;
        let link = self.link(budget).await?;
        let corr = self.next_corr();
        let frame = self
            .exchange(
                &link,
                control_frame(corr, body),
                WaiterKey::Control(corr),
                budget,
                "control request",
                None,
            )
            .await
            .map_err(|failure| failure.error)?;
        if frame.header.ty != FrameType::Response {
            return Err(control_refusal(&frame.body));
        }
        Ok(credentials_core::secret::SecretBytes::new(frame.body))
    }

    async fn call_inner(
        &self,
        route_key: &str,
        call: &RouteCall<impl serde::Serialize>,
        budget: tokio::time::Instant,
        used: &Mutex<Option<Arc<Binding>>>,
        allow_send: impl FnOnce() -> bool,
    ) -> Result<Option<credentials_core::secret::SecretBytes>, LinkFailure> {
        let link = self.link(budget).await.map_err(failure)?;

        if let Some(prelude) = call.prelude.as_ref() {
            let corr = self.next_corr();
            let reply = self
                .exchange(
                    &link,
                    control_frame(corr, prelude),
                    WaiterKey::Control(corr),
                    budget,
                    "prelude",
                    None,
                )
                .await?;
            if reply.header.ty == FrameType::Error {
                return Err(failure(control_refusal(&reply.body)));
            }
        }

        let binding = self.route_binding(&link, route_key, call, budget).await?;
        *used.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&binding));
        let corr = self.next_corr();
        let request = self.route_request(&binding, corr, call)?;
        let Some(reply) = self
            .exchange_when(
                &link,
                request,
                WaiterKey::Route(binding.channel, corr),
                budget,
                "request",
                Some(&binding),
                allow_send,
            )
            .await?
        else {
            return Ok(None);
        };
        if reply.header.ty == FrameType::Error {
            if reply.header.channel == 0 {
                return Err(failure(control_refusal(&reply.body)));
            }
            let refusal = serde_json::from_slice(&reply.body).ok();
            let (code, message) = refusal_reason(refusal.as_ref());
            return Err(failure(OutboundError::ModuleRefused {
                code,
                message,
                refusal,
            }));
        }
        Ok(Some(credentials_core::secret::SecretBytes::new(reply.body)))
    }

    async fn route_binding(
        &self,
        link: &Arc<Link>,
        route_key: &str,
        call: &RouteCall<impl serde::Serialize>,
        budget: tokio::time::Instant,
    ) -> Result<Arc<Binding>, LinkFailure> {
        // A cached binding counts only if its route is still open on this very
        // connection: one opened on a connection that has since closed, or closed by a
        // route `Goodbye`, is reopened instead of written into a route nobody serves.
        let cached = {
            self.inner
                .bindings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(route_key)
                .cloned()
        }
        .filter(|binding| link.holds(binding));
        let binding = match cached {
            Some(binding) => binding,
            None => {
                let _turn = tokio::time::timeout_at(budget, self.inner.opens.acquire())
                    .await
                    .map_err(|_| {
                        OutboundError::Unavailable("route.open: no turn before the deadline".into())
                    })?
                    .expect("the semaphore is never closed");
                let corr = self.next_corr();
                let reply = self
                    .exchange(
                        link,
                        control_frame(corr, &self.open_body(&call.target)),
                        WaiterKey::Control(corr),
                        budget,
                        "route.open",
                        None,
                    )
                    .await?;
                if reply.header.ty == FrameType::Error {
                    return Err(failure(control_refusal(&reply.body)));
                }
                let opened = Arc::new(parse_open(&reply.body, link)?);
                self.inner
                    .bindings
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(route_key.to_string(), opened.clone());
                opened
            }
        };

        Ok(binding)
    }

    fn route_request(
        &self,
        binding: &Binding,
        corr: u64,
        call: &RouteCall<impl serde::Serialize>,
    ) -> Result<Frame, OutboundError> {
        Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            binding.channel,
            binding.epoch,
            corr,
            encode_request_body(&call.request)?,
        )
        .map_err(|error| OutboundError::Unavailable(format!("build request frame: {error}")))
    }

    /// Open a held subscription without occupying the single-reply waiter table.
    /// Setup is bounded; the subscription itself ends on cancellation, route close or EOF.
    pub async fn subscribe(
        &self,
        route_key: &str,
        call: RouteCall,
        deadline: Duration,
    ) -> Result<Subscription, OutboundError> {
        self.subscribe_until(route_key, call, tokio::time::Instant::now() + deadline)
            .await
    }

    pub async fn subscribe_until(
        &self,
        route_key: &str,
        call: RouteCall,
        budget: tokio::time::Instant,
    ) -> Result<Subscription, OutboundError> {
        let link = self.link(budget).await?;
        let binding = self
            .route_binding(&link, route_key, &call, budget)
            .await
            .map_err(|error| error.error)?;
        #[cfg(test)]
        if let Some(hook) = self
            .inner
            .subscribe_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            hook(&link);
        }
        let corr = self.next_corr();
        let key = WaiterKey::Route(binding.channel, corr);
        let (send, replies) = mpsc::channel(SUBSCRIPTION_BUFFER);
        link.streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, send);
        let subscription = Subscription {
            link: Arc::clone(&link),
            key,
            binding: Arc::clone(&binding),
            replies,
        };
        // The reader marks the link closed before it drains the streams, so after
        // registering, either its drain reaches this stream or this check sees the
        // mark. Without it a subscription opened as the connection dies would write
        // its request into a socket nobody reads and wait for a notice for ever.
        if link.is_closed() {
            self.retire(&link, budget).await;
            return Err(OutboundError::Unavailable(
                "the connection closed before the watch was sent".into(),
            ));
        }
        if !link.holds(&binding) {
            return Err(OutboundError::Unavailable(
                "watch route closed before subscription".into(),
            ));
        }
        if let Err(error) = self
            .write(
                &link,
                &self.route_request(&binding, corr, &call)?,
                budget,
                "watch",
                || true,
            )
            .await
        {
            self.invalidate_subscription(route_key, &subscription);
            return Err(error);
        }
        Ok(subscription)
    }

    /// Send one frame and wait for the reply matched by `key`, all inside `budget`.
    ///
    /// The waiter is registered before the write, so a reply that arrives immediately
    /// cannot be missed. A drop guard withdraws the waiter on return or cancellation,
    /// including when an enclosing operation has an earlier deadline.
    ///
    /// `route` is the binding a route request travels on, and `None` for a channel-0
    /// control request.
    async fn exchange(
        &self,
        link: &Arc<Link>,
        frame: Frame,
        key: WaiterKey,
        budget: tokio::time::Instant,
        stage: &'static str,
        route: Option<&Binding>,
    ) -> Result<Frame, LinkFailure> {
        self.exchange_when(link, frame, key, budget, stage, route, || true)
            .await
            .map(|frame| frame.expect("unguarded exchange is not skipped"))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the guard applies to this exact frame on this binding"
    )]
    async fn exchange_when(
        &self,
        link: &Arc<Link>,
        frame: Frame,
        key: WaiterKey,
        budget: tokio::time::Instant,
        stage: &'static str,
        route: Option<&Binding>,
        allow_send: impl FnOnce() -> bool,
    ) -> Result<Option<Frame>, LinkFailure> {
        struct Scrub(Frame);
        impl Drop for Scrub {
            fn drop(&mut self) {
                drop(credentials_core::secret::SecretBytes::new(std::mem::take(
                    &mut self.0.body,
                )));
            }
        }
        let frame = Scrub(frame);
        let (sender, reply) = oneshot::channel();
        link.waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, sender);
        let _registration = WaiterRegistration { link, key };
        // The reader marks a link closed (or counts a route closure) before it fails
        // the waiters already registered. Checking after registering therefore leaves
        // no gap: either the reader's sweep finds this waiter, or this check sees the
        // mark. Without it a call that raced the reader's exit would write into a
        // socket nobody reads and wait out its whole deadline.
        if link.is_closed() {
            return Err(LinkFailure {
                error: OutboundError::Unavailable(format!(
                    "the connection closed before the {stage} was sent"
                )),
                dead: Some(Arc::clone(link)),
            });
        }
        if route.is_some_and(|binding| !link.holds(binding)) {
            return Err(failure(OutboundError::Unavailable(format!(
                "the route closed before the {stage} was sent"
            ))));
        }
        let written = self
            .write(link, &frame.0, budget, stage, allow_send)
            .await
            .map_err(failure);
        if !written? {
            return Ok(None);
        }
        drop(frame);
        match tokio::time::timeout_at(budget, reply).await {
            Ok(Ok(Ok(frame))) => Ok(Some(frame)),
            // The reader failed this call. If it closed the whole connection, the call
            // hands the link back to be retired; a route `Goodbye` leaves the link
            // healthy and costs this call only its binding.
            Ok(Ok(Err(why))) => Err(LinkFailure {
                error: OutboundError::Unavailable(why),
                dead: link.is_closed().then(|| Arc::clone(link)),
            }),
            Ok(Err(_)) => Err(LinkFailure {
                error: OutboundError::Unavailable(format!("the {stage} reply channel closed")),
                dead: Some(Arc::clone(link)),
            }),
            Err(_) => {
                // Taking the waiter out is what makes a reply racing the deadline
                // either ours or dropped, never delivered to a call that has returned.
                // A deadline is this call's failure alone: the connection and every
                // other call on it are untouched.
                Err(failure(OutboundError::Unavailable(format!(
                    "the {stage} reply timed out"
                ))))
            }
        }
    }

    /// Encode `frame` onto the socket. The write lock covers the bytes of one frame
    /// and nothing else: no reply wait, no handshake, no other call's work.
    async fn write(
        &self,
        link: &Arc<Link>,
        frame: &Frame,
        budget: tokio::time::Instant,
        stage: &'static str,
        allow_send: impl FnOnce() -> bool,
    ) -> Result<bool, OutboundError> {
        let deadline = remaining(budget, || {
            OutboundError::Unavailable(format!("no time to send the {stage}"))
        })?;
        let write = link.write.lock();
        let mut write = match tokio::time::timeout(deadline, write).await {
            Ok(write) => write,
            Err(_) => {
                return Err(OutboundError::Unavailable(format!(
                    "writing the {stage} timed out"
                )))
            }
        };
        if !allow_send() {
            return Ok(false);
        }
        let sent = tokio::time::timeout_at(budget, write_frame(&mut *write, frame))
            .await
            .map_err(|_| OutboundError::Unavailable(format!("writing the {stage} timed out")))?;
        sent.map(|()| true)
            .map_err(|error| OutboundError::Unavailable(format!("writing the {stage}: {error}")))
    }
}

// An enclosing timeout can drop a call before its own deadline cleanup runs.
// Keep binding invalidation synchronous so cancellation still forces a rebind.
struct BindingRegistration<'a> {
    client: &'a OutboundClient,
    route_key: &'a str,
    /// The binding this call sent on, once it has one. Only that binding is dropped
    /// when the call fails or is cancelled.
    used: Mutex<Option<Arc<Binding>>>,
    completed: bool,
}

impl BindingRegistration<'_> {
    fn drop_used(&self) {
        if let Some(binding) = self.used.lock().unwrap_or_else(|p| p.into_inner()).take() {
            self.client.drop_binding(self.route_key, &binding);
        }
    }
}

impl Drop for BindingRegistration<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.drop_used();
        }
    }
}

struct WaiterRegistration<'a> {
    link: &'a Link,
    key: WaiterKey,
}

impl Drop for WaiterRegistration<'_> {
    fn drop(&mut self) {
        withdraw(self.link, self.key);
    }
}

/// Remove `key`'s waiter, returning whether it was still there. A sender the reader
/// already took cannot be withdrawn, and the reader's own failure path does not need
/// it to be: it iterates the map it holds.
fn withdraw(link: &Link, key: WaiterKey) -> bool {
    link.waiters
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&key)
        .is_some()
}

/// The one reader of a connection. Every frame it reads is handed to the call waiting
/// for it; a frame nobody waits for (a late reply for a call that timed out, a ping) is
/// dropped, because a dropped request can still produce a reply for an earlier
/// correlation id. A route `Goodbye` fails that route's calls and reading goes on. A
/// frame that proves the connection is gone closes the link and ends this task, and
/// the next call, seeing the link closed, dials a fresh connection.
async fn read_replies<R>(mut reader: R, link: Arc<Link>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        match read_frame(&mut reader).await {
            Ok(Some(frame)) => {
                if frame.header.ty == FrameType::Goodbye {
                    if frame.header.channel != 0 {
                        close_route(&link, frame.header.channel);
                        continue;
                    }
                    close_link(&link, "the daemon said goodbye").await;
                    return;
                }
                if frame.header.ty == FrameType::Ping || frame.header.ty == FrameType::Pong {
                    continue;
                }
                let key = if frame.header.channel == 0 {
                    WaiterKey::Control(frame.header.corr)
                } else {
                    WaiterKey::Route(frame.header.channel, frame.header.corr)
                };
                {
                    let mut streams = link.streams.lock().unwrap_or_else(|p| p.into_inner());
                    let stream_key = if streams.contains_key(&key) {
                        Some(key)
                    } else if frame.header.channel == 0 && frame.header.ty == FrameType::Error {
                        streams.keys().copied().find(|key| matches!(key, WaiterKey::Route(_, corr) if *corr == frame.header.corr))
                    } else {
                        None
                    };
                    if let Some(key) = stream_key {
                        let terminal = frame.header.ty != FrameType::StreamData;
                        // A full queue ends the subscription rather than growing:
                        // once its sender is gone, the subscriber reads what is
                        // queued and then an error, and reopens with a full read.
                        let overflowed = streams
                            .get(&key)
                            .is_some_and(|stream| stream.try_send(Ok(frame)).is_err());
                        if terminal || overflowed {
                            streams.remove(&key);
                        }
                        continue;
                    }
                }
                let mut waiters = link
                    .waiters
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiter = waiters.remove(&key).or_else(|| {
                    // A broker can refuse a routed request on channel zero. Correlation
                    // ids are connection-wide, so only its matching route waiter moves.
                    if frame.header.channel == 0 && frame.header.ty == FrameType::Error {
                        let route = waiters.keys().copied().find(|key| {
                            matches!(key, WaiterKey::Route(_, corr) if *corr == frame.header.corr)
                        });
                        route.and_then(|key| waiters.remove(&key))
                    } else {
                        None
                    }
                });
                if let Some(waiter) = waiter {
                    let _ = waiter.send(Ok(frame));
                }
            }
            Ok(None) => {
                close_link(&link, "the connection closed").await;
                return;
            }
            Err(error) => {
                close_link(&link, &format!("the connection failed: {error}")).await;
                return;
            }
        }
    }
}

/// End a connection the reader can no longer read: mark it closed first, so no call
/// registers a waiter that the sweep below would miss, then fail every pending call
/// and close the write side. Closing the write side tells the daemon this client has
/// finished with the connection, so it stops holding routes for a socket nobody
/// reads. The write lock is only ever held for one frame's bounded write, and the wait
/// for it is bounded here too, so the reader always finishes.
async fn close_link(link: &Link, why: &str) {
    link.closed.store(true, Ordering::SeqCst);
    fail_all(link, why);
    let _ = tokio::time::timeout(CONNECT_DEADLINE, async {
        let _ = link.write.lock().await.shutdown().await;
    })
    .await;
}

/// Close one route after the daemon's `Goodbye` on its channel. The closure is counted
/// before the route's waiters are failed, for the same no-gap reason as
/// [`close_link`]. Calls on other channels, and the connection, are untouched.
fn close_route(link: &Link, channel: u16) {
    *link
        .route_closures
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(channel)
        .or_insert(0) += 1;
    let pending: Vec<_> = {
        let mut waiters = link
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let on_route: Vec<WaiterKey> = waiters
            .keys()
            .copied()
            .filter(|key| matches!(key, WaiterKey::Route(on, _) if *on == channel))
            .collect();
        on_route
            .into_iter()
            .filter_map(|key| waiters.remove(&key))
            .collect()
    };
    for waiter in pending {
        let _ = waiter.send(Err("the daemon closed the route".to_string()));
    }
    link.streams
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|key, sender| {
            if matches!(key, WaiterKey::Route(on, _) if *on == channel) {
                // A full queue already ends in an error once the sender is dropped.
                let _ = sender.try_send(Err("the daemon closed the route".into()));
                false
            } else {
                true
            }
        });
}

/// Fail every pending call on a dead connection, so no caller waits out its whole
/// deadline for a reply that cannot come.
fn fail_all(link: &Link, why: &str) {
    let pending: Vec<_> = link
        .waiters
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .drain()
        .map(|(_, waiter)| waiter)
        .collect();
    for waiter in pending {
        let _ = waiter.send(Err(why.to_string()));
    }
    for (_, sender) in link
        .streams
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .drain()
    {
        let _ = sender.try_send(Err(why.to_string()));
    }
}

/// How long is left before `budget`, as a Duration; an expired budget is an error.
fn remaining(
    budget: tokio::time::Instant,
    error: impl FnOnce() -> OutboundError,
) -> Result<Duration, OutboundError> {
    let now = tokio::time::Instant::now();
    if budget <= now {
        return Err(error());
    }
    Ok(budget - now)
}

fn refusal_message(body: Option<&Value>) -> String {
    body.and_then(|value| {
        value
            .get("message")
            .or_else(|| value.get("detail"))
            .or_else(|| value.get("code"))
            .and_then(Value::as_str)
            .map(String::from)
    })
    .unwrap_or_else(|| "the daemon refused the operation".to_string())
}

fn control_refusal(body: &[u8]) -> OutboundError {
    let body = serde_json::from_slice(body).ok();
    let (code, message) = refusal_reason(body.as_ref());
    OutboundError::Refused { code, message }
}

fn refusal_reason(body: Option<&Value>) -> (String, String) {
    let code = body
        .and_then(|value| value.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("unrecognised")
        .to_string();
    (code, refusal_message(body))
}

/// Callosum's permanent refusal classes describe a route that cannot be retried.
pub fn is_permanent_callosum_class(code: &str) -> bool {
    matches!(
        code,
        "fed_not_exposed" | "fed_unknown_module" | "fed_bad_call"
    ) || code.starts_with("fed_payload_")
}

/// Encode one outbound route request body, exactly as it goes on the wire.
///
/// The callosum fleet revoke pin (`fleet_revoke_sign_sends_the_stored_canonical_record_bytes`)
/// calls this instead of re-implementing the encoding, so an encoder change breaks the pin
/// instead of silently diverging from what the client sends.
pub fn encode_request_body(request: &impl serde::Serialize) -> Result<Vec<u8>, OutboundError> {
    serialize_wiping_json(request)
        .map_err(|error| OutboundError::Unavailable(format!("encode request: {error}")))
}

/// Serialize a frame body without leaving old copies when its buffer grows.
/// The returned allocation must be wiped by the frame's final owner.
pub fn serialize_wiping_json(value: &impl serde::Serialize) -> Result<Vec<u8>, serde_json::Error> {
    use credentials_core::secret::SecretBytes;
    use std::io;

    struct Buffer(Vec<u8>);
    impl Drop for Buffer {
        fn drop(&mut self) {
            drop(SecretBytes::new(std::mem::take(&mut self.0)));
        }
    }
    impl io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let len = self
                .0
                .len()
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::other("serialized frame is too large"))?;
            if len > self.0.capacity() {
                let mut next = Vec::with_capacity(len.max(self.0.capacity().saturating_mul(2)));
                next.extend_from_slice(&self.0);
                drop(SecretBytes::new(std::mem::replace(&mut self.0, next)));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut buffer = Buffer(Vec::with_capacity(128));
    serde_json::to_writer(&mut buffer, value)?;
    Ok(std::mem::take(&mut buffer.0))
}

fn control_frame(corr: u64, body: &Value) -> Frame {
    Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(body).expect("JSON control request"),
    )
    .expect("valid control frame")
}

fn parse_open(body: &[u8], link: &Link) -> Result<Binding, OutboundError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| OutboundError::Unavailable(format!("decode route.open: {error}")))?;
    // `call` hands back the frame's `result` member, whatever the channel: one shape for
    // every reply, and the same shape the daemon's control commands use.
    let route = value.get("result").unwrap_or(&value);
    let channel = route["route_channel"]
        .as_u64()
        .and_then(|channel| u16::try_from(channel).ok())
        .ok_or_else(|| OutboundError::Unavailable("route.open returned no route_channel".into()))?;
    let epoch = route["route_epoch"]
        .as_u64()
        .and_then(|epoch| u32::try_from(epoch).ok())
        .ok_or_else(|| OutboundError::Unavailable("route.open returned no route_epoch".into()))?;
    Ok(Binding {
        channel,
        epoch,
        link: link.id,
        // Read after the reply arrived: the reader handles frames in order, so any
        // `Goodbye` for an earlier route on this channel number is already counted and
        // does not condemn this new one.
        closures: link.closures(channel),
    })
}

/// Connect and complete the client handshake under `deadline` (the connect attempt
/// and the handshake share it).
async fn connect(
    connection_file_path: &std::path::Path,
    deadline: Duration,
) -> Result<TcpStream, OutboundError> {
    let budget = tokio::time::Instant::now() + deadline.min(CONNECT_DEADLINE);
    let conn = connection_file::read_for_client(connection_file_path)
        .map_err(|error| OutboundError::Unavailable(format!("no subc connection file: {error}")))?;
    let endpoint = conn
        .endpoints
        .first()
        .ok_or_else(|| OutboundError::Unavailable("connection file has no endpoint".into()))?;
    let stream_budget = remaining(budget, || {
        OutboundError::Unavailable("no time to connect".into())
    })?;
    let mut stream = tokio::time::timeout(
        stream_budget,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| OutboundError::Unavailable("connect timed out".into()))?
    .map_err(|error| OutboundError::Unavailable(format!("connect: {error}")))?;
    let handshake_budget = remaining(budget, || {
        OutboundError::Unavailable("no time to handshake".into())
    })?;
    authenticate_client(&mut stream, &conn, handshake_budget)
        .await
        .map_err(|error| OutboundError::Unavailable(format!("client handshake: {error}")))?;
    Ok(stream)
}

/// The route target for one module's management surface.
pub fn management_surface(module_id: &str) -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: module_id.to_string(),
    }
}

/// The route identity a vault's outbound call sends. Every field is client-supplied;
/// it exists so the target's bind is attributable, and the target authorizes on the
/// principal its daemon stamps from `consumer_identity`, never on these.
pub fn bind_identity() -> BindIdentity {
    BindIdentity::new("claustrum-outbound", "claustrum-federation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_control::Claim;

    #[test]
    fn module_refusal_debug_does_not_print_its_payload() {
        let refusal = OutboundError::ModuleRefused {
            code: "fed_not_ready".into(),
            message: "private message".into(),
            refusal: Some(json!({"detail": "private detail"})),
        };
        assert_eq!(
            format!("{refusal:?}"),
            "ModuleRefused { code: \"fed_not_ready\", .. }"
        );
        assert_eq!(refusal.message(), "private message");
        assert!(refusal.is_transient());
    }

    #[test]
    fn the_deadlines_sit_below_the_consumers_that_wait_on_them() {
        // The Rust consumer client allows 3 s per reply frame; the CLI allows 15 s for
        // the whole admin op. Both are external facts, quoted here so a change to
        // either deadline has to argue with them.
        assert!(CONSUMER_FACING_DEADLINE < Duration::from_secs(3));
        assert!(HOME_OP_DEADLINE < CONSUMER_FACING_DEADLINE);
        assert!(ADMIN_OP_BUDGET < Duration::from_secs(15));
    }

    #[test]
    fn a_daemon_client_presents_the_module_id_and_nonce_it_was_given() {
        let client = OutboundClient::for_daemon("/nonexistent", "claustrum", Some("nonce-1"));
        let identity = client.consumer_identity().expect("identity");
        assert_eq!(identity.module_id, "claustrum");
        assert_eq!(identity.launch_nonce, "nonce-1");
        assert!(
            !format!("{client:?}").contains("nonce-1"),
            "the nonce is never printed"
        );
    }

    #[test]
    fn a_client_without_a_nonce_presents_no_identity() {
        let client = OutboundClient::for_daemon("/nonexistent", "claustrum", None);
        assert!(client.consumer_identity().is_none());
    }

    #[tokio::test]
    async fn channel_consumers_bind_fresh_claims_and_omit_nonce_identity() {
        claim_connection_case(false, false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn sdk_claim_minter_releases_pending_mints_and_refuses_after_registration_closes() {
        let (tx, mut rx) = mpsc::channel(1);
        let claims = RegistrationClaims::new(tx);
        let owner: Arc<dyn ClaimMinter> = Arc::new(claims.clone());
        let pending = {
            let owner = Arc::clone(&owner);
            tokio::spawn(async move {
                owner
                    .mint(ClaimMintRequest::new(ClaimPurpose::SelfConnection))
                    .await
            })
        };
        assert!(
            rx.recv().await.is_some(),
            "mint uses the registration egress"
        );
        // Keep the SDK owner alive across shut down as the process-wide SDK does.
        claims.close();
        let result = tokio::time::timeout(CONNECT_DEADLINE, pending)
            .await
            .expect("close wakes the pending mint")
            .unwrap();
        assert!(matches!(result, Err(ClaimError::Unavailable)));
        assert!(matches!(
            owner
                .mint(ClaimMintRequest::new(ClaimPurpose::SelfConnection))
                .await,
            Err(ClaimError::Unavailable)
        ));
        assert!(
            rx.recv().await.is_none(),
            "closed registration egress was released"
        );
    }

    #[tokio::test]
    async fn a_refused_mint_sends_nothing_on_the_consumer_connection() {
        claim_connection_case(true, false).await;
    }

    #[tokio::test]
    async fn a_refused_presentation_never_opens_an_anonymous_route() {
        claim_connection_case(false, true).await;
    }

    async fn claim_connection_case(mint_refused: bool, present_refused: bool) {
        let root = credentials_core::test_support::TestTempDir::new(format!(
            "consumer-claim-{mint_refused}-{present_refused}"
        ));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let path = root.join("connection.json");
        let conn = subc_transport::ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![subc_transport::Endpoint {
                host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![7; 32],
            daemon_id: [11; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        connection_file::write_atomic(&path, &conn).unwrap();
        let (tx, mut rx) = mpsc::channel(2);
        let claims = RegistrationClaims::new(tx);
        let dispatcher = claims.clone();
        let attempts = if mint_refused || present_refused {
            1
        } else {
            2
        };
        let minting = tokio::spawn(async move {
            for index in 0..attempts {
                let mint = rx.recv().await.unwrap();
                assert_eq!(mint.header.channel, 0);
                assert_eq!(mint.header.epoch, 0);
                assert_eq!(mint.header.ty, FrameType::Request);
                assert_eq!(
                    serde_json::from_slice::<Value>(&mint.body).unwrap(),
                    json!({"op":"claim.mint","purpose":"self"})
                );
                let (ty, body) = if mint_refused {
                    (
                        FrameType::Error,
                        json!({"code":"claim_mint_not_allowed","message":"test"}),
                    )
                } else {
                    (
                        FrameType::Response,
                        serde_json::to_value(ClaimMintReply::new(
                            Claim::new(format!("test-claim-{index}")),
                            123,
                        ))
                        .unwrap(),
                    )
                };
                let reply = Frame::build(
                    ty,
                    mint.header.flags,
                    0,
                    0,
                    mint.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
                assert!(dispatcher.dispatch(&reply));
                assert!(
                    !dispatcher.dispatch(&reply),
                    "a mint reply is consumed only once"
                );
            }
        });
        let serving = tokio::spawn(async move {
            for index in 0..attempts {
                let mut stream = listener.accept().await.unwrap().0;
                subc_transport::authenticate_server(
                    &mut stream,
                    &conn.key,
                    &conn.daemon_id,
                    "test",
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                if mint_refused {
                    assert!(
                        read_frame(&mut stream).await.unwrap().is_none(),
                        "mint refusal must leave the consumer connection unused"
                    );
                    continue;
                }
                let present = read_frame(&mut stream).await.unwrap().unwrap();
                assert_eq!(present.header.channel, 0);
                assert_eq!(present.header.epoch, 0);
                assert_eq!(present.header.corr, 1);
                assert_eq!(
                    serde_json::from_slice::<Value>(&present.body).unwrap(),
                    json!({"op":"claim.present","claim":format!("test-claim-{index}")})
                );
                let body = if present_refused {
                    json!({"code":"claim_invalid","message":"test"})
                } else {
                    serde_json::to_value(ClaimPresentReply::new()).unwrap()
                };
                let ty = if present_refused {
                    FrameType::Error
                } else {
                    FrameType::Response
                };
                write_frame(
                    &mut stream,
                    &Frame::build(
                        ty,
                        present.header.flags,
                        0,
                        0,
                        1,
                        serde_json::to_vec(&body).unwrap(),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
                if present_refused {
                    assert!(
                        read_frame(&mut stream).await.unwrap().is_none(),
                        "presentation refusal must not downgrade to anonymous"
                    );
                    continue;
                }
                let open = read_frame(&mut stream).await.unwrap().unwrap();
                let body: Value = serde_json::from_slice(&open.body).unwrap();
                assert_eq!(body["op"], "route.open");
                assert!(body.get("consumer_identity").is_none());
                write_frame(
                    &mut stream,
                    &Frame::build(
                        FrameType::Response,
                        open.header.flags,
                        0,
                        0,
                        open.header.corr,
                        serde_json::to_vec(&json!({"route_channel":12,"route_epoch":1})).unwrap(),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
                let call = read_frame(&mut stream).await.unwrap().unwrap();
                write_frame(
                    &mut stream,
                    &Frame::build(
                        FrameType::Response,
                        call.header.flags,
                        12,
                        1,
                        call.header.corr,
                        serde_json::to_vec(&json!({"ok":true})).unwrap(),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            }
        });
        // Reuse one client across a forced disconnect: each replacement connection
        // must mint its own single-use claim, not reuse the previous presentation.
        let client = OutboundClient::for_registration_channel(path, claims.clone());
        for _ in 0..attempts {
            let result = client
                .call(
                    "claim-test",
                    RouteCall {
                        target: management_surface("callosum"),
                        request: json!({"op":"test"}),
                        prelude: None,
                    },
                    Duration::from_secs(5),
                )
                .await;
            if mint_refused || present_refused {
                assert!(matches!(result, Err(OutboundError::Unavailable(_))));
            } else {
                assert_eq!(result.unwrap(), json!({"ok":true}));
                if let Some(link) = client.current_link().await {
                    close_link(&link, "test reconnect").await;
                }
            }
            assert!(claims.0.session.lock().unwrap().pending.is_empty());
        }
        minting.await.unwrap();
        serving.await.unwrap();
    }

    /// A scripted daemon: the test reads every frame the client sends, tagged with
    /// the index of the connection it arrived on, and writes the replies itself.
    struct FakeDaemon {
        _root: credentials_core::test_support::TestTempDir,
        path: std::path::PathBuf,
        frames: mpsc::UnboundedReceiver<(usize, Frame)>,
        writers: Arc<Mutex<Vec<mpsc::UnboundedSender<Frame>>>>,
    }

    impl FakeDaemon {
        async fn start(tag: &str) -> Self {
            let root = credentials_core::test_support::TestTempDir::new(format!("fake-{tag}"));
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let path = root.join("connection.json");
            let conn = subc_transport::ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![subc_transport::Endpoint {
                    host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: vec![7; 32],
                daemon_id: [11; 16],
                pid: std::process::id(),
                daemon_ver: "test".into(),
            };
            connection_file::write_atomic(&path, &conn).unwrap();
            let (frames_tx, frames) = mpsc::unbounded_channel();
            let writers = Arc::new(Mutex::new(Vec::new()));
            let accepted = Arc::clone(&writers);
            tokio::spawn(async move {
                let mut index = 0;
                loop {
                    let mut stream = listener.accept().await.unwrap().0;
                    subc_transport::authenticate_server(
                        &mut stream,
                        &conn.key,
                        &conn.daemon_id,
                        "test",
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    let (mut read, mut write) = tokio::io::split(stream);
                    let (out_tx, mut out) = mpsc::unbounded_channel::<Frame>();
                    accepted.lock().unwrap().push(out_tx);
                    tokio::spawn(async move {
                        while let Some(frame) = out.recv().await {
                            write_frame(&mut write, &frame).await.unwrap();
                        }
                    });
                    let frames_tx = frames_tx.clone();
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) = read_frame(&mut read).await {
                            let _ = frames_tx.send((index, frame));
                        }
                    });
                    index += 1;
                }
            });
            Self {
                _root: root,
                path,
                frames,
                writers,
            }
        }

        async fn next(&mut self) -> (usize, Frame) {
            self.frames.recv().await.unwrap()
        }

        fn send(&self, conn: usize, ty: FrameType, channel: u16, corr: u64, body: Value) {
            self.send_bytes(conn, ty, channel, corr, serde_json::to_vec(&body).unwrap());
        }

        fn send_bytes(&self, conn: usize, ty: FrameType, channel: u16, corr: u64, body: Vec<u8>) {
            let epoch = u32::from(channel != 0);
            let frame = Frame::build(
                ty,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                corr,
                body,
            )
            .unwrap();
            self.writers.lock().unwrap()[conn].send(frame).unwrap();
        }

        /// Answer the next frame, which must be a `route.open`, with `channel`.
        async fn open_route(&mut self, channel: u16) -> usize {
            let (conn, open) = self.next().await;
            assert_eq!(
                serde_json::from_slice::<Value>(&open.body).unwrap()["op"],
                "route.open"
            );
            self.send(
                conn,
                FrameType::Response,
                0,
                open.header.corr,
                json!({"route_channel": channel, "route_epoch": 1}),
            );
            conn
        }
    }

    fn test_call() -> RouteCall {
        RouteCall {
            target: management_surface("callosum"),
            prelude: None,
            request: json!({"op": "test"}),
        }
    }

    fn spawn_call(
        client: &OutboundClient,
    ) -> tokio::task::JoinHandle<Result<Value, OutboundError>> {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .call("route", test_call(), Duration::from_secs(5))
                .await
        })
    }

    fn cached_channel(client: &OutboundClient) -> Option<u16> {
        client
            .inner
            .bindings
            .lock()
            .unwrap()
            .get("route")
            .map(|binding| binding.channel)
    }

    /// Open route 12 on the first connection with one successful call.
    async fn first_route(daemon: &mut FakeDaemon, client: &OutboundClient) -> usize {
        let call = spawn_call(client);
        let conn = daemon.open_route(12).await;
        let (_, request) = daemon.next().await;
        assert_eq!(request.header.channel, 12);
        daemon.send(
            conn,
            FrameType::Response,
            12,
            request.header.corr,
            json!({"ok": true}),
        );
        assert_eq!(call.await.unwrap().unwrap(), json!({"ok": true}));
        conn
    }

    #[tokio::test]
    async fn raw_route_responses_preserve_repeated_members_and_broken_json() {
        let mut daemon = FakeDaemon::start("raw-response").await;
        let client = OutboundClient::new(&daemon.path, None);
        let conn = first_route(&mut daemon, &client).await;
        for bytes in [br#"{"result":1,"result":2}"#.as_slice(), b"{"] {
            let again = client.clone();
            let raw = tokio::spawn(async move {
                again
                    .call_raw("route", test_call(), Duration::from_secs(5))
                    .await
            });
            let (_, request) = daemon.next().await;
            daemon.send_bytes(
                conn,
                FrameType::Response,
                12,
                request.header.corr,
                bytes.to_vec(),
            );
            let raw = raw.await.unwrap().unwrap();
            assert_eq!(raw.expose().as_slice(), bytes);
            assert_eq!(format!("{raw:?}"), "<redacted>");
        }
        let ordinary = spawn_call(&client);
        let (_, request) = daemon.next().await;
        daemon.send_bytes(
            conn,
            FrameType::Response,
            12,
            request.header.corr,
            b"{".to_vec(),
        );
        assert!(matches!(
            ordinary.await.unwrap(),
            Err(OutboundError::Unavailable(_))
        ));
        assert_eq!(cached_channel(&client), None);
    }

    #[tokio::test]
    async fn raw_send_guard_checks_cancel_and_resend_cutoff_after_waiting_for_the_writer() {
        use std::{
            future::Future,
            sync::atomic::{AtomicBool, AtomicU64, Ordering},
            task::Poll,
        };

        let mut daemon = FakeDaemon::start("raw-send-fence").await;
        let client = OutboundClient::new(&daemon.path, None);
        first_route(&mut daemon, &client).await;
        let link = client.current_link().await.unwrap();
        for cancel in [true, false] {
            let writer = link.write.lock().await;
            let cancelled = AtomicBool::new(false);
            let age_ms = AtomicU64::new(119_999);
            let mut call = std::pin::pin!(client.call_raw_when(
                "route",
                RouteCall {
                    request: json!({"op":"must_not_send"}),
                    ..test_call()
                },
                Duration::from_secs(5),
                || !cancelled.load(Ordering::Acquire) && age_ms.load(Ordering::Acquire) < 120_000,
            ));
            std::future::poll_fn(|cx| {
                assert!(call.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(link.waiters.lock().unwrap().len(), 1);
            if cancel {
                cancelled.store(true, Ordering::Release);
            } else {
                age_ms.store(120_000, Ordering::Release);
            }
            drop(writer);
            assert!(call.await.unwrap().is_none());
            assert!(link.waiters.lock().unwrap().is_empty());
        }
        let control = spawn_call(&client);
        let (conn, frame) = daemon.next().await;
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            json!({"op":"test"})
        );
        daemon.send(
            conn,
            FrameType::Response,
            12,
            frame.header.corr,
            json!({"ok":true}),
        );
        assert_eq!(control.await.unwrap().unwrap(), json!({"ok":true}));
    }

    #[tokio::test]
    async fn only_six_routes_open_at_once_and_the_next_waits_for_its_turn() {
        let mut daemon = FakeDaemon::start("opens-at-once").await;
        let client = OutboundClient::new(&daemon.path, None);
        for index in 0..=MAX_OPENS_AT_ONCE {
            let client = client.clone();
            tokio::spawn(async move {
                let _ = client
                    .call(&index.to_string(), test_call(), Duration::from_secs(5))
                    .await;
            });
        }
        let mut opens = Vec::new();
        for _ in 0..MAX_OPENS_AT_ONCE {
            opens.push(daemon.next().await);
        }
        // Frames are written in the order in which their calls ask for the connection, so a
        // seventh open would come before this later control request.
        let fence = client.clone();
        tokio::spawn(async move {
            let request = json!({"op": "fence"});
            let _ = fence
                .control_request(&request, Duration::from_secs(5))
                .await;
        });
        let (_, after) = daemon.next().await;
        let after: Value = serde_json::from_slice(&after.body).unwrap();
        assert_eq!(after["op"], "fence", "the seventh open waits");
        let (conn, first) = &opens[0];
        daemon.send(
            *conn,
            FrameType::Response,
            0,
            first.header.corr,
            json!({"route_channel": 21, "route_epoch": 1}),
        );
        let next = [daemon.next().await.1, daemon.next().await.1];
        let opened = next.iter().filter(|frame| frame.header.channel == 0);
        assert_eq!(opened.count(), 1, "the reply gives the seventh its turn");
    }

    #[tokio::test]
    async fn a_late_failure_keeps_the_binding_a_newer_call_opened() {
        let mut daemon = FakeDaemon::start("late-failure").await;
        let client = OutboundClient::new(&daemon.path, None);
        let conn = first_route(&mut daemon, &client).await;
        let late = spawn_call(&client);
        let (_, late_request) = daemon.next().await;
        let early = spawn_call(&client);
        let (_, early_request) = daemon.next().await;
        let refusal = json!({"code": "route_refused", "message": "test"});
        daemon.send(
            conn,
            FrameType::Error,
            0,
            early_request.header.corr,
            refusal.clone(),
        );
        assert!(early.await.unwrap().is_err());
        assert_eq!(cached_channel(&client), None);
        let newer = spawn_call(&client);
        daemon.open_route(13).await;
        let (_, newer_request) = daemon.next().await;
        assert_eq!(newer_request.header.channel, 13);
        daemon.send(
            conn,
            FrameType::Response,
            13,
            newer_request.header.corr,
            json!({"ok": true}),
        );
        assert!(newer.await.unwrap().is_ok());
        daemon.send(conn, FrameType::Error, 0, late_request.header.corr, refusal);
        assert!(late.await.unwrap().is_err());
        assert_eq!(cached_channel(&client), Some(13));
    }

    #[tokio::test]
    async fn invalidating_an_old_subscription_preserves_a_new_binding_and_ignores_late_data() {
        let mut daemon = FakeDaemon::start("old-subscription").await;
        let client = OutboundClient::new(&daemon.path, None);
        let conn = first_route(&mut daemon, &client).await;
        let old = client
            .subscribe("route", test_call(), Duration::from_secs(5))
            .await
            .unwrap();
        let (_, old_request) = daemon.next().await;
        assert_eq!(old_request.header.channel, 12);

        let failed = spawn_call(&client);
        let (_, failed_request) = daemon.next().await;
        daemon.send(
            conn,
            FrameType::Error,
            0,
            failed_request.header.corr,
            json!({"code": "route_refused", "message": "test"}),
        );
        assert!(failed.await.unwrap().is_err());
        let newer = spawn_call(&client);
        daemon.open_route(13).await;
        let (_, newer_request) = daemon.next().await;
        daemon.send(
            conn,
            FrameType::Response,
            13,
            newer_request.header.corr,
            json!({"ok": true}),
        );
        assert!(newer.await.unwrap().is_ok());

        client.invalidate_subscription("route", &old);
        assert_eq!(cached_channel(&client), Some(13));
        drop(old);
        let (_, cancel) = daemon.next().await;
        assert_eq!(cancel.header.ty, FrameType::Cancel);
        assert_eq!(cancel.header.corr, old_request.header.corr);
        let mut new = client
            .subscribe("route", test_call(), Duration::from_secs(5))
            .await
            .unwrap();
        let (_, request) = daemon.next().await;
        assert_eq!(request.header.channel, 13);
        daemon.send(
            conn,
            FrameType::StreamData,
            12,
            old_request.header.corr,
            json!({"obsolete": true}),
        );
        daemon.send(
            conn,
            FrameType::StreamData,
            13,
            request.header.corr,
            json!({"current": true}),
        );
        assert_eq!(new.next().await.unwrap(), Some(json!({"current": true})));
    }

    #[tokio::test]
    async fn a_subscription_opened_as_its_connection_closes_fails_and_the_next_dials_fresh() {
        let mut daemon = FakeDaemon::start("subscribe-close").await;
        let client = OutboundClient::new(&daemon.path, None);
        assert_eq!(first_route(&mut daemon, &client).await, 0);
        // The reader handles a channel-zero Goodbye after the subscription has taken
        // its cached binding but before it registers its stream. The socket's write
        // half is still open, so only the closed mark can stop the request.
        *client.inner.subscribe_hook.lock().unwrap() = Some(Box::new(|link: &Link| {
            link.closed.store(true, Ordering::SeqCst);
            fail_all(link, "the daemon said goodbye");
        }));
        assert!(client
            .subscribe("route", test_call(), Duration::from_secs(5))
            .await
            .is_err());
        let reopened = {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .subscribe("route", test_call(), Duration::from_secs(5))
                    .await
            })
        };
        // Nothing was sent on the closed connection: the next frame is the new
        // connection's route.open.
        assert_eq!(daemon.open_route(12).await, 1);
        let (conn, watch) = daemon.next().await;
        assert_eq!((conn, watch.header.channel), (1, 12));
        let mut subscription = reopened.await.unwrap().unwrap();
        daemon.send(
            1,
            FrameType::StreamData,
            12,
            watch.header.corr,
            json!({"n": 1}),
        );
        assert_eq!(
            subscription.next_event().await.unwrap(),
            SubscriptionEvent::Data(json!({"n": 1}))
        );
    }

    #[tokio::test]
    async fn a_subscription_that_outruns_its_reader_ends_instead_of_buffering() {
        let mut daemon = FakeDaemon::start("subscribe-overflow").await;
        let client = OutboundClient::new(&daemon.path, None);
        let conn = first_route(&mut daemon, &client).await;
        let subscribing = {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .subscribe("route", test_call(), Duration::from_secs(5))
                    .await
            })
        };
        let (_, watch) = daemon.next().await;
        let mut subscription = subscribing.await.unwrap().unwrap();
        let sent = SUBSCRIPTION_BUFFER + 50;
        for n in 0..sent {
            daemon.send(
                conn,
                FrameType::StreamData,
                12,
                watch.header.corr,
                json!({"n": n}),
            );
        }
        // The reader handles frames in order, so once this later reply arrives it
        // has handled every notice above.
        let fence = spawn_call(&client);
        let (_, request) = daemon.next().await;
        daemon.send(
            conn,
            FrameType::Response,
            12,
            request.header.corr,
            json!({"ok": true}),
        );
        assert!(fence.await.unwrap().is_ok());
        assert!(subscription.replies.len() <= SUBSCRIPTION_BUFFER);
        let mut data = Vec::new();
        let error = loop {
            match subscription.next_event().await {
                Ok(SubscriptionEvent::Data(body)) => data.push(body),
                Ok(other) => panic!("unexpected event {other:?}"),
                Err(error) => break error,
            }
        };
        assert!(matches!(error, OutboundError::Unavailable(_)));
        assert_eq!(data.len(), SUBSCRIPTION_BUFFER);
        assert_eq!(data[0], json!({"n": 0}));
    }
}
