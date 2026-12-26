use super::*;
use serde::{Deserialize, Deserializer};
#[cfg(feature = "transport")]
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedWatchKind {
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedWatchNotice {
    pub kind: ScopedWatchKind,
    #[serde(deserialize_with = "nonempty_epoch")]
    pub epoch: String,
    #[serde(deserialize_with = "positive_safe_seq")]
    pub seq: u64,
    pub view: String,
    pub keys: String,
}

/// Transport-independent producer notice, also used by the raw watch handle.
pub type WatchNotice = ScopedWatchNotice;

impl ScopedWatchNotice {
    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchAction {
    Reread { inventory: bool, keys: bool },
    ResubscribeAndReread,
    ReadListOnce,
    ReconnectAndReread,
    Fallback,
    RetryLater,
    Stop,
}

impl WatchAction {
    /// What a refused watch or a refused scoped list means for the caller, judged by the
    /// class that the vault sent with it: a passing refusal gives `RetryLater` (pause, longer each time, read the
    /// list, open a new watch), and nobody can say when it passes. Every other refusal needs a
    /// person and gives `Stop`.
    ///
    /// The error's own `class` can differ from the vault's: it calls every `not_found` and
    /// `auth_required` final. The TypeScript client goes by the vault's class, too.
    pub fn after_refusal(error: &CredentialResolverError) -> Self {
        let passing = match error.wire_class {
            Some(class) => class == CredentialErrorClass::Transient,
            None => error.retryable(),
        };
        if passing {
            Self::RetryLater
        } else {
            Self::Stop
        }
    }
}

/// Tracks notifications separately from acknowledged inventory/key reads.
/// Call `opened` for each new subscription; duplicate closes never trigger retries.
#[derive(Debug, Default)]
pub struct WatchTracker {
    view: Option<String>,
    keys: Option<String>,
    last: Option<(String, u64)>,
    notices: bool,
    closed: bool,
    awaiting_list: bool,
}

impl WatchTracker {
    pub fn inventory_read(&mut self, view: impl Into<String>) {
        self.view = Some(view.into());
    }
    pub fn keys_read(&mut self, keys: impl Into<String>) {
        self.keys = Some(keys.into());
    }

    pub fn opened(&mut self) {
        self.notices = false;
        self.closed = false;
        self.awaiting_list = false;
        self.last = None;
    }

    pub fn notice(&mut self, notice: &WatchNotice) -> WatchAction {
        if self.closed {
            return WatchAction::Stop;
        }
        let discontinuity = self.last.as_ref().is_none_or(|(epoch, seq)| {
            epoch != &notice.epoch || seq.checked_add(1) != Some(notice.seq)
        });
        let inventory = discontinuity || self.view.as_deref() != Some(&notice.view);
        let keys = self.keys.as_deref() != Some(&notice.keys);
        self.last = Some((notice.epoch.clone(), notice.seq));
        self.notices = true;
        WatchAction::Reread { inventory, keys }
    }

    pub fn closed(&mut self) -> WatchAction {
        if self.closed {
            return WatchAction::Stop;
        }
        self.closed = true;
        self.awaiting_list = !self.notices;
        if self.notices {
            WatchAction::ResubscribeAndReread
        } else {
            WatchAction::ReadListOnce
        }
    }

    /// Feed the one confirming list read after `ReadListOnce`: true means success.
    /// Feed a refused list to `refusal`, which keeps a passing refusal apart from a final
    /// one; false always stops. A transport failure is instead fed to `route_lost`.
    pub fn list_result(&mut self, accepted: bool) -> WatchAction {
        if !self.awaiting_list {
            return WatchAction::Stop;
        }
        self.awaiting_list = false;
        self.closed = true;
        if accepted {
            WatchAction::RetryLater
        } else {
            WatchAction::Stop
        }
    }

    pub fn route_lost(&mut self) -> WatchAction {
        if self.closed && !self.awaiting_list {
            return WatchAction::Stop;
        }
        self.awaiting_list = false;
        self.closed = true;
        WatchAction::ReconnectAndReread
    }

    pub fn unknown_method(&mut self) -> WatchAction {
        self.awaiting_list = false;
        self.closed = true;
        WatchAction::Fallback
    }

    /// A refusal that is known to be final. Use `refusal` to judge an error by its class.
    pub fn refused(&mut self) -> WatchAction {
        self.awaiting_list = false;
        self.closed = true;
        WatchAction::Stop
    }

    /// Feed a refusal: the watch's own final reply, or the refused confirming list.
    ///
    /// `not_found` before the first notice doesn't tell a caller without permission from a
    /// vault that has no room for another watch, so it gives `ReadListOnce`. Every other
    /// refusal is judged by `WatchAction::after_refusal`.
    pub fn refusal(&mut self, error: &CredentialResolverError) -> WatchAction {
        if self.closed && !self.awaiting_list {
            return WatchAction::Stop;
        }
        let unexplained =
            !self.closed && !self.notices && error.class == CredentialErrorClass::CredentialAbsent;
        self.closed = true;
        self.awaiting_list = unexplained;
        if unexplained {
            WatchAction::ReadListOnce
        } else {
            WatchAction::after_refusal(error)
        }
    }
}

fn nonempty_epoch<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let epoch = String::deserialize(decoder)?;
    if epoch.is_empty() {
        return Err(serde::de::Error::custom("empty watch epoch"));
    }
    Ok(epoch)
}

fn positive_safe_seq<'de, D: Deserializer<'de>>(decoder: D) -> Result<u64, D::Error> {
    let seq = u64::deserialize(decoder)?;
    if seq == 0 || seq > 9_007_199_254_740_991 {
        return Err(serde::de::Error::custom(
            "watch seq is not a positive safe integer",
        ));
    }
    Ok(seq)
}

#[derive(Debug)]
pub enum ScopedWatchOutcome {
    Refused(CredentialResolverError),
    Ended,
    NotAccepting,
    TransportLost(CredentialResolverError),
    Unsupported,
    InvalidNotice,
    InvalidResponse(CredentialResolverError),
    Stopped,
}

impl ScopedWatchOutcome {
    /// What the caller does after this ending. The error stays readable in the outcome.
    ///
    /// - `ResubscribeAndReread`: read the list, then open one new watch.
    /// - `RetryLater`: the same, after a pause that the caller chooses.
    /// - `ReconnectAndReread`: the same, over a new connection.
    /// - `Fallback`: this vault has no watch; poll the list.
    /// - `Stop`: open no new watch.
    pub fn next_action(&self) -> WatchAction {
        match self {
            Self::Refused(error) => WatchAction::after_refusal(error),
            Self::Ended => WatchAction::ResubscribeAndReread,
            Self::NotAccepting => WatchAction::RetryLater,
            Self::TransportLost(_) => WatchAction::ReconnectAndReread,
            Self::Unsupported => WatchAction::Fallback,
            Self::InvalidNotice | Self::InvalidResponse(_) | Self::Stopped => WatchAction::Stop,
        }
    }
}

/// A single held request. No reconnect or resubscribe is performed automatically.
/// Drop or stop cancels it; drain notices with `next` before awaiting `closed`.
#[cfg(feature = "transport")]
pub struct ScopedWatch<N = ScopedWatchNotice> {
    events: mpsc::Receiver<N>,
    closed: oneshot::Receiver<ScopedWatchOutcome>,
    stop: Option<oneshot::Sender<()>>,
}

#[cfg(feature = "transport")]
impl<N> ScopedWatch<N> {
    pub async fn next(&mut self) -> Option<N> {
        self.events.recv().await
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub async fn closed(&mut self) -> ScopedWatchOutcome {
        (&mut self.closed).await.unwrap_or_else(|_| {
            ScopedWatchOutcome::TransportLost(CredentialResolverError::transport(
                "scoped watch task ended without an outcome",
            ))
        })
    }
}

#[cfg(feature = "transport")]
impl<N> Drop for ScopedWatch<N> {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(feature = "transport")]
fn params(enrollment_token: Option<&str>) -> Value {
    enrollment_token.map_or_else(|| json!({}), |token| json!({"enrollment_token": token}))
}

#[cfg(feature = "transport")]
impl ClaustrumConsumer {
    pub(super) async fn start_scoped_watch(
        self,
        enrollment_token: Option<String>,
    ) -> Result<ScopedWatch, CredentialResolverError> {
        start_scoped_watch(self, enrollment_token).await
    }
}

#[cfg(feature = "transport")]
pub(super) async fn start_scoped_watch<T: transport::CredentialTransport + 'static>(
    mut transport: T,
    enrollment_token: Option<String>,
) -> Result<ScopedWatch, CredentialResolverError> {
    let corr = transport
        .subscribe(transport::encode_request(
            &json!({"method":"auth.watch_scoped", "params":params(enrollment_token.as_deref())}),
        )?)
        .await?;
    let (events, receiver) = mpsc::channel(32);
    let (closed, outcome) = oneshot::channel();
    let (stop, mut stopped) = oneshot::channel();
    tokio::spawn(async move {
        let result = tokio::select! {
            biased;
            _ = &mut stopped => ScopedWatchOutcome::Stopped,
            result = read_scoped_watch(&mut transport, corr, enrollment_token.as_deref(), &events) => result,
        };
        // Also cancel malformed/overflowed streams so a live provider frees its slot.
        transport.cancel_watch(corr).await;
        drop(events);
        let _ = closed.send(result);
    });
    Ok(ScopedWatch {
        events: receiver,
        closed: outcome,
        stop: Some(stop),
    })
}

#[cfg(feature = "transport")]
async fn read_scoped_watch(
    transport: &mut impl transport::CredentialTransport,
    corr: u64,
    enrollment_token: Option<&str>,
    events: &mpsc::Sender<ScopedWatchNotice>,
) -> ScopedWatchOutcome {
    let mut tracker = WatchTracker::default();
    loop {
        let frame = match transport.next_watch(corr).await {
            Ok(frame) => frame,
            Err(error) => return ScopedWatchOutcome::TransportLost(error),
        };
        match frame {
            transport::WatchFrame::Data(body) => {
                let notice = match WatchNotice::decode(&body) {
                    Ok(notice) => notice,
                    Err(_) => return ScopedWatchOutcome::InvalidNotice,
                };
                tracker.notice(&notice);
                if events.try_send(notice).is_err() {
                    return ScopedWatchOutcome::TransportLost(CredentialResolverError::transport(
                        "scoped watch consumer lagged",
                    ));
                }
            }
            transport::WatchFrame::Response(body) => {
                let error = match decode_watch_refusal(&body) {
                    Ok(error) => error,
                    Err(unreadable) => return ScopedWatchOutcome::InvalidResponse(unreadable),
                };
                if tracker.refusal(&error) == WatchAction::ReadListOnce {
                    return confirm_with_list(transport, enrollment_token, &mut tracker).await;
                }
                return ScopedWatchOutcome::Refused(error);
            }
            transport::WatchFrame::End => {
                if tracker.closed() == WatchAction::ResubscribeAndReread {
                    return ScopedWatchOutcome::Ended;
                }
                return confirm_with_list(transport, enrollment_token, &mut tracker).await;
            }
            transport::WatchFrame::Error(error) => {
                if error.code() == "unknown_method" {
                    tracker.unknown_method();
                    return ScopedWatchOutcome::Unsupported;
                }
                tracker.route_lost();
                return ScopedWatchOutcome::TransportLost(error);
            }
        }
    }
}

/// The refusal in the final reply of a watch, or in the reply to its confirming list, for
/// [`WatchTracker::refusal`]. `Err` is an answer that a caller can't act on: it isn't a
/// refusal, or it lacks a code or one of the four classes that the vault sends. Then stop and
/// report the error. The TypeScript client draws the same line, so both give the same advice.
pub fn decode_watch_refusal(
    body: &[u8],
) -> Result<CredentialResolverError, CredentialResolverError> {
    decode_refusal(serde_json::from_slice(body).unwrap_or(Value::Null))
}

fn decode_refusal(value: Value) -> Result<CredentialResolverError, CredentialResolverError> {
    let refused = value.pointer("/result/error").is_some();
    let said = |member| value.pointer(member).and_then(Value::as_str);
    let readable = said("/result/error/code").is_some()
        && matches!(
            said("/result/error/class"),
            Some("transient" | "permanent" | "auth_required" | "context_overflow")
        );
    match decode_list_scoped_reply(value) {
        Err(error) if readable => Ok(error),
        Err(error) if refused => Err(error),
        _ => Err(CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            "auth.watch_scoped ended with a reply that is not a refusal",
        )),
    }
}

/// The one list read that explains an ending without a reason: the vault either refuses this
/// caller, or serves it and just has no room for a watch now. It has the time limit of every
/// other call, because an answer that never comes would leave the watch without an ending.
#[cfg(feature = "transport")]
async fn confirm_with_list(
    transport: &mut impl transport::CredentialTransport,
    enrollment_token: Option<&str>,
    tracker: &mut WatchTracker,
) -> ScopedWatchOutcome {
    let read = transport::credential_request(
        transport,
        json!({"method":CREDENTIAL_LIST_SCOPED_OP, "params":params(enrollment_token)}),
        CREDENTIAL_LIST_SCOPED_OP,
    );
    let response = tokio::time::timeout(CREDENTIAL_CALL_DEADLINE, read)
        .await
        .unwrap_or_else(|_| {
            Err(LiveCredentialGetTarget::deadline_error(
                CREDENTIAL_LIST_SCOPED_OP,
            ))
        });
    let value = match response {
        Ok(value) => value,
        Err(error) if error.class == CredentialErrorClass::InvalidResponse => {
            return ScopedWatchOutcome::InvalidResponse(error)
        }
        Err(error) => return ScopedWatchOutcome::TransportLost(error),
    };
    if value.pointer("/result/error").is_some() {
        return match decode_refusal(value) {
            Ok(error) => {
                tracker.refusal(&error);
                ScopedWatchOutcome::Refused(error)
            }
            Err(unreadable) => ScopedWatchOutcome::InvalidResponse(unreadable),
        };
    }
    match decode_list_scoped_reply(value) {
        Ok(_) => {
            tracker.list_result(true);
            ScopedWatchOutcome::NotAccepting
        }
        Err(error) => ScopedWatchOutcome::InvalidResponse(error),
    }
}

#[cfg(test)]
mod tests;
