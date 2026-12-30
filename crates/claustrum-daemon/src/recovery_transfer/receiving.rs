//! One live incoming transfer per vault, with independently retried cancellations.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};

use credentials_core::{
    federation::{is_lower_hex_16_bytes, valid_member_id},
    recovery::{recovery_key_id, RecoveryChangeActor, RecoveryKey},
    recovery_transfer::{
        AnswerAt, CollectRequest, Endpoint, MutationAction, ReceiptState, RefusalBody, RefusalCode,
        ReplyKind, RequestBody, SignedMutation,
    },
    store::EncryptedStore,
    sync_seal::PrivateKey,
};
use ring::rand::SystemRandom;
use serde_json::Value;
use tokio::sync::{oneshot, Notify};

use crate::{
    federation::CONSUMER_FACING_DEADLINE,
    read_surface::ReadSurface,
    recovery_create_route::{check_keep_baseline, Refusal},
    recovery_create_table::RecoveryBaseline,
    recovery_import_route::{keep_import_after_baseline, StatusView},
    RouteEpochs,
};

use super::{
    approvals::sha256,
    clock::{RequestClock, TimeSample},
    giving::refusal,
    receiving_peer::{self, Card, ExpectedSeal, Poll},
    Candidate, EvidenceError,
};

pub(crate) use super::receiving_peer::{ReceivingPeer, VerifiedOffer};

#[path = "receiving_progress.rs"]
pub(super) mod progress;

#[cfg(test)]
#[path = "receiving_tests.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::{install_local_attempt, with_receiving_locked};

// THRESHOLD: Send an identical start again only before this much time since signing.
const START_RESEND_LIMIT: Duration = Duration::from_secs(120);
// THRESHOLD: Pace ordinary receipt reads and begin transport backoff at this delay.
const MIN_POLL_DELAY: Duration = Duration::from_secs(2);
// THRESHOLD: Bound the delay after repeated temporary failures.
const MAX_POLL_BACKOFF: Duration = Duration::from_secs(30);
// THRESHOLD: Admit no new start while this many cancels are awaiting a terminal reply.
const MAX_UNCONFIRMED_CANCELS: usize = 4;
// THRESHOLD: Keep only this many final receiver reports in memory.
const MAX_RECEIVING_FINALS: usize = 4;
// THRESHOLD: Keep a final report only until an hour after it ended.
const RECEIVING_FINAL_RETENTION_LIMIT: Duration = Duration::from_secs(3_600);
// THRESHOLD: Remember every admitted start ID without evicting another.
const MAX_START_IDS: usize = 256;
// THRESHOLD: Keep start IDs for one hour, even when a call ends without a handoff.
const START_ID_RETENTION_LIMIT: Duration = Duration::from_secs(3_600);

#[derive(Clone)]
pub(crate) enum Failure {
    Peer(RefusalBody),
    SenderUnavailable,
    SenderChanged,
    InvalidReply,
    UpdateNeeded,
    ComputerRemoved,
    KeyChanged,
    Unfinished,
    Store,
    Busy,
    Unknown,
    InvalidStart,
}

impl Failure {
    pub(super) fn from_evidence(error: EvidenceError) -> Self {
        match error {
            EvidenceError::ComputerRemoved => Self::ComputerRemoved,
            EvidenceError::ReplyInvalid => Self::InvalidReply,
            EvidenceError::Unavailable | EvidenceError::LocalStore => Self::Store,
            _ => Self::SenderChanged,
        }
    }

    fn from_import(refusal: Refusal) -> Self {
        match refusal {
            Refusal::KeyChanged => Self::KeyChanged,
            Refusal::Unfinished => Self::Unfinished,
            _ => Self::Store,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Requesting,
    Waiting,
    Approved,
    Committing,
    Imported,
    Declined,
    Expired,
    Cancelled,
    Failed,
    Unfinished,
}

#[derive(Clone)]
pub(crate) struct Report {
    pub(crate) request_id: String,
    pub(crate) recovery_key_id: String,
    pub(crate) sender: Endpoint,
    pub(crate) receiver: Endpoint,
    pub(crate) expires_at_ms: u64,
    pub(crate) phase: Phase,
    pub(crate) failure: Option<Failure>,
    pub(crate) answer_at: Option<AnswerAt>,
    pub(crate) cancel_unconfirmed: bool,
}

pub(crate) enum CancelOutcome {
    Cancelled(Report),
    Cancelling(Report),
    Committing(Report),
    AlreadyFinal(Report),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    Desktop,
    Admin,
}

impl Carrier {
    fn actor(self) -> RecoveryChangeActor {
        match self {
            Self::Desktop => RecoveryChangeActor::AlfonsoDesktop,
            Self::Admin => RecoveryChangeActor::RouteAdmin,
        }
    }
}

pub(crate) struct ImportTarget {
    pub(crate) surface: Arc<ReadSurface>,
    pub(crate) routes: Arc<RouteEpochs>,
    pub(crate) view: StatusView,
    pub(crate) baseline: RecoveryBaseline,
}

pub(crate) struct ReceivingService {
    boot_id: String,
    state: Mutex<State>,
    #[cfg(test)]
    pub(super) sample_clock: std::sync::OnceLock<super::clock::SampleClock>,
}

#[derive(Default)]
struct State {
    latest: Option<String>,
    live: Option<Live>,
    cancels: BTreeMap<String, Cancelling>,
    finals: VecDeque<(TimeSample, AttemptReport)>,
    unsaved_final: Option<String>,
    #[cfg(test)]
    step_time: Option<TimeSample>,
    starts: StartTimes,
    opening: bool,
}

#[derive(Default)]
struct StartTimes(BTreeMap<String, StartEntry>);

struct StartEntry {
    presented: TimeSample,
    timing: StartTiming,
}

enum StartTiming {
    Question,
    Handoff(TimeSample),
    Unknown,
}

impl StartTimes {
    fn prune(&mut self, now: TimeSample) {
        self.0.retain(|_, entry| {
            now.elapsed
                .saturating_duration_since(entry.presented.elapsed)
                < START_ID_RETENTION_LIMIT
        });
    }

    fn present(&mut self, id: &str, now: TimeSample) -> Result<(), Failure> {
        self.prune(now);
        if let Some(entry) = self.0.get_mut(id) {
            entry.timing = StartTiming::Unknown;
            return Err(Failure::InvalidStart);
        }
        if self.0.len() >= MAX_START_IDS {
            return Err(Failure::Busy);
        }
        self.0.insert(
            id.to_owned(),
            StartEntry {
                presented: now,
                timing: StartTiming::Question,
            },
        );
        Ok(())
    }

    fn observation(&mut self, id: &str, now: TimeSample) -> Option<(bool, Option<u64>)> {
        self.prune(now);
        match self.0.get(id)?.timing {
            StartTiming::Question => Some((true, None)),
            StartTiming::Handoff(when) => Some((
                false,
                Some(u64::try_from(when.age(now).as_millis()).unwrap_or(u64::MAX)),
            )),
            StartTiming::Unknown => None,
        }
    }

    fn finish_question(&mut self, id: &str, presented: TimeSample, timing: StartTiming) {
        if let Some(entry) = self.0.get_mut(id) {
            // A repeated ID hides timing even if the original call later hands off.
            if entry.presented.elapsed == presented.elapsed
                && matches!(entry.timing, StartTiming::Question)
            {
                entry.timing = timing;
            }
        }
    }
}

pub(super) enum StartChoice {
    Join(Box<Report>),
    Open(StartTicket),
}

pub(super) struct StartTicket {
    service: Arc<ReceivingService>,
    id: String,
    presented: TimeSample,
    replace: bool,
}

impl StartTicket {
    pub(super) fn handoff(&self) -> Result<(), Failure> {
        let now = self.service.start_now().ok_or(Failure::Store)?;
        self.service.lock()?.starts.finish_question(
            &self.id,
            self.presented,
            StartTiming::Handoff(now),
        );
        Ok(())
    }
}

impl Drop for StartTicket {
    fn drop(&mut self) {
        if let Ok(mut state) = self.service.lock() {
            state
                .starts
                .finish_question(&self.id, self.presented, StartTiming::Unknown);
            state.opening = false;
        }
    }
}

#[derive(Clone)]
struct AttemptReport {
    report: Report,
    carrier: Carrier,
}

/// Nothing in this value has been sent to the giver. Dropping it drops the private key.
pub(crate) struct Prepared {
    frozen: Candidate,
    body: RequestBody,
    envelope: SignedMutation,
    request_digest: String,
    receive_digest: String,
    private: PrivateKey,
    signed: TimeSample,
    clock: RequestClock,
}

struct Live {
    identity: Arc<TurnToken>,
    peer: ReceivingPeer,
    attempt: AttemptReport,
    replace: bool,
    frozen: Candidate,
    body: RequestBody,
    envelope: SignedMutation,
    request_digest: String,
    receive_digest: String,
    signed: TimeSample,
    clock: RequestClock,
    private: Option<PrivateKey>,
    delivery: Option<RecoveryKey>,
    card: Option<Card>,
    saw_approved_receipt: bool,
    saw_start_receipt: bool,
    #[cfg(test)]
    commit_recheck_time: Option<TimeSample>,
}

struct Cancelling {
    attempt: AttemptReport,
    identity: Arc<TurnToken>,
    signed: TimeSample,
    signed_end_ms: u64,
}

#[derive(Default)]
struct TurnToken {
    stopped: AtomicBool,
    wake: Notify,
}

impl TurnToken {
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.wake.notify_one();
    }
}

impl Prepared {
    /// Call only after the receiving computer's own confirmation. Recheck the
    /// chosen peer because its pairing or name can change while the question is open.
    pub(crate) async fn after_confirmation(
        peer: &ReceivingPeer,
        offer: VerifiedOffer,
    ) -> Result<Self, Failure> {
        let current =
            peer.fresh(&offer.offer.sender.computer)
                .await
                .map_err(|error| match error {
                    Failure::SenderUnavailable => Failure::SenderChanged,
                    other => other,
                })?;
        if current != offer.candidate {
            return Err(Failure::SenderChanged);
        }
        let peer = peer.clone();
        tokio::task::spawn_blocking(move || {
            let random = SystemRandom::new();
            let private = receiving_peer::receive_key(&random)?;
            let public = receiving_peer::receive_public(&private)?;
            let id = peer.request_id(&random)?;
            let signed = peer.now().ok_or(Failure::Store)?;
            let (clock, times) = RequestClock::at_signing(signed).ok_or(Failure::Store)?;
            let (frozen, body) =
                offer.start_body(&public, id, times.issued_at_ms, times.expires_at_ms);
            let envelope = peer.sign(&frozen, &body)?;
            let request_digest = sha256(&body.canonical_bytes().map_err(|_| Failure::Store)?);
            Ok(Self {
                frozen,
                body,
                envelope,
                request_digest,
                receive_digest: sha256(&public),
                private,
                signed,
                clock,
            })
        })
        .await
        .map_err(|_| Failure::Store)?
    }
}

impl ReceivingService {
    pub(super) fn new(boot_id: String) -> Self {
        Self {
            boot_id,
            state: Mutex::new(State::default()),
            #[cfg(test)]
            sample_clock: std::sync::OnceLock::new(),
        }
    }

    fn now(&self) -> Option<TimeSample> {
        #[cfg(test)]
        if let Some(clock) = self.sample_clock.get() {
            return Some(clock.sample());
        }
        TimeSample::now()
    }

    fn start_now(&self) -> Option<TimeSample> {
        #[cfg(test)]
        if let Some(clock) = self.sample_clock.get() {
            return Some(clock.timing_sample());
        }
        TimeSample::now()
    }

    pub(crate) fn boot_id(&self) -> &str {
        &self.boot_id
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, Failure> {
        self.state.lock().map_err(|_| Failure::Store)
    }

    pub(super) fn begin_start(
        self: &Arc<Self>,
        id: String,
        from: &str,
        expected: &str,
        replace: bool,
    ) -> Result<StartChoice, Failure> {
        if !is_lower_hex_16_bytes(&id) {
            return Err(Failure::InvalidStart);
        }
        let mut state = self.lock()?;
        let now = self.start_now().ok_or(Failure::Store)?;
        state.starts.present(&id, now)?;
        if !valid_member_id(from) || !is_lower_hex_16_bytes(expected) {
            state.starts.finish_question(&id, now, StartTiming::Unknown);
            return Err(Failure::InvalidStart);
        }
        if let Some(live) = &state.live {
            let report = &live.attempt.report;
            if from == report.sender.computer
                && expected == report.recovery_key_id
                && replace == live.replace
            {
                let report = Box::new(report.clone());
                state
                    .starts
                    .finish_question(&id, now, StartTiming::Handoff(now));
                return Ok(StartChoice::Join(report));
            }
        } else if !state.opening && state.cancels.len() < MAX_UNCONFIRMED_CANCELS {
            state.opening = true;
            return Ok(StartChoice::Open(StartTicket {
                service: Arc::clone(self),
                id,
                presented: now,
                replace,
            }));
        }
        state.starts.finish_question(&id, now, StartTiming::Unknown);
        Err(Failure::Busy)
    }

    pub(super) fn start_timing(&self, id: &str) -> Result<(bool, Option<u64>), Failure> {
        let now = self.start_now().ok_or(Failure::Store)?;
        self.lock()?
            .starts
            .observation(id, now)
            .ok_or(Failure::Unknown)
    }

    /// Call on the blocking pool: progress must be recorded before starting any peer work.
    pub(super) fn install_and_drive(
        self: &Arc<Self>,
        peer: ReceivingPeer,
        prepared: Prepared,
        carrier: Carrier,
        target: ImportTarget,
        ticket: Option<StartTicket>,
        route_live: impl FnOnce() -> bool,
    ) -> Result<Report, Failure> {
        let guard = target
            .routes
            .recovery_change_lock()
            .lock()
            .map_err(|_| Failure::Store)?;
        check_keep_baseline(target.surface.store(), &target.baseline)
            .map_err(Failure::from_import)?;
        peer.check(&prepared.frozen)?;
        let identity = Arc::new(TurnToken::default());
        let mut live = Live::new(identity.clone(), peer, prepared, carrier);
        live.replace = ticket.as_ref().is_some_and(|ticket| ticket.replace);
        let report = live.attempt.report.clone();
        {
            let mut state = self.lock()?;
            if !route_live() {
                return Err(Failure::Store);
            }
            state.install(live, self.now().ok_or(Failure::Store)?, &self.boot_id)?;
        }
        drop(guard);
        drop(ticket);
        let service = self.clone();
        tokio::spawn(async move { service.drive(identity, target).await });
        Ok(report)
    }

    pub(crate) fn report(&self, id: Option<&str>) -> Result<Option<Report>, Failure> {
        let mut state = self.lock()?;
        state.prune(self.now().ok_or(Failure::Store)?);
        Ok(id
            .or(state.latest.as_deref())
            .and_then(|id| state.find(id))
            .map(|attempt| attempt.report.clone()))
    }

    /// Call on the blocking pool because a past attempt may require a store read.
    #[cfg(test)]
    pub(crate) fn progress(&self, store: &EncryptedStore) -> Result<Option<Value>, Failure> {
        self.latest_status(store).map(|(_, progress)| progress)
    }

    /// Take the report and its progress view from the same observation.
    pub(super) fn latest_status(
        &self,
        store: &EncryptedStore,
    ) -> Result<(Option<Report>, Option<Value>), Failure> {
        let mut state = self.lock()?;
        state.prune(self.now().ok_or(Failure::Store)?);
        if let Some(attempt) = state.latest.as_deref().and_then(|id| state.find(id)) {
            return Ok((
                Some(attempt.report.clone()),
                Some(progress::live(&attempt.report)),
            ));
        }
        Ok((None, progress::recorded(store)?))
    }

    /// Cancel is ordered against delivery acceptance and the commit handoff. No
    /// private key or accepted delivery is moved into the cancel worker.
    pub(crate) async fn cancel(
        self: &Arc<Self>,
        id: &str,
        carrier: Carrier,
    ) -> Result<CancelOutcome, Failure> {
        let service = self.clone();
        let id = id.to_owned();
        let (outcome, first) = tokio::task::spawn_blocking(move || {
            let (outcome, work) =
                service
                    .lock()?
                    .cancel(&id, carrier, service.now().ok_or(Failure::Store)?)?;
            // Once accepted, sending the cancel belongs to the daemon even if
            // the caller disconnects during the progress write.
            let first = work.map(|work| {
                let (answer, first) = oneshot::channel();
                tokio::spawn(async move { service.drive_cancel(work, answer).await });
                first
            });
            Ok::<_, Failure>((outcome, first))
        })
        .await
        .map_err(|_| Failure::Store)??;
        if let Some(first) = first {
            if let Ok(Ok(Some(report))) =
                tokio::time::timeout(CONSUMER_FACING_DEADLINE, first).await
            {
                return Ok(CancelOutcome::Cancelled(report));
            }
        }
        Ok(outcome)
    }
}

impl Live {
    fn new(
        identity: Arc<TurnToken>,
        peer: ReceivingPeer,
        prepared: Prepared,
        carrier: Carrier,
    ) -> Self {
        let report = Report {
            request_id: prepared.body.request_id.clone(),
            recovery_key_id: prepared.body.recovery_key_id.clone(),
            sender: prepared.body.sender.clone(),
            receiver: prepared.body.receiver.clone(),
            expires_at_ms: prepared.body.expires_at_ms,
            phase: Phase::Requesting,
            failure: None,
            answer_at: None,
            cancel_unconfirmed: false,
        };
        Self {
            identity,
            peer,
            attempt: AttemptReport { report, carrier },
            replace: false,
            frozen: prepared.frozen,
            body: prepared.body,
            envelope: prepared.envelope,
            request_digest: prepared.request_digest,
            receive_digest: prepared.receive_digest,
            signed: prepared.signed,
            clock: prepared.clock,
            private: Some(prepared.private),
            delivery: None,
            card: None,
            saw_approved_receipt: false,
            saw_start_receipt: false,
            #[cfg(test)]
            commit_recheck_time: None,
        }
    }

    fn ready_to_commit(&mut self, target: &ImportTarget, now: TimeSample) -> Result<(), End> {
        if self.clock.remaining(now).is_zero() {
            return Err(End::Expired);
        }
        let report = &self.attempt.report;
        if report.phase != Phase::Approved
            || self.delivery.as_ref().map(recovery_key_id).as_deref()
                != Some(report.recovery_key_id.as_str())
        {
            return Err(End::Failed(Failure::InvalidReply));
        }
        check_keep_baseline(target.surface.store(), &target.baseline).map_err(|error| {
            match Failure::from_import(error) {
                Failure::Unfinished => End::Unfinished,
                failure => End::Failed(failure),
            }
        })?;
        // Only local facts: the last network read finished before taking the change lock.
        self.peer.check(&self.frozen).map_err(End::Failed)?;
        let now = self.peer.now().ok_or(End::Failed(Failure::Store))?;
        #[cfg(test)]
        let now = self.commit_recheck_time.unwrap_or(now);
        if self.clock.remaining(now).is_zero() {
            return Err(End::Expired);
        }
        Ok(())
    }
}

enum End {
    Imported,
    Unfinished,
    Declined,
    Expired,
    Cancelled,
    Failed(Failure),
}

impl End {
    fn report(self, report: &mut Report) {
        report.phase = match self {
            Self::Imported => Phase::Imported,
            Self::Unfinished => {
                report.failure = Some(Failure::Unfinished);
                Phase::Unfinished
            }
            Self::Declined => Phase::Declined,
            Self::Expired => Phase::Expired,
            Self::Cancelled => Phase::Cancelled,
            Self::Failed(error) => {
                report.failure = Some(error);
                Phase::Failed
            }
        };
        report.cancel_unconfirmed = false;
    }
}

impl State {
    fn prune(&mut self, now: TimeSample) {
        self.finals.retain(|(ended, attempt)| {
            Some(&attempt.report.request_id) == self.unsaved_final.as_ref()
                || ended.age(now) < RECEIVING_FINAL_RETENTION_LIMIT
        });
    }

    fn find(&self, id: &str) -> Option<&AttemptReport> {
        self.live
            .as_ref()
            .map(|live| &live.attempt)
            .filter(|attempt| attempt.report.request_id == id)
            .or_else(|| self.cancels.get(id).map(|cancel| &cancel.attempt))
            .or_else(|| {
                self.finals
                    .iter()
                    .map(|(_, attempt)| attempt)
                    .find(|attempt| attempt.report.request_id == id)
            })
    }

    fn install(&mut self, live: Live, now: TimeSample, boot_id: &str) -> Result<(), Failure> {
        self.prune(now);
        if self.live.is_some() || self.cancels.len() >= MAX_UNCONFIRMED_CANCELS {
            return Err(Failure::Busy);
        }
        let report = &live.attempt.report;
        if self.find(&report.request_id).is_some() {
            return Err(Failure::Store);
        }
        progress::start(live.peer.store(), boot_id, report)?;
        self.unsaved_final = None;
        self.prune(now);
        self.latest = Some(report.request_id.clone());
        self.live = Some(live);
        Ok(())
    }

    fn active(&mut self, identity: &Arc<TurnToken>) -> Option<&mut Live> {
        self.live.as_mut().filter(|live| {
            Arc::ptr_eq(&live.identity, identity) && live.attempt.report.phase != Phase::Committing
        })
    }

    fn time_or_retire(
        &mut self,
        token: &Arc<TurnToken>,
        now: impl FnOnce() -> Option<TimeSample>,
    ) -> Option<TimeSample> {
        #[cfg(test)]
        if let Some(now) = self.step_time {
            return Some(now);
        }
        if let Some(now) = now() {
            return Some(now);
        }
        let last = self.active(token)?.signed;
        self.finish(token, End::Failed(Failure::Store), last);
        None
    }

    fn finish(&mut self, identity: &Arc<TurnToken>, end: End, now: TimeSample) {
        if self.active(identity).is_some() {
            self.finish_live(end, now);
        }
    }

    fn finish_live(&mut self, end: End, now: TimeSample) -> Option<AckWork> {
        let mut live = self.live.take().expect("matched live attempt");
        live.identity.stop();
        live.private = None;
        live.delivery = None;
        let ack = matches!(end, End::Imported).then(|| AckWork {
            peer: live.peer.clone(),
            start: live.body,
            digest: live.request_digest,
        });
        end.report(&mut live.attempt.report);
        self.save_final(live.peer.store(), &live.attempt.report);
        self.push_final(now, live.attempt);
        ack
    }

    fn save_final(&mut self, store: &EncryptedStore, report: &Report) {
        if !matches!(progress::save_final(store, report), Ok(true))
            && self.latest.as_ref() == Some(&report.request_id)
        {
            self.unsaved_final = Some(report.request_id.clone());
        }
    }

    fn push_final(&mut self, now: TimeSample, attempt: AttemptReport) {
        self.prune(now);
        self.finals.push_back((now, attempt));
        while self.finals.len() > MAX_RECEIVING_FINALS {
            // A late cancellation must not evict the latest attempt's report.
            if let Some(old) = self
                .finals
                .iter()
                .position(|(_, attempt)| Some(&attempt.report.request_id) != self.latest.as_ref())
            {
                self.finals.remove(old);
            }
        }
    }

    fn cancel(
        &mut self,
        id: &str,
        carrier: Carrier,
        now: TimeSample,
    ) -> Result<(CancelOutcome, Option<CancelWork>), Failure> {
        self.prune(now);
        let report = &self
            .find(id)
            .filter(|attempt| attempt.carrier == carrier)
            .ok_or(Failure::Unknown)?
            .report;
        if report.cancel_unconfirmed {
            return Ok((CancelOutcome::Cancelling(report.clone()), None));
        }
        if self
            .live
            .as_ref()
            .is_none_or(|live| live.body.request_id != id)
        {
            return Ok((CancelOutcome::AlreadyFinal(report.clone()), None));
        }
        if report.phase == Phase::Committing {
            return Ok((CancelOutcome::Committing(report.clone()), None));
        }

        let live = self.live.take().expect("matched live attempt");
        // The outstanding IO task and a late reply have no access to the removed attempt.
        live.identity.stop();
        drop(live.private);
        drop(live.delivery);
        let mut attempt = live.attempt;
        attempt.report.cancel_unconfirmed = true;
        self.save_final(live.peer.store(), &attempt.report);
        let (start, digest) = (live.body, live.request_digest);
        let identity = Arc::new(TurnToken::default());
        self.cancels.insert(
            id.to_owned(),
            Cancelling {
                attempt: attempt.clone(),
                identity: identity.clone(),
                signed: live.signed,
                signed_end_ms: start.expires_at_ms,
            },
        );
        Ok((
            CancelOutcome::Cancelling(attempt.report),
            Some(CancelWork {
                identity,
                peer: live.peer,
                frozen: live.frozen,
                start,
                digest,
            }),
        ))
    }

    fn finish_cancel(&mut self, work: &CancelWork, now: TimeSample) -> Option<Report> {
        if self
            .cancels
            .get(&work.start.request_id)
            .is_some_and(|cancel| Arc::ptr_eq(&cancel.identity, &work.identity))
        {
            let mut cancel = self
                .cancels
                .remove(&work.start.request_id)
                .expect("matched cancellation");
            End::Cancelled.report(&mut cancel.attempt.report);
            let report = cancel.attempt.report.clone();
            self.push_final(now, cancel.attempt);
            Some(report)
        } else {
            None
        }
    }
}

struct CancelWork {
    identity: Arc<TurnToken>,
    peer: ReceivingPeer,
    frozen: Candidate,
    start: RequestBody,
    digest: String,
}

struct AckWork {
    peer: ReceivingPeer,
    start: RequestBody,
    digest: String,
}

impl AckWork {
    async fn send(self) {
        let mut body = self.start;
        body.action = MutationAction::Ack;
        body.request_sha256 = Some(self.digest);
        body.receive_key_b64url = None;
        let member = body.sender.computer.clone();
        let peer = self.peer.clone();
        // Keeping the key changes the recovery rows checked before commit. For
        // this acknowledgement, require the current vault identity and signing key.
        let Ok(Ok(signed)) = tokio::task::spawn_blocking(move || peer.sign_ack(&body)).await else {
            return;
        };
        let Some(now) = self.peer.now() else { return };
        let _ = self
            .peer
            .call(
                &member,
                receiving_peer::mutate(&signed),
                now.elapsed + CONSUMER_FACING_DEADLINE,
            )
            .await;
    }
}

#[derive(Clone, Copy)]
enum Next {
    Start,
    Resend,
    Poll,
    Hold,
}

struct Work {
    next: Next,
    call: receiving_peer::Call,
    poll: Option<Poll>,
    sent: TimeSample,
    budget: Duration,
    resend_signed: Option<TimeSample>,
}

#[derive(Clone, Copy)]
enum Pace {
    Now,
    Normal,
    Backoff,
}

struct Backoff(Duration);

impl Backoff {
    fn new() -> Self {
        Self(MIN_POLL_DELAY)
    }

    fn delay(&mut self, pace: Pace) -> Duration {
        match pace {
            Pace::Backoff => {
                let delay = self.0;
                self.0 = delay.saturating_mul(2).min(MAX_POLL_BACKOFF);
                delay
            }
            Pace::Normal | Pace::Now => {
                self.0 = MIN_POLL_DELAY;
                if matches!(pace, Pace::Now) {
                    Duration::ZERO
                } else {
                    MIN_POLL_DELAY
                }
            }
        }
    }
}

impl Live {
    fn work(&self, next: Next, now: TimeSample, left: Duration) -> Result<Option<Work>, Failure> {
        let mut budget = CONSUMER_FACING_DEADLINE.min(left);
        let (call, poll) = match next {
            Next::Hold => return Ok(None),
            Next::Start | Next::Resend => {
                if matches!(next, Next::Resend) {
                    if !self.signed.within_short_limit(now, START_RESEND_LIMIT) {
                        return Err(Failure::SenderUnavailable);
                    }
                    budget = budget.min(START_RESEND_LIMIT - self.signed.age(now));
                }
                (receiving_peer::mutate(&self.envelope), None)
            }
            Next::Poll => {
                let poll = Poll {
                    nonce: receiving_peer::random_id(&SystemRandom::new())?,
                    card_id: self.card.as_ref().map(|card| card.id.clone()),
                    sent: now,
                };
                let call = receiving_peer::collect(CollectRequest::Poll {
                    process_id: self.body.process_id.clone(),
                    request_id: self.body.request_id.clone(),
                    request_sha256: self.request_digest.clone(),
                    nonce: poll.nonce.clone(),
                    card_id: poll.card_id.clone(),
                });
                (call, Some(poll))
            }
        };
        let resend_signed = matches!(next, Next::Resend).then_some(self.signed);
        Ok(Some(Work {
            next,
            call,
            poll,
            sent: now,
            budget,
            resend_signed,
        }))
    }

    fn apply(
        &mut self,
        next: Next,
        poll: Option<&Poll>,
        answer: Result<ReplyKind, Failure>,
        now: TimeSample,
    ) -> Result<(Next, Pace), End> {
        use ReceiptState::*;

        match answer {
            Err(Failure::SenderUnavailable) => return Ok((Next::Poll, Pace::Backoff)),
            // The giver couldn't read something just now and keeps the request. If it had ended
            // the request, the answer to a poll would be a receipt that says so.
            Err(Failure::Peer(refused))
                if matches!(next, Next::Poll)
                    && matches!(
                        refused.code,
                        RefusalCode::StoreError | RefusalCode::TransferApprovalsUnavailable
                    ) =>
            {
                return Ok((Next::Poll, Pace::Backoff))
            }
            Err(Failure::Peer(refused))
                if refused.code == RefusalCode::TransferRequestUnknown
                    && matches!(next, Next::Poll)
                    && !self.saw_start_receipt =>
            {
                if self.signed.within_short_limit(now, START_RESEND_LIMIT) {
                    return Ok((Next::Resend, Pace::Normal));
                }
                return Err(End::Failed(Failure::SenderUnavailable));
            }
            Err(Failure::Peer(refused))
                if refused.code == RefusalCode::TransferClock && matches!(next, Next::Resend) =>
            {
                return Err(End::Failed(Failure::SenderUnavailable))
            }
            Err(error) => return Err(End::Failed(error)),
            Ok(ReplyKind::Offer(_)) => return Err(End::Failed(Failure::InvalidReply)),
            Ok(ReplyKind::Receipt(receipt)) => {
                // A nonce for another poll cannot advance the request. The transport
                // also retires each call's correlation ID before issuing the next call.
                if let Some(poll) = poll {
                    if receipt
                        .nonce
                        .as_ref()
                        .is_some_and(|nonce| nonce != &poll.nonce)
                    {
                        return Ok((Next::Poll, Pace::Normal));
                    }
                }
                receiving_peer::check_receipt(&receipt, &self.body, &self.request_digest, poll)
                    .map_err(End::Failed)?;
                match receipt.state {
                    Waiting | Approved => {
                        let card = Card::check(
                            &receipt,
                            &self.body,
                            &self.request_digest,
                            &self.receive_digest,
                        )
                        .map_err(End::Failed)?;
                        if let Some(old) = &self.card {
                            if !old.same_as(&card)
                                || (self.saw_approved_receipt && receipt.state == Waiting)
                            {
                                return Err(End::Failed(Failure::InvalidReply));
                            }
                        }
                        self.attempt.report.expires_at_ms = card.expires_at_ms;
                        self.attempt.report.answer_at = Some(card.answer_at);
                        self.card = Some(card);
                        self.attempt.report.phase = if receipt.state == Approved {
                            Phase::Approved
                        } else {
                            Phase::Waiting
                        };
                        if receipt.state == Approved && !self.saw_approved_receipt {
                            self.saw_approved_receipt = true;
                            self.saw_start_receipt = true;
                            return Ok((Next::Poll, Pace::Now));
                        }
                    }
                    Requesting if self.card.is_none() => {}
                    Declined => return Err(End::Declined),
                    Expired => return Err(End::Expired),
                    Cancelled => return Err(End::Cancelled),
                    Failed => {
                        return Err(End::Failed(Failure::Peer(refusal(
                            receipt.reason.ok_or(End::Failed(Failure::InvalidReply))?,
                        ))))
                    }
                    // This receiver has not acknowledged an import. A delivered
                    // receipt cannot stand in for the verified key or a local commit.
                    Requesting | Delivered => return Err(End::Failed(Failure::InvalidReply)),
                }
                self.saw_start_receipt = true;
            }
            Ok(ReplyKind::Sealed(sealed)) => {
                let poll = poll.ok_or(End::Failed(Failure::InvalidReply))?;
                if poll.nonce != sealed.context.nonce {
                    return Ok((Next::Poll, Pace::Normal));
                }
                let expected = ExpectedSeal {
                    start: &self.body,
                    digest: &self.request_digest,
                    card: self
                        .card
                        .as_ref()
                        .ok_or(End::Failed(Failure::InvalidReply))?,
                    poll,
                    sender_public: self.frozen.peer_public(),
                };
                let private = self
                    .private
                    .as_ref()
                    .ok_or(End::Failed(Failure::InvalidReply))?;
                if let Some(key) = expected.open(sealed, private, now).map_err(End::Failed)? {
                    self.delivery = Some(key);
                    self.private = None;
                    self.attempt.report.phase = Phase::Approved;
                    return Ok((Next::Hold, Pace::Normal));
                }
            }
        }
        Ok((Next::Poll, Pace::Normal))
    }
}

impl ReceivingService {
    async fn drive(self: Arc<Self>, identity: Arc<TurnToken>, target: ImportTarget) {
        let mut target = Some(target);
        let mut next = Next::Start;
        let mut delay = Duration::ZERO;
        let mut backoff = Backoff::new();
        loop {
            let (peer, frozen) = {
                let Ok(mut state) = self.lock() else { return };
                let Some(live) = state.active(&identity) else {
                    return;
                };
                (live.peer.clone(), live.frozen.clone())
            };
            let turn = self.clone();
            let token = identity.clone();
            let checked_peer = peer.clone();
            let member = frozen.peer().computer.clone();
            let preflight = tokio::task::spawn_blocking(move || {
                let evidence = if matches!(next, Next::Hold) {
                    Ok(())
                } else {
                    checked_peer.check(&frozen)
                };
                turn.before_step(&token, evidence, next, delay)
            });
            match preflight.await {
                Ok(Some(Turn::Sleep(wait))) => {
                    tokio::select! {
                        biased;
                        _ = identity.wake.notified() => return,
                        _ = tokio::time::sleep(wait) => {}
                    }
                    delay = Duration::ZERO;
                }
                Ok(Some(Turn::Call(work))) => {
                    let Work {
                        next: sent_step,
                        call,
                        poll,
                        sent,
                        budget,
                        resend_signed,
                    } = *work;
                    let answer = tokio::select! {
                        biased;
                        _ = identity.wake.notified() => return,
                        reply = peer.call_guarded(&member, call, sent.elapsed + budget, || {
                            !identity.stopped.load(Ordering::Acquire)
                                && self.now().is_some_and(|now| {
                                    sent.within_short_limit(now, budget)
                                        && resend_signed.is_none_or(|signed| signed.within_short_limit(now, START_RESEND_LIMIT))
                                })
                        }) => reply,
                    };
                    let turn = self.clone();
                    let token = identity.clone();
                    let step = tokio::task::spawn_blocking(move || {
                        turn.after_step(&token, sent_step, poll.as_ref(), sent, budget, answer)
                    })
                    .await;
                    let Ok(Some((scheduled, pace))) = step else {
                        return;
                    };
                    if matches!(scheduled, Next::Hold) {
                        let target = target
                            .take()
                            .expect("only one verified delivery is accepted");
                        let service = self.clone();
                        let token = identity.clone();
                        tokio::spawn(async move {
                            service.commit_delivery(token, peer, member, target).await
                        });
                    }
                    next = scheduled;
                    delay = backoff.delay(pace);
                }
                _ => return,
            }
        }
    }

    async fn commit_delivery(
        self: Arc<Self>,
        token: Arc<TurnToken>,
        peer: ReceivingPeer,
        member: String,
        target: ImportTarget,
    ) {
        if token.stopped.load(Ordering::Acquire) {
            return;
        }
        let refreshed = peer.fresh(&member).await;
        let service = self.clone();
        let commit_token = token.clone();
        let result = tokio::task::spawn_blocking(move || {
            if let Err(failure) = refreshed {
                service.end_commit(&commit_token, End::Failed(failure));
                return None;
            }
            service.commit_under_lock(&commit_token, &target)
        })
        .await;
        match result {
            Ok(Some(ack)) => ack.send().await,
            Ok(None) => {}
            Err(_) => {
                let _ = tokio::task::spawn_blocking(move || {
                    self.end_commit(&token, End::Unfinished);
                })
                .await;
            }
        }
    }

    fn commit_under_lock(&self, token: &Arc<TurnToken>, target: &ImportTarget) -> Option<AckWork> {
        #[cfg(test)]
        if let Some(hook) = &target.routes.import_hooks().before_lock {
            hook();
        }
        let lock = target.routes.recovery_change_lock().lock();
        let Ok(_guard) = lock else {
            self.end_commit(token, End::Failed(Failure::Store));
            return None;
        };
        let prepared = self.at_commit_fence(token, target, |live| {
            progress::committing(live.peer.store(), &live.attempt.report).map_err(End::Failed)
        });
        prepared?;
        #[cfg(test)]
        if let Some(hook) = &target
            .routes
            .import_hooks()
            .after_transfer_committing_record
        {
            hook();
        }
        // Cancellation remains possible until this check, even after the progress write.
        let (key, selected, actor) = self.at_commit_fence(token, target, |live| {
            let key = live
                .delivery
                .take()
                .ok_or(End::Failed(Failure::InvalidReply))?;
            live.attempt.report.phase = Phase::Committing;
            live.identity.stop();
            Ok((
                key,
                live.body.recovery_key_id.clone(),
                live.attempt.carrier.actor(),
            ))
        })?;
        let result = keep_import_after_baseline(
            &target.surface,
            &target.routes,
            &target.view,
            &key,
            &target.baseline,
            &selected,
            actor,
        );
        drop(key);
        // Once the guarded write was called, only its conclusive reread can report success.
        let end = if result.is_ok() {
            End::Imported
        } else {
            End::Unfinished
        };
        self.end_commit(token, end)
    }

    fn at_commit_fence<T>(
        &self,
        token: &Arc<TurnToken>,
        target: &ImportTarget,
        action: impl FnOnce(&mut Live) -> Result<T, End>,
    ) -> Option<T> {
        let mut state = self.lock().ok()?;
        let now = state.time_or_retire(token, || self.now())?;
        let live = state.active(token)?;
        match live
            .ready_to_commit(target, now)
            .and_then(|()| action(live))
        {
            Ok(value) => Some(value),
            Err(end) => {
                state.finish(token, end, now);
                None
            }
        }
    }

    fn end_commit(&self, token: &Arc<TurnToken>, end: End) -> Option<AckWork> {
        let mut state = self.lock().ok()?;
        let live = state
            .live
            .as_ref()
            .filter(|live| Arc::ptr_eq(&live.identity, token))?;
        let now = self.now().unwrap_or(live.signed);
        state.finish_live(end, now)
    }

    fn before_step(
        &self,
        token: &Arc<TurnToken>,
        evidence: Result<(), Failure>,
        next: Next,
        delay: Duration,
    ) -> Option<Turn> {
        let mut state = self.lock().ok()?;
        let now = state.time_or_retire(token, || self.now())?;
        let live = state.active(token)?;
        let left = live.clock.remaining(now);
        if left.is_zero() {
            state.finish(token, End::Expired, now);
        } else if let Err(error) = evidence {
            state.finish(token, End::Failed(error), now);
        } else if !delay.is_zero() {
            return Some(Turn::Sleep(delay.min(left)));
        } else {
            match live.work(next, now, left) {
                Ok(Some(work)) => return Some(Turn::Call(Box::new(work))),
                Ok(None) => return Some(Turn::Sleep(MIN_POLL_DELAY.min(left))),
                Err(error) => state.finish(token, End::Failed(error), now),
            }
        }
        None
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the reply must be checked against its exact call and clock"
    )]
    fn after_step(
        &self,
        token: &Arc<TurnToken>,
        next: Next,
        poll: Option<&Poll>,
        sent: TimeSample,
        budget: Duration,
        answer: Result<Option<ReplyKind>, Failure>,
    ) -> Option<(Next, Pace)> {
        let (peer, frozen) = {
            let mut state = self.lock().ok()?;
            let live = state.active(token)?;
            (live.peer.clone(), live.frozen.clone())
        };
        let evidence = peer.check(&frozen);
        let mut state = self.lock().ok()?;
        let now = state.time_or_retire(token, || self.now())?;
        let live = state.active(token)?;
        let end = if live.clock.remaining(now).is_zero() {
            End::Expired
        } else if let Err(error) = evidence {
            End::Failed(error)
        } else {
            let answer = match answer {
                Ok(None) => {
                    // The frame was never written. Repeat the same step instead of
                    // asking the giver whether it accepted the request.
                    if matches!(next, Next::Resend)
                        && !live.signed.within_short_limit(now, START_RESEND_LIMIT)
                    {
                        state.finish(token, End::Failed(Failure::SenderUnavailable), now);
                        return None;
                    }
                    return Some((next, Pace::Backoff));
                }
                Ok(Some(reply)) if sent.within_short_limit(now, budget) => Ok(reply),
                Err(error) if sent.within_short_limit(now, budget) => Err(error),
                _ => Err(Failure::SenderUnavailable),
            };
            match live.apply(next, poll, answer, now) {
                Ok(step) => return Some(step),
                Err(end) => end,
            }
        };
        state.finish(token, end, now);
        None
    }

    async fn drive_cancel(
        self: Arc<Self>,
        work: CancelWork,
        first: oneshot::Sender<Option<Report>>,
    ) {
        let mut delay = Duration::ZERO;
        let mut backoff = Backoff::new();
        let mut first = Some(first);
        let mut body = work.start.clone();
        body.action = MutationAction::Cancel;
        body.request_sha256 = Some(work.digest.clone());
        body.receive_key_b64url = None;
        loop {
            let (sent, left) = {
                let Ok(mut state) = self.lock() else { return };
                let Some(now) = self.now() else { return };
                let Some(cancel) = state.cancels.get(&work.start.request_id) else {
                    return;
                };
                let left = Duration::from_millis(cancel.signed_end_ms.saturating_sub(now.wall_ms))
                    .min(
                        Duration::from_millis(cancel.signed_end_ms - cancel.signed.wall_ms)
                            .saturating_sub(
                                now.elapsed.saturating_duration_since(cancel.signed.elapsed),
                            ),
                    );
                if left.is_zero() {
                    let report = state.finish_cancel(&work, now);
                    if let Some(first) = first.take() {
                        let _ = first.send(report);
                    }
                    return;
                }
                (now, left)
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay.min(left)).await;
                delay = Duration::ZERO;
                continue;
            }
            let peer = work.peer.clone();
            let frozen = work.frozen.clone();
            let body = body.clone();
            if let Ok(Ok(signed)) =
                tokio::task::spawn_blocking(move || peer.sign(&frozen, &body)).await
            {
                let budget = left.min(CONSUMER_FACING_DEADLINE);
                let answer = work
                    .peer
                    .call_guarded(
                        &work.start.sender.computer,
                        receiving_peer::mutate(&signed),
                        sent.elapsed + budget,
                        || {
                            self.now().is_some_and(|now| {
                                now.wall_ms < work.start.expires_at_ms
                                    && sent.within_short_limit(now, budget)
                            })
                        },
                    )
                    .await;
                let Some(now) = self.now() else { return };
                if sent.within_short_limit(now, budget) && cancel_confirmed(answer, &work) {
                    let report = self
                        .lock()
                        .ok()
                        .and_then(|mut state| state.finish_cancel(&work, now));
                    if let Some(first) = first.take() {
                        let _ = first.send(report);
                    }
                    return;
                }
            }
            if let Some(first) = first.take() {
                let _ = first.send(None);
            }
            delay = backoff.delay(Pace::Backoff);
        }
    }
}

enum Turn {
    Sleep(Duration),
    Call(Box<Work>),
}

fn cancel_confirmed(answer: Result<Option<ReplyKind>, Failure>, work: &CancelWork) -> bool {
    match answer {
        Ok(Some(ReplyKind::Receipt(receipt))) => {
            receiving_peer::check_receipt(&receipt, &work.start, &work.digest, None).is_ok()
                && matches!(
                    receipt.state,
                    ReceiptState::Cancelled
                        | ReceiptState::Failed
                        | ReceiptState::Declined
                        | ReceiptState::Expired
                        | ReceiptState::Delivered
                )
        }
        Err(Failure::Peer(refusal)) => matches!(
            refusal.code,
            RefusalCode::TransferExpired | RefusalCode::TransferProcessChanged
        ),
        _ => false,
    }
}
