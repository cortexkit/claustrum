//! In-process reservations and accounting for outgoing recovery transfers.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use credentials_core::recovery_transfer::{
    not_too_far_ahead, within_transfer_skew, AnswerAt, DecodedMutation, Endpoint, MutationAction,
    Receipt, ReceiptState, RefusalBody, RefusalCode, RequestBody,
};
use ring::rand::{SecureRandom, SystemRandom};

use super::clock::{RequestClock, StatementTimes, TimeSample};

// THRESHOLD: At most this many receivers can have an outgoing request open at once.
const MAX_LIVE_GIVING_REQUESTS: usize = 4;
// THRESHOLD: Spent and live IDs share this limit; keep them until their signed request expires.
const MAX_GIVING_RESERVATIONS: usize = 64;
// THRESHOLD: Reporting history is smaller than the reservation ledger.
const MAX_GIVING_FINAL_REPORTS: usize = 4;
// THRESHOLD: Retain a final report for at most this long.
const GIVING_FINAL_RETENTION_LIMIT_MS: u64 = 3_600_000;

#[cfg(test)]
#[path = "giving_approval_replay.rs"]
pub(crate) mod approval_replay;
#[path = "giving_approvals.rs"]
pub(super) mod approvals;
#[cfg(test)]
#[path = "giving_tests.rs"]
mod tests;

pub(super) fn refusal(code: RefusalCode) -> RefusalBody {
    RefusalBody {
        code,
        class: code.class(),
        retry_at_ms: None,
    }
}

pub(super) type GivingResult<T> = Result<T, RefusalBody>;

pub(crate) struct GivingService {
    state: Mutex<Giving>,
    wake: tokio::sync::Notify,
    #[cfg(test)]
    replay_wall_ms: Option<std::sync::atomic::AtomicU64>,
}

impl GivingService {
    pub(super) fn new() -> GivingResult<Self> {
        let mut bytes = [0; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| refusal(RefusalCode::StoreError))?;
        Ok(Self {
            state: Mutex::new(Giving::new(format!("{:032x}", u128::from_be_bytes(bytes)))),
            wake: tokio::sync::Notify::new(),
            #[cfg(test)]
            replay_wall_ms: None,
        })
    }

    pub(super) fn boot_id(&self) -> Option<String> {
        self.state.lock().ok().map(|state| state.process_id.clone())
    }

    /// Sample after acquiring the lock so consecutive observations cannot be reordered.
    /// The callback does only synchronous local work; gather fresh remote evidence first.
    pub(super) fn with_giving<T>(
        &self,
        update: impl FnOnce(&mut Giving, TimeSample) -> GivingResult<T>,
    ) -> GivingResult<T> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| refusal(RefusalCode::StoreError))?;
        let now = self.sample()?;
        update(&mut state, now)
    }

    /// A snapshot can defer to another pass instead of queuing behind a store write.
    /// An error is an unknown snapshot, not evidence that the reservation is absent.
    pub(super) fn try_with_giving<T>(
        &self,
        update: impl FnOnce(&mut Giving, TimeSample) -> GivingResult<T>,
    ) -> GivingResult<T> {
        let mut state = self
            .state
            .try_lock()
            .map_err(|_| refusal(RefusalCode::StoreError))?;
        let now = self.sample()?;
        update(&mut state, now)
    }

    /// Decisions that cannot be deferred wait off the async runtime.
    pub(super) async fn on_blocking<T: Send + 'static>(
        self: &Arc<Self>,
        update: impl FnOnce(&mut Giving, TimeSample) -> GivingResult<T> + Send + 'static,
    ) -> GivingResult<T> {
        let giving = Arc::clone(self);
        tokio::task::spawn_blocking(move || giving.with_giving(update))
            .await
            .map_err(|_| refusal(RefusalCode::StoreError))?
    }

    pub(super) fn sample(&self) -> GivingResult<TimeSample> {
        #[cfg(test)]
        if let Some(wall) = &self.replay_wall_ms {
            return Ok(TimeSample {
                wall_ms: wall.load(std::sync::atomic::Ordering::SeqCst),
                elapsed: tokio::time::Instant::now(),
            });
        }
        TimeSample::now().ok_or_else(|| refusal(RefusalCode::StoreError))
    }

    pub(super) async fn woken(&self) {
        self.wake.notified().await;
    }
}

pub(super) struct Giving {
    process_id: String,
    reservations: BTreeMap<String, Reservation>,
    watermark: Option<u64>,
    finals: VecDeque<FinalReport>,
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct RequestKey {
    pub(super) id: String,
    pub(super) digest: String,
}

pub(super) enum MutationResult {
    /// Only the first admission can enqueue filing.
    Reserved {
        receipt: Receipt,
        #[cfg(test)]
        statement: StatementTimes,
    },
    Existing(Receipt),
}

pub(super) enum Release {
    Sealed,
    SealWindowEnded,
}

#[derive(Clone)]
pub(super) struct CardReceipt {
    pub(super) card_id: String,
    pub(super) statement_b64url: String,
    pub(super) answer_at: AnswerAt,
}

#[derive(Clone, serde::Serialize)]
pub(super) struct GivingReport {
    pub(super) request_id: String,
    pub(super) recovery_key_id: String,
    pub(super) receiver: Endpoint,
    pub(super) expires_at_ms: u64,
    pub(super) state: ReceiptState,
}

struct FinalReport {
    ended: TimeSample,
    key: RequestKey,
    report: GivingReport,
}

struct Reservation {
    body: RequestBody,
    key: RequestKey,
    clock: Option<RequestClock>,
    phase: Phase,
    released: bool,
    approval: Option<approvals::Work>,
}

enum Phase {
    Requesting,
    Waiting(CardReceipt),
    Approved(CardReceipt),
    Final(FinalState),
}

#[derive(Clone, Copy)]
enum FinalState {
    Declined,
    Expired,
    Cancelled,
    Failed(RefusalCode),
    Delivered,
}

impl Phase {
    fn receipt_state(&self) -> ReceiptState {
        match self {
            Self::Requesting => ReceiptState::Requesting,
            Self::Waiting(_) => ReceiptState::Waiting,
            Self::Approved(_) => ReceiptState::Approved,
            Self::Final(FinalState::Declined) => ReceiptState::Declined,
            Self::Final(FinalState::Expired) => ReceiptState::Expired,
            Self::Final(FinalState::Cancelled) => ReceiptState::Cancelled,
            Self::Final(FinalState::Failed(_)) => ReceiptState::Failed,
            Self::Final(FinalState::Delivered) => ReceiptState::Delivered,
        }
    }

    fn is_live(&self) -> bool {
        !matches!(self, Self::Final(_))
    }
}

impl Reservation {
    fn receipt(&self) -> Receipt {
        let mut receipt = Receipt {
            process_id: self.body.process_id.clone(),
            request_id: self.key.id.clone(),
            request_sha256: self.key.digest.clone(),
            state: self.phase.receipt_state(),
            nonce: None,
            card_id: None,
            statement_b64url: None,
            answer_at: None,
            reason: None,
        };
        match &self.phase {
            Phase::Waiting(card) | Phase::Approved(card) => {
                receipt.card_id = Some(card.card_id.clone());
                receipt.statement_b64url = Some(card.statement_b64url.clone());
                receipt.answer_at = Some(card.answer_at);
            }
            Phase::Final(FinalState::Failed(reason)) => receipt.reason = Some(*reason),
            _ => {}
        }
        receipt
    }

    fn report(&self) -> Option<GivingReport> {
        let state = match self.phase {
            Phase::Final(FinalState::Delivered) => ReceiptState::Delivered,
            _ if self.released => ReceiptState::Approved,
            _ => self.phase.receipt_state(),
        };
        Some(GivingReport {
            request_id: self.key.id.clone(),
            recovery_key_id: self.body.recovery_key_id.clone(),
            receiver: self.body.receiver.clone(),
            expires_at_ms: self.clock.as_ref()?.statement_times().expires_at_ms,
            state,
        })
    }

    fn matches(&self, key: &RequestKey, body: &RequestBody) -> bool {
        let saved = &self.body;
        // Cancel and ack sign the same transcript with the original start digest
        // in place of its receiving key. Check that transcript even for a tombstone.
        self.key == *key
            && saved.sender == body.sender
            && saved.receiver == body.receiver
            && saved.fleet_id == body.fleet_id
            && saved.sender_binding_sha256 == body.sender_binding_sha256
            && saved.sender_key_id == body.sender_key_id
            && saved.receiver_key_id == body.receiver_key_id
            && saved.recovery_key_id == body.recovery_key_id
            && saved.issued_at_ms == body.issued_at_ms
            && saved.expires_at_ms == body.expires_at_ms
    }
}

impl Giving {
    fn new(process_id: String) -> Self {
        Self {
            process_id,
            reservations: BTreeMap::new(),
            watermark: None,
            finals: VecDeque::new(),
        }
    }

    pub(super) fn process_id(&self) -> &str {
        &self.process_id
    }

    pub(super) fn check_process(&self, process_id: &str) -> GivingResult<()> {
        if self.process_id != process_id {
            return Err(refusal(RefusalCode::TransferProcessChanged));
        }
        Ok(())
    }

    fn retain_final(finals: &mut VecDeque<FinalReport>, now: TimeSample, entry: &Reservation) {
        if let Some(report) = entry.report() {
            if finals.len() == MAX_GIVING_FINAL_REPORTS {
                finals.pop_front();
            }
            finals.push_back(FinalReport {
                ended: now,
                key: entry.key.clone(),
                report,
            });
        }
    }

    fn maintain(&mut self, now: TimeSample) {
        self.finals.retain(|final_report| {
            final_report.ended.age(now) < Duration::from_millis(GIVING_FINAL_RETENTION_LIMIT_MS)
        });
        self.reservations.retain(|_, entry| {
            if entry.phase.is_live()
                && entry
                    .clock
                    .as_mut()
                    .is_none_or(|clock| clock.remaining(now).is_zero())
            {
                entry.phase = Phase::Final(FinalState::Expired);
                entry.approval = None;
                Self::retain_final(&mut self.finals, now, entry);
            }
            let signed_end = entry.body.expires_at_ms;
            if now.wall_ms >= signed_end {
                self.watermark = Some(self.watermark.map_or(signed_end, |old| old.max(signed_end)));
                false
            } else {
                true
            }
        });
    }

    fn reservation_available(&self) -> GivingResult<()> {
        if self.reservations.len() >= MAX_GIVING_RESERVATIONS {
            return Err(refusal(RefusalCode::TransferCapacity));
        }
        Ok(())
    }

    fn slot_available(&mut self, receiver: &str, now: TimeSample) -> GivingResult<()> {
        let mut live = 0;
        for entry in self.reservations.values_mut().filter(|e| e.phase.is_live()) {
            if entry.body.receiver.computer == receiver {
                let retry_at_ms = entry
                    .clock
                    .as_mut()
                    .and_then(|clock| u64::try_from(clock.remaining(now).as_millis()).ok())
                    .and_then(|ms| now.wall_ms.checked_add(ms))
                    .ok_or_else(|| refusal(RefusalCode::StoreError))?;
                return Err(RefusalBody {
                    retry_at_ms: Some(retry_at_ms),
                    ..refusal(RefusalCode::TransferReceiverBusy)
                });
            }
            live += 1;
        }
        if live >= MAX_LIVE_GIVING_REQUESTS {
            return Err(refusal(RefusalCode::TransferCapacity));
        }
        self.reservation_available()
    }

    pub(super) fn check_offer_capacity(
        &mut self,
        receiver: &str,
        now: TimeSample,
    ) -> GivingResult<()> {
        self.maintain(now);
        self.slot_available(receiver, now)
    }

    /// The caller checks current roster eligibility and passes the authenticated
    /// peer and its current bound key, not an identity or key taken from the body.
    #[cfg(test)]
    fn mutate(
        &mut self,
        receiver: &str,
        receiver_public: &[u8; 32],
        mutation: &DecodedMutation,
        now: TimeSample,
    ) -> GivingResult<MutationResult> {
        self.mutate_observed(receiver, receiver_public, mutation, now, now)
    }

    fn mutate_observed(
        &mut self,
        receiver: &str,
        receiver_public: &[u8; 32],
        mutation: &DecodedMutation,
        observed: TimeSample,
        now: TimeSample,
    ) -> GivingResult<MutationResult> {
        let body = mutation.body();
        if receiver != body.receiver.computer || mutation.verify(receiver_public).is_err() {
            return Err(refusal(RefusalCode::NotFound));
        }
        self.check_process(&body.process_id)?;
        let key = RequestKey {
            id: body.request_id.clone(),
            digest: mutation
                .start_sha256()
                .or_else(|| body.request_sha256.clone())
                .ok_or_else(|| refusal(RefusalCode::InvalidParams))?,
        };
        self.maintain(now);
        self.apply_mutation(body, key, observed, now)
    }

    fn apply_mutation(
        &mut self,
        body: &RequestBody,
        key: RequestKey,
        observed: TimeSample,
        now: TimeSample,
    ) -> GivingResult<MutationResult> {
        if let Some(entry) = self.reservations.get_mut(&key.id) {
            if !entry.matches(&key, body) {
                return Err(refusal(RefusalCode::TransferRequestConflict));
            }
            match body.action {
                MutationAction::Start => {}
                MutationAction::Cancel => {
                    if entry.phase.is_live() {
                        entry.phase = Phase::Final(FinalState::Cancelled);
                        entry.approval = None;
                        Self::retain_final(&mut self.finals, now, entry);
                    }
                    if entry.released {
                        // The cancel stops collection; it does not say the other
                        // computer never received a seal or replace a prior final.
                        let mut receipt = entry.receipt();
                        receipt.state = ReceiptState::Cancelled;
                        receipt.reason = None;
                        return Ok(MutationResult::Existing(receipt));
                    }
                }
                MutationAction::Ack => {
                    if !entry.released {
                        return Err(refusal(RefusalCode::TransferRequestConflict));
                    }
                    let was_live = entry.phase.is_live();
                    entry.phase = Phase::Final(FinalState::Delivered);
                    entry.approval = None;
                    if was_live {
                        Self::retain_final(&mut self.finals, now, entry);
                    } else if let Some(final_report) = self
                        .finals
                        .iter_mut()
                        .find(|final_report| final_report.key == key)
                    {
                        final_report.report.state = ReceiptState::Delivered;
                    }
                }
            }
            return Ok(MutationResult::Existing(entry.receipt()));
        }

        let fresh = match body.action {
            MutationAction::Start => within_transfer_skew(observed.wall_ms, body.issued_at_ms),
            MutationAction::Cancel => not_too_far_ahead(observed.wall_ms, body.issued_at_ms),
            MutationAction::Ack => return Err(refusal(RefusalCode::TransferRequestUnknown)),
        };
        if !fresh {
            return Err(refusal(RefusalCode::TransferClock));
        }
        if body.expires_at_ms <= now.wall_ms
            || self.watermark.is_some_and(|end| body.expires_at_ms <= end)
        {
            return Err(refusal(RefusalCode::TransferExpired));
        }

        let (clock, phase) = if body.action == MutationAction::Start {
            self.slot_available(&body.receiver.computer, now)?;
            let signed = StatementTimes {
                issued_at_ms: body.issued_at_ms,
                expires_at_ms: body.expires_at_ms,
            };
            let mut clock = RequestClock::at_observation(observed, signed)
                .ok_or_else(|| refusal(RefusalCode::TransferExpired))?;
            if clock.remaining(now).is_zero() {
                return Err(refusal(RefusalCode::TransferExpired));
            }
            (Some(clock), Phase::Requesting)
        } else {
            self.reservation_available()?;
            (None, Phase::Final(FinalState::Cancelled))
        };
        let entry = Reservation {
            body: body.clone(),
            key,
            clock,
            phase,
            released: false,
            approval: None,
        };
        let receipt = entry.receipt();
        let result = if let Some(_clock) = &entry.clock {
            MutationResult::Reserved {
                receipt,
                #[cfg(test)]
                statement: _clock.statement_times(),
            }
        } else {
            MutationResult::Existing(receipt)
        };
        self.reservations.insert(entry.key.id.clone(), entry);
        Ok(result)
    }

    pub(super) fn poll(
        &mut self,
        receiver: &str,
        process: &str,
        key: &RequestKey,
        nonce: &str,
        now: TimeSample,
    ) -> GivingResult<Receipt> {
        self.check_process(process)?;
        self.maintain(now);
        let entry = self.entry(key)?;
        if entry.body.receiver.computer != receiver {
            return Err(refusal(RefusalCode::TransferRequestUnknown));
        }
        let mut receipt = entry.receipt();
        receipt.nonce = Some(nonce.to_owned());
        Ok(receipt)
    }

    fn entry(&mut self, key: &RequestKey) -> GivingResult<&mut Reservation> {
        self.reservations
            .get_mut(&key.id)
            .filter(|entry| entry.key == *key)
            .ok_or_else(|| refusal(RefusalCode::TransferRequestUnknown))
    }

    /// Bind the exact checked card returned by Approvals. Never replace a bound ID.
    pub(super) fn bind_card(
        &mut self,
        key: &RequestKey,
        card: CardReceipt,
        now: TimeSample,
    ) -> GivingResult<()> {
        self.maintain(now);
        let entry = self.entry(key)?;
        if !matches!(entry.phase, Phase::Requesting) {
            return Err(refusal(RefusalCode::TransferRequestConflict));
        }
        entry.phase = Phase::Waiting(card);
        Ok(())
    }

    /// Only call after verifying the answer and durably appending its approval audit.
    pub(super) fn mark_authorized(
        &mut self,
        key: &RequestKey,
        now: TimeSample,
    ) -> GivingResult<()> {
        self.maintain(now);
        let entry = self.entry(key)?;
        let Phase::Waiting(card) = &entry.phase else {
            return Err(refusal(RefusalCode::TransferRequestConflict));
        };
        entry.phase = Phase::Approved(card.clone());
        Ok(())
    }

    /// Finish an open request on a decline or failure. Never replace a final receipt.
    #[cfg(test)]
    pub(super) fn finish(
        &mut self,
        key: &RequestKey,
        reason: Option<RefusalCode>,
        now: TimeSample,
    ) -> GivingResult<()> {
        self.maintain(now);
        let entry = self.entry(key)?;
        if !entry.phase.is_live() {
            return Err(refusal(RefusalCode::TransferRequestConflict));
        }
        self.finish_open(
            key,
            reason.map_or(FinalState::Declined, FinalState::Failed),
            now,
        );
        Ok(())
    }

    fn finish_open(&mut self, key: &RequestKey, end: FinalState, now: TimeSample) {
        if let Some(entry) = self
            .reservations
            .get_mut(&key.id)
            .filter(|entry| entry.key == *key)
        {
            entry.phase = Phase::Final(end);
            entry.approval = None;
            Self::retain_final(&mut self.finals, now, entry);
        }
    }

    pub(super) fn fail_open(&mut self, key: &RequestKey, code: RefusalCode, now: TimeSample) {
        if self.entry(key).is_ok_and(|entry| entry.phase.is_live()) {
            self.finish_open(key, FinalState::Failed(code), now);
        }
    }

    pub(super) fn delivery_request(
        &mut self,
        key: &RequestKey,
        now: TimeSample,
    ) -> GivingResult<(&RequestBody, Duration)> {
        self.maintain(now);
        let entry = self.entry(key)?;
        let clock = entry
            .clock
            .as_mut()
            .filter(|_| matches!(entry.phase, Phase::Approved(_)))
            .ok_or_else(|| refusal(RefusalCode::TransferExpired))?;
        Ok((&entry.body, clock.remaining(now)))
    }

    /// Order returning a prepared seal against cancellation. The final synchronous
    /// recheck is required on every release, even if a seal was already returned.
    pub(super) fn mark_released(
        &mut self,
        key: &RequestKey,
        card_id: &str,
        now: TimeSample,
        seal_expires_at_ms: u64,
        recheck: impl FnOnce() -> Result<TimeSample, RefusalCode>,
    ) -> GivingResult<Release> {
        self.maintain(now);
        let entry = self.entry(key)?;
        match &entry.phase {
            Phase::Approved(card) if card.card_id == card_id => {}
            Phase::Final(FinalState::Expired) => return Err(refusal(RefusalCode::TransferExpired)),
            Phase::Final(FinalState::Failed(reason)) => return Err(refusal(*reason)),
            _ => return Err(refusal(RefusalCode::TransferRequestConflict)),
        }
        match recheck() {
            Ok(checked_at) => {
                self.maintain(checked_at);
                let entry = self
                    .entry(key)
                    .map_err(|_| refusal(RefusalCode::TransferExpired))?;
                if !matches!(entry.phase, Phase::Approved(_)) {
                    return Err(refusal(RefusalCode::TransferExpired));
                }
                if checked_at.wall_ms >= seal_expires_at_ms {
                    return Ok(Release::SealWindowEnded);
                }
                entry.released = true;
                Ok(Release::Sealed)
            }
            Err(code) => {
                // A lost proof read or elapsed poll deadline does not show that
                // the request or the winning signer is invalid.
                if !matches!(
                    code,
                    RefusalCode::TransferApprovalsUnavailable | RefusalCode::TransferExpired
                ) {
                    self.finish_open(key, FinalState::Failed(code), now);
                }
                Err(refusal(code))
            }
        }
    }

    pub(super) fn reports(&self, now: TimeSample) -> Vec<GivingReport> {
        // Report expiry without changing which requests the vault can accept or release.
        let mut finals: VecDeque<_> = self
            .finals
            .iter()
            .filter(|final_report| {
                final_report.ended.age(now) < Duration::from_millis(GIVING_FINAL_RETENTION_LIMIT_MS)
            })
            .map(|final_report| final_report.report.clone())
            .collect();
        let mut live = Vec::new();
        for entry in self
            .reservations
            .values()
            .filter(|entry| entry.phase.is_live())
        {
            let Some(mut report) = entry.report() else {
                continue;
            };
            if entry
                .clock
                .as_ref()
                .is_some_and(|clock| clock.remaining_at(now).is_zero())
            {
                if !entry.released {
                    report.state = ReceiptState::Expired;
                }
                if finals.len() == MAX_GIVING_FINAL_REPORTS {
                    finals.pop_front();
                }
                finals.push_back(report);
            } else {
                live.push(report);
            }
        }
        live.extend(finals);
        live
    }
}
