//! One filing and one candidate decision, owned by the original live reservation.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::{
    recovery_transfer::{transfer_card, AnswerAt, CardBinding, Statement},
    store::{EncryptedStore, RecoveryTransferWithdrawal, RecoveryTransferWithdrawalError},
};
use serde_json::Value;

use super::{
    refusal, CardReceipt, FinalState, Giving, GivingResult, GivingService, MutationResult, Phase,
    RefusalCode, RequestKey, TimeSample,
};
use crate::recovery_transfer::{
    approval_pass::evidence_refusal,
    approvals::{
        card_id, sha256, Decision, DesktopProof, Payload, Record, Signers, VerifiedAllow, KIND,
    },
    Candidate, EvidenceError,
};

#[derive(Clone)]
pub(in crate::recovery_transfer) enum Evidence {
    Live(Box<Candidate>),
    #[cfg(test)]
    Replay(Arc<std::sync::Mutex<Signers>>),
}

impl Evidence {
    pub(in crate::recovery_transfer) fn candidate(&self) -> Option<&Candidate> {
        match self {
            Self::Live(candidate) => Some(candidate),
            #[cfg(test)]
            Self::Replay(_) => None,
        }
    }
}

/// A fresh roster and feature check produce the signer snapshot used at admission.
pub(in crate::recovery_transfer) struct Admission {
    pub(in crate::recovery_transfer) evidence: Evidence,
    pub(in crate::recovery_transfer) signers: Signers,
}

pub(in crate::recovery_transfer) struct Prepared {
    pub(in crate::recovery_transfer) evidence: Evidence,
    pub(in crate::recovery_transfer) signers: Signers,
    pub(in crate::recovery_transfer) statement: Statement,
}

pub(super) struct Work {
    prepared: Arc<Prepared>,
    filed: Option<Arc<Filed>>,
    proof: Option<DesktopProof>,
    candidate: Option<Arc<VerifiedAllow>>,
    claimed: bool,
}

pub(in crate::recovery_transfer) struct Filed {
    pub(in crate::recovery_transfer) payload: Payload,
    signers: Signers,
    answer_at: AnswerAt,
}

#[derive(Clone)]
pub(in crate::recovery_transfer) enum Step {
    File,
    Recover(Arc<Filed>),
    Read(Arc<Filed>, String),
}

#[derive(Clone)]
pub(in crate::recovery_transfer) struct Job {
    pub(in crate::recovery_transfer) key: RequestKey,
    pub(in crate::recovery_transfer) prepared: Arc<Prepared>,
    pub(in crate::recovery_transfer) step: Step,
}

pub(in crate::recovery_transfer) struct Authorization {
    pub(in crate::recovery_transfer) prepared: Arc<Prepared>,
    pub(in crate::recovery_transfer) allow: Arc<VerifiedAllow>,
    pub(in crate::recovery_transfer) card_id: String,
    filed: Arc<Filed>,
    proof: Option<DesktopProof>,
}

impl Authorization {
    pub(in crate::recovery_transfer) fn recheck(
        &self,
        current: &Signers,
        now: TimeSample,
    ) -> Result<(), RefusalCode> {
        self.allow.recheck(
            &self.prepared.statement,
            &self.filed.payload,
            &self.filed.signers.intersect(current),
            self.proof.as_ref(),
            now.wall_ms,
        )
    }
}

impl GivingService {
    #[cfg(test)]
    pub(in crate::recovery_transfer) fn admit(
        &self,
        store: &EncryptedStore,
        receiver: &str,
        receiver_public: &[u8; 32],
        mutation: &super::DecodedMutation,
        admission: Option<Admission>,
    ) -> GivingResult<MutationResult> {
        self.admit_with(
            store,
            receiver,
            receiver_public,
            mutation,
            admission,
            |_, now| Ok((now, now)),
        )
    }

    /// Run on a blocking thread. The settings check and reservation are ordered
    /// with filing and reconciliation; an existing live request may still retry.
    pub(in crate::recovery_transfer) fn admit_with(
        &self,
        store: &EncryptedStore,
        receiver: &str,
        receiver_public: &[u8; 32],
        mutation: &super::DecodedMutation,
        admission: Option<Admission>,
        fence: impl FnOnce(&mut Giving, TimeSample) -> GivingResult<(TimeSample, TimeSample)>,
    ) -> GivingResult<MutationResult> {
        let result = self.with_giving(|giving, now| {
            giving.maintain(now);
            let body = mutation.body();
            if body.action == super::MutationAction::Start
                && !giving.reservations.contains_key(&body.request_id)
            {
                if receiver != body.receiver.computer || mutation.verify(receiver_public).is_err() {
                    return Err(refusal(RefusalCode::NotFound));
                }
                giving.check_process(&body.process_id)?;
                let pending = store
                    .recovery_transfer_withdrawals()
                    .map_err(|_| refusal(RefusalCode::StoreError))?;
                if pending.iter().any(|entry| {
                    entry.request_id == body.request_id && now.wall_ms < entry.expires_at_ms
                }) {
                    return Err(refusal(RefusalCode::TransferRequestConflict));
                }
                let admission = admission
                    .as_ref()
                    .ok_or_else(|| refusal(RefusalCode::TransferNoReader))?;
                if let Some(candidate) = admission.evidence.candidate() {
                    candidate
                        .check_start(receiver, giving.process_id(), mutation)
                        .map_err(|error| {
                            refusal(match error {
                                EvidenceError::Ineligible => RefusalCode::NotFound,
                                other => evidence_refusal(other),
                            })
                        })?;
                    candidate.check_local(store).map_err(|error| {
                        refusal(match error {
                            EvidenceError::Unavailable => RefusalCode::StoreError,
                            other => evidence_refusal(other),
                        })
                    })?;
                }
            }
            let (observed, now) = fence(giving, now)?;
            let result =
                giving.mutate_observed(receiver, receiver_public, mutation, observed, now)?;
            if let MutationResult::Reserved { receipt, .. } = &result {
                let key = RequestKey {
                    id: receipt.request_id.clone(),
                    digest: receipt.request_sha256.clone(),
                };
                let Admission { evidence, signers } =
                    admission.ok_or_else(|| refusal(RefusalCode::TransferNoReader))?;
                if let Err(error) = giving.prepare_card(&key, evidence, signers, now) {
                    giving.finish_open(&key, FinalState::Failed(error.code), now);
                    return Err(error);
                }
            }
            Ok(result)
        });
        self.wake.notify_one();
        result
    }
}

impl Giving {
    pub(in crate::recovery_transfer) fn known_request(
        &mut self,
        id: &str,
        now: TimeSample,
    ) -> bool {
        self.maintain(now);
        self.reservations.contains_key(id)
    }

    pub(in crate::recovery_transfer) fn check_live_binding(
        &self,
        id: &str,
        current: &Candidate,
    ) -> GivingResult<()> {
        let changed = self.reservations.get(id).is_some_and(|entry| {
            entry.body.receiver.computer == current.peer().computer
                && entry.phase.is_live()
                && entry
                    .approval
                    .as_ref()
                    .and_then(|work| work.prepared.evidence.candidate())
                    != Some(current)
        });
        if changed {
            return Err(refusal(RefusalCode::TransferBindingChanged));
        }
        Ok(())
    }

    fn prepare_card(
        &mut self,
        key: &RequestKey,
        evidence: Evidence,
        signers: Signers,
        now: TimeSample,
    ) -> GivingResult<()> {
        self.maintain(now);
        let entry = self.entry(key)?;
        if !matches!(entry.phase, Phase::Requesting) || entry.approval.is_some() {
            return Err(refusal(RefusalCode::TransferRequestConflict));
        }
        let times = entry
            .clock
            .as_ref()
            .ok_or_else(|| refusal(RefusalCode::TransferExpired))?
            .statement_times();
        let body = &entry.body;
        let receive_key = body
            .receive_key_b64url
            .as_ref()
            .and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok())
            .ok_or_else(|| refusal(RefusalCode::InvalidParams))?;
        let statement = CardBinding {
            request_id: &key.id,
            sender: &body.sender,
            receiver: &body.receiver,
            fleet_id: &body.fleet_id,
            recovery_key_id: &body.recovery_key_id,
            receive_key_sha256: &sha256(&receive_key),
            request_sha256: &key.digest,
        }
        .build(times.issued_at_ms, times.expires_at_ms)
        .map_err(|_| refusal(RefusalCode::InvalidParams))?;
        entry.approval = Some(Work::new(Prepared {
            evidence,
            signers,
            statement,
        }));
        Ok(())
    }

    pub(in crate::recovery_transfer) fn approval_jobs(&mut self, now: TimeSample) -> Vec<Job> {
        self.maintain(now);
        self.reservations
            .values()
            .filter_map(|entry| {
                let work = entry.approval.as_ref()?;
                if work.candidate.is_some() {
                    return None;
                }
                let step = match (&entry.phase, &work.filed) {
                    (Phase::Requesting, None) => Step::File,
                    (Phase::Requesting, Some(filed)) => Step::Recover(Arc::clone(filed)),
                    (Phase::Waiting(card), Some(filed)) => {
                        Step::Read(Arc::clone(filed), card.card_id.clone())
                    }
                    _ => return None,
                };
                Some(Job {
                    key: entry.key.clone(),
                    prepared: Arc::clone(&work.prepared),
                    step,
                })
            })
            .collect()
    }

    pub(in crate::recovery_transfer) fn has_live_id(&mut self, id: &str, now: TimeSample) -> bool {
        self.maintain(now);
        self.reservations
            .get(id)
            .is_some_and(|entry| entry.phase.is_live())
    }

    pub(in crate::recovery_transfer) fn has_approval_work(&mut self, now: TimeSample) -> bool {
        self.maintain(now);
        self.reservations
            .values()
            .any(|entry| entry.phase.is_live() && entry.approval.is_some())
    }

    fn work_for_job(&mut self, job: &Job, now: TimeSample) -> Option<&mut Work> {
        self.maintain(now);
        let entry = self.entry(&job.key).ok()?;
        let work = entry.approval.as_mut()?;
        if work.candidate.is_some() || !Arc::ptr_eq(&work.prepared, &job.prepared) {
            return None;
        }
        let matches = match (&job.step, &entry.phase, &work.filed) {
            (Step::File, Phase::Requesting, None) => true,
            (Step::Recover(expected), Phase::Requesting, Some(filed)) => {
                Arc::ptr_eq(expected, filed)
            }
            (Step::Read(expected, id), Phase::Waiting(card), Some(filed)) => {
                Arc::ptr_eq(expected, filed) && id == &card.card_id
            }
            _ => false,
        };
        matches.then_some(work)
    }

    pub(in crate::recovery_transfer) fn job_is_current(
        &mut self,
        job: &Job,
        now: TimeSample,
    ) -> bool {
        self.work_for_job(job, now).is_some()
    }

    pub(in crate::recovery_transfer) fn desktop_job(
        &mut self,
        key: &RequestKey,
        statement: &[u8],
        fingerprint: &str,
        now: TimeSample,
    ) -> Option<Job> {
        self.maintain(now);
        let entry = self.entry(key).ok()?;
        let (Phase::Waiting(card), Some(work)) = (&entry.phase, &entry.approval) else {
            return None;
        };
        let filed = work.filed.as_ref()?;
        let job = Job {
            key: key.clone(),
            prepared: Arc::clone(&work.prepared),
            step: Step::Read(Arc::clone(filed), card.card_id.clone()),
        };
        (work.prepared.statement.bytes() == statement
            && self.desktop_job_is_current(&job, fingerprint, now))
        .then_some(job)
    }

    pub(in crate::recovery_transfer) fn desktop_job_is_current(
        &mut self,
        job: &Job,
        fingerprint: &str,
        now: TimeSample,
    ) -> bool {
        self.work_for_job(job, now).is_some_and(|work| {
            work.proof.is_none()
                && work.candidate.is_none()
                && work.filed.as_ref().is_some_and(|filed| {
                    filed.answer_at.local_desktop && filed.signers.is_desktop_signer(fingerprint)
                })
        })
    }

    pub(in crate::recovery_transfer) fn fail_job(
        &mut self,
        job: &Job,
        reason: RefusalCode,
        now: TimeSample,
    ) {
        if self.job_is_current(job, now) {
            self.finish_open(&job.key, FinalState::Failed(reason), now);
        }
    }

    /// Claim the only filing before leaving the lock. A lost reply can only trigger
    /// a lookup. Carry the exact body sent, not a reconstruction from a later roster.
    pub(in crate::recovery_transfer) fn record_filing(
        &mut self,
        store: &EncryptedStore,
        job: &Job,
        current: &Signers,
        answer_at: AnswerAt,
        now: TimeSample,
    ) -> GivingResult<Job> {
        let work = self
            .work_for_job(job, now)
            .filter(|work| work.filed.is_none())
            .ok_or_else(|| refusal(RefusalCode::TransferRequestConflict))?;
        let expires_at_ms = transfer_card(&work.prepared.statement)
            .ok_or_else(|| refusal(RefusalCode::InvalidParams))?
            .expires_at_ms;
        store
            .insert_recovery_transfer_withdrawal(&RecoveryTransferWithdrawal {
                request_id: job.key.id.clone(),
                request_sha256: job.key.digest.clone(),
                expires_at_ms,
            })
            .map_err(|error| {
                refusal(match error {
                    RecoveryTransferWithdrawalError::Conflict => {
                        RefusalCode::TransferRequestConflict
                    }
                    RecoveryTransferWithdrawalError::Capacity => RefusalCode::TransferCapacity,
                    RecoveryTransferWithdrawalError::Store(_) => RefusalCode::StoreError,
                })
            })?;
        let signers = work
            .prepared
            .signers
            .intersect(current)
            .for_filing(&answer_at);
        let filed = Arc::new(Filed {
            payload: signers.filing(&work.prepared.statement),
            signers,
            answer_at,
        });
        work.filed = Some(Arc::clone(&filed));
        Ok(Job {
            step: Step::Recover(filed),
            ..job.clone()
        })
    }

    pub(in crate::recovery_transfer) fn filed_id(
        &mut self,
        job: &Job,
        id: &str,
        now: TimeSample,
    ) -> Option<Job> {
        self.work_for_job(job, now)?;
        let Step::Recover(filed) = &job.step else {
            return None;
        };
        self.bind_card(
            &job.key,
            CardReceipt {
                card_id: id.to_owned(),
                statement_b64url: filed.payload.statement_b64url.clone(),
                answer_at: filed.answer_at,
            },
            now,
        )
        .ok()?;
        Some(Job {
            step: Step::Read(Arc::clone(filed), id.to_owned()),
            ..job.clone()
        })
    }

    pub(in crate::recovery_transfer) fn observe_record(
        &mut self,
        job: &Job,
        value: &Value,
        current: &Signers,
        now: TimeSample,
    ) {
        if !self.job_is_current(job, now) {
            return;
        }
        let (filed, id) = match &job.step {
            Step::Recover(filed) => (filed, None),
            Step::Read(filed, id) => (filed, Some(id.as_str())),
            Step::File => return,
        };
        let Some(record) =
            Record::live(value, &job.key, id, &job.prepared.statement, &filed.payload)
        else {
            if id.is_some()
                && card_id(value) == id
                && value["kind"] == KIND
                && value["dedup_key"] == job.key.id
                && value["state"] == "answered"
            {
                self.fail_job(job, RefusalCode::TransferApprovalInvalid, now);
            }
            return;
        };
        let Some(bound) = (if id.is_none() {
            self.filed_id(job, record.id, now)
        } else {
            Some(job.clone())
        }) else {
            return;
        };
        let Some(work) = self.work_for_job(&bound, now) else {
            return;
        };
        let signers = filed.signers.intersect(current);
        match record.verify(
            &job.prepared.statement,
            &filed.payload,
            &signers,
            work.proof.as_ref(),
            now.wall_ms,
        ) {
            Ok(None) => {}
            Ok(Some(Decision::Allow(allow))) => work.candidate = Some(Arc::new(allow)),
            Ok(Some(Decision::Decline)) => self.finish_open(&job.key, FinalState::Declined, now),
            Ok(Some(Decision::Withdrawn)) => self.finish_open(&job.key, FinalState::Cancelled, now),
            Ok(Some(Decision::Expired)) => self.finish_open(&job.key, FinalState::Expired, now),
            Err(error) => self.fail_job(&bound, error, now),
        }
    }

    /// Succeed only for the card that remained pending through local signing.
    pub(in crate::recovery_transfer) fn keep_desktop_proof(
        &mut self,
        key: &RequestKey,
        card_id: &str,
        proof: DesktopProof,
        now: TimeSample,
    ) -> bool {
        self.maintain(now);
        let Ok(entry) = self.entry(key) else {
            return false;
        };
        let (Phase::Waiting(card), Some(work)) = (&entry.phase, &mut entry.approval) else {
            return false;
        };
        if card.card_id != card_id
            || work.candidate.is_some()
            || work.proof.is_some()
            || !work
                .filed
                .as_ref()
                .is_some_and(|filed| filed.signers.is_desktop_signer(&proof.fingerprint))
        {
            return false;
        }
        work.proof = Some(proof);
        true
    }

    /// Claim one decision for audit. The caller must recheck after waiting and
    /// must terminalize on any failed or uncertain append, not try another append.
    pub(in crate::recovery_transfer) fn claim_allow(
        &mut self,
        key: &RequestKey,
        now: TimeSample,
    ) -> Option<Arc<VerifiedAllow>> {
        self.maintain(now);
        let entry = self.entry(key).ok()?;
        let work = entry.approval.as_mut()?;
        if !matches!(entry.phase, Phase::Waiting(_)) || work.claimed {
            return None;
        }
        let candidate = Arc::clone(work.candidate.as_ref()?);
        work.claimed = true;
        Some(candidate)
    }

    pub(in crate::recovery_transfer) fn claim_is_current(
        &mut self,
        key: &RequestKey,
        claim: &Arc<VerifiedAllow>,
        now: TimeSample,
    ) -> bool {
        self.maintain(now);
        self.entry(key).ok().is_some_and(|entry| {
            matches!(entry.phase, Phase::Waiting(_))
                && entry.approval.as_ref().is_some_and(|work| {
                    work.claimed
                        && work
                            .candidate
                            .as_ref()
                            .is_some_and(|candidate| Arc::ptr_eq(candidate, claim))
                })
        })
    }

    pub(in crate::recovery_transfer) fn authorization(
        &mut self,
        key: &RequestKey,
        now: TimeSample,
    ) -> Option<Authorization> {
        self.maintain(now);
        let entry = self.entry(key).ok()?;
        let card = match &entry.phase {
            Phase::Waiting(card) | Phase::Approved(card) => card,
            _ => return None,
        };
        let work = entry.approval.as_ref()?;
        work.claimed.then_some(())?;
        Some(Authorization {
            prepared: work.prepared.clone(),
            allow: work.candidate.as_ref()?.clone(),
            card_id: card.card_id.clone(),
            filed: work.filed.as_ref()?.clone(),
            proof: work.proof.clone(),
        })
    }
}

impl Work {
    #[cfg(test)]
    pub(in crate::recovery_transfer) fn has_desktop_proof(&self) -> bool {
        self.proof.is_some()
    }

    pub(in crate::recovery_transfer) fn new(prepared: Prepared) -> Self {
        Self {
            prepared: Arc::new(prepared),
            filed: None,
            proof: None,
            candidate: None,
            claimed: false,
        }
    }
}
