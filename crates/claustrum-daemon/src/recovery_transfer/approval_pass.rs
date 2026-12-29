//! Tend live cards and reconcile persisted cleanup on the vault's requester route.

#![allow(
    dead_code,
    reason = "peer admission and desktop signing are not registered yet"
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use credentials_core::{
    recovery_transfer::{AnswerAt, RefusalCode},
    store::{EncryptedStore, RecoveryTransferWithdrawal},
};
use serde_json::{json, Value};
use tokio::{task::JoinSet, time::Instant};

use crate::{
    access_cingulate::Cingulate,
    federation::{callosum_lookup, OutboundClient, OutboundError, HOME_OP_DEADLINE},
    secret_switch_preflight::approvals_capabilities,
};

use super::{
    approvals::{
        card_id, giving_question, Record, Signers, State, CARD_CAPABILITIES, GET_BY_KEY_CAPABILITY,
        KIND,
    },
    clock::TimeSample,
    giving::{
        approvals::{Admission, Evidence, Job, Step},
        GivingService,
    },
    Candidate, EvidenceError, PeerEvidence, Side,
};

/// Carry only records that name one of the bound, unanswered cards at the start
/// of this feed read. By-ID lookup still runs if there is no corresponding row.
#[derive(Default)]
pub(crate) struct Feed {
    cards: BTreeMap<String, (String, Option<Value>)>,
}

impl Feed {
    pub(crate) fn extend(&mut self, values: &[Value]) {
        for value in values
            .iter()
            .filter(|value| value["kind"] == KIND && value["state"] != "pending")
        {
            if let Some((id, record)) = value["dedup_key"]
                .as_str()
                .and_then(|key| self.cards.get_mut(key))
            {
                if card_id(value) == Some(id.as_str()) && record.is_none() {
                    *record = Some(value.clone());
                }
            }
        }
    }

    fn for_job(&mut self, job: &Job) -> Option<Value> {
        let Step::Read(_, id) = &job.step else {
            return None;
        };
        let (expected, record) = self.cards.remove(&job.key.id)?;
        (expected == *id).then_some(record).flatten()
    }
}

#[derive(Clone)]
pub(crate) struct Pass {
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    peers: Arc<PeerEvidence>,
    giving: Option<Arc<GivingService>>,
}

impl Pass {
    pub(crate) fn new(
        store: Arc<EncryptedStore>,
        outbound: OutboundClient,
        peers: Arc<PeerEvidence>,
    ) -> Self {
        let giving = peers.giving();
        Self {
            store,
            outbound,
            peers,
            giving,
        }
    }

    pub(crate) fn feed(&self) -> Feed {
        let mut feed = Feed::default();
        for job in self.jobs() {
            if let Step::Read(_, id) = job.step {
                feed.cards.insert(job.key.id, (id, None));
            }
        }
        feed
    }

    pub(crate) async fn woken(&self) {
        match &self.giving {
            Some(giving) => giving.woken().await,
            None => std::future::pending().await,
        }
    }

    #[cfg(test)]
    pub(super) fn with_giving_for_replay(mut self, giving: Arc<GivingService>) -> Self {
        self.giving = Some(giving);
        self
    }

    fn jobs(&self) -> Vec<Job> {
        self.giving
            .as_ref()
            .and_then(|giving| {
                giving
                    .with_giving(|state, now| Ok(state.approval_jobs(now)))
                    .ok()
            })
            .unwrap_or_default()
    }

    pub(crate) async fn run(&self, mut feed: Feed) -> bool {
        let jobs = self.jobs();
        let checking = self.clone();
        let work = async move {
            let mut in_flight = JoinSet::new();
            for job in jobs {
                let record = feed.for_job(&job);
                let checking = checking.clone();
                in_flight.spawn(async move { checking.tend(job, record).await });
            }
            while in_flight.join_next().await.is_some() {}
        };
        let ((), withdrawals) = tokio::join!(work, self.reconcile());
        withdrawals
            || self.giving.as_ref().is_some_and(|giving| {
                giving
                    .with_giving(|state, now| Ok(state.has_approval_work(now)))
                    .unwrap_or(true)
            })
    }

    fn current(&self, job: &Job) -> bool {
        self.giving.as_ref().is_some_and(|giving| {
            giving
                .with_giving(|state, now| Ok(state.job_is_current(job, now)))
                .unwrap_or(false)
        })
    }

    fn fail(&self, job: &Job, reason: RefusalCode) {
        if let Some(giving) = &self.giving {
            let _ = giving.with_giving(|state, now| {
                state.fail_job(job, reason, now);
                Ok(())
            });
        }
    }

    async fn tend(&self, job: Job, feed: Option<Value>) {
        if !self.current(&job) {
            return;
        }
        match &job.step {
            Step::File => self.file(job).await,
            Step::Recover(_) => {
                let deadline = Instant::now() + HOME_OP_DEADLINE;
                if catalog(&self.outbound, deadline)
                    .await
                    .is_ok_and(|caps| caps.contains(GET_BY_KEY_CAPABILITY))
                    && self.current(&job)
                {
                    self.lookup(&job, json!({"dedup_key": job.key.id})).await;
                }
            }
            Step::Read(_, id) => {
                if let Some(record) = feed {
                    self.observe(&job, &record).await;
                }
                if self.current(&job) {
                    self.lookup(&job, json!({"elicitation_id": id})).await;
                }
            }
        }
    }

    async fn file(&self, job: Job) {
        let deadline = Instant::now() + HOME_OP_DEADLINE;
        let Some(current) = self.current_signers(&job, deadline).await else {
            return;
        };
        let signers = job.prepared.signers.intersect(&current);
        let at = match readers(&self.outbound, &signers, deadline).await {
            Ok(at) => at,
            Err(reason) => {
                self.fail(&job, reason);
                return;
            }
        };
        let Some(after_features) = self
            .current_signers(&job, Instant::now() + HOME_OP_DEADLINE)
            .await
        else {
            return;
        };
        if job.prepared.signers.intersect(&after_features) != signers {
            self.fail(&job, RefusalCode::TransferNoReader);
            return;
        }
        let Some(giving) = self.giving.clone() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let original = job.clone();
        let pass = self.clone();
        let recorded = tokio::task::spawn_blocking(move || {
            giving.with_giving(|state, _| {
                if let Some(frozen) = job.prepared.evidence.candidate() {
                    pass.peers
                        .check_current(&store, &pass.outbound, Side::Giver, frozen)
                        .map_err(|error| super::giving::refusal(evidence_refusal(error)))?;
                }
                state.record_filing(&store, &job, &current, at, giving.sample()?)
            })
        })
        .await;
        let recorded = match recorded {
            Ok(Ok(job)) => job,
            Ok(Err(refusal)) => {
                self.fail(&original, refusal.code);
                return;
            }
            Err(_) => {
                self.fail(&original, RefusalCode::StoreError);
                return;
            }
        };
        let Step::Recover(filed) = &recorded.step else {
            return;
        };
        if !self.current(&recorded) {
            return;
        }
        let cingulate = Cingulate::new(&self.outbound);
        let reply = cingulate
            .transfer_call(
                "consent.request",
                filed.payload.request(&recorded.key),
                Instant::now() + HOME_OP_DEADLINE,
            )
            .await;
        let Some(giving) = &self.giving else { return };
        match reply {
            Ok(reply) if !is_error(&reply) => {
                if let Some(id) = card_id(&reply) {
                    let _ = giving.with_giving(|state, now| Ok(state.filed_id(&recorded, id, now)));
                }
            }
            Ok(reply)
                if reply
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .or_else(|| reply["code"].as_str())
                    == Some("elicitation_request_conflict") =>
            {
                self.fail(&recorded, RefusalCode::TransferRequestConflict)
            }
            Err(OutboundError::ModuleRefused { code, .. })
                if code == "elicitation_request_conflict" =>
            {
                self.fail(&recorded, RefusalCode::TransferRequestConflict)
            }
            _ => {} // A miss does not establish that no card was filed.
        }
    }

    async fn lookup(&self, job: &Job, params: Value) {
        let cingulate = Cingulate::new(&self.outbound);
        if let Ok(value) = cingulate
            .transfer_call("consent.get", params, Instant::now() + HOME_OP_DEADLINE)
            .await
        {
            if !is_error(&value) && self.current(job) {
                self.observe(job, &value).await;
            }
        }
    }

    async fn observe(&self, job: &Job, value: &Value) {
        let Some(signers) = self
            .current_signers(job, Instant::now() + HOME_OP_DEADLINE)
            .await
        else {
            return;
        };
        let Some(giving) = self.giving.clone() else {
            return;
        };
        let pass = self.clone();
        let job = job.clone();
        let value = value.clone();
        let _ = tokio::task::spawn_blocking(move || {
            giving.with_giving(|state, now| {
                if let Some(frozen) = job.prepared.evidence.candidate() {
                    if let Err(error) =
                        pass.peers
                            .check_current(&pass.store, &pass.outbound, Side::Giver, frozen)
                    {
                        state.fail_job(&job, evidence_refusal(error), now);
                        return Ok(());
                    }
                }
                state.observe_record(&job, &value, &signers, giving.sample()?);
                Ok(())
            })
        })
        .await;
    }

    async fn current_signers(&self, job: &Job, deadline: Instant) -> Option<Signers> {
        if !self.current(job) {
            return None;
        }
        let frozen = match &job.prepared.evidence {
            Evidence::Live(frozen) => frozen.as_ref(),
            #[cfg(test)]
            Evidence::Replay(current) => return current.lock().ok().map(|current| current.clone()),
        };
        let fresh = self
            .peers
            .refresh(
                Arc::clone(&self.store),
                &self.outbound,
                Side::Giver,
                &frozen.peer().computer,
                deadline,
            )
            .await;
        if !self.current(job) {
            return None;
        }
        match fresh {
            Ok(fresh) if &fresh == frozen => {}
            Err(EvidenceError::Unavailable) => return None,
            Ok(_) => {
                self.fail(job, RefusalCode::TransferBindingChanged);
                return None;
            }
            Err(error) => {
                self.fail(job, evidence_refusal(error));
                return None;
            }
        }
        live_signers(&self.peers, &self.store, &self.outbound, frozen, deadline).await
    }

    fn is_orphan(&self, id: &str) -> bool {
        self.giving.as_ref().is_none_or(|giving| {
            giving
                .with_giving(|state, now| Ok(!state.has_live_id(id, now)))
                .unwrap_or(false)
        })
    }

    fn wall_ms(&self) -> Option<u64> {
        self.giving.as_ref().map_or_else(
            || TimeSample::now().map(|sample| sample.wall_ms),
            |giving| giving.with_giving(|_, now| Ok(now.wall_ms)).ok(),
        )
    }

    async fn withdrawals(&self) -> Option<Vec<RecoveryTransferWithdrawal>> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.recovery_transfer_withdrawals())
            .await
            .ok()?
            .ok()
    }

    async fn reconcile(&self) -> bool {
        let Some(entries) = self.withdrawals().await else {
            return true;
        };
        let orphans: Vec<_> = entries
            .into_iter()
            .filter(|entry| self.is_orphan(&entry.request_id))
            .collect();
        if orphans.is_empty() {
            return false;
        }
        let can_lookup = catalog(&self.outbound, Instant::now() + HOME_OP_DEADLINE)
            .await
            .is_ok_and(|caps| caps.contains(GET_BY_KEY_CAPABILITY));
        let mut in_flight = JoinSet::new();
        for entry in orphans {
            let pass = self.clone();
            in_flight.spawn(async move { pass.withdraw(entry, can_lookup).await });
        }
        let mut pending = false;
        while let Some(settled) = in_flight.join_next().await {
            pending |= !matches!(settled, Ok(true));
        }
        pending
    }

    async fn withdraw(&self, entry: RecoveryTransferWithdrawal, can_lookup: bool) -> bool {
        if !self.is_orphan(&entry.request_id) {
            return false;
        }
        let expired = self.wall_ms().is_some_and(|now| now >= entry.expires_at_ms);
        let settled = if expired {
            true
        } else if can_lookup {
            self.withdraw_card(&entry).await
        } else {
            false
        };
        if !settled || !self.is_orphan(&entry.request_id) {
            return false;
        }
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.remove_recovery_transfer_withdrawal(&entry))
            .await
            .is_ok_and(|result| result.is_ok())
    }

    async fn withdraw_card(&self, entry: &RecoveryTransferWithdrawal) -> bool {
        let cingulate = Cingulate::new(&self.outbound);
        let Ok(value) = cingulate
            .transfer_call(
                "consent.get",
                json!({"dedup_key": entry.request_id}),
                Instant::now() + HOME_OP_DEADLINE,
            )
            .await
        else {
            return false;
        };
        let Some(record) = Record::orphan(&value, entry, None) else {
            return false;
        };
        if record.state != State::Pending {
            return true;
        }
        if !self.is_orphan(&entry.request_id) {
            return false;
        }
        let Ok(reply) = cingulate
            .transfer_call(
                "consent.withdraw",
                json!({"elicitation_id": record.id}),
                Instant::now() + HOME_OP_DEADLINE,
            )
            .await
        else {
            return false;
        };
        Record::orphan(&reply, entry, Some(record.id))
            .is_some_and(|record| record.state != State::Pending)
    }
}

fn is_error(value: &Value) -> bool {
    value.get("error").is_some() || value.get("code").is_some()
}

pub(super) fn evidence_refusal(error: EvidenceError) -> RefusalCode {
    match error {
        EvidenceError::KeyUnavailable | EvidenceError::ComputerRemoved => {
            RefusalCode::TransferKeyUnavailable
        }
        _ => RefusalCode::TransferBindingChanged,
    }
}

pub(super) async fn admission(
    peers: &Arc<PeerEvidence>,
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    frozen: Candidate,
    deadline: Instant,
) -> Result<Admission, RefusalCode> {
    let signers = live_signers(peers, store, outbound, &frozen, deadline)
        .await
        .ok_or(RefusalCode::TransferApprovalsUnavailable)?;
    readers(outbound, &signers, deadline).await?;
    let (checked_peers, checked_store, checked_client, checked_candidate) = (
        Arc::clone(peers),
        Arc::clone(store),
        outbound.clone(),
        frozen.clone(),
    );
    tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            checked_peers.check_current(
                &checked_store,
                &checked_client,
                Side::Giver,
                &checked_candidate,
            )
        }),
    )
    .await
    .map_err(|_| RefusalCode::TransferApprovalsUnavailable)?
    .map_err(|_| RefusalCode::StoreError)?
    .map_err(evidence_refusal)?;
    Ok(Admission {
        evidence: Evidence::Live(Box::new(frozen)),
        signers,
    })
}

async fn catalog(
    outbound: &OutboundClient,
    deadline: Instant,
) -> Result<BTreeSet<String>, RefusalCode> {
    let unavailable = RefusalCode::TransferApprovalsUnavailable;
    let result = outbound
        .control_request(
            &json!({"op":"catalog.list"}),
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
        .map_err(|_| unavailable)?;
    if !result["modules"].as_array().is_some_and(|modules| {
        modules
            .iter()
            .any(|entry| entry["module_id"] == "cingulate")
    }) {
        return Err(unavailable);
    }
    approvals_capabilities(&result).ok_or(unavailable)
}

pub(super) async fn readers(
    outbound: &OutboundClient,
    signers: &Signers,
    deadline: Instant,
) -> Result<AnswerAt, RefusalCode> {
    let params = signers.feature_question()?;
    let caps = catalog(outbound, deadline).await?;
    if !CARD_CAPABILITIES
        .into_iter()
        .all(|capability| caps.contains(capability))
    {
        return Err(RefusalCode::TransferNoReader);
    }
    let reply = Cingulate::new(outbound)
        .transfer_call("consent.app_features", params, deadline)
        .await
        .map_err(|_| RefusalCode::TransferApprovalsUnavailable)?;
    signers.answer_at(&reply)
}

pub(super) async fn live_signers(
    peers: &PeerEvidence,
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    candidate: &Candidate,
    deadline: Instant,
) -> Option<Signers> {
    let opening = outbound.route_opening("callosum")?;
    let roster = async {
        let body = callosum_lookup(Some(outbound), "callosum.paired_devices_read", deadline)
            .await
            .ok();
        let same_opening = outbound.route_opening("callosum").as_ref() == Some(&opening);
        // Consume pairing evidence when the read arrives, not after the separate key read.
        peers
            .check_pairing_read(if same_opening { body.clone() } else { None })
            .then_some(body)
            .flatten()
    };
    let checked = Arc::clone(store);
    let machine = candidate.own().machine_id.clone();
    let local = async move {
        tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || checked.approver_key(&machine)),
        )
        .await
        .ok()?
        .ok()?
        .ok()
    };
    let (roster, local) = tokio::join!(roster, local);
    let local = local?.filter(|_| giving_question(candidate.own(), candidate.peer()).is_some());
    Signers::from_roster(&roster?, local)
}
