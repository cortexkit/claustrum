//! Tend live cards and reconcile persisted cleanup on the vault's requester route.

use std::{collections::BTreeMap, sync::Arc};

use credentials_core::{
    audit::RecoveryTransferApproverRoute,
    recovery_transfer::{AnswerAt, RefusalCode},
    store::{EncryptedStore, RecoveryTransferWithdrawal},
};
use serde_json::{json, Value};
use tokio::{task::JoinSet, time::Instant};

use crate::{
    access_cingulate::Cingulate,
    federation::{callosum_lookup, OutboundClient, OutboundError, HOME_OP_DEADLINE},
};

use super::{
    approvals::{
        card_id, giving_question, AnsweredRoute, Record, Signers, State, CARD_CAPABILITIES,
        GET_BY_KEY_CAPABILITY, KIND,
    },
    clock::TimeSample,
    giving::{
        approvals::{Admission, Evidence, Job, Step},
        Giving, GivingService,
    },
    Candidate, EvidenceError, PeerEvidence, PhoneProofFence, Side,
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
    #[cfg(test)]
    pub(super) lose_committed_append_result: bool,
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
            #[cfg(test)]
            lose_committed_append_result: false,
        }
    }

    pub(crate) fn feed(&self) -> Feed {
        let mut feed = Feed::default();
        for job in self.jobs().into_iter().flatten() {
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

    fn jobs(&self) -> Option<Vec<Job>> {
        let Some(giving) = &self.giving else {
            return Some(Vec::new());
        };
        giving
            .try_with_giving(|state, now| Ok(state.approval_jobs(now)))
            .ok()
    }

    pub(crate) async fn run(&self, mut feed: Feed) -> bool {
        let jobs = self.jobs();
        let retry = jobs.is_none();
        let checking = self.clone();
        let work = async move {
            let mut in_flight = JoinSet::new();
            for job in jobs.into_iter().flatten() {
                let record = feed.for_job(&job);
                let checking = checking.clone();
                in_flight.spawn(async move { checking.tend(job, record).await });
            }
            while in_flight.join_next().await.is_some() {}
        };
        let ((), withdrawals) = tokio::join!(work, self.reconcile());
        retry
            || withdrawals
            || self.giving.as_ref().is_some_and(|giving| {
                giving
                    .try_with_giving(|state, now| Ok(state.has_approval_work(now)))
                    .unwrap_or(true)
            })
    }

    fn current(&self, job: &Job) -> bool {
        self.giving.as_ref().is_some_and(|giving| {
            giving
                .try_with_giving(|state, now| Ok(state.job_is_current(job, now)))
                .unwrap_or(false)
        })
    }

    async fn fail(&self, job: &Job, reason: RefusalCode) {
        if let Some(giving) = &self.giving {
            let job = job.clone();
            let _ = giving
                .on_blocking(move |state, now| {
                    state.fail_job(&job, reason, now);
                    Ok(())
                })
                .await;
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
                if require_capabilities(&self.outbound, deadline, &[GET_BY_KEY_CAPABILITY])
                    .await
                    .is_ok()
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
        let signers = job.prepared.signers.intersect(&current.signers);
        let at = match readers(&self.outbound, &signers, deadline).await {
            Ok(at) => at,
            Err(reason) => {
                self.fail(&job, reason).await;
                return;
            }
        };
        let Some(after_features) = self
            .current_signers(&job, Instant::now() + HOME_OP_DEADLINE)
            .await
        else {
            return;
        };
        if job.prepared.signers.intersect(&after_features.signers) != signers {
            self.fail(&job, RefusalCode::TransferNoReader).await;
            return;
        }
        let Some(giving) = self.giving.clone() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let original = job.clone();
        let pass = self.clone();
        let filing_lock = Arc::clone(&giving);
        let recorded = tokio::task::spawn_blocking(move || {
            filing_lock.with_giving(|state, _| {
                if let Some(frozen) = job.prepared.evidence.candidate() {
                    pass.peers
                        .check_current(&store, &pass.outbound, Side::Giver, frozen)
                        .map_err(|error| super::giving::refusal(evidence_refusal(error)))?;
                }
                state.record_filing(&store, &job, &current.signers, at, filing_lock.sample()?)
            })
        })
        .await;
        let recorded = match recorded {
            Ok(Ok(job)) => job,
            Ok(Err(refusal)) => {
                self.fail(&original, refusal.code).await;
                return;
            }
            Err(_) => {
                self.fail(&original, RefusalCode::StoreError).await;
                return;
            }
        };
        let Step::Recover(filed) = &recorded.step else {
            return;
        };
        // A filing already owns its durable obligation. Do not lose its only send
        // just because another task is briefly using the reservations.
        let sending = recorded.clone();
        if !giving
            .on_blocking(move |state, now| Ok(state.job_is_current(&sending, now)))
            .await
            .unwrap_or(false)
        {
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
        match reply {
            Ok(reply) if !is_error(&reply) => {
                if let Some(id) = card_id(&reply) {
                    let id = id.to_owned();
                    let _ = giving
                        .on_blocking(move |state, now| Ok(state.filed_id(&recorded, &id, now)))
                        .await;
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
                    .await
            }
            Err(OutboundError::ModuleRefused { code, .. })
                if code == "elicitation_request_conflict" =>
            {
                self.fail(&recorded, RefusalCode::TransferRequestConflict)
                    .await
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
                let now = giving.sample()?;
                state.observe_record(&job, &value, &signers.signers, now);
                if let Some(frozen) = job.prepared.evidence.candidate() {
                    pass.authorize(state, &giving, &job, frozen, &signers, now);
                }
                Ok(())
            })
        })
        .await;
    }

    fn authorize(
        &self,
        state: &mut Giving,
        giving: &GivingService,
        job: &Job,
        frozen: &Candidate,
        signers: &SignerEvidence,
        now: TimeSample,
    ) {
        let Some(claim) = state.claim_allow(&job.key, now) else {
            return;
        };
        let Some(approval) = state.authorization(&job.key, now) else {
            state.fail_open(&job.key, RefusalCode::TransferApprovalInvalid, now);
            return;
        };
        let route = match claim.route {
            AnsweredRoute::Phone { .. } => RecoveryTransferApproverRoute::Phone,
            AnsweredRoute::LocalDesktop {} => RecoveryTransferApproverRoute::LocalDesktop,
        };
        let check = |state: &mut Giving| {
            self.peers
                .check_observed_current(&self.outbound, Side::Giver, frozen)
                .map_err(evidence_refusal)?;
            signers.check_phone(&claim.route)?;
            let now = giving.sample().map_err(|error| error.code)?;
            if !state.claim_is_current(&job.key, &claim, now) {
                return Err(RefusalCode::TransferExpired);
            }
            approval.recheck(&signers.signers, now)?;
            Ok(now)
        };
        #[cfg(test)]
        super::peer::FencePoint::BeforeAuditAppend.pause(&self.peers);
        let result = self.store.append_recovery_transfer_approved_while_live(
            &approval.prepared.statement,
            &approval.card_id,
            route,
            &claim.fingerprint,
            frozen.local_generation(),
            || check(state).map(|_| ()),
        );
        #[cfg(test)]
        super::peer::FencePoint::AfterAuditAppend.pause(&self.peers);
        #[cfg(test)]
        let result = if self.lose_committed_append_result && matches!(result, Ok(Ok(_))) {
            Err(credentials_core::store::StoreOpError::Store(
                "injected loss of committed transfer audit result".into(),
            ))
        } else {
            result
        };
        let authorized = match result {
            Ok(Ok(_)) => self
                .peers
                .check_current(&self.store, &self.outbound, Side::Giver, frozen)
                .map_err(evidence_refusal)
                .and_then(|_| signers.check_desktop(&self.store, frozen, &claim.route))
                .and_then(|_| check(state)),
            Ok(Err(code)) => Err(code),
            Err(_) => Err(RefusalCode::StoreError),
        };
        match authorized {
            Ok(checked_at) => {
                let _ = state.mark_authorized(&job.key, checked_at);
            }
            Err(code) => state.fail_open(&job.key, code, giving.sample().unwrap_or(now)),
        }
    }

    async fn current_signers(&self, job: &Job, deadline: Instant) -> Option<SignerEvidence> {
        if !self.current(job) {
            return None;
        }
        let frozen = match &job.prepared.evidence {
            Evidence::Live(frozen) => frozen.as_ref(),
            #[cfg(test)]
            Evidence::Replay(current) => {
                return current.try_lock().ok().map(|current| SignerEvidence {
                    signers: current.clone(),
                    observed: None,
                });
            }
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
                self.fail(job, RefusalCode::TransferBindingChanged).await;
                return None;
            }
            Err(error) => {
                self.fail(job, evidence_refusal(error)).await;
                return None;
            }
        }
        live_signer_evidence(&self.peers, &self.store, &self.outbound, frozen, deadline).await
    }

    fn is_orphan(&self, id: &str) -> Option<bool> {
        let Some(giving) = &self.giving else {
            return Some(true);
        };
        giving
            .try_with_giving(|state, now| Ok(!state.has_live_id(id, now)))
            .ok()
    }

    fn wall_ms(&self) -> Option<u64> {
        self.giving.as_ref().map_or_else(
            || TimeSample::now().map(|sample| sample.wall_ms),
            |giving| giving.sample().ok().map(|now| now.wall_ms),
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
        let mut pending = false;
        let orphans: Vec<_> = entries
            .into_iter()
            .filter(|entry| match self.is_orphan(&entry.request_id) {
                Some(orphan) => orphan,
                None => {
                    pending = true;
                    false
                }
            })
            .collect();
        if orphans.is_empty() {
            return pending;
        }
        let can_lookup = require_capabilities(
            &self.outbound,
            Instant::now() + HOME_OP_DEADLINE,
            &[GET_BY_KEY_CAPABILITY],
        )
        .await
        .is_ok();
        let mut in_flight = JoinSet::new();
        for entry in orphans {
            let pass = self.clone();
            in_flight.spawn(async move { pass.withdraw(entry, can_lookup).await });
        }
        while let Some(settled) = in_flight.join_next().await {
            pending |= !matches!(settled, Ok(true));
        }
        pending
    }

    async fn withdraw(&self, entry: RecoveryTransferWithdrawal, can_lookup: bool) -> bool {
        if self.is_orphan(&entry.request_id) != Some(true) {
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
        if !settled || self.is_orphan(&entry.request_id) != Some(true) {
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
        if self.is_orphan(&entry.request_id) != Some(true) {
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

async fn require_capabilities(
    outbound: &OutboundClient,
    deadline: Instant,
    requested: &[&str],
) -> Result<(), RefusalCode> {
    let result = outbound
        .control_request(
            &json!({"op":"catalog.list"}),
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
        .map_err(|_| RefusalCode::TransferApprovalsUnavailable)?;
    check_provider(&result, requested)
}

fn check_provider(catalog: &Value, requested: &[&str]) -> Result<(), RefusalCode> {
    let unavailable = RefusalCode::TransferApprovalsUnavailable;
    if is_error(catalog) {
        return Err(unavailable);
    }
    let mut providers = catalog["modules"]
        .as_array()
        .ok_or(unavailable)?
        .iter()
        .filter(|entry| entry["module_id"] == "cingulate");
    let provider = providers.next().ok_or(unavailable)?;
    if providers.next().is_some() || is_error(provider) || provider["state"] != "running" {
        return Err(unavailable);
    }
    let provided: &[Value] = match provider.get("capabilities") {
        None | Some(Value::Null) => &[],
        Some(Value::Object(capabilities)) => match capabilities.get("provides") {
            None => &[],
            Some(values) => values.as_array().ok_or(unavailable)?,
        },
        Some(_) => return Err(unavailable),
    };
    if provided.iter().any(|item| {
        !item.as_str().is_some_and(|name| {
            !name.is_empty() && !name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        })
    }) {
        return Err(unavailable);
    }
    if requested
        .iter()
        .all(|cap| provided.iter().any(|item| item == *cap))
    {
        return Ok(());
    }
    // A running provider's declaration is positive evidence even while the
    // catalog is filling in. Only a complete catalog makes absence definitive.
    if catalog["catalog_complete"] == true {
        Err(RefusalCode::TransferNoReader)
    } else {
        Err(unavailable)
    }
}

pub(super) async fn readers(
    outbound: &OutboundClient,
    signers: &Signers,
    deadline: Instant,
) -> Result<AnswerAt, RefusalCode> {
    let params = signers.feature_question()?;
    require_capabilities(outbound, deadline, &CARD_CAPABILITIES).await?;
    let reply = Cingulate::new(outbound)
        .transfer_call("consent.app_features", params, deadline)
        .await
        .map_err(|_| RefusalCode::TransferApprovalsUnavailable)?;
    signers.answer_at(&reply)
}

pub(super) struct SignerEvidence {
    pub(super) signers: Signers,
    observed: Option<(PhoneProofFence, Arc<()>)>,
}

impl SignerEvidence {
    pub(super) fn check_phone(&self, route: &AnsweredRoute) -> Result<(), RefusalCode> {
        if matches!(route, AnsweredRoute::LocalDesktop {}) {
            return Ok(());
        }
        let unavailable = RefusalCode::TransferApprovalsUnavailable;
        let (watch, revision) = self.observed.as_ref().ok_or(unavailable)?;
        let observed = watch.lock().map_err(|_| unavailable)?;
        let proof = observed.current.as_ref().ok_or(unavailable)?;
        if !proof.still_matches(route, &self.signers) {
            return Err(RefusalCode::TransferApprovalInvalid);
        }
        // If a notice changed the phone proof and then changed it back, do not
        // combine the current appearance with a read from before that change.
        Arc::ptr_eq(&observed.revision, revision)
            .then_some(())
            .ok_or(unavailable)
    }

    pub(super) fn check_desktop(
        &self,
        store: &EncryptedStore,
        candidate: &Candidate,
        route: &AnsweredRoute,
    ) -> Result<(), RefusalCode> {
        if matches!(route, AnsweredRoute::Phone { .. }) {
            return Ok(());
        }
        let current = store
            .approver_key(&candidate.own().machine_id)
            .map_err(|_| RefusalCode::StoreError)?;
        if current.as_ref().is_some_and(|key| {
            key.registered && Some(key.fingerprint.as_str()) == self.signers.desktop_fingerprint()
        }) {
            Ok(())
        } else {
            Err(RefusalCode::TransferApprovalInvalid)
        }
    }
}

pub(super) async fn live_signers(
    peers: &PeerEvidence,
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    candidate: &Candidate,
    deadline: Instant,
) -> Option<Signers> {
    live_signer_evidence(peers, store, outbound, candidate, deadline)
        .await
        .map(|evidence| evidence.signers)
}

pub(super) async fn live_signer_evidence(
    peers: &PeerEvidence,
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    candidate: &Candidate,
    deadline: Instant,
) -> Option<SignerEvidence> {
    let opening = outbound.route_opening("callosum")?;
    let (observed, revision) = peers.phone_proof_fence();
    let roster = async {
        let body = callosum_lookup(Some(outbound), "callosum.paired_devices_read", deadline)
            .await
            .ok();
        let same_opening = outbound.route_opening("callosum").as_ref() == Some(&opening);
        // Consume pairing evidence when the read arrives, not after the separate key read.
        let checked = peers.check_pairing_read_at(
            if same_opening { body.clone() } else { None },
            Some(&revision),
        )??;
        Some((body?, checked))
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
    let (roster, checked) = roster?;
    let local = local?.filter(|_| giving_question(candidate.own(), candidate.peer()).is_some());
    Some(SignerEvidence {
        signers: Signers::from_roster(&roster, local)?,
        observed: Some((observed, checked)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_catalog_can_prove_a_running_provider_lacks_support() {
        let incomplete = |provider: Value| json!({"modules":[provider]});
        let complete = |provider: Value| json!({"catalog_complete":true,"modules":[provider]});
        let running = json!({"module_id":"cingulate","state":"running","capabilities":{"provides":CARD_CAPABILITIES}});
        let mut filling_in = incomplete(running.clone());
        filling_in["catalog_complete"] = json!(false);
        for catalog in [incomplete(running.clone()), filling_in, complete(running)] {
            assert_eq!(check_provider(&catalog, &CARD_CAPABILITIES), Ok(()));
        }

        for provider in [
            json!({"module_id":"cingulate","state":"running"}),
            json!({"module_id":"cingulate","state":"running","capabilities":null}),
            json!({"module_id":"cingulate","state":"running","capabilities":{}}),
            json!({"module_id":"cingulate","state":"running","capabilities":{"provides":["served-time/v1"]}}),
        ] {
            assert_eq!(
                check_provider(&incomplete(provider.clone()), &CARD_CAPABILITIES),
                Err(RefusalCode::TransferApprovalsUnavailable)
            );
            assert_eq!(
                check_provider(&complete(provider), &CARD_CAPABILITIES),
                Err(RefusalCode::TransferNoReader)
            );
        }
    }

    #[test]
    fn malformed_or_ambiguous_provider_is_unavailable_even_in_a_complete_catalog() {
        let running = json!({"module_id":"cingulate","state":"running","capabilities":{"provides":CARD_CAPABILITIES}});
        for field in ["error", "code"] {
            let mut catalog = json!({"catalog_complete":true,"modules":[running.clone()]});
            catalog[field] = json!("refused");
            assert_eq!(
                check_provider(&catalog, &CARD_CAPABILITIES),
                Err(RefusalCode::TransferApprovalsUnavailable)
            );
        }
        let duplicate =
            json!({"catalog_complete":true,"modules":[running.clone(),running.clone()]});
        assert_eq!(
            check_provider(&duplicate, &CARD_CAPABILITIES),
            Err(RefusalCode::TransferApprovalsUnavailable)
        );
        assert_eq!(
            check_provider(
                &json!({"catalog_complete":true,"modules":[]}),
                &CARD_CAPABILITIES
            ),
            Err(RefusalCode::TransferApprovalsUnavailable)
        );

        let mut missing_state = running.clone();
        missing_state.as_object_mut().unwrap().remove("state");
        let mut provider_error = running.clone();
        provider_error["error"] = json!({"code":"unavailable"});
        let mut restarting = running.clone();
        restarting["state"] = json!("restarting");
        let mut wrong_caps = running.clone();
        wrong_caps["capabilities"] = json!([]);
        let mut wrong_provides = running.clone();
        wrong_provides["capabilities"]["provides"] = Value::Null;
        let mut malformed_item = running;
        malformed_item["capabilities"]["provides"]
            .as_array_mut()
            .unwrap()
            .push(json!(true));
        for provider in [
            missing_state,
            provider_error,
            restarting,
            wrong_caps,
            wrong_provides,
            malformed_item,
        ] {
            let catalog = json!({"catalog_complete":true,"modules":[provider]});
            assert_eq!(
                check_provider(&catalog, &CARD_CAPABILITIES),
                Err(RefusalCode::TransferApprovalsUnavailable)
            );
        }
    }
}
