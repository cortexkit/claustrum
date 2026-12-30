//! Require one local confirmation and a fresh requester read before signing.

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery_transfer::{not_too_far_ahead, transfer_card},
    store::{approver_key::TransferText, EncryptedStore},
};
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::{
    access_cingulate::Cingulate,
    federation::{OutboundClient, OutboundError, HOME_OP_DEADLINE},
};

use super::{
    approvals::{giving_question_text, DesktopProof, Record, State},
    clock::TimeSample,
    giving::{
        approvals::{Job, Step},
        Giving, GivingService, RequestKey,
    },
    PeerEvidence, Side,
};

// THRESHOLD: The vault's requester read must still be fresh just before signing.
const TRANSFER_SIGN_READ_LIMIT: Duration = Duration::from_millis(1_500);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    NotSignable,
    ApprovalsUnavailable,
    Store,
    RouteClosed,
}

pub(crate) struct Check {
    giving: Arc<GivingService>,
    peers: Arc<PeerEvidence>,
    outbound: Option<OutboundClient>,
    store: Arc<EncryptedStore>,
    text: TransferText,
    job: Job,
    generation: u64,
    machine: String,
    question: String,
}

impl Check {
    pub(crate) async fn begin(
        peers: Arc<PeerEvidence>,
        outbound: Option<OutboundClient>,
        store: Arc<EncryptedStore>,
        machine: String,
        text: TransferText,
    ) -> Result<Self, Refusal> {
        let giving = peers.giving().ok_or(Refusal::NotSignable)?;
        let checked = Arc::clone(&store);
        let keeper = Arc::clone(&giving);
        let (text, job, generation, machine, question) = tokio::task::spawn_blocking(move || {
            let card = transfer_card(text.statement()).ok_or(Refusal::NotSignable)?;
            if card.sender.machine_id != machine {
                return Err(Refusal::NotSignable);
            }
            let (own, other) = card.short_ids();
            let question = giving_question_text(&own, &other, &card.receiver.name)
                .ok_or(Refusal::NotSignable)?;
            let key = RequestKey {
                id: card.request_id.clone(),
                digest: card.request_sha256.clone(),
            };
            let job = keeper
                .with_giving(|state, now| {
                    Ok(not_too_far_ahead(now.wall_ms, text.issued_at_ms())
                        .then(|| {
                            state.desktop_job(
                                &key,
                                text.statement().bytes(),
                                text.fingerprint(),
                                now,
                            )
                        })
                        .flatten())
                })
                .map_err(|_| Refusal::Store)?
                .ok_or(Refusal::NotSignable)?;
            let held = checked.approver_key(&machine).map_err(|_| Refusal::Store)?;
            if !held.is_some_and(|held| held.registered && held.fingerprint == text.fingerprint()) {
                return Err(Refusal::NotSignable);
            }
            let generation = match job.prepared.evidence.candidate() {
                Some(candidate) => candidate.local_generation(),
                #[cfg(test)]
                None => checked
                    .recovery_transfer_generation()
                    .map_err(|_| Refusal::Store)?,
                #[cfg(not(test))]
                None => return Err(Refusal::NotSignable),
            };
            Ok((text, job, generation, machine, question))
        })
        .await
        .map_err(|_| Refusal::Store)??;
        Ok(Self {
            giving,
            peers,
            outbound,
            store,
            text,
            job,
            generation,
            machine,
            question,
        })
    }

    pub(crate) fn question(&self) -> &str {
        &self.question
    }

    pub(crate) async fn sign(
        self,
        route_live: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Vec<u8>, Refusal> {
        if !route_live() {
            return Err(Refusal::RouteClosed);
        }
        let outbound = self
            .outbound
            .as_ref()
            .ok_or(Refusal::ApprovalsUnavailable)?;
        if let Some(frozen) = self.job.prepared.evidence.candidate() {
            let fresh = self
                .peers
                .refresh(
                    Arc::clone(&self.store),
                    outbound,
                    Side::Giver,
                    &frozen.peer().computer,
                    Instant::now() + HOME_OP_DEADLINE,
                )
                .await
                .map_err(|_| Refusal::NotSignable)?;
            if &fresh != frozen {
                return Err(Refusal::NotSignable);
            }
        }
        if !route_live() {
            return Err(Refusal::RouteClosed);
        }
        let Step::Read(filed, card_id) = &self.job.step else {
            return Err(Refusal::NotSignable);
        };
        let params = json!({"elicitation_id": card_id});
        let cingulate = Cingulate::new(outbound);
        let sent = self.giving.sample().map_err(|_| Refusal::Store)?;
        let reply = cingulate
            .transfer_call(
                "consent.get",
                params,
                sent.elapsed + TRANSFER_SIGN_READ_LIMIT,
            )
            .await;
        check_read_age(sent, self.giving.sample().map_err(|_| Refusal::Store)?)?;
        let value = requester_reply(reply)?;
        if !Record::live(
            &value,
            &self.job.key,
            Some(card_id),
            self.text.statement(),
            &filed.payload,
        )
        .is_some_and(|record| record.state == State::Pending)
        {
            return Err(Refusal::NotSignable);
        }
        let card_id = card_id.clone();
        tokio::task::spawn_blocking(move || self.sign_pending(sent, &card_id, &route_live))
            .await
            .map_err(|_| Refusal::Store)?
    }

    fn check_pending(
        &self,
        state: &mut Giving,
        route_live: &dyn Fn() -> bool,
    ) -> Result<TimeSample, Refusal> {
        if !route_live() {
            return Err(Refusal::RouteClosed);
        }
        if let Some(frozen) = self.job.prepared.evidence.candidate() {
            let outbound = self.outbound.as_ref().ok_or(Refusal::NotSignable)?;
            self.peers
                .check_observed_current(outbound, Side::Giver, frozen)
                .map_err(|_| Refusal::NotSignable)?;
        }
        let now = self.giving.sample().map_err(|_| Refusal::Store)?;
        if !state.desktop_job_is_current(&self.job, self.text.fingerprint(), now)
            || !not_too_far_ahead(now.wall_ms, self.text.issued_at_ms())
        {
            return Err(Refusal::NotSignable);
        }
        Ok(now)
    }

    fn sign_pending(
        &self,
        sent: TimeSample,
        card_id: &str,
        route_live: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, Refusal> {
        #[cfg(test)]
        let done = {
            let gate = self.peers.desktop_sign_gate.lock().unwrap().take();
            gate.map(|gate| {
                let _ = gate.queued.send(());
                let _ = gate.resume.blocking_recv();
                gate.done
            })
        };
        // Take the giver lock before the store writer, as when reserving a request.
        // This orders cancellation, observed answers and competing signatures.
        let signed = self
            .giving
            .with_giving(|state, _| Ok(self.sign_while_locked(state, sent, card_id, route_live)))
            .map_err(|_| Refusal::Store)?;
        #[cfg(test)]
        if let Some(done) = done {
            let _ = done.send(());
        }
        signed
    }

    fn sign_while_locked(
        &self,
        state: &mut Giving,
        sent: TimeSample,
        card_id: &str,
        route_live: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, Refusal> {
        self.check_pending(state, route_live)?;
        let mut last_check = Ok(());
        let signed = self
            .store
            .sign_transfer_text_while_live(&self.machine, &self.text, self.generation, || {
                last_check = self
                    .check_pending(state, route_live)
                    .and_then(|now| check_read_age(sent, now));
                last_check.is_ok()
            })
            .map_err(|_| Refusal::Store)?;
        last_check?;
        let signed = signed.ok().flatten().ok_or(Refusal::NotSignable)?;
        if self
            .store
            .recovery_transfer_generation()
            .map_err(|_| Refusal::Store)?
            != self.generation
        {
            return Err(Refusal::NotSignable);
        }
        let held = self
            .store
            .approver_key(&self.machine)
            .map_err(|_| Refusal::Store)?;
        if !held.is_some_and(|held| held.registered && held.fingerprint == self.text.fingerprint())
        {
            return Err(Refusal::NotSignable);
        }
        let now = self.check_pending(state, route_live)?;
        let proof = DesktopProof {
            envelope_b64url: URL_SAFE_NO_PAD.encode(self.text.bytes()),
            fingerprint: self.text.fingerprint().to_owned(),
        };
        if !state.keep_desktop_proof(&self.job.key, card_id, proof, now) {
            return Err(Refusal::NotSignable);
        }
        Ok(signed.input)
    }
}

#[cfg(test)]
pub(crate) struct TestGate {
    pub(crate) queued: tokio::sync::oneshot::Sender<()>,
    pub(crate) resume: tokio::sync::oneshot::Receiver<()>,
    pub(crate) done: tokio::sync::oneshot::Sender<()>,
}

fn check_read_age(sent: TimeSample, now: TimeSample) -> Result<(), Refusal> {
    sent.within_short_limit(now, TRANSFER_SIGN_READ_LIMIT)
        .then_some(())
        .ok_or(Refusal::ApprovalsUnavailable)
}

fn requester_reply(reply: Result<Value, OutboundError>) -> Result<Value, Refusal> {
    let refused = |code: Option<&str>| match code {
        Some("elicitation_not_found") => Refusal::NotSignable,
        _ => Refusal::ApprovalsUnavailable,
    };
    match reply {
        Ok(value) if value.get("error").is_some() || value.get("code").is_some() => Err(refused(
            value
                .pointer("/error/code")
                .and_then(Value::as_str)
                .or_else(|| value["code"].as_str()),
        )),
        Ok(value) => Ok(value),
        Err(OutboundError::ModuleRefused { code, .. }) => Err(refused(Some(&code))),
        Err(_) => Err(Refusal::ApprovalsUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_transfer_sign_read_is_fresh_just_under_1500_ms_including_sleep() {
        let sent = TimeSample {
            wall_ms: 10_000,
            elapsed: Instant::now(),
        };
        let deadline = 1_500;
        for (elapsed, wall, expected) in [
            (deadline - 1, 0, true),
            (deadline, 0, false),
            (deadline + 1, 0, false),
            (0, deadline - 1, true),
            (0, deadline, false),
            (0, deadline + 1, false),
            (0, -1, false),
        ] {
            let now = TimeSample {
                wall_ms: sent.wall_ms.checked_add_signed(wall).unwrap(),
                elapsed: sent.elapsed + Duration::from_millis(elapsed.try_into().unwrap()),
            };
            assert_eq!(check_read_age(sent, now).is_ok(), expected);
        }
    }

    #[test]
    fn recovery_transfer_question_only_shortens_the_name() {
        assert_eq!(
            giving_question_text("12345678", "98765432", "  ✈\u{fe0f} Desk  ").as_deref(),
            Some("Give the recovery key to ✈ Desk (98765432)?")
        );
        assert!(giving_question_text("12345678", "98765432", " \u{fe0f}\u{034f} ").is_none());
        let own = "1".repeat(32);
        let other = "2".repeat(32);
        let long = "a".repeat(200);
        let question = giving_question_text(&own, &other, &long).unwrap();
        let abbreviated = "a".repeat(
            200 - giving_question_text(&own, &other, "…")
                .unwrap()
                .chars()
                .count(),
        );
        assert_eq!(
            question,
            format!("Give the recovery key to {abbreviated}… ({other}) from {own}?")
        );
        assert_eq!(question.chars().count(), 200);
    }
}
