//! Outbound carrier and validation for the receiving vault.

use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    federation::{is_lower_hex_16_bytes, valid_member_id},
    recovery::{recovery_key_id, RecoveryKey},
    recovery_transfer::{
        decode_card_statement, transfer_card, within_transfer_skew, AnswerAt, CardBinding,
        CollectRequest, MutationAction, Offer, PeerReply, Receipt, RefusalCode, ReplyKind,
        RequestBody, SealedReply, SignedMutation, Statement,
    },
    secret::{Secret, SecretBytes},
    signing::key_id_for_public,
    store::EncryptedStore,
    sync_seal::{self, PrivateKey},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use tokio::time::Instant;

use crate::federation::{
    hub_binding::transfer_local_facts,
    ingress::{OP_RECOVERY_KEY_COLLECT, OP_RECOVERY_KEY_REQUEST},
    management_surface,
    remote_read::fed_provider_module,
    sign_recovery_transfer_request, OutboundClient, OutboundError, RouteCall,
    CONSUMER_FACING_DEADLINE,
};

use super::{
    clock::TimeSample, giving::refusal, receiving::Failure, Candidate, EvidenceError, PeerEvidence,
    Side,
};

#[derive(Clone)]
pub(crate) struct ReceivingPeer {
    evidence: Weak<PeerEvidence>,
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    #[cfg(test)]
    pub(super) offer_wall: Option<u64>,
}

pub(crate) struct VerifiedOffer {
    pub(super) candidate: Candidate,
    pub(super) offer: Offer,
}

impl VerifiedOffer {
    pub(crate) fn offered(&self) -> &Offer {
        &self.offer
    }

    pub(crate) fn names_match_here(&self) -> bool {
        self.offer.sender.name == self.candidate.peer().name
            && self.offer.receiver.name == self.candidate.own().name
    }
}

impl ReceivingPeer {
    pub(crate) fn new(
        evidence: &Arc<PeerEvidence>,
        store: Arc<EncryptedStore>,
        client: OutboundClient,
    ) -> Self {
        Self {
            evidence: Arc::downgrade(evidence),
            store,
            client,
            #[cfg(test)]
            offer_wall: None,
        }
    }

    pub(super) fn store(&self) -> &EncryptedStore {
        &self.store
    }

    #[cfg(test)]
    fn with_sample_clock<T>(&self, f: impl FnOnce(&super::clock::SampleClock) -> T) -> Option<T> {
        let receiving = self.evidence.upgrade()?.receiving()?;
        receiving.sample_clock.get().map(f)
    }

    pub(super) fn now(&self) -> Option<TimeSample> {
        #[cfg(test)]
        if let Some(now) = self.with_sample_clock(super::clock::SampleClock::sample) {
            return Some(now);
        }
        TimeSample::now()
    }

    pub(super) fn request_id(&self, random: &SystemRandom) -> Result<String, Failure> {
        #[cfg(test)]
        if let Some(id) = self.with_sample_clock(super::clock::SampleClock::request_id) {
            return Ok(id);
        }
        random_id(random)
    }

    pub(crate) async fn offer(&self, from: &str, expected: &str) -> Result<VerifiedOffer, Failure> {
        if !valid_member_id(from) || !is_lower_hex_16_bytes(expected) {
            return Err(Failure::Peer(refusal(RefusalCode::InvalidParams)));
        }
        let candidate = self.fresh(from).await?;
        let call = collect(CollectRequest::Offer {
            recovery_key_id: expected.to_owned(),
        });
        let sent = self.now().ok_or(Failure::Store)?;
        #[cfg(test)]
        let sent = TimeSample {
            wall_ms: self.offer_wall.unwrap_or(sent.wall_ms),
            ..sent
        };
        let answer = self
            .call(from, call, sent.elapsed + CONSUMER_FACING_DEADLINE)
            .await;
        let peer = self.clone();
        let expected = expected.to_owned();
        tokio::task::spawn_blocking(move || {
            peer.check(&candidate)?;
            let now = peer.now().ok_or(Failure::Store)?;
            #[cfg(test)]
            let now = TimeSample {
                wall_ms: peer.offer_wall.unwrap_or(now.wall_ms),
                ..now
            };
            if !sent.within_short_limit(now, CONSUMER_FACING_DEADLINE) {
                return Err(Failure::SenderUnavailable);
            }
            let ReplyKind::Offer(offer) = answer? else {
                return Err(Failure::InvalidReply);
            };
            candidate
                .check_offer(&offer, &expected)
                .map_err(Failure::from_evidence)?;
            if !within_transfer_skew(now.wall_ms, offer.issued_at_ms) {
                return Err(Failure::Peer(refusal(RefusalCode::TransferClock)));
            }
            Ok(VerifiedOffer { candidate, offer })
        })
        .await
        .map_err(|_| Failure::Store)?
    }

    pub(crate) async fn fresh(&self, from: &str) -> Result<Candidate, Failure> {
        self.evidence
            .upgrade()
            .ok_or(Failure::SenderChanged)?
            .refresh(
                self.store.clone(),
                &self.client,
                Side::Receiver,
                from,
                Instant::now() + CONSUMER_FACING_DEADLINE,
            )
            .await
            .map_err(|error| match error {
                EvidenceError::Unavailable => Failure::SenderUnavailable,
                _ => Failure::from_evidence(error),
            })
    }

    pub(super) fn check(&self, frozen: &Candidate) -> Result<(), Failure> {
        self.evidence
            .upgrade()
            .ok_or(Failure::SenderChanged)?
            .check_current(&self.store, &self.client, Side::Receiver, frozen)
            .map_err(Failure::from_evidence)
    }

    pub(super) fn sign(
        &self,
        frozen: &Candidate,
        body: &RequestBody,
    ) -> Result<SignedMutation, Failure> {
        self.check(frozen)?;
        let signed =
            sign_recovery_transfer_request(&self.store, body).map_err(Failure::from_evidence)?;
        #[cfg(test)]
        self.pause(super::peer::FencePoint::AfterReceiveSign);
        self.check(frozen)?;
        Ok(signed)
    }

    pub(super) fn sign_ack(&self, body: &RequestBody) -> Result<SignedMutation, Failure> {
        let current = transfer_local_facts(&self.store).map_err(|_| Failure::Store)?;
        if body.action != MutationAction::Ack
            || current.removed
            || current.member != body.receiver.computer
            || current.fleet != body.fleet_id
            || current.public_key_id != body.receiver_key_id
        {
            return Err(Failure::SenderChanged);
        }
        #[cfg(test)]
        self.pause(super::peer::FencePoint::BeforeAckSign);
        let signed =
            sign_recovery_transfer_request(&self.store, body).map_err(Failure::from_evidence)?;
        #[cfg(test)]
        self.pause(super::peer::FencePoint::AfterAckSign);
        if transfer_local_facts(&self.store).map_err(|_| Failure::Store)? != current {
            return Err(Failure::SenderChanged);
        }
        Ok(signed)
    }

    #[cfg(test)]
    pub(super) fn pause(&self, point: super::peer::FencePoint) {
        if let Some(evidence) = self.evidence.upgrade() {
            point.pause(&evidence);
        }
    }

    pub(super) async fn call(
        &self,
        from: &str,
        call: Call,
        deadline: Instant,
    ) -> Result<ReplyKind, Failure> {
        self.call_guarded(from, call, deadline, || true)
            .await?
            .ok_or(Failure::Store)
    }

    pub(super) async fn call_guarded(
        &self,
        from: &str,
        call: Call,
        deadline: Instant,
        allow_send: impl FnOnce() -> bool,
    ) -> Result<Option<ReplyKind>, Failure> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(Failure::SenderUnavailable)?;
        let route = RouteCall {
            target: management_surface(&fed_provider_module(from)),
            prelude: None,
            request: json!({"method":call.method,"params":call.params}),
        };
        // The outbound client allocates a new correlation ID for every call,
        // including a poll on an already-open route.
        match self
            .client
            .call_raw_when(&format!("home:{from}"), route, left, allow_send)
            .await
        {
            Ok(bytes) => bytes.as_ref().map(decode_reply).transpose(),
            Err(error) => Err(carrier_refusal(error)),
        }
    }
}

pub(super) struct Call {
    pub(super) method: &'static str,
    pub(super) params: Value,
}

pub(super) fn collect(params: CollectRequest) -> Call {
    Call {
        method: OP_RECOVERY_KEY_COLLECT,
        params: json!(params),
    }
}

pub(super) fn mutate(params: &SignedMutation) -> Call {
    Call {
        method: OP_RECOVERY_KEY_REQUEST,
        params: json!(params),
    }
}

pub(super) fn random_id(random: &SystemRandom) -> Result<String, Failure> {
    let mut bytes = [0; 16];
    random.fill(&mut bytes).map_err(|_| Failure::Store)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn receive_key(random: &SystemRandom) -> Result<PrivateKey, Failure> {
    let mut x25519 = Secret::new([0; sync_seal::X25519_LEN]).into_inner();
    let mut ml_kem = Secret::new([0; sync_seal::ML_KEM_SEED_LEN]).into_inner();
    random.fill(x25519.as_mut()).map_err(|_| Failure::Store)?;
    random.fill(ml_kem.as_mut()).map_err(|_| Failure::Store)?;
    PrivateKey::from_seed(&x25519, &ml_kem).map_err(|_| Failure::Store)
}

pub(super) fn receive_public(private: &PrivateKey) -> Result<Vec<u8>, Failure> {
    let public = private.public_key().map_err(|_| Failure::Store)?;
    Ok([public.ml_kem_768.as_slice(), public.x25519.as_slice()].concat())
}

impl VerifiedOffer {
    pub(super) fn start_body(
        self,
        public: &[u8],
        id: String,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> (Candidate, RequestBody) {
        let offer = self.offer;
        let body = RequestBody {
            v: RequestBody::VERSION.to_owned(),
            action: MutationAction::Start,
            request_id: id,
            process_id: offer.process_id,
            sender_binding_sha256: offer.sender_binding_sha256,
            sender: offer.sender,
            receiver: offer.receiver,
            fleet_id: offer.fleet_id,
            sender_key_id: key_id_for_public(self.candidate.peer_public()),
            receiver_key_id: self.candidate.material.local.public_key_id.clone(),
            recovery_key_id: offer.recovery_key_id,
            issued_at_ms,
            expires_at_ms,
            receive_key_b64url: Some(URL_SAFE_NO_PAD.encode(public)),
            request_sha256: None,
        };
        (self.candidate, body)
    }
}

pub(super) fn decode_reply(bytes: &SecretBytes) -> Result<ReplyKind, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wrapped<'a> {
        #[serde(borrow)]
        result: &'a RawValue,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Error<'a> {
        #[serde(borrow)]
        error: &'a RawValue,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ErrorBody {
        code: String,
        class: String,
    }

    let raw = bytes.expose();
    let is_object =
        |bytes: &[u8]| bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{');
    let wire = match serde_json::from_slice::<Wrapped<'_>>(raw) {
        Ok(wrapped) if is_object(raw) => wrapped.result.get().as_bytes(),
        _ => raw,
    };
    match PeerReply::decode(wire) {
        Ok(PeerReply::Kind(reply)) => Ok(*reply),
        Ok(PeerReply::Error(error)) => Err(Failure::Peer(error.error)),
        Err(_) => {
            // These availability errors are outside the transfer's typed reply union.
            if is_object(wire) {
                if let Ok(error) = serde_json::from_slice::<Error<'_>>(wire) {
                    let error = error.error.get().as_bytes();
                    if is_object(error) {
                        if let Ok(error) = serde_json::from_slice::<ErrorBody>(error) {
                            return Err(wire_refusal(&error.code, Some(&error.class)));
                        }
                    }
                }
            }
            Err(Failure::InvalidReply)
        }
    }
}

fn wire_refusal(code: &str, class: Option<&str>) -> Failure {
    match code {
        "fed_not_exposed" => Failure::UpdateNeeded,
        "home_unavailable" | "vault_locked" if class == Some("transient") => {
            Failure::SenderUnavailable
        }
        code if code.starts_with("fed_") => Failure::SenderUnavailable,
        _ => Failure::InvalidReply,
    }
}

fn carrier_refusal(error: OutboundError) -> Failure {
    let (code, class) = match &error {
        OutboundError::Unavailable(_) => return Failure::SenderUnavailable,
        OutboundError::Refused { code, .. } => (code, None),
        OutboundError::ModuleRefused { code, refusal, .. } => (
            code,
            refusal.as_ref().and_then(|body| {
                body.get("error")
                    .unwrap_or(body)
                    .get("class")
                    .and_then(Value::as_str)
            }),
        ),
    };
    match code.as_str() {
        "not_found" => Failure::Peer(refusal(RefusalCode::NotFound)),
        "invalid_params" => Failure::Peer(refusal(RefusalCode::InvalidParams)),
        code => wire_refusal(code, class),
    }
}

pub(super) struct Card {
    pub(super) id: String,
    pub(super) statement: Statement,
    pub(super) expires_at_ms: u64,
    pub(super) answer_at: AnswerAt,
}

impl Card {
    pub(super) fn check(
        receipt: &Receipt,
        body: &RequestBody,
        request_digest: &str,
        receive_digest: &str,
    ) -> Result<Self, Failure> {
        let encoded = receipt
            .statement_b64url
            .as_ref()
            .ok_or(Failure::InvalidReply)?;
        let statement = decode_card_statement(encoded).map_err(|_| Failure::InvalidReply)?;
        CardBinding {
            request_id: &body.request_id,
            sender: &body.sender,
            receiver: &body.receiver,
            fleet_id: &body.fleet_id,
            recovery_key_id: &body.recovery_key_id,
            receive_key_sha256: receive_digest,
            request_sha256: request_digest,
        }
        .check(&statement, body.issued_at_ms, body.expires_at_ms)
        .map_err(|_| Failure::InvalidReply)?;
        let expires_at_ms = transfer_card(&statement)
            .ok_or(Failure::InvalidReply)?
            .expires_at_ms;
        Ok(Self {
            id: receipt.card_id.clone().ok_or(Failure::InvalidReply)?,
            statement,
            expires_at_ms,
            answer_at: receipt.answer_at.ok_or(Failure::InvalidReply)?,
        })
    }

    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.id == other.id
            && self.statement.bytes() == other.statement.bytes()
            && self.answer_at == other.answer_at
    }
}

pub(super) struct Poll {
    pub(super) nonce: String,
    pub(super) card_id: Option<String>,
    pub(super) sent: TimeSample,
}

pub(super) fn check_receipt(
    receipt: &Receipt,
    body: &RequestBody,
    digest: &str,
    poll: Option<&Poll>,
) -> Result<(), Failure> {
    if receipt.process_id == body.process_id
        && receipt.request_id == body.request_id
        && receipt.request_sha256 == digest
        && receipt.nonce.as_deref() == poll.map(|p| p.nonce.as_str())
    {
        Ok(())
    } else {
        Err(Failure::InvalidReply)
    }
}

pub(super) struct ExpectedSeal<'a> {
    pub(super) start: &'a RequestBody,
    pub(super) digest: &'a str,
    pub(super) card: &'a Card,
    pub(super) poll: &'a Poll,
    pub(super) sender_public: &'a [u8; 32],
}

impl ExpectedSeal<'_> {
    /// `None` drops an unusably late delivery without ending the live request.
    pub(super) fn open(
        &self,
        reply: SealedReply,
        private: &PrivateKey,
        now: TimeSample,
    ) -> Result<Option<RecoveryKey>, Failure> {
        let body = self.start;
        let context = &reply.context;
        let aad = context.aad().map_err(|_| Failure::InvalidReply)?;
        let window = context.expires_at_ms - context.issued_at_ms;
        if !self.poll.sent.within_short_limit(
            now,
            CONSUMER_FACING_DEADLINE.min(Duration::from_millis(window)),
        ) {
            return Ok(None);
        }
        if context.process_id != body.process_id
            || context.request_id != body.request_id
            || context.request_sha256 != self.digest
            || context.sender != body.sender
            || context.receiver != body.receiver
            || context.fleet_id != body.fleet_id
            || context.recovery_key_id != body.recovery_key_id
            || context.nonce != self.poll.nonce
            || context.card_id != self.card.id
            || self.poll.card_id.as_deref() != Some(&self.card.id)
            || context.statement_sha256 != self.card.statement.sha256()
            || context.expires_at_ms > body.expires_at_ms
            || !within_transfer_skew(now.wall_ms, context.issued_at_ms)
        {
            return Err(Failure::InvalidReply);
        }
        reply
            .verify(self.sender_public)
            .map_err(|_| Failure::InvalidReply)?;
        let sealed = sync_seal::Sealed {
            encapsulation: URL_SAFE_NO_PAD
                .decode(&reply.encapsulation_b64url)
                .map_err(|_| Failure::InvalidReply)?
                .try_into()
                .map_err(|_| Failure::InvalidReply)?,
            ciphertext: URL_SAFE_NO_PAD
                .decode(&reply.ciphertext_b64url)
                .map_err(|_| Failure::InvalidReply)?,
        };
        let plaintext = sync_seal::open(private, &sealed.encapsulation, &sealed.ciphertext, &aad)
            .map_err(|_| Failure::InvalidReply)?;
        let recovery = RecoveryKey::new(
            plaintext
                .as_ref()
                .try_into()
                .map_err(|_| Failure::InvalidReply)?,
        );
        if recovery_key_id(&recovery) != body.recovery_key_id {
            return Err(Failure::InvalidReply);
        }
        Ok(Some(recovery))
    }
}
