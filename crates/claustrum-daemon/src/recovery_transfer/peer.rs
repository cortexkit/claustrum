//! Giver-side ingress. The background approval worker files cards after admission.
//! Only a collection for an already authorized card can return a seal.

use std::{
    collections::BTreeSet,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    federation::valid_member_id,
    recovery::recovery_key_id,
    recovery_transfer::{
        CollectRequest, ContractError, DecodedMutation, DeliveryContext, MutationAction, Offer,
        PeerReply, Receipt, ReceiptState, Refusal, RefusalBody, RefusalCode, ReplyKind,
        SealedReply, SignedMutation, TRANSFER_SEAL_WINDOW_LIMIT_MS,
    },
    store::EncryptedStore,
    sync_seal,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use subc_protocol::{
    manifest::{ManagementOperation, ManagementOperationKind},
    EnvelopeHeader, Frame,
};
use tokio::{sync::mpsc, time::Instant};

use crate::{
    admin_surface::AdminSurface,
    federation::{
        ingress::{
            carries_bearer, sign_recovery_transfer_reply, OP_RECOVERY_KEY_COLLECT,
            OP_RECOVERY_KEY_REQUEST,
        },
        OutboundClient, RouteCaller, HOME_OP_DEADLINE,
    },
    send_route_result, uniform_not_found, wrap_result, ModuleError, ReadRequest, ReadSurface,
};

use super::{
    approval_pass,
    giving::{
        approvals::Authorization, refusal, Giving, GivingResult, GivingService, MutationResult,
        Release, RequestKey,
    },
    Candidate, EvidenceError, PeerEvidence, Side,
};

#[cfg(test)]
#[path = "peer_tests.rs"]
pub(super) mod tests;

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FencePoint {
    Offer,
    Reserve,
    Receipt,
    Seal,
    Release,
    BeforeAuditAppend,
    AfterAuditAppend,
    AfterReceiveSign,
    BeforeAckSign,
    AfterAckSign,
}

#[cfg(test)]
impl FencePoint {
    pub(super) fn pause(self, peers: &PeerEvidence) {
        let gate = {
            let mut slot = peers.peer_fence_gate.lock().unwrap();
            if slot.as_ref().is_some_and(|(expected, _)| *expected == self) {
                slot.take().map(|(_, gate)| gate)
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            let _ = gate.queued.send(());
            let _ = gate.resume.blocking_recv();
            let _ = gate.done.send(());
        }
    }
}

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, OP_RECOVERY_KEY_REQUEST | OP_RECOVERY_KEY_COLLECT)
}

pub(crate) fn with_operations(mut ops: Vec<ManagementOperation>) -> Vec<ManagementOperation> {
    ops.extend([
        ManagementOperation {
            name: OP_RECOVERY_KEY_REQUEST.into(),
            description: Some(
                "Start, cancel or acknowledge a paired computer's recovery key request.".into(),
            ),
            kind: ManagementOperationKind::Mutate,
        },
        ManagementOperation {
            name: OP_RECOVERY_KEY_COLLECT.into(),
            description: Some(
                "Check for a recovery key offer, read a receipt, or collect an authorized key."
                    .into(),
            ),
            kind: ManagementOperationKind::Query,
        },
    ]);
    ops
}

/// A route can bind more than once for the same computer. Limit by attested member,
/// not by route or caller-provided identity, and release the slot on timeout too.
#[derive(Default)]
pub(super) struct Refreshes(Mutex<BTreeSet<String>>);

struct Refresh<'a> {
    active: &'a Refreshes,
    member: &'a str,
}

impl Refreshes {
    fn enter<'a>(&'a self, member: &'a str) -> Option<Refresh<'a>> {
        self.0
            .lock()
            .ok()?
            .insert(member.to_owned())
            .then(|| Refresh {
                active: self,
                member,
            })
    }
}

impl Drop for Refresh<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.0.lock() {
            active.remove(self.member);
        }
    }
}

enum Request {
    Mutate(Box<DecodedMutation>),
    Collect(CollectRequest),
}

impl Request {
    fn decode(method: &str, params: &Value, request: &[u8]) -> Result<Self, ContractError> {
        if carries_bearer(params) {
            return Err(ContractError::Invalid);
        }
        #[derive(Deserialize)]
        struct Wire<'a> {
            #[serde(borrow)]
            params: &'a RawValue,
        }
        let wire: Wire<'_> = serde_json::from_slice(request).map_err(|_| ContractError::Invalid)?;
        match method {
            OP_RECOVERY_KEY_REQUEST => SignedMutation::decode(wire.params.get().as_bytes())
                .map(|mutation| Self::Mutate(Box::new(mutation))),
            OP_RECOVERY_KEY_COLLECT => {
                CollectRequest::decode(wire.params.get().as_bytes()).map(Self::Collect)
            }
            _ => Err(ContractError::Invalid),
        }
    }
}

enum Error {
    Refused(RefusalBody),
    Unavailable,
}

impl From<RefusalBody> for Error {
    fn from(body: RefusalBody) -> Self {
        Self::Refused(body)
    }
}

impl From<RefusalCode> for Error {
    fn from(code: RefusalCode) -> Self {
        refusal(code).into()
    }
}

impl Error {
    fn body(self) -> Value {
        match self {
            Self::Refused(error) => json!(PeerReply::Error(Refusal { error })),
            Self::Unavailable => json!({"error":{"code":"home_unavailable","class":"transient"}}),
        }
    }
}

fn eligibility(error: EvidenceError) -> Error {
    match error {
        EvidenceError::Unavailable => Error::Unavailable,
        EvidenceError::Ineligible => RefusalCode::NotFound.into(),
        other => approval_pass::evidence_refusal(other).into(),
    }
}

pub(crate) fn serve<'a>(
    writer: &'a mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    surface: &'a ReadSurface,
    admin: &'a AdminSurface,
    caller: &'a RouteCaller,
    request: &'a ReadRequest,
    raw: &'a [u8],
) -> Pin<Box<impl Future<Output = Result<(), ModuleError>> + 'a>> {
    Box::pin(async move {
        let RouteCaller::Member(member) = caller else {
            return send_route_result(writer, header, uniform_not_found()).await;
        };
        let outbound = admin.home().outbound();
        let answer = serve_peer(
            &surface.recovery_transfer_peers,
            surface.store(),
            outbound,
            member,
            request,
            raw,
        )
        .await;
        send_route_result(writer, header, wrap_result(answer)).await
    })
}

async fn serve_peer(
    peers: &Arc<PeerEvidence>,
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    member: &str,
    request: &ReadRequest,
    raw: &[u8],
) -> Value {
    let deadline = Instant::now() + HOME_OP_DEADLINE;
    let work = async {
        if !valid_member_id(member) {
            return Err(RefusalCode::NotFound.into());
        }
        let request =
            Request::decode(&request.method, &request.params, raw).map_err(
                |error| match error {
                    ContractError::Version => RefusalCode::TransferVersion,
                    _ => RefusalCode::InvalidParams,
                },
            )?;
        if let Request::Mutate(mutation) = &request {
            if mutation.body().receiver.computer != member {
                return Err(RefusalCode::NotFound.into());
            }
        }
        let _slot = peers
            .peer_refreshes
            .enter(member)
            .ok_or(Error::Unavailable)?;
        let outbound = outbound.ok_or(Error::Unavailable)?;
        let giving = peers.giving().ok_or(RefusalCode::StoreError)?;
        Peer {
            peers,
            store,
            outbound,
            member,
            giving,
            deadline,
        }
        .run(request)
        .await
    };
    let result = tokio::time::timeout_at(deadline, work).await;
    if Instant::now() >= deadline {
        return Error::Unavailable.body();
    }
    match result {
        Ok(Ok(reply)) => json!(PeerReply::Kind(Box::new(reply))),
        Ok(Err(error)) => error.body(),
        Err(_) => Error::Unavailable.body(),
    }
}

struct Peer<'a> {
    peers: &'a Arc<PeerEvidence>,
    store: &'a Arc<EncryptedStore>,
    outbound: &'a OutboundClient,
    member: &'a str,
    giving: Arc<GivingService>,
    deadline: Instant,
}

impl Peer<'_> {
    async fn run(self, request: Request) -> Result<ReplyKind, Error> {
        let observed = self.giving.sample()?;
        let current = self
            .peers
            .refresh(
                self.store.clone(),
                self.outbound,
                Side::Giver,
                self.member,
                self.deadline,
            )
            .await
            .map_err(eligibility)?;
        match request {
            Request::Mutate(mutation) => self
                .mutate(current, *mutation, observed)
                .await
                .map(ReplyKind::Receipt),
            Request::Collect(CollectRequest::Offer { recovery_key_id }) => self
                .offer(current, recovery_key_id)
                .await
                .map(ReplyKind::Offer),
            Request::Collect(CollectRequest::Poll {
                process_id,
                request_id,
                request_sha256,
                nonce,
                card_id,
            }) => {
                self.poll(
                    current,
                    process_id,
                    RequestKey {
                        id: request_id,
                        digest: request_sha256,
                    },
                    nonce,
                    card_id,
                )
                .await
            }
        }
    }

    async fn offer(self, current: Candidate, recovery_key_id: String) -> Result<Offer, Error> {
        let process_id = self.giving.try_with_giving(|state, now| {
            let process = state.process_id();
            current
                .binding_digest(process, &recovery_key_id)
                .map_err(binding_refusal)?;
            let process = process.to_owned();
            state.check_offer_capacity(self.member, now)?;
            Ok(process)
        })?;
        approval_pass::admission(
            self.peers,
            self.store,
            self.outbound,
            current.clone(),
            self.deadline,
        )
        .await?;
        let fence = self.fence(current);
        Ok(self
            .giving
            .on_blocking(move |state, _| {
                #[cfg(test)]
                FencePoint::Offer.pause(&fence.peers);
                let now = fence.check()?;
                state.check_offer_capacity(&fence.current.peer().computer, now)?;
                let sender_binding_sha256 = fence
                    .current
                    .binding_digest(&process_id, &recovery_key_id)
                    .map_err(binding_refusal)?;
                Ok(Offer {
                    process_id,
                    sender: fence.current.own().clone(),
                    receiver: fence.current.peer().clone(),
                    fleet_id: fence.current.fleet().to_owned(),
                    recovery_key_id,
                    sender_binding_sha256,
                    issued_at_ms: now.wall_ms,
                })
            })
            .await?)
    }

    async fn mutate(
        self,
        current: Candidate,
        mutation: DecodedMutation,
        observed: super::clock::TimeSample,
    ) -> Result<Receipt, Error> {
        current
            .check_mutation_identity(self.member, &mutation)
            .map_err(eligibility)?;
        let body = mutation.body();
        let admission_needed = self.giving.try_with_giving(|state, now| {
            state.check_process(&body.process_id)?;
            if state.known_request(&body.request_id, now) {
                return Ok(false);
            }
            if body.action != MutationAction::Start {
                current
                    .check_mutation_names(&mutation)
                    .map_err(binding_refusal)?;
                return Ok(false);
            }
            current
                .check_start(self.member, state.process_id(), &mutation)
                .map_err(binding_refusal)?;
            state.check_offer_capacity(self.member, now)?;
            Ok(true)
        })?;
        let admission = if admission_needed {
            Some(
                approval_pass::admission(
                    self.peers,
                    self.store,
                    self.outbound,
                    current.clone(),
                    self.deadline,
                )
                .await?,
            )
        } else {
            None
        };
        let fence = self.fence(current);
        let giving = self.giving;
        let answer = tokio::task::spawn_blocking(move || {
            giving.admit_with(
                &fence.store,
                &fence.current.peer().computer,
                fence.current.peer_public(),
                &mutation,
                admission,
                |state, _| {
                    if mutation.body().action == MutationAction::Start {
                        state.check_live_binding(&mutation.body().request_id, &fence.current)?;
                    }
                    // This is the last check before reserving, after waiting for the giver
                    // lock and reading the local withdrawal obligations.
                    #[cfg(test)]
                    FencePoint::Reserve.pause(&fence.peers);
                    Ok((observed, fence.check()?))
                },
            )
        })
        .await
        .map_err(|_| RefusalCode::StoreError)??;
        Ok(match answer {
            MutationResult::Reserved { receipt, .. } | MutationResult::Existing(receipt) => receipt,
        })
    }

    async fn poll(
        self,
        current: Candidate,
        process: String,
        key: RequestKey,
        nonce: String,
        card_id: Option<String>,
    ) -> Result<ReplyKind, Error> {
        let fence = self.fence(current.clone());
        let first = key.clone();
        let first_nonce = nonce.clone();
        let first_process = process.clone();
        let receipt = self
            .giving
            .on_blocking(move |state, _| {
                #[cfg(test)]
                FencePoint::Receipt.pause(&fence.peers);
                let now = fence.check()?;
                let receipt = state.poll(
                    &fence.current.peer().computer,
                    &first_process,
                    &first,
                    &first_nonce,
                    now,
                )?;
                state.check_live_binding(&first.id, &fence.current)?;
                Ok(receipt)
            })
            .await?;
        if receipt.state != ReceiptState::Approved {
            return Ok(ReplyKind::Receipt(receipt));
        }
        let Some(signers) = approval_pass::live_signer_evidence(
            self.peers,
            self.store,
            self.outbound,
            &current,
            self.deadline,
        )
        .await
        else {
            return Err(Error::Unavailable);
        };
        let fence = self.fence(current);
        Ok(self
            .giving
            .on_blocking(move |state, now| {
                let checked_at = fence.check()?;
                let receipt = state.poll(
                    &fence.current.peer().computer,
                    &process,
                    &key,
                    &nonce,
                    checked_at,
                )?;
                if receipt.state != ReceiptState::Approved {
                    return Ok(ReplyKind::Receipt(receipt));
                }
                let Some(approval) = state.authorization(&key, checked_at) else {
                    state.fail_open(&key, RefusalCode::TransferApprovalInvalid, checked_at);
                    return Err(refusal(RefusalCode::TransferApprovalInvalid));
                };
                if let Err(code) = state
                    .check_live_binding(&key.id, &fence.current)
                    .map_err(|error| error.code)
                    .and_then(|_| {
                        signers.check_desktop(&fence.store, &fence.current, &approval.allow.route)
                    })
                    .and_then(|_| signers.check_phone(&approval.allow.route))
                    .and_then(|_| approval.recheck(&signers.signers, checked_at))
                {
                    if code != RefusalCode::TransferApprovalsUnavailable {
                        state.fail_open(&key, code, now);
                    }
                    return Err(refusal(code));
                }
                if card_id.as_deref() != Some(&approval.card_id) {
                    return Ok(ReplyKind::Receipt(receipt));
                }

                let sealed = match fence.seal(state, &key, &approval, nonce, checked_at) {
                    Ok(sealed) => sealed,
                    Err(error) => {
                        if error.code != RefusalCode::TransferExpired {
                            state.fail_open(&key, error.code, checked_at);
                        }
                        return Err(error);
                    }
                };
                // Recheck local registration and the observed roster after the work
                // of sealing and signing, under the same lock that orders cancellation.
                let final_check = || {
                    #[cfg(test)]
                    FencePoint::Release.pause(&fence.peers);
                    approval.recheck(
                        &signers.signers,
                        fence.giving.sample().map_err(|error| error.code)?,
                    )?;
                    signers.check_desktop(&fence.store, &fence.current, &approval.allow.route)?;
                    if Instant::now() >= fence.deadline {
                        return Err(RefusalCode::TransferExpired);
                    }
                    let final_at = fence.check().map_err(|error| error.code)?;
                    signers.check_phone(&approval.allow.route)?;
                    Ok(final_at)
                };
                match state.mark_released(
                    &key,
                    &approval.card_id,
                    checked_at,
                    sealed.context.expires_at_ms,
                    final_check,
                )? {
                    Release::Sealed => Ok(ReplyKind::Sealed(sealed)),
                    Release::SealWindowEnded => Ok(ReplyKind::Receipt(receipt)),
                }
            })
            .await?)
    }

    fn fence(&self, current: Candidate) -> Fence {
        Fence {
            peers: self.peers.clone(),
            store: self.store.clone(),
            outbound: self.outbound.clone(),
            current,
            giving: self.giving.clone(),
            deadline: self.deadline,
        }
    }
}

fn binding_refusal(error: EvidenceError) -> RefusalBody {
    refusal(match error {
        EvidenceError::Ineligible => RefusalCode::NotFound,
        EvidenceError::Unavailable => RefusalCode::StoreError,
        other => approval_pass::evidence_refusal(other),
    })
}

struct Fence {
    peers: Arc<PeerEvidence>,
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    current: Candidate,
    giving: Arc<GivingService>,
    deadline: Instant,
}

impl Fence {
    fn check(&self) -> Result<super::clock::TimeSample, RefusalBody> {
        self.peers
            .check_current(&self.store, &self.outbound, Side::Giver, &self.current)
            .map_err(binding_refusal)?;
        if Instant::now() >= self.deadline {
            return Err(refusal(RefusalCode::StoreError));
        }
        self.giving.sample()
    }

    fn seal(
        &self,
        state: &mut Giving,
        key: &RequestKey,
        approval: &Authorization,
        nonce: String,
        now: super::clock::TimeSample,
    ) -> GivingResult<SealedReply> {
        let (body, remaining) = state.delivery_request(key, now)?;
        let window = remaining
            .as_millis()
            .min(u128::from(TRANSFER_SEAL_WINDOW_LIMIT_MS));
        let expires_at_ms = u64::try_from(window)
            .ok()
            .filter(|window| *window != 0)
            .and_then(|window| now.wall_ms.checked_add(window))
            .ok_or_else(|| refusal(RefusalCode::TransferExpired))?;
        let context = DeliveryContext {
            v: DeliveryContext::VERSION.to_owned(),
            process_id: body.process_id.clone(),
            request_id: key.id.clone(),
            request_sha256: key.digest.clone(),
            statement_sha256: approval.prepared.statement.sha256().to_string(),
            card_id: approval.card_id.clone(),
            sender: body.sender.clone(),
            receiver: body.receiver.clone(),
            fleet_id: body.fleet_id.clone(),
            recovery_key_id: body.recovery_key_id.clone(),
            nonce,
            issued_at_ms: now.wall_ms,
            expires_at_ms,
        };
        #[cfg(test)]
        FencePoint::Seal.pause(&self.peers);
        let kept = self
            .store
            .read_confirmed_recovery_key()
            .map_err(|_| refusal(RefusalCode::TransferKeyUnavailable))?
            .filter(|kept| recovery_key_id(kept) == body.recovery_key_id)
            .ok_or_else(|| refusal(RefusalCode::TransferKeyUnavailable))?;
        let aad = context
            .aad()
            .map_err(|_| refusal(RefusalCode::StoreError))?;
        let public = body
            .receive_key()
            .map_err(|_| refusal(RefusalCode::InvalidParams))?;
        let sealed = sync_seal::seal(&public, kept.expose(), &aad)
            .map_err(|_| refusal(RefusalCode::StoreError))?;
        let mut reply = SealedReply {
            context,
            encapsulation_b64url: URL_SAFE_NO_PAD.encode(sealed.encapsulation),
            ciphertext_b64url: URL_SAFE_NO_PAD.encode(sealed.ciphertext),
            signature_b64url: String::new(),
        };
        sign_recovery_transfer_reply(&self.store, &body.sender_key_id, &mut reply)
            .map_err(refusal)?;
        Ok(reply)
    }
}
