use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use credentials_core::{
    recovery::recovery_key_id,
    recovery_transfer::{CardBinding, DeliveryContext, Offer, Receipt, SealedReply},
    secret::SecretBytes,
    signing::key_id_for_public,
    sync_seal,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::time::Instant;

use crate::{federation::OutboundClient, tests::scoped_rig_with_db};

use super::{
    super::{roster::Computer, LocalFacts, Material, PeerEvidence},
    *,
};

include!("receiving_local_checks_tests.rs");

const WALL: u64 = 1_800_000_000_000;
const BOOT: &str = "00000000000000000000000000000009";

#[test]
fn start_ids_keep_256_entries_and_never_evict_early() {
    let mut ids = StartTimes::default();
    let at = |ms| TimeSample {
        wall_ms: WALL + ms,
        elapsed: Instant::now(),
    };
    let first = at(0);
    for i in 0..256 {
        assert!(ids.present(&format!("{i:032x}"), first).is_ok());
    }
    let full = format!("{:032x}", 256);
    let oldest = format!("{:032x}", 0);
    let before = TimeSample {
        wall_ms: WALL + 3_600_001,
        elapsed: first.elapsed + Duration::from_millis(3_599_999),
    };
    assert!(matches!(ids.present(&full, before), Err(Failure::Busy)));
    assert_eq!(ids.observation(&oldest, before), Some((true, None)));
    assert!(matches!(
        ids.present(&oldest, before),
        Err(Failure::InvalidStart)
    ));
    assert_eq!(ids.observation(&oldest, before), None);
    ids.finish_question(&oldest, first, StartTiming::Handoff(before));
    assert_eq!(ids.observation(&oldest, before), None);
    let end = TimeSample {
        elapsed: before.elapsed + Duration::from_millis(1),
        ..before
    };
    assert_eq!(ids.observation(&format!("{:032x}", 1), end), None);
    assert!(ids.present(&full, end).is_ok());
}

#[test]
fn start_timing_uses_elapsed_age_after_the_wall_clock_goes_back() {
    let mut ids = StartTimes::default();
    let accepted = TimeSample {
        wall_ms: WALL,
        elapsed: Instant::now(),
    };
    assert!(ids.present(BOOT, accepted).is_ok());
    let handoff = TimeSample {
        wall_ms: WALL + 500,
        elapsed: accepted.elapsed + Duration::from_millis(9),
    };
    ids.finish_question(BOOT, accepted, StartTiming::Handoff(handoff));
    let after = TimeSample {
        wall_ms: WALL - 1,
        elapsed: accepted.elapsed + Duration::from_millis(12),
    };
    assert_eq!(ids.observation(BOOT, after), Some((false, Some(3))));
    assert_eq!(
        ids.observation(
            BOOT,
            TimeSample {
                wall_ms: WALL + 521,
                ..after
            }
        ),
        Some((false, Some(21)))
    );
}

struct Fixture {
    now: TimeSample,
    peer: ReceivingPeer,
    frozen: Candidate,
    signing_pem: String,
    kept: RecoveryKey,
    _root: credentials_core::test_support::TestTempDir,
}

impl Fixture {
    fn new() -> Self {
        let (_, _, store, _, root) = scoped_rig_with_db(140);
        let evidence = Arc::new(PeerEvidence::default());
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signing_key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let public: [u8; 32] = signing_key.public_key().as_ref().try_into().unwrap();
        let endpoint = |number: u128, name: &str| Computer {
            endpoint: Endpoint {
                computer: format!("fed-computer:{number:032x}"),
                machine_id: format!("{:032x}", number + 10),
                name: name.to_owned(),
            },
            raw_name: name.to_owned(),
        };
        let own = endpoint(1, "Receiver here");
        let peer = endpoint(2, "Sender here");
        let frozen = Candidate {
            generation: 1,
            material: Material {
                local: LocalFacts {
                    generation: 1,
                    member: own.endpoint.computer.clone(),
                    fleet: "3".repeat(32),
                    public_key_id: key_id_for_public(&public),
                    removed: false,
                    recovery_key_id: None,
                },
                own,
                peer,
                pairing: "pair".to_owned(),
                peer_public: public,
                peer_key_version: 1,
            },
        };
        Self {
            now: TimeSample {
                wall_ms: WALL,
                elapsed: Instant::now(),
            },
            peer: ReceivingPeer::new(
                &evidence,
                store,
                OutboundClient::new(root.join("connection.json"), None),
            ),
            frozen,
            signing_pem: format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                STANDARD.encode(der.as_ref())
            ),
            kept: RecoveryKey::new([9; 32]),
            _root: root,
        }
    }

    fn at(&self, wall: i64, elapsed: u64) -> TimeSample {
        TimeSample {
            wall_ms: WALL.checked_add_signed(wall).unwrap(),
            elapsed: self.now.elapsed + Duration::from_millis(elapsed),
        }
    }

    fn offer(&self) -> Offer {
        Offer {
            process_id: "2".repeat(32),
            sender_binding_sha256: "1".repeat(64),
            sender: Endpoint {
                name: "Sender there".to_owned(),
                ..self.frozen.peer().clone()
            },
            receiver: Endpoint {
                name: "Receiver there".to_owned(),
                ..self.frozen.own().clone()
            },
            fleet_id: self.frozen.fleet().to_owned(),
            recovery_key_id: recovery_key_id(&self.kept),
            issued_at_ms: WALL,
        }
    }

    fn live(&self, id: u128) -> Live {
        let private = receiving_peer::receive_key(&SystemRandom::new())
            .unwrap_or_else(|_| panic!("private key"));
        let public =
            receiving_peer::receive_public(&private).unwrap_or_else(|_| panic!("public key"));
        let offer = VerifiedOffer {
            candidate: self.frozen.clone(),
            offer: self.offer(),
        };
        let (clock, times) = RequestClock::at_signing(self.now).unwrap();
        let (frozen, body) = offer.start_body(
            &public,
            format!("{id:032x}"),
            times.issued_at_ms,
            times.expires_at_ms,
        );
        let envelope = body.sign(&self.signing_pem).unwrap();
        Live::new(
            Arc::new(TurnToken::default()),
            self.peer.clone(),
            Prepared {
                request_digest: sha256(&body.canonical_bytes().unwrap()),
                receive_digest: sha256(&public),
                frozen,
                body,
                envelope,
                private,
                signed: self.now,
                clock,
            },
            Carrier::Admin,
        )
    }

    fn receipt(live: &Live, state: ReceiptState) -> Receipt {
        let card = CardBinding {
            request_id: &live.body.request_id,
            sender: &live.body.sender,
            receiver: &live.body.receiver,
            fleet_id: &live.body.fleet_id,
            recovery_key_id: &live.body.recovery_key_id,
            receive_key_sha256: &live.receive_digest,
            request_sha256: &live.request_digest,
        }
        .build(
            live.body.issued_at_ms - 119_000,
            live.body.issued_at_ms - 59_000,
        )
        .unwrap();
        Receipt {
            process_id: live.body.process_id.clone(),
            request_id: live.body.request_id.clone(),
            request_sha256: live.request_digest.clone(),
            nonce: None,
            state,
            card_id: Some("first card".into()),
            statement_b64url: Some(URL_SAFE_NO_PAD.encode(card.bytes())),
            answer_at: Some(AnswerAt {
                phone: false,
                local_desktop: true,
            }),
            reason: None,
        }
    }

    fn seal(&self, live: &Live, poll: &Poll, key: &RecoveryKey, window: u64) -> SealedReply {
        seal_for(
            live,
            key,
            context_for(live, poll, window),
            &self.signing_pem,
        )
    }
}

fn context_for(live: &Live, poll: &Poll, window: u64) -> DeliveryContext {
    let card = live.card.as_ref().unwrap();
    DeliveryContext {
        v: DeliveryContext::VERSION.to_owned(),
        process_id: live.body.process_id.clone(),
        request_id: live.body.request_id.clone(),
        request_sha256: live.request_digest.clone(),
        statement_sha256: card.statement.sha256().to_string(),
        card_id: card.id.clone(),
        sender: live.body.sender.clone(),
        receiver: live.body.receiver.clone(),
        fleet_id: live.body.fleet_id.clone(),
        recovery_key_id: live.body.recovery_key_id.clone(),
        nonce: poll.nonce.clone(),
        issued_at_ms: poll.sent.wall_ms + 900,
        expires_at_ms: poll.sent.wall_ms + 900 + window,
    }
}

fn seal_for(live: &Live, key: &RecoveryKey, context: DeliveryContext, signer: &str) -> SealedReply {
    let sealed = sync_seal::seal(
        &live.body.receive_key().unwrap(),
        key.expose(),
        &context.aad().unwrap(),
    )
    .unwrap();
    let mut reply = SealedReply {
        context,
        encapsulation_b64url: URL_SAFE_NO_PAD.encode(sealed.encapsulation),
        ciphertext_b64url: URL_SAFE_NO_PAD.encode(sealed.ciphertext),
        signature_b64url: String::new(),
    };
    reply.sign(signer).unwrap();
    reply
}

#[test]
fn receiver_offer_matches_both_identities_but_uses_the_givers_names() {
    let f = Fixture::new();
    let offer = f.offer();
    assert!(f.frozen.check_offer(&offer, &offer.recovery_key_id).is_ok());
    for (replace_sender, replace_computer) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let mut changed = offer.clone();
        let end = if replace_sender {
            &mut changed.sender
        } else {
            &mut changed.receiver
        };
        if replace_computer {
            end.computer = format!("fed-computer:{}", "f".repeat(32));
        } else {
            end.machine_id = "f".repeat(32);
        }
        assert_eq!(
            f.frozen.check_offer(&changed, &offer.recovery_key_id),
            Err(EvidenceError::ReplyInvalid)
        );
    }
    let a = f.live(1);
    let b = f.live(2);
    assert!(a.body.sender == offer.sender && a.body.receiver == offer.receiver);
    assert_ne!(a.body.receive_key_b64url, b.body.receive_key_b64url);
    assert_eq!(a.body.expires_at_ms - a.body.issued_at_ms, 3_600_000);
}

#[test]
fn a_start_is_resent_unchanged_only_before_the_120_second_cutoff() {
    let f = Fixture::new();
    let mut live = f.live(1);
    let work = |live: &Live, next, now| live.work(next, now, Duration::from_secs(3)).ok().flatten();
    let start = work(&live, Next::Start, f.now).unwrap();
    let unknown = || Err(Failure::Peer(refusal(RefusalCode::TransferRequestUnknown)));
    assert!(matches!(
        live.apply(Next::Start, None, Err(Failure::SenderUnavailable), f.now),
        Ok((Next::Poll, Pace::Backoff))
    ));
    assert!(matches!(
        live.apply(Next::Poll, None, unknown(), f.at(119_999, 1)),
        Ok((Next::Resend, Pace::Normal))
    ));
    let resend = work(&live, Next::Resend, f.at(119_999, 1)).unwrap();
    assert_eq!(resend.call.params, start.call.params);
    assert_eq!(resend.budget, Duration::from_millis(1));
    assert!(work(&live, Next::Resend, f.at(120_000, 1)).is_none());
    assert!(work(&live, Next::Resend, f.at(-1, 1)).is_none());
    assert!(matches!(
        live.apply(Next::Poll, None, unknown(), f.at(1, 120_000)),
        Err(End::Failed(Failure::SenderUnavailable))
    ));
    let clock = || Err(Failure::Peer(refusal(RefusalCode::TransferClock)));
    assert!(matches!(
        live.apply(Next::Resend, None, clock(), f.now),
        Err(End::Failed(Failure::SenderUnavailable))
    ));
    assert!(matches!(
        live.apply(Next::Start, None, clock(), f.now),
        Err(End::Failed(Failure::Peer(_)))
    ));
}

#[test]
fn only_a_poll_outlasts_a_passing_failure_of_the_giver() {
    let f = Fixture::new();
    let answer = |code| Err(Failure::Peer(refusal(code)));
    for (code, passes) in [
        (RefusalCode::StoreError, true),
        (RefusalCode::TransferApprovalsUnavailable, true),
        (RefusalCode::TransferApprovalInvalid, false),
        (RefusalCode::TransferExpired, false),
        (RefusalCode::TransferCapacity, false),
    ] {
        let mut live = f.live(1);
        let step = live.apply(Next::Poll, None, answer(code), f.now);
        if passes {
            assert!(matches!(step, Ok((Next::Poll, Pace::Backoff))), "{code:?}");
            assert!(live.private.is_some());
        } else {
            assert!(
                matches!(step, Err(End::Failed(Failure::Peer(_)))),
                "{code:?}"
            );
        }
        // Nothing is waiting at the giver when it refuses the start itself.
        assert!(matches!(
            live.apply(Next::Start, None, answer(code), f.now),
            Err(End::Failed(Failure::Peer(_)))
        ));
    }
}

#[test]
fn receiver_poll_delay_doubles_to_thirty_and_resets_on_a_reply() {
    let mut backoff = Backoff::new();
    assert_eq!(backoff.delay(Pace::Normal), Duration::from_secs(2));
    for seconds in [2, 4, 8, 16, 30, 30] {
        assert_eq!(backoff.delay(Pace::Backoff), Duration::from_secs(seconds));
    }
    assert_eq!(backoff.delay(Pace::Now), Duration::ZERO);
    assert_eq!(backoff.delay(Pace::Backoff), Duration::from_secs(2));
}

#[test]
fn receiver_checks_statement_names_and_never_switches_a_bound_card() {
    let f = Fixture::new();
    let mut live = f.live(1);
    let mut wrong = Fixture::receipt(&live, ReceiptState::Waiting);
    let mut sender = live.body.sender.clone();
    sender.name = "Wrong name".to_owned();
    let statement = CardBinding {
        request_id: &live.body.request_id,
        sender: &sender,
        receiver: &live.body.receiver,
        fleet_id: &live.body.fleet_id,
        recovery_key_id: &live.body.recovery_key_id,
        receive_key_sha256: &live.receive_digest,
        request_sha256: &live.request_digest,
    }
    .build(WALL, WALL + 1_000)
    .unwrap();
    wrong.statement_b64url = Some(URL_SAFE_NO_PAD.encode(statement.bytes()));
    assert!(matches!(
        live.apply(Next::Start, None, Ok(ReplyKind::Receipt(wrong)), f.now),
        Err(End::Failed(Failure::InvalidReply))
    ));
    let receipt = Fixture::receipt(&live, ReceiptState::Waiting);
    assert!(matches!(
        live.apply(
            Next::Start,
            None,
            Ok(ReplyKind::Receipt(receipt.clone())),
            f.now
        ),
        Ok((Next::Poll, Pace::Normal))
    ));
    assert!(live.attempt.report.phase == Phase::Waiting);
    assert_eq!(live.attempt.report.expires_at_ms, WALL - 59_000);
    let mut replaced = receipt;
    replaced.card_id = Some("second card".into());
    assert!(matches!(
        live.apply(Next::Poll, None, Ok(ReplyKind::Receipt(replaced)), f.now),
        Err(End::Failed(Failure::InvalidReply))
    ));
}

#[test]
fn receiver_drops_a_seal_after_sleep_and_requires_the_fresh_poll_and_key() {
    let f = Fixture::new();
    let mut live = f.live(1);
    let approved = Fixture::receipt(&live, ReceiptState::Approved);
    assert!(matches!(
        live.apply(Next::Start, None, Ok(ReplyKind::Receipt(approved)), f.now),
        Ok((Next::Poll, Pace::Now))
    ));
    assert!(live.attempt.report.phase == Phase::Approved);
    let poll = |live: &Live, now| {
        live.work(Next::Poll, now, Duration::from_secs(3))
            .ok()
            .flatten()
            .unwrap()
            .poll
            .unwrap()
    };
    let old = poll(&live, f.now);
    let delayed = f.seal(&live, &old, &f.kept, 10_000);
    let awake = f.at(11_000, 1);
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&old),
            Ok(ReplyKind::Sealed(delayed.clone())),
            awake
        ),
        Ok((Next::Poll, Pace::Normal))
    ));
    assert!(live.private.is_some() && live.delivery.is_none());

    let fresh = poll(&live, awake);
    assert_ne!(fresh.nonce, old.nonce);
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&fresh),
            Ok(ReplyKind::Sealed(delayed)),
            awake
        ),
        Ok((Next::Poll, Pace::Normal))
    ));
    let correct = f.seal(&live, &fresh, &f.kept, 800);
    let wrong_key = f.seal(&live, &fresh, &RecoveryKey::new([7; 32]), 800);
    let mut wrong_aad = correct.clone();
    wrong_aad.context.expires_at_ms -= 1;
    wrong_aad.sign(&f.signing_pem).unwrap();
    let mut wrong_name = correct.clone();
    wrong_name.context.sender.name = "Other sender".to_owned();
    wrong_name.sign(&f.signing_pem).unwrap();
    let mut wrong_signature = correct.clone();
    wrong_signature.signature_b64url = URL_SAFE_NO_PAD.encode([0; 64]);
    for bad in [wrong_key, wrong_aad, wrong_name, wrong_signature] {
        assert!(matches!(
            live.apply(Next::Poll, Some(&fresh), Ok(ReplyKind::Sealed(bad)), awake),
            Err(End::Failed(Failure::InvalidReply))
        ));
    }
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&fresh),
            Ok(ReplyKind::Sealed(correct.clone())),
            f.at(11_800, 1)
        ),
        Ok((Next::Poll, Pace::Normal))
    ));
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&fresh),
            Ok(ReplyKind::Sealed(correct)),
            f.at(11_799, 1)
        ),
        Ok((Next::Hold, Pace::Normal))
    ));
    assert!(live.attempt.report.phase == Phase::Approved);
    assert!(live.private.is_none());
    assert_eq!(live.delivery.as_ref(), Some(&f.kept));
}

#[test]
fn receiver_a_process_change_or_missing_operation_ends_the_attempt() {
    let f = Fixture::new();
    let mut live = f.live(1);
    let changed = Failure::Peer(refusal(RefusalCode::TransferProcessChanged));
    assert!(matches!(
        live.apply(Next::Poll, None, Err(changed), f.now),
        Err(End::Failed(Failure::Peer(RefusalBody {
            code: RefusalCode::TransferProcessChanged,
            ..
        })))
    ));
    assert!(matches!(
        live.apply(Next::Resend, None, Err(Failure::UpdateNeeded), f.now),
        Err(End::Failed(Failure::UpdateNeeded))
    ));
}

#[test]
fn malformed_peer_replies_are_not_unanswered_calls() {
    let raw = |bytes: &[u8]| receiving_peer::decode_reply(&SecretBytes::new(bytes.to_vec()));
    let f = Fixture::new();
    let reply = serde_json::to_string(&ReplyKind::Offer(f.offer())).unwrap();
    assert!(matches!(raw(reply.as_bytes()), Ok(ReplyKind::Offer(_))));
    let duplicate = reply.replacen("{", "{\"kind\":\"offer\",", 1);
    let duplicate_wrapper = format!("{{\"result\":{reply},\"result\":{reply}}}");
    for invalid in [duplicate.as_bytes(), duplicate_wrapper.as_bytes(), b"{"] {
        assert!(matches!(raw(invalid), Err(Failure::InvalidReply)));
    }
    assert!(matches!(
        raw(br#"{"result":{"error":{"code":"home_unavailable","class":"transient"}}}"#),
        Err(Failure::SenderUnavailable)
    ));
    assert!(matches!(
        raw(br#"{"error":{"code":"vault_locked","class":"transient"}}"#),
        Err(Failure::SenderUnavailable)
    ));
    assert!(matches!(
        raw(br#"{"error":{"code":"fed_not_exposed","class":"permanent"}}"#),
        Err(Failure::UpdateNeeded)
    ));
    assert!(matches!(
        raw(br#"{"error":{"code":"not_found","class":"permanent"}}"#),
        Err(Failure::Peer(RefusalBody {
            code: RefusalCode::NotFound,
            ..
        }))
    ));
}

#[test]
fn four_unconfirmed_cancels_fit_and_a_late_end_keeps_the_latest_report() {
    let f = Fixture::new();
    let mut state = State::default();
    let mut pending = Vec::new();
    for id in 1..=4 {
        let mut live = f.live(id);
        let token = live.identity.clone();
        let id = live.body.request_id.clone();
        // An accepted delivery and its receiver slot are both lost on cancel.
        live.delivery = Some(f.kept.clone());
        live.attempt.report.phase = Phase::Approved;
        assert!(state.install(live, f.now, BOOT).is_ok());
        assert!(matches!(
            state.cancel(&id, Carrier::Desktop, f.now),
            Err(Failure::Unknown)
        ));
        let Ok((CancelOutcome::Cancelling(report), Some(work))) =
            state.cancel(&id, Carrier::Admin, f.now)
        else {
            panic!("cancellation")
        };
        assert!(report.phase == Phase::Approved && report.cancel_unconfirmed);
        let body = super::super::local::cancel_body(CancelOutcome::Cancelling(report));
        assert_eq!(body["result"], "cancelling");
        assert_eq!(body["transfer"]["state"], "approved");
        assert_eq!(body["transfer"]["reason"], "cancel_unconfirmed");
        assert!(state.active(&token).is_none());
        assert!(state.live.is_none());
        pending.push(work);
    }
    assert!(matches!(
        state.install(f.live(5), f.now, BOOT),
        Err(Failure::Busy)
    ));
    let first = &pending[0];
    let confirmed = state.finish_cancel(first, f.now).unwrap();
    assert!(confirmed.phase == Phase::Cancelled && !confirmed.cancel_unconfirmed);
    let body = super::super::local::cancel_body(CancelOutcome::Cancelled(confirmed));
    assert_eq!(body["result"], "cancelled");
    assert_eq!(body["transfer"]["state"], "cancelled");
    assert!(body["transfer"]["reason"].is_null());
    let Ok((outcome @ CancelOutcome::AlreadyFinal(_), None)) =
        state.cancel(&first.start.request_id, Carrier::Admin, f.now)
    else {
        panic!("a confirmed cancellation is final");
    };
    assert_eq!(
        super::super::local::cancel_body(outcome)["result"],
        "already_final"
    );

    let next = f.live(5);
    let latest = next.body.request_id.clone();
    let next_token = next.identity.clone();
    assert!(state.install(next, f.now, BOOT).is_ok());
    let second = &pending[1];
    state.finish_cancel(second, f.now).unwrap();
    assert_eq!(state.latest.as_ref(), Some(&latest));
    assert!(state.find(&latest).unwrap().report.phase == Phase::Requesting);
    assert!(state.active(&next_token).is_some());
    let saved = f
        .peer
        .store()
        .recovery_transfer_progress()
        .unwrap()
        .unwrap();
    assert_eq!(saved.request_id, latest);
    assert_eq!(
        saved.state,
        credentials_core::store::RecoveryTransferProgressState::Requesting
    );
}

#[test]
fn only_the_last_four_receiver_finals_fit() {
    let f = Fixture::new();
    let mut state = State::default();
    for id in 1..=5 {
        let live = f.live(id);
        let token = live.identity.clone();
        assert!(state.install(live, f.now, BOOT).is_ok());
        state.finish(&token, End::Declined, f.now);
    }
    assert!(state.find(&format!("{:032x}", 1)).is_none());
    for id in 2..=5 {
        assert!(state.find(&format!("{id:032x}")).unwrap().report.phase == Phase::Declined);
    }
}

#[test]
fn receiver_final_is_retained_just_under_an_hour() {
    let f = Fixture::new();
    let live = f.live(1);
    let id = live.body.request_id.clone();
    let token = live.identity.clone();
    let mut state = State::default();
    assert!(state.install(live, f.now, BOOT).is_ok());
    state.finish(&token, End::Expired, f.now);
    state.prune(f.at(3_599_999, 1));
    assert!(state.find(&id).is_some());
    state.prune(f.at(3_600_000, 1));
    assert!(state.find(&id).is_none());
}

#[test]
fn receiver_restart_uses_only_the_saved_phase_and_deadline_even_with_the_same_boot_id() {
    use credentials_core::store::RecoveryTransferProgressState as Saved;

    let f = Fixture::new();
    let live = f.live(1);
    let id = live.body.request_id.clone();
    let signed_end = live.body.expires_at_ms;
    let service = ReceivingService::new(BOOT.to_owned());
    let store = f.peer.store();
    let statement = Fixture::receipt(&live, ReceiptState::Approved);
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, f.now, BOOT).is_ok());
    drop(state);
    let (report, progress) = service.latest_status(store).ok().unwrap();
    let report = super::super::local::transfer_body(&report.unwrap());
    assert_eq!(report["expires_at_ms"], signed_end);
    assert_eq!(report["state"], "requesting");
    assert!(report["answer_at"].is_null());
    assert_eq!(
        progress.unwrap(),
        serde_json::json!({"request_id": id, "state": "requesting", "expires_at_ms": signed_end})
    );

    let mut state = service.lock().ok().unwrap();
    let live = state.live.as_mut().unwrap();
    assert!(live
        .apply(Next::Start, None, Ok(ReplyKind::Receipt(statement)), f.now)
        .is_ok());
    let giver_end = live.attempt.report.expires_at_ms;
    assert_eq!(giver_end, WALL - 59_000);
    drop(state);
    let (report, progress) = service.latest_status(store).ok().unwrap();
    let report = super::super::local::transfer_body(&report.unwrap());
    assert_eq!(report["expires_at_ms"], giver_end);
    assert_eq!(report["state"], "approved");
    assert_eq!(
        report["answer_at"],
        serde_json::json!({"phone": false, "local_desktop": true})
    );
    assert_eq!(
        progress.unwrap(),
        serde_json::json!({"request_id": id, "state": "approved", "expires_at_ms": giver_end})
    );

    let reopened = ReceivingService::new(BOOT.to_owned());
    assert_eq!(
        reopened.progress(store).ok().flatten().unwrap(),
        serde_json::json!({
            "request_id": id, "state": "interrupted", "code": "recovery_transfer_interrupted", "expires_at_ms": signed_end,
        })
    );
    assert!(reopened.report(None).ok().flatten().is_none());
    assert!(store
        .update_recovery_transfer_progress(&id, Saved::Committing, giver_end, None)
        .unwrap());
    assert_eq!(
        reopened.progress(store).ok().flatten().unwrap(),
        serde_json::json!({
            "request_id": id, "state": "unfinished", "code": "recovery_change_unfinished", "expires_at_ms": giver_end,
        })
    );
    assert!(store
        .update_recovery_transfer_progress(&id, Saved::Stored, giver_end, None)
        .unwrap());
    assert_eq!(
        reopened.progress(store).ok().flatten().unwrap(),
        serde_json::json!({
            "request_id": id, "state": "stored", "expires_at_ms": giver_end,
        })
    );
}

#[test]
fn receiver_keeps_an_unsaved_final_past_the_hour_only_until_a_new_record() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut state = State::default();
        let live = f.live(1);
        let token = live.identity.clone();
        let id = live.body.request_id.clone();
        let store = f.peer.store();
        assert!(state.install(live, f.now, BOOT).is_ok());
        let sql = rusqlite::Connection::open(f._root.join("store.db")).unwrap();
        sql.execute_batch(
            "CREATE TRIGGER refuse_final BEFORE UPDATE ON settings
            WHEN NEW.name = 'recovery.transfer_progress'
            BEGIN SELECT RAISE(ABORT, 'fixture refuses final progress'); END;",
        )
        .unwrap();
        let expected = if cancel {
            let Ok((_, Some(work))) = state.cancel(&id, Carrier::Admin, f.now) else {
                panic!("cancel not accepted")
            };
            state.finish_cancel(&work, f.now).unwrap();
            Phase::Cancelled
        } else {
            state.finish(&token, End::Declined, f.now);
            Phase::Declined
        };
        assert!(state.active(&token).is_none());
        let past_retention = f.at(3_600_001, 3_600_001);
        state.prune(past_retention);
        assert!(state.find(&id).unwrap().report.phase == expected);
        let restarted = ReceivingService::new(BOOT.to_owned());
        assert_eq!(
            restarted.progress(store).ok().flatten().unwrap()["state"],
            "interrupted"
        );
        sql.execute_batch("DROP TRIGGER refuse_final;").unwrap();
        assert!(state.install(f.live(2), past_retention, BOOT).is_ok());
        assert!(state.find(&id).is_none());
    }
}

fn poll(live: &Live, sent: TimeSample) -> Poll {
    live.work(Next::Poll, sent, CONSUMER_FACING_DEADLINE)
        .ok()
        .flatten()
        .unwrap()
        .poll
        .unwrap()
}

fn receive_card(live: &mut Live, state: ReceiptState, now: TimeSample) {
    let receipt = Fixture::receipt(live, state);
    assert!(matches!(
        live.apply(Next::Start, None, Ok(ReplyKind::Receipt(receipt)), now),
        Ok((Next::Poll, _))
    ));
}

#[test]
fn receiver_refuses_a_second_install_and_keeps_driving_the_first() {
    let f = Fixture::new();
    let mut state = State::default();
    let first = f.live(1);
    let first_id = first.body.request_id.clone();
    let first_token = first.identity.clone();
    let second = f.live(2);
    let second_id = second.body.request_id.clone();
    assert!(state.install(first, f.now, BOOT).is_ok());
    assert!(matches!(
        state.install(second, f.now, BOOT),
        Err(Failure::Busy)
    ));
    assert!(state.find(&second_id).is_none());
    assert_eq!(state.latest.as_deref(), Some(first_id.as_str()));
    assert_eq!(
        f.peer
            .store()
            .recovery_transfer_progress()
            .unwrap()
            .unwrap()
            .request_id,
        first_id
    );
    let first = state.active(&first_token).unwrap();
    receive_card(first, ReceiptState::Waiting, f.now);
    assert!(first.attempt.report.phase == Phase::Waiting);
}

#[test]
fn receiver_rejects_a_waiting_receipt_for_the_same_already_approved_card() {
    let f = Fixture::new();
    let mut live = f.live(1);
    receive_card(&mut live, ReceiptState::Approved, f.now);
    let poll = poll(&live, f.now);
    let mut receipt = Fixture::receipt(&live, ReceiptState::Waiting);
    receipt.nonce = Some(poll.nonce.clone());
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&poll),
            Ok(ReplyKind::Receipt(receipt)),
            f.now
        ),
        Err(End::Failed(Failure::InvalidReply))
    ));
}

#[test]
fn receiver_rejects_requesting_and_delivered_after_entering_the_waiting_loop() {
    let f = Fixture::new();
    for reply_state in [ReceiptState::Requesting, ReceiptState::Delivered] {
        let mut live = f.live(1);
        receive_card(&mut live, ReceiptState::Waiting, f.now);
        let poll = poll(&live, f.now);
        let receipt = Receipt {
            process_id: live.body.process_id.clone(),
            request_id: live.body.request_id.clone(),
            request_sha256: live.request_digest.clone(),
            nonce: Some(poll.nonce.clone()),
            state: reply_state,
            card_id: None,
            statement_b64url: None,
            answer_at: None,
            reason: None,
        };
        assert!(matches!(
            live.apply(
                Next::Poll,
                Some(&poll),
                Ok(ReplyKind::Receipt(receipt)),
                f.now
            ),
            Err(End::Failed(Failure::InvalidReply))
        ));
    }
}

#[test]
fn receiver_cancels_the_poll_identity_and_discards_a_late_seal() {
    let f = Fixture::new();
    let service = ReceivingService::new(BOOT.to_owned());
    let mut live = f.live(1);
    receive_card(&mut live, ReceiptState::Approved, f.now);
    let poll = poll(&live, f.now);
    let late = f.seal(&live, &poll, &f.kept, 1_000);
    let token = live.identity.clone();
    let id = live.body.request_id.clone();
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, f.now, BOOT).is_ok());
    assert!(matches!(
        state.cancel(&id, Carrier::Admin, f.now),
        Ok((CancelOutcome::Cancelling(_), Some(_)))
    ));
    assert!(token.stopped.load(Ordering::Acquire));
    assert!(state.live.is_none());
    let next = f.live(2);
    let next_token = next.identity.clone();
    assert!(state.install(next, f.now, BOOT).is_ok());
    drop(state);

    assert!(service
        .after_step(
            &token,
            Next::Poll,
            Some(&poll),
            f.now,
            CONSUMER_FACING_DEADLINE,
            Ok(Some(ReplyKind::Sealed(late))),
        )
        .is_none());
    let mut state = service.lock().ok().unwrap();
    let next = state.active(&next_token).unwrap();
    assert!(next.attempt.report.phase == Phase::Requesting && next.delivery.is_none());
    assert!(state.find(&id).unwrap().report.cancel_unconfirmed);
}

#[test]
fn receiver_rejects_a_seal_bound_to_another_statement_on_the_same_card() {
    let f = Fixture::new();
    let mut live = f.live(1);
    receive_card(&mut live, ReceiptState::Approved, f.now);
    let poll = poll(&live, f.now);
    let mut context = context_for(&live, &poll, 1_000);
    let other_statement = CardBinding {
        request_id: &live.body.request_id,
        sender: &live.body.sender,
        receiver: &live.body.receiver,
        fleet_id: &live.body.fleet_id,
        recovery_key_id: &live.body.recovery_key_id,
        receive_key_sha256: &live.receive_digest,
        request_sha256: &live.request_digest,
    }
    .build(WALL - 119_000, WALL - 58_999)
    .unwrap();
    context.statement_sha256 = other_statement.sha256().to_string();
    let wrong = seal_for(&live, &f.kept, context, &f.signing_pem);
    let correct = f.seal(&live, &poll, &f.kept, 1_000);
    assert!(matches!(
        live.apply(Next::Poll, Some(&poll), Ok(ReplyKind::Sealed(wrong)), f.now),
        Err(End::Failed(Failure::InvalidReply))
    ));
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&poll),
            Ok(ReplyKind::Sealed(correct)),
            f.now
        ),
        Ok((Next::Hold, _))
    ));
}

#[test]
fn receiver_only_accepts_a_seal_window_ending_within_the_signed_request() {
    let f = Fixture::new();
    let mut live = f.live(1);
    receive_card(&mut live, ReceiptState::Approved, f.now);
    let sent = f.at(3_598_100, 1);
    let poll = poll(&live, sent);
    let outlasts = f.seal(&live, &poll, &f.kept, 1_001);
    let within = f.seal(&live, &poll, &f.kept, 1_000);
    assert_eq!(within.context.expires_at_ms, live.body.expires_at_ms);
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&poll),
            Ok(ReplyKind::Sealed(outlasts)),
            sent
        ),
        Err(End::Failed(Failure::InvalidReply))
    ));
    assert!(matches!(
        live.apply(Next::Poll, Some(&poll), Ok(ReplyKind::Sealed(within)), sent),
        Ok((Next::Hold, _))
    ));
}

#[test]
fn receiver_rejects_a_receipt_with_only_the_request_digest_changed() {
    let f = Fixture::new();
    let mut live = f.live(1);
    let other = f.live(2);
    let poll = poll(&live, f.now);
    let mut receipt = Fixture::receipt(&live, ReceiptState::Waiting);
    receipt.nonce = Some(poll.nonce.clone());
    let mut wrong = receipt.clone();
    wrong.request_sha256 = other.request_digest;
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&poll),
            Ok(ReplyKind::Receipt(wrong)),
            f.now
        ),
        Err(End::Failed(Failure::InvalidReply))
    ));
    assert!(matches!(
        live.apply(
            Next::Poll,
            Some(&poll),
            Ok(ReplyKind::Receipt(receipt)),
            f.now
        ),
        Ok((Next::Poll, _))
    ));
}

async fn signed_live(rig: &super::super::peer::tests::Rig, key: &RecoveryKey) -> Live {
    use crate::tests::federation_fixture_support::wait_for_signal;

    let (peer, offer) = rig.receiving_offer(&recovery_key_id(key)).await;
    let prepared = wait_for_signal(Prepared::after_confirmation(&peer, offer))
        .await
        .ok()
        .unwrap();
    Live::new(
        Arc::new(TurnToken::default()),
        peer,
        prepared,
        Carrier::Admin,
    )
}

#[tokio::test(start_paused = true)]
async fn receiver_ignores_a_still_valid_seal_at_the_poll_call_deadline() {
    let rig = super::super::peer::tests::Rig::new().await;
    let key = RecoveryKey::new([8; 32]);
    let mut live = signed_live(&rig, &key).await;
    let signed = live.signed;
    receive_card(&mut live, ReceiptState::Approved, signed);
    let sent = TimeSample {
        wall_ms: live.body.expires_at_ms - 1_000,
        elapsed: signed.elapsed + Duration::from_millis(1),
    };
    let left = live.clock.remaining(sent);
    let work = live.work(Next::Poll, sent, left).ok().flatten().unwrap();
    assert_eq!(work.budget, Duration::from_millis(1_000));
    let poll = work.poll.unwrap();
    let mut context = context_for(&live, &poll, 2_000);
    // The sender's clock can lag ours. The seal window is longer than the
    // call budget, which was shortened by the receiver's request deadline.
    context.issued_at_ms = sent.wall_ms - 1_000;
    context.expires_at_ms = sent.wall_ms + 1_000;
    let seal = seal_for(&live, &key, context, &rig.signer);
    let now = TimeSample {
        elapsed: sent.elapsed + work.budget,
        ..sent
    };
    let token = live.identity.clone();
    let service = ReceivingService::new(BOOT.to_owned());
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, signed, BOOT).is_ok());
    state.step_time = Some(now);
    drop(state);

    assert!(matches!(
        service.after_step(
            &token,
            Next::Poll,
            Some(&poll),
            sent,
            work.budget,
            Ok(Some(ReplyKind::Sealed(seal.clone())))
        ),
        Some((Next::Poll, Pace::Backoff))
    ));
    let mut state = service.lock().ok().unwrap();
    let live = state.active(&token).unwrap();
    assert!(live.delivery.is_none() && live.private.is_some());
    assert!(matches!(
        live.apply(Next::Poll, Some(&poll), Ok(ReplyKind::Sealed(seal)), now),
        Ok((Next::Hold, _))
    ));
    assert_eq!(live.delivery.as_ref(), Some(&key));
}

#[tokio::test(start_paused = true)]
async fn receiver_retries_the_identical_start_when_no_frame_was_written() {
    let rig = super::super::peer::tests::Rig::new().await;
    let live = signed_live(&rig, &RecoveryKey::new([8; 32])).await;
    let now = live.signed;
    let token = live.identity.clone();
    let service = ReceivingService::new(BOOT.to_owned());
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, now, BOOT).is_ok());
    state.step_time = Some(now);
    drop(state);

    let Some(Turn::Call(start)) = service.before_step(&token, Ok(()), Next::Start, Duration::ZERO)
    else {
        panic!("expected a start call");
    };
    let Some((next, Pace::Backoff)) =
        service.after_step(&token, start.next, None, start.sent, start.budget, Ok(None))
    else {
        panic!("expected the unsent call to be retried");
    };
    let Some(Turn::Call(retry)) = service.before_step(&token, Ok(()), next, Duration::ZERO) else {
        panic!("expected a retry call");
    };
    assert!(matches!(retry.next, Next::Start));
    assert_eq!(retry.call.method, start.call.method);
    assert_eq!(retry.call.params, start.call.params);
    assert!(retry.poll.is_none());
}

async fn opened_delivery(rig: &super::super::peer::tests::Rig) -> Live {
    let key = RecoveryKey::new([8; 32]);
    let mut live = signed_live(rig, &key).await;
    let signed = live.signed;
    receive_card(&mut live, ReceiptState::Approved, signed);
    let poll = poll(&live, signed);
    let seal = seal_for(&live, &key, context_for(&live, &poll, 1_000), &rig.signer);
    assert!(matches!(
        live.apply(Next::Poll, Some(&poll), Ok(ReplyKind::Sealed(seal)), signed),
        Ok((Next::Hold, _))
    ));
    assert_eq!(live.delivery.as_ref(), Some(&key));
    live
}

#[tokio::test(start_paused = true)]
async fn receiver_commit_fence_rejects_a_delivery_with_a_different_key_id() {
    let rig = super::super::peer::tests::Rig::new().await;
    let mut live = opened_delivery(&rig).await;
    let signed = live.signed;
    let target = rig.import_target(RouteEpochs::default(), &live.body.recovery_key_id);
    let store = target.surface.store().clone();
    let original = recovery_key_id(&store.read_confirmed_recovery_key().unwrap().unwrap());
    assert!(live.ready_to_commit(&target, signed).is_ok());
    // The seal check already screened the key. Exercise the independent check
    // at the commit fence by replacing only the accepted delivery in memory.
    live.delivery = Some(RecoveryKey::new([7; 32]));
    let token = live.identity.clone();
    let service = ReceivingService::new(BOOT.to_owned());
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, signed, BOOT).is_ok());
    state.step_time = Some(signed);
    drop(state);

    assert!(service.commit_under_lock(&token, &target).is_none());
    let report = service.report(None).ok().flatten().unwrap();
    assert!(report.phase == Phase::Failed);
    assert!(matches!(report.failure, Some(Failure::InvalidReply)));
    assert!(!store.has_pending_recovery_key().unwrap());
    assert_eq!(
        recovery_key_id(&store.read_confirmed_recovery_key().unwrap().unwrap()),
        original
    );
    assert_eq!(
        service.progress(&store).ok().flatten().unwrap()["state"],
        "failed"
    );
}

#[tokio::test(start_paused = true)]
async fn receiver_checks_expiry_again_after_checking_the_peer_at_commit() {
    let rig = super::super::peer::tests::Rig::new().await;
    let mut live = opened_delivery(&rig).await;
    let signed = live.signed;
    let target = rig.import_target(RouteEpochs::default(), &live.body.recovery_key_id);
    let store = target.surface.store().clone();
    let original = recovery_key_id(&store.read_confirmed_recovery_key().unwrap().unwrap());
    let deadline = live.body.expires_at_ms;
    let before_deadline = TimeSample {
        wall_ms: deadline - 1,
        ..signed
    };
    live.commit_recheck_time = Some(before_deadline);
    assert!(live.ready_to_commit(&target, before_deadline).is_ok());
    // Let the first check at the fence pass. The deadline is reached while
    // checking the local recovery baseline and the frozen peer.
    live.commit_recheck_time = Some(TimeSample {
        wall_ms: deadline,
        ..signed
    });
    let token = live.identity.clone();
    let service = ReceivingService::new(BOOT.to_owned());
    let mut state = service.lock().ok().unwrap();
    assert!(state.install(live, signed, BOOT).is_ok());
    state.step_time = Some(before_deadline);
    drop(state);

    assert!(service.commit_under_lock(&token, &target).is_none());
    let report = service.report(None).ok().flatten().unwrap();
    assert!(report.phase == Phase::Expired && report.failure.is_none());
    assert!(!store.has_pending_recovery_key().unwrap());
    assert_eq!(
        recovery_key_id(&store.read_confirmed_recovery_key().unwrap().unwrap()),
        original
    );
    assert_eq!(
        store.recovery_transfer_progress().unwrap().unwrap().state,
        credentials_core::store::RecoveryTransferProgressState::Expired
    );
}
