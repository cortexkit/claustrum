use super::*;
use base64::{engine::general_purpose, Engine as _};
use credentials_core::{recovery_transfer::SignedMutation, signing::key_id_for_public};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::time::Instant;

include!("giving_local_checks_tests.rs");

const WALL: u64 = 10_000_000;
const NONCE: &str = "000000000000000000000000000000ff";

struct Fixture {
    opening: Instant,
    process: String,
    pem: String,
    public: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        Self {
            opening: Instant::now(),
            process: format!("{:032x}", 0xafe),
            pem: format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                general_purpose::STANDARD.encode(der.as_ref())
            ),
            public: key.public_key().as_ref().try_into().unwrap(),
        }
    }

    fn at(&self, wall: i64, elapsed: u64) -> TimeSample {
        TimeSample {
            wall_ms: WALL.checked_add_signed(wall).unwrap(),
            elapsed: self.opening + Duration::from_millis(elapsed),
        }
    }

    fn start(&self, id: u64, receiver: u64, issue: i64, span: u64) -> DecodedMutation {
        let issued_at_ms = WALL.checked_add_signed(issue).unwrap();
        self.sign(&RequestBody {
            v: RequestBody::VERSION.to_owned(),
            action: MutationAction::Start,
            request_id: format!("{id:032x}"),
            process_id: self.process.clone(),
            sender_binding_sha256: "ab".repeat(32),
            sender: endpoint(0),
            receiver: endpoint(receiver),
            fleet_id: "ef".repeat(16),
            sender_key_id: "bc".repeat(8),
            receiver_key_id: key_id_for_public(&self.public),
            recovery_key_id: "cd".repeat(16),
            issued_at_ms,
            expires_at_ms: issued_at_ms + span,
            receive_key_b64url: Some(general_purpose::URL_SAFE_NO_PAD.encode([0x21; 1216])),
            request_sha256: None,
        })
    }

    fn sign(&self, body: &RequestBody) -> DecodedMutation {
        let wire = body.sign(&self.pem).unwrap();
        SignedMutation::decode(&serde_json::to_vec(&wire).unwrap()).unwrap()
    }

    fn control(&self, start: &DecodedMutation, action: MutationAction) -> DecodedMutation {
        self.sign(&RequestBody {
            action,
            receive_key_b64url: None,
            request_sha256: start.start_sha256(),
            ..start.body().clone()
        })
    }

    fn mutate(
        &self,
        giver: &mut Giving,
        mutation: &DecodedMutation,
        wall: i64,
        elapsed: u64,
    ) -> GivingResult<MutationResult> {
        giver.mutate(
            &mutation.body().receiver.computer,
            &self.public,
            mutation,
            self.at(wall, elapsed),
        )
    }
}

fn endpoint(n: u64) -> Endpoint {
    Endpoint {
        computer: format!("fed-computer:{n:032x}"),
        machine_id: format!("{:032x}", n + 100),
        name: format!("Computer {n}"),
    }
}

#[test]
fn open_withdrawal_refuses_a_new_admission_even_for_the_same_digest() {
    let fixture = Fixture::new();
    let (_, store, _, _root) = crate::tests::tmp_surface_with_store(90);
    let start = fixture.start(1, 2, 0, 60_000);
    let request_id = &start.body().request_id;
    let pending = credentials_core::store::RecoveryTransferWithdrawal {
        request_id: request_id.clone(),
        request_sha256: start.start_sha256().unwrap(),
        expires_at_ms: WALL + 60_000,
    };
    store.insert_recovery_transfer_withdrawal(&pending).unwrap();
    let service = GivingService {
        state: Mutex::new(Giving::new(fixture.process.clone())),
        wake: Default::default(),
        replay_wall_ms: Some(std::sync::atomic::AtomicU64::new(WALL)),
    };
    let admit = || {
        service.admit(
            &store,
            &start.body().receiver.computer,
            &fixture.public,
            &start,
            Some(approvals::Admission {
                evidence: approvals::Evidence::Replay(std::sync::Arc::default()),
                signers: Default::default(),
            }),
        )
    };
    assert_eq!(error(admit()).code, RefusalCode::TransferRequestConflict);
    store.remove_recovery_transfer_withdrawal(&pending).unwrap();
    assert!(matches!(accept(admit()), MutationResult::Reserved { .. }));
    store.insert_recovery_transfer_withdrawal(&pending).unwrap();
    assert!(matches!(accept(admit()), MutationResult::Existing(_)));
}

fn accept<T>(result: GivingResult<T>) -> T {
    result.unwrap_or_else(|error| panic!("unexpected refusal: {:?}", error.code))
}

fn error<T>(result: GivingResult<T>) -> RefusalBody {
    result.err().expect("expected a refusal")
}

fn reserved(result: GivingResult<MutationResult>) -> (RequestKey, StatementTimes) {
    let MutationResult::Reserved { receipt, statement } = accept(result) else {
        panic!("expected one new reservation");
    };
    assert!(receipt.state == ReceiptState::Requesting);
    (
        RequestKey {
            id: receipt.request_id,
            digest: receipt.request_sha256,
        },
        statement,
    )
}

fn existing(result: GivingResult<MutationResult>, state: ReceiptState) -> Receipt {
    let MutationResult::Existing(receipt) = accept(result) else {
        panic!("a duplicate must not queue filing");
    };
    assert!(receipt.state == state);
    receipt
}

fn approve(giver: &mut Giving, key: &RequestKey, now: TimeSample) {
    // The state service does not check the card bytes; filing and approving do.
    accept(giver.bind_card(
        key,
        CardReceipt {
            card_id: "card-id".into(),
            statement_b64url: "test-statement".into(),
            answer_at: AnswerAt {
                phone: true,
                local_desktop: false,
            },
        },
        now,
    ));
    accept(giver.mark_authorized(key, now));
}

#[test]
fn a_concurrent_exact_repeat_reserves_and_queues_filing_once() {
    use std::{sync::Barrier, thread};

    let mut f = Fixture::new();
    let service = accept(GivingService::new());
    f.process = accept(service.with_giving(|giver, _| Ok(giver.process_id().to_owned())));
    let start = f.start(1, 1, 0, 60_000);
    let ready = Barrier::new(2);
    let states = thread::scope(|scope| {
        let send = || {
            ready.wait();
            accept(service.with_giving(|giver, _| f.mutate(giver, &start, 0, 0)))
        };
        let first = scope.spawn(send);
        let second = scope.spawn(send);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(
        states
            .iter()
            .filter(|r| matches!(r, MutationResult::Reserved { .. }))
            .count(),
        1
    );
    let changed = f.sign(&RequestBody {
        recovery_key_id: "cb".repeat(16),
        ..start.body().clone()
    });
    let refused = service.with_giving(|giver, _| f.mutate(giver, &changed, 0, 0));
    assert_eq!(error(refused).code, RefusalCode::TransferRequestConflict);
}

#[test]
fn a_start_that_arrived_at_the_skew_limit_can_wait_for_reservation() {
    let f = Fixture::new();
    let start = f.start(1, 1, -120_000, 300_000);
    let receiver = &start.body().receiver.computer;
    let arrival = f.at(0, 0);
    let after_lock_wait = f.at(1, 1);
    let mut timely = Giving::new(f.process.clone());
    reserved(timely.mutate_observed(receiver, &f.public, &start, arrival, after_lock_wait));

    let mut late = Giving::new(f.process.clone());
    assert_eq!(
        error(late.mutate_observed(
            receiver,
            &f.public,
            &start,
            after_lock_wait,
            after_lock_wait
        ))
        .code,
        RefusalCode::TransferClock
    );
    assert!(late.reservations.is_empty());
}

#[test]
fn a_start_that_expires_on_the_elapsed_clock_while_waiting_does_not_reserve() {
    let f = Fixture::new();
    let start = f.start(1, 1, 119_000, 60_000);
    let receiver = &start.body().receiver.computer;
    let arrival = f.at(0, 0);
    let mut timely = Giving::new(f.process.clone());
    reserved(timely.mutate_observed(receiver, &f.public, &start, arrival, f.at(0, 59_999)));

    // The signed wall end is still far away. Only the original live timer
    // reaches its end while this request waits behind the reservation lock.
    let mut expired = Giving::new(f.process.clone());
    assert_eq!(
        error(expired.mutate_observed(receiver, &f.public, &start, arrival, f.at(0, 60_000))).code,
        RefusalCode::TransferExpired
    );
    assert!(expired.reservations.is_empty());
}

#[test]
fn early_cancel_reserves_without_filing_and_ack_requires_release() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, -130_000, 200_000);
    let ack = f.control(&start, MutationAction::Ack);
    assert_eq!(
        error(f.mutate(&mut g, &ack, 0, 0)).code,
        RefusalCode::TransferRequestUnknown
    );
    let cancel = f.control(&start, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    existing(f.mutate(&mut g, &start, 0, 0), ReceiptState::Cancelled);
    assert!(g.reports(f.at(0, 0)).is_empty());
    let changed = f.start(1, 1, -130_000, 201_000);
    assert_eq!(
        error(f.mutate(&mut g, &changed, 0, 0)).code,
        RefusalCode::TransferRequestConflict
    );
    assert_eq!(
        error(f.mutate(&mut g, &ack, 0, 0)).code,
        RefusalCode::TransferRequestConflict
    );
}

#[test]
fn sixty_four_reservations_fit_but_the_next_cancel_cannot_claim_success() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let live = f.start(0, 1, 0, 60_001);
    reserved(f.mutate(&mut g, &live, 0, 0));
    for id in 1..64 {
        let start = f.start(id, 1, 0, 60_000);
        let cancel = f.control(&start, MutationAction::Cancel);
        existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    }
    let next = f.start(64, 2, 0, 60_001);
    let cancel = f.control(&next, MutationAction::Cancel);
    assert_eq!(
        error(f.mutate(&mut g, &cancel, 59_999, 59_999)).code,
        RefusalCode::TransferCapacity
    );
    assert_eq!(
        error(f.mutate(&mut g, &next, 59_999, 59_999)).code,
        RefusalCode::TransferCapacity
    );
    existing(
        f.mutate(&mut g, &live, 59_999, 59_999),
        ReceiptState::Requesting,
    );
    existing(
        f.mutate(&mut g, &cancel, 60_000, 60_000),
        ReceiptState::Cancelled,
    );
}

#[test]
fn four_live_slots_fit_but_a_fifth_waits_for_an_end() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    for id in 1..=4 {
        reserved(f.mutate(&mut g, &f.start(id, id, 0, 60_000), 0, 0));
    }
    let fifth = f.start(5, 5, 0, 60_000);
    assert_eq!(
        error(f.mutate(&mut g, &fifth, 0, 0)).code,
        RefusalCode::TransferCapacity
    );
    let already_open = f.start(6, 2, 0, 60_000);
    let busy = error(f.mutate(&mut g, &already_open, 0, 0));
    assert_eq!(busy.code, RefusalCode::TransferReceiverBusy);
    assert_eq!(busy.retry_at_ms, Some(WALL + 60_000));
    let cancel = f.control(&f.start(2, 2, 0, 60_000), MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    reserved(f.mutate(&mut g, &fifth, 0, 0));
}

#[test]
fn exact_terminal_receipts_outlive_the_last_four_reports() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    for id in 1..=5 {
        let start = f.start(id, 1, 0, 60_000);
        let (key, _) = reserved(f.mutate(&mut g, &start, 0, id));
        let reason = if id == 1 {
            Some(RefusalCode::StoreError)
        } else {
            None
        };
        accept(g.finish(&key, reason, f.at(0, id)));
        if id == 4 {
            assert_eq!(g.reports(f.at(0, id)).len(), 4);
        }
    }
    let reports = g.reports(f.at(0, 5));
    assert_eq!(reports.len(), 4);
    let first = f.start(1, 1, 0, 60_000);
    assert!(reports
        .iter()
        .all(|report| report.request_id != first.body().request_id));
    let receipt = existing(f.mutate(&mut g, &first, 0, 5), ReceiptState::Failed);
    assert_eq!(receipt.reason, Some(RefusalCode::StoreError));
}

#[test]
fn giving_finals_are_retained_just_under_an_hour() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 0, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    accept(g.finish(&key, None, f.at(0, 1_000)));
    assert_eq!(g.reports(f.at(0, 3_600_999)).len(), 1);
    assert!(g.reports(f.at(0, 3_601_000)).is_empty());
    existing(
        f.mutate(&mut g, &start, 0, 3_601_001),
        ReceiptState::Declined,
    );
}

#[test]
fn start_skew_is_inclusive_only_for_unknown_ids() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let older = f.start(1, 1, -120_000, 600_000);
    reserved(f.mutate(&mut g, &older, 0, 0));
    reserved(f.mutate(&mut g, &f.start(2, 2, 120_000, 600_000), 0, 0));
    for issue in [-120_001, 120_001] {
        let fresh = f.start(3, 3, issue, 600_000);
        assert_eq!(
            error(f.mutate(&mut g, &fresh, 0, 0)).code,
            RefusalCode::TransferClock
        );
    }
    existing(
        f.mutate(&mut g, &older, 121_000, 121_000),
        ReceiptState::Requesting,
    );
    let future = f.start(4, 4, 241_001, 600_000);
    let cancel = f.control(&future, MutationAction::Cancel);
    assert_eq!(
        error(f.mutate(&mut g, &cancel, 121_000, 121_000)).code,
        RefusalCode::TransferClock
    );
    let early = f.start(4, 4, 241_000, 600_000);
    let cancel = f.control(&early, MutationAction::Cancel);
    existing(
        f.mutate(&mut g, &cancel, 121_000, 121_000),
        ReceiptState::Cancelled,
    );
}

#[test]
fn frozen_wall_does_not_extend_the_ten_seconds_left_at_admission() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, -50_000, 60_000);
    let (_, statement) = reserved(f.mutate(&mut g, &start, 0, 0));
    assert_eq!(
        statement,
        StatementTimes {
            issued_at_ms: WALL,
            expires_at_ms: WALL + 10_000
        }
    );
    existing(f.mutate(&mut g, &start, 0, 9_999), ReceiptState::Requesting);
    existing(f.mutate(&mut g, &start, 0, 10_000), ReceiptState::Expired);
    existing(f.mutate(&mut g, &start, 0, 10_001), ReceiptState::Expired);
    reserved(f.mutate(&mut g, &f.start(2, 1, 0, 60_000), 0, 10_001));
}

#[test]
fn retry_hint_uses_the_smaller_remaining_live_time_and_not_the_signed_end() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 119_000, 60_000);
    let (key, statement) = reserved(f.mutate(&mut g, &start, 0, 0));
    assert_eq!(
        statement,
        StatementTimes {
            issued_at_ms: WALL,
            expires_at_ms: WALL + 60_000
        }
    );
    let signed = StatementTimes {
        issued_at_ms: WALL + 119_000,
        expires_at_ms: WALL + 179_000,
    };
    assert!(statement.expires_at_ms < signed.issued_at_ms);
    assert!(signed.permits(statement));
    assert!(!signed.permits(StatementTimes {
        expires_at_ms: WALL + 60_001,
        ..statement
    }));
    assert!(!signed.permits(StatementTimes {
        issued_at_ms: WALL + 179_000,
        expires_at_ms: WALL + 179_001
    }));
    approve(&mut g, &key, f.at(0, 0));
    let busy = error(g.check_offer_capacity(&endpoint(1).computer, f.at(0, 0)));
    assert_eq!(busy.code, RefusalCode::TransferReceiverBusy);
    assert_eq!(busy.retry_at_ms, Some(WALL + 60_000));
    let busy = error(g.check_offer_capacity(&endpoint(1).computer, f.at(55_000, 59_999)));
    assert_eq!(busy.retry_at_ms, Some(WALL + 55_001));
    // The elapsed timer is still short of the end, but the statement wall end passed.
    accept(g.check_offer_capacity(&endpoint(1).computer, f.at(60_000, 59_999)));
    let next = f.start(2, 1, 60_000, 60_000);
    reserved(f.mutate(&mut g, &next, 60_000, 59_999));
    existing(
        f.mutate(&mut g, &start, 60_000, 59_999),
        ReceiptState::Expired,
    );
}

#[test]
fn large_rollback_is_measured_from_the_highest_observed_wall_time_on_both_sides() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let (mut receiver, signed) = RequestClock::at_signing(f.at(0, 0)).unwrap();
    assert_eq!(signed.expires_at_ms, WALL + 3_600_000);
    let start = f.start(1, 1, 0, 3_600_000);
    reserved(f.mutate(&mut g, &start, 0, 0));
    for wall in [3_000_000, 2_880_000] {
        assert!(!receiver.remaining(f.at(wall, 1)).is_zero());
        existing(f.mutate(&mut g, &start, wall, 1), ReceiptState::Requesting);
    }
    assert!(receiver.remaining(f.at(2_879_999, 2)).is_zero());
    existing(
        f.mutate(&mut g, &start, 2_879_999, 2),
        ReceiptState::Expired,
    );
    assert!(receiver.remaining(f.at(3_000_000, 3)).is_zero());
    existing(
        f.mutate(&mut g, &start, 3_000_000, 3),
        ReceiptState::Expired,
    );
}

#[test]
fn short_limits_count_sleep_elapsed_time_and_a_backward_wall_clock() {
    let f = Fixture::new();
    let sent = f.at(0, 0);
    let limit = Duration::from_secs(10);
    assert!(sent.within_short_limit(f.at(9_999, 1), limit));
    assert!(!sent.within_short_limit(f.at(10_000, 1), limit));
    assert!(!sent.within_short_limit(f.at(10_001, 1), limit));
    assert!(sent.within_short_limit(f.at(0, 9_999), limit));
    assert!(!sent.within_short_limit(f.at(0, 10_000), limit));
    assert!(!sent.within_short_limit(f.at(-1, 1), limit));
}

#[test]
fn cleanup_watermark_refuses_replayed_starts_and_cancels_after_rollback() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    // Visit the later end first during cleanup to test that the watermark is a maximum.
    let later = f.start(1, 1, 0, 60_000);
    let earlier = f.start(2, 2, 0, 59_000);
    reserved(f.mutate(&mut g, &later, 0, 0));
    reserved(f.mutate(&mut g, &earlier, 0, 0));
    let cancel = f.control(&later, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 1), ReceiptState::Cancelled);
    assert_eq!(g.reports(f.at(60_000, 1)).len(), 2);
    g.maintain(f.at(60_000, 1));
    assert!(g.reservations.is_empty());
    assert_eq!(
        error(f.mutate(&mut g, &later, 0, 2)).code,
        RefusalCode::TransferExpired
    );
    assert_eq!(
        error(f.mutate(&mut g, &cancel, 0, 2)).code,
        RefusalCode::TransferExpired
    );
    let new = f.start(3, 1, 0, 60_001);
    reserved(f.mutate(&mut g, &new, 0, 2));
}

#[test]
fn cancel_before_release_prevents_a_seal_and_cancel_after_release_preserves_giving() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let now = f.at(0, 0);

    let first = f.start(1, 1, 0, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &first, 0, 0));
    approve(&mut g, &key, now);
    let cancel = f.control(&first, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    assert_eq!(
        error(g.mark_released(&key, "card-id", now, u64::MAX, || panic!("cancelled"))).code,
        RefusalCode::TransferRequestConflict
    );
    assert!(g.reports(now)[0].state == ReceiptState::Cancelled);

    let next = f.start(2, 1, 0, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &next, 0, 0));
    approve(&mut g, &key, now);
    accept(g.mark_released(&key, "card-id", now, u64::MAX, || Ok(now)));
    let cancel = f.control(&next, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    existing(f.mutate(&mut g, &next, 0, 0), ReceiptState::Cancelled);
    assert_eq!(
        error(g.mark_released(&key, "card-id", now, u64::MAX, || panic!("cancelled"))).code,
        RefusalCode::TransferRequestConflict
    );
    assert!(g.reports(now)[1].state == ReceiptState::Approved);
    accept(g.check_offer_capacity(&endpoint(1).computer, now));
    assert!(g.reports(f.at(60_000, 60_000))[1].state == ReceiptState::Approved);
    let ack = f.control(&next, MutationAction::Ack);
    assert_eq!(
        error(f.mutate(&mut g, &ack, 60_000, 60_000)).code,
        RefusalCode::TransferRequestUnknown
    );
}

#[test]
fn a_late_ack_after_cancel_does_not_consume_the_same_receivers_new_request() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let now = f.at(0, 0);
    let start = f.start(1, 1, 0, 60_000);
    let (old, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    approve(&mut g, &old, now);
    accept(g.mark_released(&old, "card-id", now, u64::MAX, || Ok(now)));
    let cancel = f.control(&start, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 1, 1), ReceiptState::Cancelled);

    let next = f.start(2, 1, 2, 60_000);
    let (current, _) = reserved(f.mutate(&mut g, &next, 2, 2));
    let ack = f.control(&start, MutationAction::Ack);
    existing(f.mutate(&mut g, &ack, 3, 3), ReceiptState::Delivered);
    let reports = g.reports(f.at(3, 3));
    assert_eq!(reports.len(), 2);
    assert!(reports
        .iter()
        .any(|r| r.request_id == old.id && r.state == ReceiptState::Delivered));
    assert!(reports
        .iter()
        .any(|r| r.request_id == current.id && r.state == ReceiptState::Requesting));
    assert_eq!(
        error(g.check_offer_capacity(&endpoint(1).computer, f.at(3, 3))).retry_at_ms,
        Some(WALL + 60_002)
    );
    assert_eq!(
        error(
            g.mark_released(&old, "card-id", f.at(3, 3), u64::MAX, || panic!(
                "already delivered"
            ))
        )
        .code,
        RefusalCode::TransferRequestConflict
    );
    existing(f.mutate(&mut g, &next, 4, 4), ReceiptState::Requesting);
}

#[test]
fn later_release_rechecks_and_a_matching_ack_can_arrive_after_the_live_end() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let now = f.at(0, 0);
    let start = f.start(1, 1, 119_000, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    approve(&mut g, &key, now);
    accept(g.mark_released(&key, "card-id", now, u64::MAX, || Ok(now)));
    assert_eq!(
        error(g.mark_released(&key, "card-id", now, u64::MAX, || Err(
            RefusalCode::TransferApprovalInvalid
        )))
        .code,
        RefusalCode::TransferApprovalInvalid
    );
    let receipt = accept(g.poll(&endpoint(1).computer, &f.process, &key, NONCE, now));
    assert!(receipt.state == ReceiptState::Failed);
    assert_eq!(receipt.nonce.as_deref(), Some(NONCE));
    assert_eq!(receipt.reason, Some(RefusalCode::TransferApprovalInvalid));
    let cancel = f.control(&start, MutationAction::Cancel);
    existing(f.mutate(&mut g, &cancel, 0, 0), ReceiptState::Cancelled);
    let replay = existing(f.mutate(&mut g, &start, 0, 0), ReceiptState::Failed);
    assert_eq!(replay.reason, Some(RefusalCode::TransferApprovalInvalid));
    assert!(g.reports(now)[0].state == ReceiptState::Approved);

    let ack = f.control(&start, MutationAction::Ack);
    let changed = f.sign(&RequestBody {
        sender_binding_sha256: "ac".repeat(32),
        ..ack.body().clone()
    });
    assert_eq!(
        error(f.mutate(&mut g, &changed, 61_000, 61_000)).code,
        RefusalCode::TransferRequestConflict
    );
    assert!(g.reports(f.at(61_000, 61_000))[0].state == ReceiptState::Approved);
    existing(
        f.mutate(&mut g, &ack, 61_000, 61_000),
        ReceiptState::Delivered,
    );
    existing(
        f.mutate(&mut g, &ack, 61_000, 61_000),
        ReceiptState::Delivered,
    );
    assert!(g.reports(f.at(61_000, 61_000))[0].state == ReceiptState::Delivered);
    existing(
        f.mutate(&mut g, &start, 61_000, 61_000),
        ReceiptState::Delivered,
    );
}

#[test]
fn a_transient_release_refusal_leaves_the_request_approved_for_retry() {
    let f = Fixture::new();
    let now = f.at(0, 0);
    for reason in [
        RefusalCode::TransferApprovalsUnavailable,
        RefusalCode::TransferExpired,
    ] {
        let mut g = Giving::new(f.process.clone());
        let start = f.start(1, 1, 0, 60_000);
        let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
        approve(&mut g, &key, now);

        assert_eq!(
            error(g.mark_released(&key, "card-id", now, u64::MAX, || Err(reason))).code,
            reason
        );
        assert!(
            matches!(
                accept(g.poll(&endpoint(1).computer, &f.process, &key, NONCE, now)).state,
                ReceiptState::Approved
            ),
            "{reason:?} must leave the request approved"
        );
        assert!(matches!(
            accept(g.mark_released(&key, "card-id", now, u64::MAX, || Ok(now))),
            Release::Sealed
        ));
    }
}

#[test]
fn giving_status_projects_expiry_without_maintaining_reservations() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 119_000, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    let report = &g.reports(f.at(60_000, 1))[0];
    assert_eq!(report.expires_at_ms, WALL + 60_000);
    assert!(report.state == ReceiptState::Expired);
    assert!(g.reservations[&key.id].phase.is_live());
    assert!(g.finals.is_empty());
    assert!(g.watermark.is_none());
}

#[test]
fn passing_the_statement_end_during_the_last_recheck_prevents_first_release() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 119_000, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    approve(&mut g, &key, f.at(0, 0));
    let refused = g.mark_released(&key, "card-id", f.at(59_999, 1), WALL + 60_000, || {
        Ok(f.at(60_000, 2))
    });
    assert_eq!(error(refused).code, RefusalCode::TransferExpired);
    assert!(g.reports(f.at(60_000, 2))[0].state == ReceiptState::Expired);
    existing(f.mutate(&mut g, &start, 60_000, 2), ReceiptState::Expired);
}

#[test]
fn expiry_after_release_frees_the_slot_but_does_not_claim_nothing_was_given() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 119_000, 60_000);
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    approve(&mut g, &key, f.at(0, 0));
    accept(g.mark_released(&key, "card-id", f.at(0, 0), u64::MAX, || Ok(f.at(0, 0))));
    assert_eq!(
        error(g.check_offer_capacity(&endpoint(1).computer, f.at(59_999, 59_999))).code,
        RefusalCode::TransferReceiverBusy
    );
    accept(g.check_offer_capacity(&endpoint(1).computer, f.at(60_000, 60_000)));
    existing(
        f.mutate(&mut g, &start, 60_000, 60_000),
        ReceiptState::Expired,
    );
    assert!(g.reports(f.at(179_000, 179_000))[0].state == ReceiptState::Approved);
}

#[test]
fn wrong_caller_signing_key_or_process_cannot_reserve_or_read() {
    let f = Fixture::new();
    let mut g = Giving::new(f.process.clone());
    let start = f.start(1, 1, 0, 60_000);
    let receiver = &start.body().receiver.computer;
    let now = f.at(0, 0);
    assert_eq!(
        error(g.mutate(&endpoint(2).computer, &f.public, &start, now)).code,
        RefusalCode::NotFound
    );
    assert_eq!(
        error(g.mutate(receiver, &[0; 32], &start, now)).code,
        RefusalCode::NotFound
    );
    let old = f.sign(&RequestBody {
        process_id: "ef".repeat(16),
        ..start.body().clone()
    });
    assert_eq!(
        error(f.mutate(&mut g, &old, 0, 0)).code,
        RefusalCode::TransferProcessChanged
    );
    let (key, _) = reserved(f.mutate(&mut g, &start, 0, 0));
    assert_eq!(
        error(g.poll(&endpoint(2).computer, &f.process, &key, NONCE, now)).code,
        RefusalCode::TransferRequestUnknown
    );
    assert_eq!(
        error(g.poll(receiver, &old.body().process_id, &key, NONCE, now)).code,
        RefusalCode::TransferProcessChanged
    );
}
