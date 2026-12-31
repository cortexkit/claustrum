use super::*;
use std::{
    cell::RefCell,
    collections::{HashSet, VecDeque},
    future::pending,
};
use tokio::time::Instant;

const BOOT: &str = "00000000000000000000000000000000";
const RESTARTED_BOOT: &str = "33333333333333333333333333333333";
const KEY: &str = "11111111111111111111111111111111";
const OTHER_KEY: &str = "44444444444444444444444444444444";
const REQUEST: &str = "22222222222222222222222222222222";
const FROM: &str = "fed-computer:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "fed-computer:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TO: &str = "fed-computer:cccccccccccccccccccccccccccccccc";

fn endpoint(computer: &str, machine: char, name: &str) -> Value {
    json!({"computer": computer, "machine_id": machine.to_string().repeat(32), "name": name})
}

fn offer(from: &str) -> Value {
    let (machine, name) = if from == FROM {
        ('a', "Studio")
    } else {
        ('b', "Travel")
    };
    json!({"sender": endpoint(from, machine, name), "receiver": endpoint(TO, 'c', "Home"), "recovery_key_id": KEY})
}

fn attempt(from: &str, state: &str, reason: Option<&str>) -> Value {
    let mut attempt = offer(from);
    let body = attempt.as_object_mut().unwrap();
    body.extend(json!({
        "request_id": REQUEST, "expires_at_ms": 45000, "state": state, "reason": reason,
        "answer_at": if state == "requesting" { Value::Null } else { json!({"local_desktop": true, "phone": false}) },
        "retry_at_ms": if reason == Some("transfer_receiver_busy") { json!(44000) } else { Value::Null },
    }).as_object().unwrap().clone());
    attempt
}

fn summary(
    offers: Vec<Value>,
    reason: Option<&str>,
    conflict: bool,
    transfer: Option<Value>,
) -> Value {
    json!({"boot_id": BOOT, "offers": offers, "offers_reason": reason,
        "conflict": conflict, "transfer": transfer, "known": false, "giving": [], "progress": null})
}

fn started(from: &str, state: &str) -> Value {
    json!({"result": "started", "transfer": attempt(from, state, None)})
}

fn refusal(code: &str, class: &str, origin: &str, prompt: bool) -> Value {
    json!({"error": {"code": code, "class": class, "origin": origin, "prompt_shown": prompt}})
}

enum Reply {
    Value(Value),
    Frame(&'static str),
    Lost,
    Closed,
    Open,
}

struct Step(Duration, Reply);

impl Step {
    fn now(value: Value) -> Self {
        Self(Duration::ZERO, Reply::Value(value))
    }

    fn after(seconds: u64, reply: Reply) -> Self {
        Self(Duration::from_secs(seconds), reply)
    }

    async fn receive(self) -> RouteCommit {
        if !self.0.is_zero() {
            time::sleep(self.0).await;
        }
        match self.1 {
            Reply::Value(value) => RouteCommit::Committed(value),
            Reply::Frame(text) => RouteCommit::Refused(text.into()),
            Reply::Lost => RouteCommit::Indeterminate("reply lost".into()),
            Reply::Closed => RouteCommit::VaultClosed("the vault is locked".into()),
            Reply::Open => pending().await,
        }
    }
}

struct Script {
    first: Value,
    starts: RefCell<VecDeque<(&'static str, Step)>>,
    timing: RefCell<VecDeque<Step>>,
    attempts: RefCell<VecDeque<Step>>,
    sent_ids: RefCell<HashSet<String>>,
    expected_replace: bool,
}

impl Script {
    fn new(first: Value, starts: impl IntoIterator<Item = (&'static str, Step)>) -> Self {
        Self {
            first,
            starts: RefCell::new(starts.into_iter().collect()),
            timing: RefCell::default(),
            attempts: RefCell::default(),
            sent_ids: RefCell::default(),
            expected_replace: false,
        }
    }

    fn timing(&self, steps: impl IntoIterator<Item = Step>) {
        self.timing.borrow_mut().extend(steps);
    }

    fn attempts(&self, steps: impl IntoIterator<Item = Step>) {
        self.attempts.borrow_mut().extend(steps);
    }
}

impl Rpc for Script {
    async fn call(&self, op: AdminOpBody, sending: Option<&dyn Fn()>) -> RouteCommit {
        let step = match op {
            AdminOpBody::RecoveryTransferStatus(args) => {
                assert!(sending.is_none());
                match (args.request_id, args.start_id) {
                    (None, None) => Step::now(self.first.clone()),
                    (Some(id), None) => {
                        assert_eq!(id, REQUEST);
                        self.attempts
                            .borrow_mut()
                            .pop_front()
                            .unwrap_or(Step(Duration::ZERO, Reply::Open))
                    }
                    (None, Some(id)) => {
                        assert!(self.sent_ids.borrow().contains(&id));
                        self.timing
                            .borrow_mut()
                            .pop_front()
                            .unwrap_or(Step(Duration::ZERO, Reply::Frame("no timing")))
                    }
                    _ => panic!("a status request must select at most one kind"),
                }
            }
            AdminOpBody::RecoveryTransferStart(args) => {
                assert_eq!(args.expect_id, KEY);
                assert_eq!(args.replace, self.expected_replace);
                assert!(reply::valid_id(&args.start_id));
                assert!(self.sent_ids.borrow_mut().insert(args.start_id));
                let (from, step) = self
                    .starts
                    .borrow_mut()
                    .pop_front()
                    .expect("unexpected start");
                assert_eq!(args.from, from);
                sending.unwrap()();
                step
            }
            _ => panic!("the command only starts and reads; it never cancels or approves"),
        };
        step.receive().await
    }
}

fn read_error(outcome: Outcome) -> (String, Option<String>) {
    let Err((failure, id)) = outcome else {
        panic!("expected a failure");
    };
    (failure.code().to_string(), id)
}

fn handoff(boot: &str, question: bool, age: Option<u64>) -> Value {
    json!({"boot_id": boot, "question": question, "handoff_age_ms": age})
}

#[tokio::test(start_paused = true)]
async fn transfer_walk_skips_only_a_sender_refusal_before_the_question() {
    // At the admin boundary, both malformed bodies and mismatched identities are
    // transfer_reply_invalid. The daemon owns the peer validation.
    for (case, code) in [
        ("bad offer clock", "transfer_clock"),
        ("malformed offer", "transfer_reply_invalid"),
        ("mismatched offer identities", "transfer_reply_invalid"),
    ] {
        let script = Script::new(
            summary(vec![offer(FROM), offer(OTHER)], None, false, None),
            [
                (FROM, Step::now(refusal(code, "permanent", "sender", false))),
                (OTHER, Step::now(started(OTHER, "waiting"))),
            ],
        );
        assert!(
            matches!(transfer(&script, None, false).await, Ok(Success::Receipt(attempt)) if attempt.sender.computer == OTHER),
            "{case}"
        );
        assert!(script.starts.borrow().is_empty());
    }
    let script = Script::new(
        summary(vec![offer(FROM), offer(OTHER)], None, false, None),
        [(
            FROM,
            Step::now(refusal("store_error", "transient", "local", false)),
        )],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await).0,
        "store_error"
    );
    let script = Script::new(
        summary(vec![offer(FROM), offer(OTHER)], None, false, None),
        [(
            FROM,
            Step::now(refusal("transfer_clock", "permanent", "sender", true)),
        )],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await).0,
        "transfer_clock"
    );
}

#[tokio::test(start_paused = true)]
async fn transfer_keeps_the_wait_of_a_question_that_was_not_asked_again() {
    for (code, members, expected) in [
        (
            "approval_declined",
            json!({"reason":"backoff", "retry_after_ms":24_000}),
            Some(("approval_declined", Some(Some(24_000)))),
        ),
        (
            "approval_declined",
            json!({"reason":"backoff"}),
            Some(("approval_declined", Some(None))),
        ),
        (
            "approval_declined",
            json!({}),
            Some(("approval_declined", None)),
        ),
        // A wait without its reason, or on another refusal, isn't a reply of this vault.
        ("approval_declined", json!({"retry_after_ms":24_000}), None),
        ("recovery_key_exists", json!({"reason":"backoff"}), None),
    ] {
        let mut reply = refusal(code, "permanent", "local", false);
        for (name, value) in members.as_object().unwrap() {
            reply["error"][name] = value.clone();
        }
        let script = Script::new(
            summary(vec![offer(FROM)], None, false, None),
            [(FROM, Step::now(reply))],
        );
        let Err((failure, _)) = transfer(&script, None, false).await else {
            panic!("expected a failure: {code} {members}");
        };
        match expected {
            Some((code, wait)) => {
                assert_eq!(failure.code(), code);
                assert_eq!(failure.asked_too_soon, wait, "{members}");
            }
            None => assert_eq!(failure.code(), "recovery_transfer_unconfirmed", "{members}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_walk_keeps_refusal_priority_and_checks_budget_only_before_the_next_sender() {
    for (a, b, expected) in [
        (
            "transfer_no_reader",
            "transfer_clock",
            "recovery_no_approver",
        ),
        (
            "transfer_clock",
            "transfer_no_reader",
            "recovery_no_approver",
        ),
        ("transfer_clock", "transfer_version", "transfer_clock"),
        ("transfer_version", "transfer_clock", "transfer_version"),
        (
            "transfer_sender_unavailable",
            "transfer_clock",
            "transfer_clock",
        ),
        (
            "transfer_clock",
            "transfer_sender_unavailable",
            "transfer_clock",
        ),
        (
            "transfer_sender_unavailable",
            "transfer_sender_unavailable",
            "recovery_peer_unreachable",
        ),
    ] {
        let error = |code| {
            refusal(
                code,
                if code == "transfer_sender_unavailable" {
                    "transient"
                } else {
                    "permanent"
                },
                "sender",
                false,
            )
        };
        let script = Script::new(
            summary(vec![offer(FROM), offer(OTHER)], None, false, None),
            [(FROM, Step::now(error(a))), (OTHER, Step::now(error(b)))],
        );
        assert_eq!(read_error(transfer(&script, None, false).await).0, expected);
    }
    let script = Script::new(
        summary(vec![offer(FROM), offer(OTHER)], None, false, None),
        [(
            FROM,
            Step(
                ADMIN_OP_BUDGET,
                Reply::Value(refusal("transfer_clock", "permanent", "sender", false)),
            ),
        )],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await).0,
        "transfer_clock"
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_refusal_names_the_computer_that_gave_the_reported_reason() {
    let script = Script::new(
        summary(vec![offer(FROM), offer(OTHER)], None, false, None),
        [
            (
                FROM,
                Step::now(refusal("transfer_clock", "permanent", "sender", false)),
            ),
            (
                OTHER,
                Step::now(refusal("transfer_no_reader", "permanent", "sender", false)),
            ),
        ],
    );
    let Err((failure, _)) = transfer(&script, None, false).await else {
        panic!("expected a refusal");
    };
    assert_eq!(
        words::refusal(failure.code(), failure.other_computer.as_deref(), None),
        "Nobody can allow this on Travel (bbbbbbbb) right now. Open Alfonso there and sign in to it if it asks, or use a phone that is paired with Travel (bbbbbbbb). Alfonso may need an update. (recovery_no_approver)"
    );
}

#[test]
fn recovery_receipt_escapes_computer_names_only_for_the_human_output() {
    let mut attempt: Attempt = serde_json::from_value(attempt(FROM, "waiting", None)).unwrap();
    attempt.sender.name = "Studio\n\x1b[2J".into();
    attempt.receiver.name = "Home\r\t".into();
    let (state, from, to) = success_receipt(&attempt);
    assert_eq!(
        other_computer(&attempt.sender, &attempt.receiver),
        r"Studio\n\u{1b}[2J (aaaaaaaa)"
    );
    assert_eq!(
        receipt_words(&attempt, state, from, to),
        r"Waiting for approval: Studio\n\u{1b}[2J (aaaaaaaa) to Home\r\t (cccccccc)."
    );
    let json = receipt_json(&attempt);
    assert_eq!(json["from"]["name"], "Studio\n\x1b[2J");
    assert_eq!(json["to"]["name"], "Home\r\t");
}

#[tokio::test(start_paused = true)]
async fn transfer_join_uses_its_own_sender_and_never_walks() {
    let script = Script::new(
        summary(
            vec![offer(FROM)],
            None,
            false,
            Some(attempt(OTHER, "waiting", None)),
        ),
        [(
            OTHER,
            Step::now(refusal("transfer_clock", "permanent", "sender", false)),
        )],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await).0,
        "transfer_clock"
    );
    let mut script = Script::new(
        summary(vec![offer(FROM)], None, true, None),
        [(
            FROM,
            Step::now(json!({"result": "already_kept", "recovery_key_id": KEY})),
        )],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await).0,
        "recovery_selection_required"
    );
    script.expected_replace = true;
    assert!(
        matches!(transfer(&script, Some(KEY), true).await, Ok(Success::AlreadyKept(id)) if id == KEY)
    );
}

#[tokio::test(start_paused = true)]
async fn transfer_joins_a_running_attempt_only_for_the_expected_key() {
    for (running_key, from, name) in [(KEY, OTHER, "Travel"), (OTHER_KEY, FROM, "Studio")] {
        let mut running = attempt(OTHER, "waiting", None);
        running["recovery_key_id"] = json!(running_key);
        let script = Script::new(
            summary(vec![offer(FROM)], None, false, Some(running)),
            [(from, Step::now(started(from, "waiting")))],
        );
        let Ok(Success::Receipt(receipt)) = transfer(&script, Some(KEY), false).await else {
            panic!("expected a receipt for the selected key, running key {running_key}");
        };
        assert_eq!(receipt_json(&receipt)["from"]["name"], name);
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_open_questions_and_failed_timing_reads_do_not_shorten_the_start_wait() {
    let script = Script::new(
        summary(vec![offer(FROM)], None, false, None),
        [(
            FROM,
            Step::after(12, Reply::Value(started(FROM, "waiting"))),
        )],
    );
    script.timing([
        Step::now(handoff(BOOT, true, None)),
        Step::after(0, Reply::Frame("vault_locked/transient")),
        Step::now(json!({"error":{"code":"request_unknown","class":"permanent"}})),
        Step::now(handoff(RESTARTED_BOOT, false, Some(11_000))),
        Step::now(handoff(BOOT, false, Some(20_000))),
    ]);
    let before = Instant::now();
    assert!(matches!(
        transfer(&script, None, false).await,
        Ok(Success::Receipt(_))
    ));
    assert_eq!(before.elapsed().as_secs(), 12);
}

#[tokio::test(start_paused = true)]
async fn transfer_first_timing_read_waits_one_second_and_later_reads_keep_that_interval() {
    let script = Script::new(
        summary(vec![offer(FROM)], None, false, None),
        [(FROM, Step::after(0, Reply::Open))],
    );
    script.timing([
        Step::now(handoff(BOOT, true, None)),
        Step::now(handoff(BOOT, true, None)),
    ]);
    let command = transfer(&script, None, false);
    tokio::pin!(command);
    let ms = Duration::from_millis(1);
    let before = MIN_STATUS_INTERVAL - ms;
    for (advance, remaining) in [
        (Duration::ZERO, 2),
        (before, 2),
        (ms, 1),
        (before, 1),
        (ms, 0),
    ] {
        time::advance(advance).await;
        tokio::select! {
            biased;
            _ = &mut command => panic!("the question is still open"),
            _ = std::future::ready(()) => {},
        }
        assert_eq!(script.timing.borrow().len(), remaining);
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_handoff_deadline_expires_across_both_routes_even_with_reads_open() {
    for send_reply in [false, true] {
        let script = Script::new(
            summary(vec![offer(FROM), offer(OTHER)], None, false, None),
            [(
                FROM,
                if send_reply {
                    Step::after(3, Reply::Value(started(FROM, "requesting")))
                } else {
                    Step::after(11, Reply::Value(started(FROM, "waiting")))
                },
            )],
        );
        script.timing([
            Step::now(handoff(BOOT, false, Some(1_000))),
            Step::after(0, Reply::Open),
        ]);
        let before = Instant::now();
        assert_eq!(
            read_error(transfer(&script, None, false).await),
            (
                "recovery_transfer_unconfirmed".into(),
                send_reply.then(|| REQUEST.into())
            )
        );
        assert_eq!(before.elapsed(), FILING_LIMIT);
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_waits_for_a_lost_start_question_but_timing_cannot_supply_a_request_id() {
    for delay in [0, 2] {
        let script = Script::new(
            summary(vec![offer(FROM), offer(OTHER)], None, false, None),
            [(FROM, Step::after(delay, Reply::Lost))],
        );
        script.timing([
            Step::now(handoff(BOOT, true, None)),
            Step::now(handoff(BOOT, true, None)),
            Step::now(
                json!({"boot_id": BOOT, "question": false, "handoff_age_ms": 0, "request_id": REQUEST}),
            ),
        ]);
        let before = Instant::now();
        assert_eq!(
            read_error(transfer(&script, None, false).await),
            ("recovery_transfer_unconfirmed".into(), None),
            "lost reply after {delay}s"
        );
        assert_eq!(script.sent_ids.borrow().len(), 1);
        assert!(
            script.timing.borrow().is_empty(),
            "expected status reads with the original start ID after losing the reply at {delay}s"
        );
        assert_eq!(before.elapsed().as_secs(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_does_not_follow_start_timing_from_a_restarted_vault() {
    for (boot, unread) in [(BOOT, 0), (RESTARTED_BOOT, 1)] {
        let script = Script::new(
            summary(vec![offer(FROM)], None, false, None),
            [(FROM, Step::after(0, Reply::Lost))],
        );
        script.timing([
            Step::now(handoff(boot, true, None)),
            Step::now(handoff(BOOT, false, Some(0))),
        ]);
        assert_eq!(
            read_error(transfer(&script, None, false).await),
            ("recovery_transfer_unconfirmed".into(), None)
        );
        assert_eq!(script.timing.borrow().len(), unread, "timing from {boot}");
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_rejects_an_unclear_start_without_walking_or_using_any_request_id() {
    let mut malformed = started(FROM, "waiting");
    malformed["transfer"]
        .as_object_mut()
        .unwrap()
        .remove("expires_at_ms");
    for reply in [
        Value::Null,
        json!({"transfer": attempt(FROM, "waiting", None)}),
        malformed,
        started(OTHER, "waiting"),
        json!({"result":"already_kept", "recovery_key_id":REQUEST}),
        json!({"result":"arbitrary", "transfer": attempt(FROM, "waiting", None)}),
        refusal("request_unknown", "permanent", "sender", false),
        json!({"error":{"code":"transfer_clock","class":"permanent","origin":"sender","prompt_shown":null}}),
    ] {
        let script = Script::new(
            summary(vec![offer(FROM), offer(OTHER)], None, false, None),
            [(FROM, Step::now(reply))],
        );
        assert_eq!(
            read_error(transfer(&script, None, false).await),
            ("recovery_transfer_unconfirmed".into(), None)
        );
        assert_eq!(script.sent_ids.borrow().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_that_was_sent_is_unconfirmed_when_the_vault_closes() {
    // The question may already be on the other computer, so "nothing happened" would be wrong.
    let script = Script::new(
        summary(vec![offer(FROM), offer(OTHER)], None, false, None),
        [(FROM, Step::after(2, Reply::Closed))],
    );
    assert_eq!(
        read_error(transfer(&script, None, false).await),
        ("recovery_transfer_unconfirmed".into(), None)
    );
    assert_eq!(script.sent_ids.borrow().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn transfer_rejects_start_replies_that_do_not_say_where_to_answer() {
    for state in ["waiting", "approved", "committing", "imported"] {
        let mut reply = started(FROM, state);
        reply["transfer"]["answer_at"] = Value::Null;
        let script = Script::new(
            summary(vec![offer(FROM)], None, false, None),
            [(FROM, Step::now(reply))],
        );

        let Err((failure, request_id)) = transfer(&script, None, false).await else {
            panic!("start reply with state {state} and no answer location was accepted");
        };
        assert_eq!(failure.code(), "recovery_transfer_unconfirmed", "{state}");
        assert_eq!(request_id, None, "{state}");
    }
}

#[tokio::test(start_paused = true)]
async fn transfer_checks_request_status_until_a_receipt_or_decision_and_ignores_restart_replies() {
    let script = Script::new(
        summary(vec![offer(FROM)], None, false, None),
        [(FROM, Step::now(started(FROM, "requesting")))],
    );
    let read = |boot, attempt| Step::now(json!({"boot_id": boot, "transfer": attempt}));
    script.attempts([
        Step::after(0, Reply::Frame("vault_locked/transient")),
        read(RESTARTED_BOOT, attempt(FROM, "waiting", None)),
        read(BOOT, attempt(OTHER, "waiting", None)),
        read(BOOT, attempt(FROM, "requesting", None)),
        read(BOOT, attempt(FROM, "waiting", Some("cancel_unconfirmed"))),
    ]);
    assert_eq!(
        read_error(transfer(&script, None, false).await),
        ("recovery_transfer_cancelled".into(), Some(REQUEST.into()))
    );
    assert!(script.attempts.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn transfer_no_timing_and_lost_start_use_the_long_approval_wait() {
    let script = Script::new(
        summary(vec![offer(FROM)], None, false, None),
        [(FROM, Step::after(0, Reply::Open))],
    );
    let before = Instant::now();
    assert_eq!(
        read_error(transfer(&script, None, false).await),
        ("recovery_transfer_unconfirmed".into(), None)
    );
    assert_eq!(before.elapsed(), APPROVAL_RPC_MAX_WAIT);
}

#[tokio::test(start_paused = true)]
async fn transfer_pins_setup_result_objects_and_exit_codes() {
    let lines = include_str!(
        "../../../credentials-module/tests/fixtures/recovery-transfer-v1/cli-results.jsonl"
    );
    for line in lines.lines() {
        let expected: Value = serde_json::from_str(line).unwrap();
        let case = expected["case"].as_str().unwrap();
        let single = || summary(vec![offer(FROM)], None, false, None);
        let with_start = |value| Script::new(single(), [(FROM, Step::now(value))]);
        let in_state = |state, reason| {
            with_start(json!({"result":"started", "transfer":attempt(FROM, state, reason)}))
        };
        let before = |code, class| with_start(refusal(code, class, "local", false));
        let mut expect = None;
        let script = match case {
            "waiting" | "approved" | "committing" | "declined" | "expired" | "cancelled" => {
                in_state(case, None)
            }
            "duplicate_request" => Script::new(
                summary(
                    vec![],
                    Some("unknown"),
                    false,
                    Some(attempt(FROM, "waiting", None)),
                ),
                [(FROM, Step::now(started(FROM, "waiting")))],
            ),
            "lost_start_reply" => {
                let script = Script::new(single(), [(FROM, Step::after(0, Reply::Lost))]);
                script.timing([Step::now(handoff(BOOT, false, Some(0)))]);
                script
            }
            "stored" => in_state("imported", None),
            "already_kept" => with_start(json!({"result":"already_kept", "recovery_key_id":KEY})),
            "no_reader_before" => before("transfer_no_reader", "permanent"),
            "no_reader_after" => in_state("failed", Some("transfer_no_reader")),
            "unavailable_before" => before("transfer_sender_unavailable", "transient"),
            "unavailable_after" => in_state("failed", Some("transfer_sender_unavailable")),
            "unconfirmed_without_id" => with_start(Value::Null),
            "unconfirmed_with_id" => in_state("requesting", None),
            "cancelling" => in_state("waiting", Some("cancel_unconfirmed")),
            "unfinished" => in_state("unfinished", Some("store_error")),
            "no_computer" | "no_key" | "unusable" | "computer_removed" | "unknown" => {
                Script::new(summary(vec![], Some(case), false, None), [])
            }
            "conflict" => Script::new(summary(vec![offer(FROM)], None, true, None), []),
            "key_not_offered" => {
                expect = Some(REQUEST);
                Script::new(single(), [])
            }
            "store_error" => before("store_error", "transient"),
            "key_exists" => before("recovery_key_exists", "permanent"),
            "key_unreadable" => before("recovery_key_unreadable", "permanent"),
            "receiver_busy" => in_state("failed", Some("transfer_receiver_busy")),
            "vault_not_running" => {
                let failure = Failure::not_running();
                assert_eq!(json!(failure.exit()), expected["exit"], "{case}");
                assert_eq!(failure_json(&failure, None), expected["stdout"], "{case}");
                continue;
            }
            "vault_locked_frame" | "admin_refused_frame" => {
                let text = if case == "vault_locked_frame" {
                    "vault_locked/transient"
                } else {
                    "auth failed"
                };
                Script::new(single(), [(FROM, Step::after(0, Reply::Frame(text)))])
            }
            _ => panic!("unknown result sample: {case}"),
        };
        let (exit, stdout) = match transfer(&script, expect, false).await {
            Ok(Success::Receipt(attempt)) => (0, receipt_json(&attempt)),
            Ok(Success::AlreadyKept(id)) => (0, kept_json(&id)),
            Err((failure, id)) => (failure.exit(), failure_json(&failure, id.as_deref())),
        };
        assert_eq!(json!(exit), expected["exit"], "{case}");
        assert_eq!(stdout, expected["stdout"], "{case}");
    }
}
