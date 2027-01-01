use super::*;
use crate::fleet_record_guard::{
    FleetReport, Recheck, ReportSink, ResultState, VerifiedAgentStamp,
};
use crate::store::{FleetAgentUse, FleetAgentUseAttempt, OpenCard};
use crate::test_support::fleet_records::sign_filed_grant;
use cingulate_grant::{
    hour_grant, Decision, GrantInput, GrantPayload, Holder, RecordFacts, RowInput,
};
use cortexkit_fleet_records::{Computers, Grant, Record};
use rusqlite::params;
use std::future::ready;

#[path = "store_fleet_agent_hour_acceptance_tests.rs"]
mod hour_acceptance_tests;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const DELIVERY_END: i64 = NOW + 7 * DAY;
const FILED: &str = "filed-hour-question";

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

fn vault(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = agent_vault(tag);
    execute(
        &store,
        "INSERT INTO secret_switch_runs
         (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
         VALUES ('fixture-run', 'single', x'00', 1, 1)",
    );
    (root, store)
}

fn reopen(root: &TestTempDir, store: EncryptedStore) -> EncryptedStore {
    reopen_caught_up(root, store, FLEET)
}

fn ask(
    store: &EncryptedStore,
    now: i64,
    workers: bool,
    mode: FleetCardMode,
) -> FleetAgentUseAttempt {
    let scope = asking();
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    if workers {
        call.coverage = "agent_and_workers".into();
    }
    store
        .fleet_agent_use_with_card_mode(SSH_MACHINE, stamp, &scope, &call, false, mode, || now)
        .unwrap()
}

fn waiting(result: FleetAgentUseAttempt) -> OpenCard {
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = result
    else {
        panic!("expected a current card without a mode lookup");
    };
    card
}

fn filed(store: &EncryptedStore, workers: bool, mode: FleetCardMode) -> (OpenCard, Value) {
    let card = waiting(ask(store, NOW, workers, mode));
    let body = file(store, &card, false);
    (card, body)
}

fn file(store: &EncryptedStore, card: &OpenCard, sign_in: bool) -> Value {
    let body = store
        .claim_agent_card_filing(&card.request_id, NOW, false, sign_in)
        .unwrap()
        .unwrap()
        .body;
    store
        .record_agent_card_filing(&card.request_id, Some(FILED), false, false)
        .unwrap();
    body
}

fn filed_login(store: &EncryptedStore) -> (OpenCard, Value) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/cingulate/grant-hour-v1/login-card-in-its-last-hour.json"
    )).unwrap();
    let statement: Value = serde_json::from_slice(&decoded(
        &fixture["paired-phone"]["file"]["params"]["grant"]["local_statement_b64url"],
    ))
    .unwrap();
    let origin = statement["use"]["origin"].as_str().unwrap();
    seed_secret(
        store,
        ("login", "00000000000000000000000000000150"),
        ("site_login", &json!({"origin":origin}), None),
        agent_secret::SecretMaterial::SiteLogin {
            username: crate::secret::Secret::new("alice".into()),
            password: crate::secret::Secret::new("fixture-password".into()),
            otpauth: None,
        },
    );
    let scope = asking();
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let mut call = agent_call(
        scope.clone(),
        UseTarget::SiteLogin {
            origin: origin.into(),
        },
    );
    call.name = "login".into();
    call.coverage = "agent_and_workers".into();
    let card = waiting(
        store
            .fleet_agent_use_with_card_mode(
                SSH_MACHINE,
                stamp,
                &scope,
                &call,
                false,
                FleetCardMode::GrantHour,
                || NOW,
            )
            .unwrap(),
    );
    let body = file(store, &card, true);
    (card, body)
}

fn page(store: &EncryptedStore, record: &Value, now: i64) -> Result<(), agent_secret::SecretError> {
    let cursor = store.access_answers_cursor().unwrap();
    store.apply_consent_answers_page_with_agent_cards(
        cursor,
        cursor + 1,
        true,
        (&[], &[]),
        std::slice::from_ref(record),
        || now,
    )
}

fn choice(body: &Value, id: &str, signed: &[u8]) -> Value {
    json!({"kind":"grant", "state":"answered", "elicitation_id":FILED,
        "grant":{"local_statement_b64url":body["grant"]["local_statement_b64url"]},
        "answered_choice_id":format!("grant:{id}"),
        "grant_container_b64url":URL_SAFE_NO_PAD.encode(signed)})
}

fn grant(bytes: &[u8]) -> Grant {
    let Record::Grant(grant) = Record::decode(bytes).unwrap() else {
        panic!("expected grant")
    };
    grant
}

fn alternative(body: &Value, index: usize) -> (Vec<u8>, Vec<u8>) {
    let entry = &body["grant"]["alternatives"][index];
    (
        decoded(&entry["record_b64url"]),
        decoded(&entry["payload_b64url"]),
    )
}

fn reserved(body: &Value) -> &str {
    body["grant"]["hour"]["grant_id"].as_str().unwrap()
}

fn finished_hour(body: &Value, issued: i64) -> (Grant, GrantPayload) {
    let (record, payload) = alternative(body, 0);
    let mut base = grant(&record);
    // A signed hour from an otherwise identical but older source can exercise the vault's
    // lower bound without asking the producer to build an invalid hour from the real source.
    if issued < base.issued_at_ms as i64 {
        base.deliver_until_ms -= base.issued_at_ms - issued as u64;
        base.issued_at_ms = issued as u64;
    }
    let Computers::Listed(computers) = &base.computers else {
        panic!("expected listed computer")
    };
    let payload = GrantPayload::decode(
        &payload,
        RecordFacts {
            id: &base.id,
            computers,
            payload_digest: &base.payload_digest,
            issued_at_ms: base.issued_at_ms as i64,
        },
    )
    .unwrap();
    hour_grant(&base, &payload, reserved(body), issued).unwrap()
}

fn signed_hour(body: &Value, issued: i64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (record, payload) = finished_hour(body, issued);
    let record = Record::Grant(record).canonical_bytes().unwrap();
    let payload = payload.canonical_bytes().to_vec();
    let signed = sign_filed_grant(&record, &payload, &approver());
    (record, payload, signed)
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    active: bool,
    settled: Option<String>,
    end: Option<i64>,
    pinned: Option<Vec<u8>>,
    hash: Option<String>,
    answer_end: Option<i64>,
}

fn state(store: &EncryptedStore, card: &OpenCard) -> State {
    store.store.with_conn(|conn| conn.query_row(
        "SELECT c.active, c.settled_card_id, c.answer_until_ms, a.container, a.container_hash, a.expires_at_ms
         FROM secret_agent_cards c LEFT JOIN secret_pending_answers a USING(request_id)
         WHERE c.request_id=?1",
        [&card.request_id],
        |r| Ok(State { active: r.get(0)?, settled: r.get(1)?, end: r.get(2)?,
            pinned: r.get(3)?, hash: r.get(4)?, answer_end: r.get(5)? }),
    )).unwrap()
}

fn settled(signed: &[u8], end: i64) -> State {
    State {
        active: true,
        settled: Some(FILED.into()),
        end: Some(end),
        pinned: Some(signed.to_vec()),
        hash: Some(sha256_hex_of_bytes(signed)),
        answer_end: Some(end),
    }
}

fn assert_materialized(
    store: &EncryptedStore,
    card: &OpenCard,
    body: &Value,
    record: &[u8],
    payload: &[u8],
) {
    let source = body["grant"]["hour"]["from"].as_str().unwrap();
    let pins_match: bool = store.store.with_conn(|conn| conn.query_row(
        "SELECT h.active=1 AND p.active=0 AND h.request_id=p.request_id AND h.generation=p.generation
         AND h.binding_name=p.binding_name AND h.incarnation=p.incarnation AND h.destination=p.destination
         AND h.record=?4 AND h.payload=?5 AND h.record_digest=?6 AND h.payload_digest=?7
         FROM secret_prepared_records h, secret_prepared_records p
         WHERE h.record_id=?1 AND p.record_id=?2 AND h.request_id=?3",
        params![reserved(body), source, card.request_id, record, payload,
            cortexkit_fleet_records::fingerprint(record), grant(record).payload_digest],
        |r| r.get(0),
    )).unwrap();
    assert!(pins_match);
    assert_eq!(
        count(
            store,
            "SELECT count(*) FROM secret_prepared_records WHERE active=1"
        ),
        1
    );
    assert_eq!(rows(store, "fleet_secret_grant_use"), 0);
}

#[test]
fn the_late_feed_materializes_and_pins_the_signed_hour_before_the_guard() {
    let (root, store) = vault("hour-settlement-late-feed");
    let (card, body) = filed(&store, true, FleetCardMode::GrantHour);
    let issued = card.expires_at_ms - 1;
    let (record, payload, signed) = signed_hour(&body, issued);
    let mut row = choice(&body, reserved(&body), &signed);
    // Neither the feed timestamp nor the time we read the page starts the grant.
    row["answered_at_ms"] = json!(NOW);
    page(&store, &row, card.expires_at_ms + 1).unwrap();
    assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
    assert_materialized(&store, &card, &body, &record, &payload);
    assert_eq!(rows(&store, "secret_prepared_records"), 3);
    assert_eq!(rows(&store, "fleet_held_records"), 0);

    let store = reopen(&root, store);
    page(&store, &row, card.expires_at_ms + 2).unwrap();
    let (_, _, other) = signed_hour(&body, issued - 1);
    page(
        &store,
        &choice(&body, reserved(&body), &other),
        card.expires_at_ms + 3,
    )
    .unwrap();
    assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
    assert_eq!(
        store
            .fleet_card_answer_containers(card.expires_at_ms + 3)
            .unwrap(),
        [signed]
    );
    assert_materialized(&store, &card, &body, &record, &payload);
}

#[test]
fn detach_can_be_the_first_observation_of_the_signed_hour() {
    let (_root, store) = vault("hour-settlement-detached");
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    let issued = card.expires_at_ms - 1;
    let (record, payload, signed) = signed_hour(&body, issued);
    store
        .apply_agent_card_record(&choice(&body, reserved(&body), &signed), card.expires_at_ms)
        .unwrap();
    assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
    assert_materialized(&store, &card, &body, &record, &payload);
}

#[test]
fn only_a_signed_time_in_the_question_and_an_unexpired_hour_can_settle() {
    for (offset, expires, allowed) in [
        (-1, false, false),
        (0, false, true),
        (DAY - 1, false, true),
        (DAY, false, false),
        (0, true, false),
    ] {
        let (_root, store) = vault("hour-settlement-bounds");
        let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
        let issued = NOW + offset;
        let (record, payload, signed) = signed_hour(&body, issued);
        let now = if expires {
            issued + HOUR
        } else {
            (issued + 1).max(NOW)
        };
        page(&store, &choice(&body, reserved(&body), &signed), now).unwrap();
        if allowed {
            assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
            assert_materialized(&store, &card, &body, &record, &payload);
        } else {
            assert_void(&store, &card);
        }
    }
}

fn assert_void(store: &EncryptedStore, card: &OpenCard) {
    let ended = state(store, card);
    assert!(!ended.active);
    assert_eq!(ended.pinned, None);
    assert_eq!(
        rows(store, "secret_prepared_records"),
        1,
        "only the source remains"
    );
    assert_eq!(
        count(
            store,
            "SELECT count(*) FROM secret_prepared_records WHERE active=1"
        ),
        0
    );
    assert_eq!(rows(store, "fleet_secret_grant_use"), 0);
}

#[test]
fn a_failed_page_rolls_back_the_hour_pin_answers_and_deadline_housekeeping() {
    let (_root, store) = vault("hour-settlement-rollback");
    let (card, body) = filed(&store, true, FleetCardMode::GrantHour);
    let issued = card.expires_at_ms - 1;
    let (_, _, signed) = signed_hour(&body, issued);
    let row = choice(&body, reserved(&body), &signed);
    let original = state(&store, &card);
    let cursor = store.access_answers_cursor().unwrap();
    execute(
        &store,
        "CREATE TRIGGER stop_settlement BEFORE UPDATE OF settled_card_id ON secret_agent_cards
        WHEN NEW.settled_card_id IS NOT NULL BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END",
    );
    assert_eq!(
        page(&store, &row, card.expires_at_ms),
        Err(agent_secret::SecretError::StoreError)
    );
    assert_eq!(store.access_answers_cursor().unwrap(), cursor);
    assert_eq!(state(&store, &card), original);
    assert_eq!(rows(&store, "secret_prepared_records"), 2);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secret_prepared_records WHERE active=1"
        ),
        2
    );
    assert_eq!(rows(&store, "secret_pending_answers"), 0);
    execute(&store, "DROP TRIGGER stop_settlement");
    page(&store, &row, card.expires_at_ms).unwrap();
    assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
}

#[test]
fn independent_validly_signed_payload_changes_do_not_match_the_hour() {
    for edit in [
        "subject",
        "destination",
        "agent",
        "action",
        "end",
        "control",
        "login-control",
    ] {
        let (_root, store) = vault("hour-settlement-payload");
        let control = matches!(edit, "control" | "login-control");
        let (card, body) = if matches!(edit, "action" | "login-control") {
            filed_login(&store)
        } else {
            filed(&store, true, FleetCardMode::GrantHour)
        };
        let issued = NOW + 1;
        let (mut hour, payload) = finished_hour(&body, issued);
        let row = &payload.rows()[0];
        let mut input = GrantInput {
            grant_id: hour.id.clone(),
            issuer: hour.issuer.clone(),
            decision: Decision::Use,
            rows: vec![RowInput {
                holder: row.holder().clone(),
                subject: row.subject().clone(),
                resource: None,
                actions: row.actions().to_vec(),
                groups: Vec::new(),
                methods: None,
            }],
            computers: payload.computers().to_vec(),
            expires_at_ms: payload.expires_at_ms(),
            replaces: Vec::new(),
        };
        let row = &mut input.rows[0];
        match edit {
            "subject" => row.subject.id = "another-key".into(),
            "destination" => {
                row.subject.destination.as_mut().unwrap().r#use["path_prefix"] = json!("/v2")
            }
            "agent" => {
                row.holder = Holder::Agent {
                    agent_id: "agent-B".into(),
                    workers: Some(false),
                }
            }
            "action" => {
                row.actions = vec![crate::fleet_record_guard::SECRET_ACTIONS.only_use.clone()]
            }
            "end" => {
                input.expires_at_ms = Some(issued + HOUR - 1);
                hour.deliver_until_ms -= 1;
            }
            "control" | "login-control" => (),
            _ => unreachable!(),
        }
        let changed =
            GrantPayload::encode(input, issued).unwrap_or_else(|e| panic!("{edit}: {e:?}"));
        if !control {
            assert_ne!(
                changed.canonical_bytes(),
                payload.canonical_bytes(),
                "{edit}"
            );
        }
        hour.payload_digest = changed.payload_digest();
        let record = Record::Grant(hour).canonical_bytes().unwrap();
        let signed = sign_filed_grant(&record, changed.canonical_bytes(), &approver());
        page(&store, &choice(&body, reserved(&body), &signed), issued).unwrap();
        if control {
            assert_materialized(&store, &card, &body, &record, changed.canonical_bytes());
        } else {
            let ended = state(&store, &card);
            assert!(!ended.active, "{edit}");
            assert_eq!(ended.pinned, None, "{edit}");
            assert_eq!(rows(&store, "secret_prepared_records"), 2, "{edit}");
            assert_eq!(rows(&store, "fleet_secret_grant_use"), 0, "{edit}");
        }
    }
}

#[test]
fn a_time_that_overflows_a_signed_hour_cannot_materialize_a_preparation() {
    let (_root, store) = vault("hour-settlement-time-overflow");
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    let (_, _, signed) = signed_hour(&body, NOW);
    let mut wire: Value = serde_json::from_slice(&signed).unwrap();
    // This time cannot carry an hour end in the vault's millisecond representation.
    wire["record"]["issued_at_ms"] = json!(i64::MAX - HOUR + 1);
    wire["record"]["deliver_until_ms"] = json!(i64::MAX);
    let bytes = serde_json::to_vec(&wire).unwrap();
    page(&store, &choice(&body, reserved(&body), &bytes), NOW).unwrap();
    assert_void(&store, &card);
}

#[tokio::test]
async fn only_a_final_refusal_of_the_chosen_digest_voids_the_saved_answer() {
    for same in [false, true] {
        let (root, store) = vault("hour-settlement-final");
        let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
        let issued = NOW + 400_000;
        let (record, payload, winner) = signed_hour(&body, issued);
        let (_, _, earlier) = signed_hour(&body, issued + i64::from(!same));
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let book = keys(&store, SSH_MACHINE);
        let refused = guard
            .deliver(
                &store,
                &earlier,
                || (issued - 300_001) as u64,
                ready(Some(book)),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(
            (refused.state, refused.reason.as_deref()),
            (ResultState::Refused, Some("issued_in_future"))
        );
        // Delivery never selects the hour, consumes the source, or pins any answer bytes.
        assert!(state(&store, &card).active);
        assert_eq!(state(&store, &card).pinned, None);
        assert_eq!(rows(&store, "secret_prepared_records"), 1);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM secret_prepared_records WHERE active=1"
            ),
            1
        );

        let store = reopen(&root, store);
        page(&store, &choice(&body, reserved(&body), &winner), issued).unwrap();
        assert_materialized(&store, &card, &body, &record, &payload);
        store.sweep_agent_card_filings(issued, false).unwrap();
        if same {
            assert!(!state(&store, &card).active);
            assert_eq!(state(&store, &card).pinned, None);
            assert!(store
                .fleet_card_answer_containers(issued)
                .unwrap()
                .is_empty());
            assert_ne!(
                waiting(ask(&store, issued, false, FleetCardMode::GrantHour)),
                card
            );
        } else {
            assert_eq!(state(&store, &card), settled(&winner, issued + HOUR));
            let book = keys(&store, SSH_MACHINE);
            let result = guard
                .deliver(
                    &store,
                    &winner,
                    || issued as u64,
                    ready(Some(book)),
                    &IgnoreReports,
                )
                .await
                .unwrap();
            assert_eq!((result.state, result.reason), (ResultState::Applied, None));
        }
    }
}

#[tokio::test]
async fn a_held_press_timed_hour_ends_at_its_signed_end_even_without_keys() {
    for mode in [FleetCardMode::GrantHour, FleetCardMode::Old] {
        let (root, store) = vault("hour-settlement-held-expiry");
        let (card, body) = filed(&store, false, mode);
        let (end, id, signed) = if mode == FleetCardMode::GrantHour {
            let (_, _, signed) = signed_hour(&body, NOW + 1);
            (NOW + 1 + HOUR, reserved(&body).to_owned(), signed)
        } else {
            let (record, payload) = alternative(&body, 0);
            (
                NOW + HOUR,
                grant(&record).id,
                sign_filed_grant(&record, &payload, &approver()),
            )
        };
        page(&store, &choice(&body, &id, &signed), NOW + 2).unwrap();
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let held = guard
            .deliver(
                &store,
                &signed,
                || (NOW + 2) as u64,
                ready(None::<FleetKeyBook>),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(held.reason.as_deref(), Some("keybook_unavailable"));
        store.sweep_agent_card_filings(end - 1, false).unwrap();
        assert_eq!(state(&store, &card), settled(&signed, end));
        let store = reopen(&root, store);
        store.sweep_agent_card_filings(end, false).unwrap();
        if mode == FleetCardMode::GrantHour {
            assert!(end < card.expires_at_ms);
            assert!(!state(&store, &card).active);
            assert_eq!(state(&store, &card).pinned, None);
            assert_ne!(
                waiting(ask(&store, end, false, mode)).request_id,
                card.request_id
            );
        } else {
            assert_eq!(state(&store, &card), settled(&signed, end));
        }
        guard
            .recheck(
                &store,
                || end as u64,
                Recheck::Retry,
                ready(Some(keys(&store, SSH_MACHINE))),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
    }
}

fn permanent(body: &Value, index: usize, pressed: i64) -> (Value, Vec<u8>) {
    let (record, payload) = alternative(body, index);
    let signed = sign_filed_grant(&record, &payload, &approver());
    let mut row = choice(body, &grant(&record).id, &signed);
    row["answered_at_ms"] = json!(pressed);
    (row, signed)
}

#[tokio::test]
async fn permanently_granted_choices_held_at_the_delivery_limit_survive_restart() {
    for workers in [false, true] {
        let (root, store) = vault("hour-settlement-permanent-limit");
        let (card, body) = filed(&store, workers, FleetCardMode::GrantHour);
        let (row, signed) = permanent(&body, usize::from(workers), card.expires_at_ms - 1);
        store
            .sweep_agent_card_filings(card.expires_at_ms, false)
            .unwrap();
        let store = reopen(&root, store);
        page(&store, &row, card.expires_at_ms + 1).unwrap();
        assert_eq!(state(&store, &card), settled(&signed, DELIVERY_END + 1));
        assert_eq!(rows(&store, "fleet_held_records"), 0);

        let store = reopen(&root, store);
        store.sweep_agent_card_filings(DELIVERY_END, false).unwrap();
        assert_eq!(
            store.fleet_card_answer_containers(DELIVERY_END).unwrap(),
            std::slice::from_ref(&signed)
        );
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let held = guard
            .deliver(
                &store,
                &signed,
                || DELIVERY_END as u64,
                ready(None::<FleetKeyBook>),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(held.reason.as_deref(), Some("keybook_unavailable"));
        store
            .sweep_agent_card_filings(DELIVERY_END + 1, false)
            .unwrap();

        let store = reopen(&root, store);
        assert_eq!(state(&store, &card), settled(&signed, DELIVERY_END + 1));
        guard
            .recheck(
                &store,
                || (DELIVERY_END + 1) as u64,
                Recheck::Retry,
                ready(Some(keys(&store, SSH_MACHINE))),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert!(matches!(
            ask(&store, DELIVERY_END + 1, workers, FleetCardMode::Unknown),
            FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
        ));
    }
}

#[tokio::test]
async fn the_wait_keeps_the_question_deadline_and_frees_a_place_only_for_the_new_format() {
    for mode in [FleetCardMode::Old, FleetCardMode::GrantHour] {
        let (root, store) = vault("hour-settlement-current");
        let (card, body) = filed(&store, false, mode);
        let old = mode == FleetCardMode::Old;
        let (row, signed) = permanent(&body, usize::from(old), NOW + 1);
        page(&store, &row, NOW + 2).unwrap();
        let store = reopen(&root, store);
        let deadline = card.expires_at_ms;
        let shown = if old { NOW + DAY } else { deadline };
        let expected = OpenCard {
            expires_at_ms: shown,
            ..card.clone()
        };
        assert_eq!(
            waiting(ask(&store, deadline - 1, false, FleetCardMode::Unknown)),
            expected
        );

        for step in 0..7 {
            let mut call = request_from(0, step);
            call.scope = asking();
            assert_eq!(
                sign_at(&store, &call, deadline - 1),
                Ok(approval_required())
            );
        }
        let mut eighth = request_from(0, 7);
        eighth.scope = asking();
        let refused = Err(agent_secret::SecretError::PendingLimit.into());
        assert_eq!(sign_at(&store, &eighth, deadline - 1), refused);

        store.sweep_agent_card_filings(deadline + 1, false).unwrap();
        assert_eq!(
            waiting(ask(&store, deadline + 1, false, FleetCardMode::Unknown)),
            expected
        );
        assert_eq!(rows(&store, "secret_agent_cards"), 8);
        assert_eq!(
            sign_at(&store, &eighth, deadline + 1),
            if old {
                refused
            } else {
                Ok(approval_required())
            }
        );
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let held = guard
            .deliver(
                &store,
                &signed,
                || (deadline + 1) as u64,
                ready(None::<FleetKeyBook>),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(held.reason.as_deref(), Some("keybook_unavailable"));
        guard
            .recheck(
                &store,
                || (deadline + 2) as u64,
                Recheck::Retry,
                ready(Some(keys(&store, SSH_MACHINE))),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert!(matches!(
            ask(&store, deadline + 2, false, FleetCardMode::Unknown),
            FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
        ));
    }
}

#[test]
fn local_choices_still_settle_but_an_envelope_cannot_select_the_hour() {
    for use_hour_choice in [false, true] {
        for duration in ["once", "session"] {
            let (_root, store) = vault("hour-settlement-local");
            let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
            let statement = &body["grant"]["local_statement_b64url"];
            let envelope = envelope_issued(
                &card.request_id,
                &decoded(statement),
                duration,
                &approver_fingerprint(),
                NOW + 1,
            );
            let mut row = allow_record(FILED, &envelope);
            row["kind"] = json!("grant");
            row["grant"] = json!({"local_statement_b64url":statement});
            row["answered_choice_id"] = if use_hour_choice {
                json!(format!("grant:{}", reserved(&body)))
            } else {
                json!(duration)
            };
            page(&store, &row, NOW + 2).unwrap();
            store
                .settle_fleet_card_answers_with_clock(&keys(&store, SSH_MACHINE), NOW + 2, || {
                    NOW + 2
                })
                .unwrap();
            if use_hour_choice {
                assert_void(&store, &card);
                assert_eq!(grants(&store), 0);
            } else {
                assert_eq!(grants(&store), 1);
                assert!(matches!(
                    ask(&store, NOW + 3, false, FleetCardMode::Unknown),
                    FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
                ));
            }
        }
    }
}

#[test]
fn a_paused_website_key_releases_once_or_for_the_local_session_after_approval() {
    for duration in ["once", "session"] {
        let (_root, store) = vault("paused-website-key-answer");
        store.fleet_guard_watch_ended(true);
        let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
        assert_eq!(body["kind"], "secret_use");
        let statement = &body["secret_use"]["items"][0]["statement_b64url"];
        let signed = envelope_issued(
            &card.request_id,
            &decoded(statement),
            duration,
            &approver_fingerprint(),
            NOW + 1,
        );
        let mut row = allow_record(FILED, &signed);
        row["secret_use"] = body["secret_use"].clone();
        page(&store, &row, NOW + 2).unwrap();
        store
            .settle_fleet_card_answers_with_clock(&keys(&store, SSH_MACHINE), NOW + 2, || NOW + 2)
            .unwrap();

        assert!(matches!(
            ask(&store, NOW + 3, false, FleetCardMode::Unknown),
            FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
        ));
        let next = ask(&store, NOW + 4, false, FleetCardMode::Unknown);
        if duration == "once" {
            assert_ne!(waiting(next), card, "a once answer is used up on release");
        } else {
            assert!(matches!(
                next,
                FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
            ));
            store.fleet_records_caught_up(FLEET, 10).unwrap();
            assert!(matches!(
                ask(&store, NOW + 5, false, FleetCardMode::Unknown),
                FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
            ));
        }
    }
}

#[test]
fn a_paused_website_key_decline_keeps_its_one_minute_cooldown() {
    let (_root, store) = vault("paused-website-key-decline");
    store.fleet_guard_watch_ended(true);
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    page(
        &store,
        &json!({"kind":"secret_use", "state":"answered", "elicitation_id":FILED,
        "secret_use":body["secret_use"], "answered_choice_id":"decline"}),
        NOW + 1,
    )
    .unwrap();
    let scope = asking();
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let call = agent_call(scope.clone(), api_target("/v1/models"));
    let ask = |now| {
        store.fleet_agent_use_with_card_mode(
            SSH_MACHINE,
            stamp,
            &scope,
            &call,
            false,
            FleetCardMode::Unknown,
            || now,
        )
    };
    assert_eq!(
        ask(NOW + 60_000).err(),
        Some(agent_secret::SecretUseRefusal::declined())
    );
    assert_ne!(waiting(ask(NOW + 60_001).unwrap()), card);
}

#[tokio::test(start_paused = true)]
async fn a_paused_website_key_cannot_evict_open_head_cards_at_the_limit() {
    let (_root, store) = vault("paused-website-key-card-limit");
    tokio::time::advance(std::time::Duration::from_secs(120)).await;
    let scope = asking();
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    let UseTarget::ApiKey { host, .. } = &call.target else {
        unreachable!()
    };
    for n in 0..9 {
        seed_secret(
            &store,
            (&format!("key-{n}"), &format!("{:032x}", n + 100)),
            (
                "agent_api_key",
                &json!({"host":host}),
                Some("authorization_bearer"),
            ),
            agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
                b"fixture-service-key".to_vec(),
            )),
        );
    }
    let ask = |call: &SecretUse| {
        store.fleet_agent_use_with_card_mode(
            SSH_MACHINE,
            stamp,
            &scope,
            call,
            false,
            FleetCardMode::GrantHour,
            || NOW,
        )
    };
    for n in 0..8 {
        call.name = format!("key-{n}");
        waiting(ask(&call).unwrap());
    }
    store.fleet_guard_watch_ended(true);
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    call.name = "key-8".into();
    assert_eq!(
        ask(&call).err(),
        Some(agent_secret::SecretError::PendingLimit.into())
    );
    assert_eq!(open_cards(&store), 8);
}
