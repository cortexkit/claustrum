use super::{
    card_answers::{alternative, device_key, grant_answer, public_key, sha256_hex},
    *,
};
use credentials_core::{
    fleet_record_guard::{
        FleetKeyBook, FleetRecordGuard, FleetReport, KeyBookSnapshot, ReportSink, ResultState,
    },
    store::fleet_records::{DeviceObservation, DeviceSnapshot},
    test_support::fleet_records::signed_filed_hour,
};
use std::future::ready;

const ORIGINAL: &str = "original-card";
const HOUR_MS: i64 = 3_600_000;

fn hour_answer(body: &Value, pressed: i64) -> Value {
    let (from, record, payload) = alternative(body, 0);
    assert_eq!(body["grant"]["hour"]["from"], from);
    let id = body["grant"]["hour"]["grant_id"].as_str().unwrap();
    let bytes = signed_filed_hour(&record, &payload, id, pressed, &device_key(9));
    let mut answer = grant_answer(ORIGINAL, id, &bytes);
    answer["grant"] = json!({"local_statement_b64url": body["grant"]["local_statement_b64url"]});
    answer["answered_at_ms"] = json!(pressed);
    answer
}

fn container(answer: &Value) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(answer["grant_container_b64url"].as_str().unwrap())
        .unwrap()
}

fn assert_pinned_hour(t: &Sending, card: &OpenCard, winner: &Value, end: i64) {
    let stored: (String, i64, i64, Vec<u8>) = t
        .db()
        .query_row(
            "SELECT c.settled_card_id, c.answer_until_ms, a.expires_at_ms, a.container
           FROM secret_agent_cards c JOIN secret_pending_answers a USING(request_id)
          WHERE c.request_id=?1 AND c.active=1",
            [&card.request_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(stored, (ORIGINAL.into(), end, end, container(winner)));
}

async fn restart_feed(t: &mut Sending, now: i64, records: Vec<Value>) {
    let since = t.store.access_answers_cursor().unwrap();
    t.restart();
    assert_eq!(t.store.access_answers_cursor().unwrap(), since);
    let cursor = since + i64::from(!records.is_empty());
    t.fixture.answer(ANSWERS, page(cursor, records));
    t.fixture.answer(ACK, Reply::Ok(json!({"ok":true})));
    let client = t.fixture.client();
    let _clock = FixedClock::at(now);
    assert_eq!(
        wait_for_signal(read_feed(
            &Cingulate::new(&client),
            &t.store,
            &Arc::default(),
            &mut None
        ))
        .await,
        Some(true)
    );
    assert_eq!(
        t.fixture.requests(ANSWERS).last(),
        Some(&json!({"since":since}))
    );
    assert_eq!(t.store.access_answers_cursor().unwrap(), cursor);
}

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

fn ready_for_guard(t: &Sending) -> FleetKeyBook {
    t.db()
        .execute(
            "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
             VALUES ('fixture-run', 'single', x'00', 1, 1)",
            [],
        )
        .unwrap();
    let public = public_key(&device_key(9));
    KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![DeviceObservation {
                device_fingerprint: "00000000000000000000000000000009".into(),
                pairing_id: "fixture-pairing".into(),
                approval_key_fingerprint: sha256_hex(&public),
                approval_public_key: Some(public),
                fleet_records: true,
                fleet_since_ms: 1,
            }],
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: 20,
    }
    .reconcile(&t.store, &FleetRecordGuard::new(MIGRATION_MACHINE.into()))
    .unwrap()
}

async fn deliver(
    t: &Sending,
    answer: &Value,
    now: i64,
    keys: Option<FleetKeyBook>,
) -> (ResultState, Option<String>) {
    let result = FleetRecordGuard::new(MIGRATION_MACHINE.into())
        .deliver(
            &t.store,
            &container(answer),
            || now as u64,
            ready(keys),
            &IgnoreReports,
        )
        .await
        .unwrap();
    (result.state, result.reason)
}

async fn hold_container(t: &Sending, answer: &Value, now: i64) {
    assert_eq!(
        deliver(t, answer, now, None).await,
        (ResultState::Waiting, Some("keybook_unavailable".into()))
    );
}

fn assert_no_pending_answer(t: &Sending, card: &OpenCard) {
    let pending: bool = t
        .db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_pending_answers WHERE request_id=?1)",
            [&card.request_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!pending);
}

#[tokio::test]
async fn hour_retry_resumes_an_incomplete_read_and_applies_the_original_hour() {
    for ending in ["winner", "unreadable", "rolled back"] {
        let mut t = Sending::new().await;
        let keys = ready_for_guard(&t);
        let card = t.hour("first", NOW);
        let unrelated = t.hour("second", NOW + 1);
        assert!(card.request_id < unrelated.request_id);
        let body = t.claim(&card);
        let other_body = t.claim(&unrelated);
        let pressed = NOW + 2;
        let winner = hour_answer(&body, pressed);
        let mut other = fleet_agent_card_answer(&other_body, "other-card");
        other["answered_at_ms"] = json!(pressed);
        let last = Held::new();
        let after_first = last.clone();
        t.fixture.answer(FILINGS, failed_filing());
        t.fixture.answer(
            ANSWERS,
            Reply::Handler(Responder(Arc::new(move |params| {
                let reply = match params["since"].as_i64().unwrap() {
                    0 => Reply::Ok(json!({"cursor":1, "continuation":1, "records":[other]})),
                    1 => Reply::Hold(after_first.clone()),
                    _ => panic!("unexpected cursor: {params}"),
                };
                Box::pin(async move { reply })
            }))),
        );
        let finish = async {
            wait_for_signal(last.arrived()).await;
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            assert_eq!(t.state(&unrelated).3.as_deref(), Some("other-card"));
            assert_eq!(t.store.access_answers_cursor().unwrap(), 1);
            if ending == "rolled back" {
                // Abort the second page's write after it tries to record the winning answer.
                t.db()
                    .execute_batch(
                        "CREATE TRIGGER reject_second_cursor BEFORE UPDATE OF value ON settings
                       WHEN NEW.name='access.answers_cursor' AND NEW.value='2'
                       BEGIN SELECT RAISE(ABORT,'fixture cursor write failed'); END;",
                    )
                    .unwrap();
            }
            last.release(if ending == "unreadable" {
                Reply::Ok(json!({}))
            } else {
                page(2, vec![winner.clone()])
            });
        };
        tokio::join!(t.pass(pressed + 1), finish);
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        if ending != "winner" {
            assert_eq!(t.store.access_answers_cursor().unwrap(), 1);
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            if ending == "rolled back" {
                t.db()
                    .execute_batch("DROP TRIGGER reject_second_cursor")
                    .unwrap();
            }
            restart_feed(&mut t, pressed + 2, vec![winner.clone()]).await;
        }
        assert_eq!(t.state(&unrelated).3.as_deref(), Some("other-card"));
        assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
        assert_eq!(
            deliver(&t, &winner, pressed + 3, Some(keys)).await,
            (ResultState::Applied, None)
        );
    }
}

#[tokio::test]
async fn hour_retry_does_not_save_a_failure_when_the_final_ack_fails() {
    for winner_on_restart in [false, true] {
        let mut t = Sending::new().await;
        let card = t.hour("first", NOW);
        let body = t.claim(&card);
        let pressed = NOW + 2;
        let winner = hour_answer(&body, pressed);
        t.fixture.answer(FILINGS, failed_filing());
        t.fixture.answer(ANSWERS, page(1, vec![]));
        t.fixture.answer(ACK, Reply::Ok(json!({"ok":false})));
        t.pass(pressed + 1).await;
        assert_eq!(t.store.access_answers_cursor().unwrap(), 1);
        assert_eq!(t.fixture.requests(ACK), [json!({"cursor":1})]);
        assert_eq!(t.state(&card), (true, 2, None, None, false));

        restart_feed(
            &mut t,
            pressed + 2,
            if winner_on_restart {
                vec![winner.clone()]
            } else {
                vec![]
            },
        )
        .await;
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        if winner_on_restart {
            assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
        } else {
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            t.pass(pressed + 3).await;
            assert_eq!(t.state(&card), (false, 3, None, None, false));
        }
    }
}

#[tokio::test]
async fn hour_retry_rechecks_the_claim_and_card_after_the_last_page() {
    for change in ["no change", "new claim", "held", "settled", "answer-only"] {
        let t = Sending::new().await;
        let card = t.hour("first", NOW);
        let body = t.claim(&card);
        let pressed = NOW + 1;
        let now = NOW + 2;
        let winner = hour_answer(&body, pressed);
        t.fixture.answer(FILINGS, failed_filing());
        t.fixture.answer(ANSWERS, page(1, vec![]));
        let final_ack = Held::new();
        t.fixture.answer(ACK, Reply::Hold(final_ack.clone()));
        let during_ack = async {
            wait_for_signal(final_ack.arrived()).await;
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            assert_eq!(t.store.access_answers_cursor().unwrap(), 1);
            match change {
                "new claim" => assert_eq!(t.claim(&card), body),
                "held" => hold_container(&t, &winner, now).await,
                "settled" => {
                    t.store
                        .apply_consent_answers_page_with_agent_cards(
                            1,
                            2,
                            true,
                            (&[], &[]),
                            std::slice::from_ref(&winner),
                            || now,
                        )
                        .unwrap();
                    assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
                }
                "answer-only" => {
                    t.hour("unrelated", card.expires_at_ms);
                    assert_eq!(t.state(&card), (true, 2, None, None, true));
                    // The closing transaction's clock is still `now`, before the old deadline.
                }
                "no change" => {}
                _ => unreachable!(),
            }
            final_ack.release(Reply::Ok(json!({"ok":true})));
        };
        tokio::join!(t.pass(now), during_ack);
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        assert_eq!(t.state(&card).0, change != "no change", "{change}");
        assert_eq!(t.state(&card).1, if change == "new claim" { 3 } else { 2 });
        if change == "settled" {
            assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
        }
    }
}

#[tokio::test]
async fn hour_retry_preserves_a_timely_answer_when_state_changes_in_flight() {
    for event in ["winner", "held", "deadline", "prepared", "raised epoch"] {
        let mut t = Sending::new().await;
        let keys = ready_for_guard(&t);
        let card = t.hour("first", NOW);
        let body = t.claim(&card);
        let deadline = matches!(event, "deadline" | "prepared");
        let pressed = if deadline {
            card.expires_at_ms - 1
        } else {
            NOW + 2
        };
        let now = pressed;
        let winner = hour_answer(&body, pressed);
        let retry = Held::new();
        let feed = Held::new();
        t.fixture.answer(FILINGS, Reply::Hold(retry.clone()));
        t.fixture.answer(ANSWERS, Reply::Hold(feed.clone()));
        let events = async {
            wait_for_signal(retry.arrived()).await;
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            match event {
                "winner" => t.fixture.answer(ANSWERS, page(1, vec![winner.clone()])),
                "held" => hold_container(&t, &winner, now).await,
                "prepared" => {
                    t.hour("unrelated", card.expires_at_ms);
                    assert_eq!(t.state(&card), (true, 2, None, None, true));
                }
                "raised epoch" => {
                    t.ask("first", 2, now, false, FleetCardMode::GrantHour);
                    assert_eq!(t.state(&card), (false, 2, None, None, false));
                }
                _ => {}
            }
            if deadline {
                crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(card.expires_at_ms));
            }
            retry.release(failed_filing());
            if event != "winner" {
                wait_for_signal(feed.arrived()).await;
                assert_eq!(t.state(&card).0, event != "raised epoch");
                assert_eq!(t.state(&card).4, event == "prepared");
                feed.release(page(1, vec![]));
            }
        };
        tokio::join!(t.pass(now), events);
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        if event == "raised epoch" {
            assert_eq!(t.state(&card), (false, 2, None, None, false));
            restart_feed(&mut t, now + 2, vec![winner.clone()]).await;
            assert_eq!(
                t.state(&card),
                (false, 2, None, Some(ORIGINAL.into()), true)
            );
            assert_no_pending_answer(&t, &card);
            assert_eq!(
                deliver(&t, &winner, now + 2, Some(keys)).await.0,
                ResultState::Refused
            );
        } else {
            if event != "winner" {
                assert_eq!(t.state(&card), (true, 2, None, None, deadline));
                restart_feed(&mut t, now + 2, vec![winner.clone()]).await;
            }
            assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
            assert_eq!(
                deliver(&t, &winner, now + 2, Some(keys)).await,
                (ResultState::Applied, None)
            );
        }
    }
}

#[tokio::test]
async fn hour_retry_skips_a_still_open_card_when_the_signed_hour_arrives_before_claim() {
    let mut t = Sending::new().await;
    let keys = ready_for_guard(&t);
    let card = t.hour("first", NOW);
    let body = t.claim(&card);
    let pressed = NOW + 2;
    let winner = hour_answer(&body, pressed);
    // The second card forces an app check after selection but before the retry claim.
    let unsent = t.hour("unrelated", NOW + 1);
    let apps = Held::new();
    t.fixture.answer(APP_FEATURES, Reply::Hold(apps.clone()));
    let before_claim = async {
        wait_for_signal(apps.arrived()).await;
        assert_eq!(t.state(&card), (true, 1, None, None, false));
        hold_container(&t, &winner, pressed).await;
        apps.release(Reply::Ok(json!({})));
    };
    tokio::join!(t.pass(pressed), before_claim);
    assert!(t.fixture.requests(FILINGS).is_empty());
    assert_eq!(t.state(&unsent).1, 0);
    assert_eq!(t.state(&card), (true, 1, None, None, false));
    restart_feed(&mut t, pressed + 1, vec![winner.clone()]).await;
    assert_pinned_hour(&t, &card, &winner, pressed + HOUR_MS);
    assert_eq!(
        deliver(&t, &winner, pressed + 2, Some(keys)).await,
        (ResultState::Applied, None)
    );
}

#[tokio::test]
async fn hour_retry_recovers_a_closed_card_even_with_a_matching_container_held() {
    for reserved in [false, true] {
        let mut t = Sending::new().await;
        let keys = ready_for_guard(&t);
        let card = t.hour("first", NOW);
        let body = t.claim(&card);
        let now = NOW + 2;
        let answer = if reserved {
            hour_answer(&body, now)
        } else {
            permanent_answer(&body)
        };
        // An unsent card makes the pass read app readiness after selecting both candidates.
        let unsent = t.hour("unrelated", NOW + 1);
        let apps = Held::new();
        t.fixture.answer(APP_FEATURES, Reply::Hold(apps.clone()));
        t.fixture.answer(FILINGS, card_reply(ORIGINAL));
        t.fixture.answer(WITHDRAW, card_reply(ORIGINAL));
        let close_before_claim = async {
            wait_for_signal(apps.arrived()).await;
            assert_eq!(t.state(&card), (true, 1, None, None, false));
            hold_container(&t, &answer, now).await;
            let replacement = t.ask("first", 2, now, false, FleetCardMode::GrantHour);
            assert_ne!(replacement.request_id, card.request_id);
            assert_eq!(t.state(&card), (false, 1, None, None, false));
            // Unknown app readiness blocks the unsent card, but not a recovery send.
            apps.release(Reply::Ok(json!({})));
        };
        tokio::join!(t.pass(now), close_before_claim);
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        assert_eq!(
            t.fixture.requests(WITHDRAW),
            [json!({"elicitation_id":ORIGINAL})]
        );
        assert_eq!(t.state(&unsent), (true, 0, None, None, false));
        assert_eq!(t.state(&card), (false, 2, None, None, false));

        restart_feed(&mut t, card.expires_at_ms, vec![answer.clone()]).await;
        t.store
            .sweep_agent_card_filings(card.expires_at_ms, true)
            .unwrap();
        // A feed row can record the settled ID for a closed card, without saving any grant.
        assert_eq!(
            t.state(&card),
            (false, 2, None, Some(ORIGINAL.into()), true)
        );
        assert_no_pending_answer(&t, &card);
        // Use the time of the attempted recovery for the guard check: the signed hour
        // has not expired then, so expiry cannot explain the refusal.
        assert_eq!(
            deliver(&t, &answer, now, Some(keys)).await.0,
            ResultState::Refused
        );
    }
}

#[tokio::test]
async fn legacy_retry_still_closes_on_failure_before_the_feed_read() {
    let t = Sending::new().await;
    t.fixture
        .stand
        .set_catalog_modules(catalog(false, true, false));
    let card = t.ask("first", 1, NOW, false, FleetCardMode::Old);
    let body = t.claim(&card);
    t.fixture.answer(FILINGS, failed_filing());
    let feed = Held::new();
    t.fixture.answer(ANSWERS, Reply::Hold(feed.clone()));
    let inspect = async {
        wait_for_signal(feed.arrived()).await;
        assert_eq!(t.state(&card), (false, 2, None, None, false));
        feed.release(page(1, vec![permanent_answer(&body)]));
    };
    tokio::join!(t.pass(NOW + 2), inspect);
    assert_eq!(t.fixture.requests(FILINGS), [body]);
    assert_eq!(
        t.state(&card),
        (false, 2, None, Some(ORIGINAL.into()), true)
    );
    assert_no_pending_answer(&t, &card);
}
