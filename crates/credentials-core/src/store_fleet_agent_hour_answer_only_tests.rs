use super::*;
use crate::fleet_record_guard::{FleetReport, ReportSink, VerifiedAgentStamp};
use crate::store::{FleetAgentUse, FleetAgentUseAttempt, OpenCard};
use crate::test_support::fleet_records::sign_filed_grant;
use rusqlite::params;
use std::future::ready;

const DAY: i64 = 86_400_000;
const DELIVERY_END: i64 = NOW + 7 * DAY;

fn ask(store: &EncryptedStore, agent: &str, epoch: u64, now: i64, mode: FleetCardMode) -> OpenCard {
    let mut scope = asking();
    scope.scope_ref = agent.into();
    scope.epoch = epoch;
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(agent),
    };
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    call.agent_id = Some(agent.into());
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = store
        .fleet_agent_use_with_card_mode(SSH_MACHINE, stamp, &scope, &call, false, mode, || now)
        .unwrap()
    else {
        panic!("expected a card for {agent}");
    };
    card
}

fn new_card(store: &EncryptedStore, agent: &str, now: i64) -> OpenCard {
    ask(store, agent, 1, now, FleetCardMode::GrantHour)
}

fn claim(store: &EncryptedStore, card: &OpenCard, filed: Option<&str>, now: i64) -> Value {
    let attempt = store
        .claim_agent_card_filing(&card.request_id, now, false, false)
        .unwrap()
        .unwrap();
    assert!(!attempt.retry);
    store
        .record_agent_card_filing(&card.request_id, filed, false, false)
        .unwrap();
    attempt.body
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    active: bool,
    until: Option<i64>,
    settled: Option<String>,
    attempts: i64,
    preparations: i64,
}

fn state(store: &EncryptedStore, card: &OpenCard) -> State {
    store.store.with_conn(|conn| conn.query_row(
        "SELECT active, answer_until_ms, settled_card_id, attempts,
                (SELECT count(*) FROM secret_prepared_records p WHERE p.request_id=c.request_id AND p.active=1)
           FROM secret_agent_cards c WHERE request_id=?1",
        [&card.request_id],
        |r| Ok(State { active: r.get(0)?, until: r.get(1)?, settled: r.get(2)?,
                       attempts: r.get(3)?, preparations: r.get(4)? }),
    )).unwrap()
}

fn marked(store: &EncryptedStore, card: &OpenCard, until: i64) {
    assert_eq!(
        state(store, card),
        State {
            active: true,
            until: Some(until),
            settled: None,
            attempts: 1,
            preparations: 1,
        }
    );
}

fn reopen(root: &TestTempDir, store: EncryptedStore) -> EncryptedStore {
    reopen_caught_up(root, store, FLEET)
}

fn page(store: &EncryptedStore, records: &[Value], now: i64, complete: bool) {
    let since = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            since,
            since + 1,
            complete,
            (&[], &[]),
            records,
            || now,
        )
        .unwrap();
}

fn permanent(body: &Value, filed: &str, pressed: i64) -> (Value, Vec<u8>) {
    let alternative = &body["grant"]["alternatives"][0];
    let record = decoded(&alternative["record_b64url"]);
    let payload = decoded(&alternative["payload_b64url"]);
    let container = sign_filed_grant(&record, &payload, &approver());
    let grant: Value = serde_json::from_slice(&record).unwrap();
    (
        json!({"kind":"grant", "state":"answered", "elicitation_id":filed,
            "grant":{"local_statement_b64url":body["grant"]["local_statement_b64url"]},
            "answered_at_ms":pressed, "answered_choice_id":format!("grant:{}", grant["id"].as_str().unwrap()),
            "grant_container_b64url":URL_SAFE_NO_PAD.encode(&container)}),
        container,
    )
}

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

#[test]
fn own_apps_signer_is_ignored_before_forwarded_grant_changes_card_or_preparations() {
    use crate::store::fleet_records::OwnAppObservation;

    let (_root, store) = agent_vault("hour-records-only-forwarded");
    let mut snapshot = device_snapshot(None, 131);
    let device = snapshot.devices.devices.pop().unwrap();
    snapshot.devices.own_apps.push(OwnAppObservation {
        approval_key_fingerprint: device.approval_key_fingerprint,
        approval_public_key: device.approval_public_key.unwrap(),
        fleet_since_ms: 120,
    });
    snapshot.reconcile_bookkeeping(&store).unwrap();

    let card = new_card(&store, "agent-A", NOW);
    let body = claim(&store, &card, Some("card-1"), NOW);
    let before = state(&store, &card);
    assert!(before.active && before.settled.is_none() && before.preparations > 0);
    let (answer, _) = permanent(&body, "card-1", NOW + 1);
    page(&store, &[answer], NOW + 1, true);
    assert_eq!(state(&store, &card), before);
    assert!(store
        .fleet_card_answer_containers(NOW + 1)
        .unwrap()
        .is_empty());
}

#[test]
fn only_an_active_sent_new_format_card_survives_its_question_deadline() {
    let (root, store) = agent_vault("hour-answer-only-sweep");
    let sent = new_card(&store, "agent-A", NOW);
    claim(&store, &sent, None, NOW);
    let unsent = new_card(&store, "agent-B", NOW);
    let closed = new_card(&store, "agent-C", NOW);
    claim(&store, &closed, Some("old-card"), NOW);
    let raised = ask(&store, "agent-C", 2, NOW + 1, FleetCardMode::GrantHour);
    let legacy = ask(&store, "agent-D", 1, NOW, FleetCardMode::Old);
    claim(&store, &legacy, Some("legacy"), NOW);
    assert!(!state(&store, &closed).active);

    let deadline = sent.expires_at_ms;
    store.sweep_agent_card_filings(deadline - 1, false).unwrap();
    assert_eq!(state(&store, &sent).until, None);
    store.sweep_agent_card_filings(deadline, false).unwrap();
    marked(&store, &sent, DELIVERY_END + 1);
    for ended in [&unsent, &closed, &legacy] {
        let ended = state(&store, ended);
        assert!(!ended.active);
        assert_eq!(ended.until, None);
    }
    store
        .sweep_agent_card_filings(raised.expires_at_ms, false)
        .unwrap();
    assert!(store.access_feed_needed(|| raised.expires_at_ms).unwrap());

    let store = reopen(&root, store);
    store.sweep_agent_card_filings(DELIVERY_END, false).unwrap();
    marked(&store, &sent, DELIVERY_END + 1);
    store
        .sweep_agent_card_filings(DELIVERY_END + 1, false)
        .unwrap();
    assert_eq!(
        state(&store, &sent),
        State {
            active: false,
            until: Some(DELIVERY_END + 1),
            settled: None,
            attempts: 1,
            preparations: 0,
        }
    );
    assert!(!store.access_feed_needed(|| DELIVERY_END + 1).unwrap());
}

#[test]
fn a_prepare_marks_all_overdue_cards_but_does_not_poll_one_after_clock_rollback() {
    let (root, store) = agent_vault("hour-answer-only-prepare");
    let first = new_card(&store, "agent-A", NOW);
    let second = new_card(&store, "agent-B", NOW);
    claim(&store, &first, None, NOW);
    claim(&store, &second, None, NOW);
    let deadline = first.expires_at_ms;
    assert!(store.access_feed_needed(|| deadline).unwrap());
    assert_eq!(state(&store, &first).until, None);
    new_card(&store, "agent-C", deadline);
    marked(&store, &first, DELIVERY_END + 1);
    marked(&store, &second, DELIVERY_END + 1);

    let store = reopen(&root, store);
    let before = deadline - 1;
    let candidates = store.agent_card_filing_candidates(before).unwrap();
    assert!(!candidates.contains(&first.request_id));
    assert!(store
        .claim_agent_card_filing(&first.request_id, before, true, false)
        .unwrap()
        .is_none());
    let replacement = new_card(&store, "agent-A", before);
    assert_ne!(replacement.request_id, first.request_id);
    ask(&store, "agent-B", 2, before, FleetCardMode::GrantHour);
    for old in [&first, &second] {
        assert!(!store
            .agent_card_filing_candidates(before)
            .unwrap()
            .contains(&old.request_id));
        assert!(store
            .claim_agent_card_filing(&old.request_id, before, true, false)
            .unwrap()
            .is_none());
        assert_eq!(
            state(&store, old),
            State {
                active: false,
                until: Some(DELIVERY_END + 1),
                settled: None,
                attempts: 1,
                preparations: 0,
            }
        );
    }

    // A card cancelled before it ever became answer-only still recovers its lost filing.
    let recover = new_card(&store, "agent-D", NOW);
    let bytes = claim(&store, &recover, None, NOW);
    ask(&store, "agent-D", 2, before, FleetCardMode::GrantHour);
    assert!(store
        .agent_card_filing_candidates(before)
        .unwrap()
        .contains(&recover.request_id));
    let retry = store
        .claim_agent_card_filing(&recover.request_id, before, true, false)
        .unwrap()
        .unwrap();
    assert!(retry.retry);
    assert_eq!(retry.body, bytes);
    assert!(!state(&store, &recover).active);
}

#[tokio::test]
async fn local_choices_first_observed_at_deadline_or_after_marking_are_void() {
    for duration in ["once", "session"] {
        for rollback in [false, true] {
            let (root, store) = agent_vault("hour-answer-only-local");
            let card = new_card(&store, "agent-A", NOW);
            let body = claim(&store, &card, Some("local-choice"), NOW);
            let deadline = card.expires_at_ms;
            let before = deadline - 1;
            let statement = decoded(&body["grant"]["local_statement_b64url"]);
            let store = if rollback {
                store
                    .set_secret_desktop_confirm_audited(
                        true,
                        AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
                    )
                    .unwrap();
                let unsigned = envelope_issued(
                    &card.request_id,
                    &statement,
                    duration,
                    SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap(),
                    before,
                );
                let direct = |store: &EncryptedStore| {
                    store
                        .check_desktop_approval(
                            DesktopApprovalOp::Secret,
                            unsigned.clone(),
                            Some("local-choice".into()),
                            before,
                        )
                        .unwrap()
                };
                assert!(matches!(direct(&store), DesktopApprovalCheck::Confirm(_)));
                store.sweep_agent_card_filings(deadline, false).unwrap();
                let store = reopen(&root, store);
                assert!(matches!(direct(&store), DesktopApprovalCheck::Reply(_)));
                marked(&store, &card, DELIVERY_END + 1);
                store
            } else {
                store
            };
            let signed = envelope_issued(
                &card.request_id,
                &statement,
                duration,
                &approver_fingerprint(),
                before,
            );
            let mut answer = allow_record("local-choice", &signed);
            answer["kind"] = json!("grant");
            answer["grant"] =
                json!({"local_statement_b64url":body["grant"]["local_statement_b64url"]});
            answer["answered_choice_id"] = json!(duration);
            answer["answered_at_ms"] = json!(before);
            let now = if rollback { before } else { deadline };
            page(&store, &[answer], now, true);
            assert_eq!(
                state(&store, &card),
                State {
                    active: false,
                    until: Some(DELIVERY_END + 1),
                    settled: None,
                    attempts: 1,
                    preparations: 0,
                }
            );
            assert_eq!(rows(&store, "secret_pending_answers"), 0);
            assert_eq!(grants(&store), 0);
            let (answer, signed_grant) = permanent(&body, "local-choice", before);
            page(&store, &[answer], now, true);
            assert_eq!(rows(&store, "secret_pending_answers"), 0);
            enable_guard(&store);
            refused_grant(&store, &signed_grant, now, Some(keys(&store, SSH_MACHINE))).await;
        }
    }
}

fn enable_guard(store: &EncryptedStore) {
    execute(
        store,
        "INSERT INTO secret_switch_runs
         (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
         VALUES ('fixture-run', 'single', x'00', 1, 1);",
    );
}

async fn refused_grant(store: &EncryptedStore, bytes: &[u8], now: i64, book: Option<FleetKeyBook>) {
    let expected = if book.is_some() {
        "not_prepared"
    } else {
        "keybook_unavailable"
    };
    let answer = FleetRecordGuard::new(SSH_MACHINE.into())
        .deliver(store, bytes, || now as u64, ready(book), &IgnoreReports)
        .await
        .unwrap();
    assert_eq!(answer.reason.as_deref(), Some(expected));
}

#[tokio::test(start_paused = true)]
async fn detach_selection_is_rechecked_after_prepare_and_an_in_flight_answer_still_settles() {
    let (_root, store) = agent_vault("hour-answer-only-detach");
    let card = new_card(&store, "agent-A", NOW);
    let body = claim(&store, &card, Some("filed"), NOW);
    let before = card.expires_at_ms - 1;
    assert!(store.unasked_agent_cards(before).unwrap().is_empty());
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let [selected] = store
        .unasked_agent_cards(before)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(store.agent_card_may_detach(&selected, before).unwrap());
    assert!(!store
        .agent_card_may_detach(&selected, card.expires_at_ms)
        .unwrap());
    let [filed] = store.filed_cards(before).unwrap().try_into().unwrap();

    new_card(&store, "agent-B", card.expires_at_ms);
    marked(&store, &card, DELIVERY_END + 1);
    assert!(!store.agent_card_may_detach(&selected, before).unwrap());
    assert!(store.unasked_agent_cards(before).unwrap().is_empty());
    assert!(!store.forget_lost_card(&filed, before).unwrap());
    assert!(!store.end_closed_card(&filed, before).unwrap());
    assert!(store.filed_cards(before).unwrap().is_empty());

    let (answer, _) = permanent(&body, "filed", before);
    store
        .apply_agent_card_record(&answer, card.expires_at_ms)
        .unwrap();
    assert_eq!(
        state(&store, &card),
        State {
            active: true,
            until: Some(DELIVERY_END + 1),
            settled: Some("filed".into()),
            attempts: 1,
            preparations: 1,
        }
    );
    assert_eq!(rows(&store, "secret_pending_answers"), 1);
    assert_eq!(grants(&store), 0);
}

#[test]
fn a_tombstone_ends_only_its_own_answer_only_card() {
    let (_root, store) = agent_vault("hour-answer-only-expired-feed");
    let a = new_card(&store, "agent-A", NOW);
    let b = new_card(&store, "agent-B", NOW);
    claim(&store, &a, Some("a"), NOW);
    claim(&store, &b, Some("b"), NOW);
    let deadline = a.expires_at_ms;
    for (card, id, terminal) in [(&a, "a", "expired"), (&b, "b", "withdrawn")] {
        page(
            &store,
            &[json!({"elicitation_id":id,"state":terminal,"settled_at":deadline})],
            deadline,
            true,
        );
        assert_eq!(
            state(&store, card),
            State {
                active: false,
                until: Some(DELIVERY_END + 1),
                settled: None,
                attempts: 1,
                preparations: 0,
            }
        );
        if id == "a" {
            assert!(state(&store, &b).active);
            assert_eq!(state(&store, &b).until, None);
            assert!(store.access_feed_needed(|| deadline).unwrap());
        }
    }
    assert!(!store.access_feed_needed(|| deadline).unwrap());
}

/// Fill the late-observation pool without filling the open-card pool. The filler IDs sort
/// after real request IDs at the same deadline. None of their records is used as an answer.
fn fill_answer_only(store: &EncryptedStore, amount: i64, deadline: i64) {
    store.fenced_write(|tx| {
        for n in 0..amount {
            let id = format!("z-{n:03}");
            let source = format!("source-{id}");
            let reserved = format!("reserved-{id}");
            let body = serde_json::to_vec(&json!({"grant":{"hour":{"grant_id":reserved,"from":source}}})).unwrap();
            tx.execute("INSERT INTO secret_filed_requests
                 (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
                 VALUES (?1,x'00','filler',?2,'fleet')", params![id, deadline])?;
            tx.execute("INSERT INTO secret_agent_card_generations
                 (computer_id,agent_id,secret_name,incarnation,generation) VALUES (?1,?2,'key',?3,1)",
                params![SSH_MACHINE, id, AGENT_SECRET_INCARNATION])?;
            tx.execute("INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,head_agent_id,
                 secret_name,incarnation,asking_owner,asking_kind,asking_ref,asking_epoch,coverage,
                 request_body,expires_at_ms,local_program,attempts,answer_until_ms)
                 VALUES (?1,?2,?3,?1,'key',?4,'owner','head',?1,1,'scope',?5,?6,0,1,?7)",
                params![id, FLEET, SSH_MACHINE, AGENT_SECRET_INCARNATION, body, deadline, DELIVERY_END + 1])?;
            tx.execute("INSERT INTO secret_prepared_records (record_id,record_digest,payload_digest,record,
                 payload,deliver_until_ms,request_id,generation,incarnation,binding_name,destination)
                 VALUES (?1,'filler','filler',x'00',x'00',?2,?3,1,?4,'key','{}')",
                params![source, DELIVERY_END, id, AGENT_SECRET_INCARNATION])?;
        }
        Ok(())
    }).unwrap();
}

fn late_count(store: &EncryptedStore) -> i64 {
    count(
        store,
        "SELECT count(*) FROM secret_agent_cards WHERE active=1
                        AND settled_card_id IS NULL AND answer_until_ms IS NOT NULL",
    )
}

#[test]
fn the_257th_answer_only_card_ends_the_lowest_without_using_open_room() {
    let (root, store) = agent_vault("hour-answer-only-limit");
    let lowest = new_card(&store, "agent-A", NOW);
    claim(&store, &lowest, Some("lowest"), NOW);
    let next = new_card(&store, "agent-B", NOW + 1);
    claim(&store, &next, Some("next"), NOW + 1);
    fill_answer_only(&store, 255, lowest.expires_at_ms);

    store
        .sweep_agent_card_filings(lowest.expires_at_ms, false)
        .unwrap();
    assert_eq!(late_count(&store), 256);
    marked(&store, &lowest, DELIVERY_END + 1);
    assert_eq!(state(&store, &next).until, None);

    let store = reopen(&root, store);
    new_card(&store, "agent-C", next.expires_at_ms);
    assert_eq!(late_count(&store), 256);
    assert_eq!(
        state(&store, &lowest),
        State {
            active: false,
            until: Some(DELIVERY_END + 1),
            settled: None,
            attempts: 1,
            preparations: 0,
        }
    );
    marked(&store, &next, DELIVERY_END + 2);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secret_agent_cards WHERE active=0"
        ),
        1
    );
}

#[test]
fn the_limit_observes_answers_in_feed_order_with_or_without_continuation() {
    for lowest_first in [true, false] {
        for split in [true, false] {
            let (root, store) = agent_vault("hour-answer-only-feed-order");
            let lowest = new_card(&store, "agent-A", NOW);
            let incoming = new_card(&store, "agent-B", NOW + 1);
            let low_body = claim(&store, &lowest, Some("lowest"), NOW);
            let new_body = claim(&store, &incoming, None, NOW + 1);
            fill_answer_only(&store, 255, lowest.expires_at_ms);
            store
                .sweep_agent_card_filings(lowest.expires_at_ms, false)
                .unwrap();
            assert_eq!(late_count(&store), 256);
            assert_eq!(state(&store, &incoming).until, None);

            let (low_answer, _) = permanent(&low_body, "lowest", lowest.expires_at_ms - 1);
            let (new_answer, _) = permanent(&new_body, "incoming", incoming.expires_at_ms - 1);
            let records = if lowest_first {
                [low_answer, new_answer]
            } else {
                [new_answer, low_answer]
            };
            let now = incoming.expires_at_ms;
            if split {
                page(&store, &records[..1], now, false);
                page(&store, &records[1..], now, true);
            } else {
                page(&store, &records, now, true);
            }
            let store = reopen(&root, store);
            assert_eq!(late_count(&store), 255);
            assert_eq!(
                state(&store, &incoming).settled.as_deref(),
                Some("incoming")
            );
            assert_eq!(state(&store, &lowest).active, lowest_first);
            assert_eq!(
                state(&store, &lowest).settled.as_deref(),
                lowest_first.then_some("lowest")
            );
            assert_eq!(
                rows(&store, "secret_pending_answers"),
                if lowest_first { 2 } else { 1 }
            );
            page(&store, &records, now, true);
            assert_eq!(state(&store, &lowest).active, lowest_first);
            assert_eq!(
                rows(&store, "secret_pending_answers"),
                if lowest_first { 2 } else { 1 }
            );
        }
    }
}

#[test]
fn the_feed_does_not_settle_the_incoming_card_if_its_promotion_evicts_it() {
    let (root, store) = agent_vault("hour-answer-only-feed-eviction");
    let card = new_card(&store, "agent-A", NOW);
    let body = claim(&store, &card, None, NOW);
    fill_answer_only(&store, 256, card.expires_at_ms);
    let (answer, _) = permanent(&body, "incoming", card.expires_at_ms - 1);

    page(
        &store,
        std::slice::from_ref(&answer),
        card.expires_at_ms,
        true,
    );
    assert_eq!(late_count(&store), 256);
    assert_eq!(
        state(&store, &card),
        State {
            active: false,
            until: Some(DELIVERY_END + 1),
            settled: None,
            attempts: 1,
            preparations: 0,
        }
    );
    assert_eq!(rows(&store, "secret_pending_answers"), 0);

    let store = reopen(&root, store);
    page(&store, &[answer], card.expires_at_ms - 1, true);
    assert!(!state(&store, &card).active);
    assert!(state(&store, &card).settled.is_none());
    assert_eq!(rows(&store, "secret_pending_answers"), 0);
}

#[tokio::test]
async fn the_guard_marks_only_the_delivered_cards_and_an_evicted_answer_cannot_apply() {
    let (root, store) = agent_vault("hour-answer-only-delivery");
    enable_guard(&store);
    let lowest = new_card(&store, "agent-A", NOW);
    let survivor = new_card(&store, "agent-B", NOW + 1);
    let low_body = claim(&store, &lowest, Some("lowest"), NOW);
    let high_body = claim(&store, &survivor, Some("survivor"), NOW + 1);
    fill_answer_only(&store, 256, lowest.expires_at_ms);
    let now = survivor.expires_at_ms;
    let (low_answer, low_record) = permanent(&low_body, "lowest", lowest.expires_at_ms - 1);
    let (high_answer, high_record) = permanent(&high_body, "survivor", now - 1);

    // The guard can hold unverified bytes, but that cannot reserve room for their card.
    refused_grant(&store, &low_record, now, None).await;
    assert_eq!(
        state(&store, &lowest),
        State {
            active: false,
            until: Some(DELIVERY_END + 1),
            settled: None,
            attempts: 1,
            preparations: 0,
        }
    );
    assert_eq!(state(&store, &survivor).until, None);
    let store = reopen(&root, store);
    refused_grant(&store, &low_record, now, Some(keys(&store, SSH_MACHINE))).await;
    page(&store, &[low_answer], now, true);
    assert_eq!(rows(&store, "secret_pending_answers"), 0);

    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let answer = guard
        .deliver(
            &store,
            &high_record,
            || now as u64,
            ready(Some(keys(&store, SSH_MACHINE))),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!(answer.reason.as_deref(), Some("answer_pending"));
    marked(&store, &survivor, DELIVERY_END + 2);
    assert_eq!(late_count(&store), 256);
    page(&store, &[high_answer], now, true);
    assert_eq!(late_count(&store), 255);
    assert_eq!(
        state(&store, &survivor).settled.as_deref(),
        Some("survivor")
    );
    let answer = guard
        .deliver(
            &store,
            &high_record,
            || now as u64,
            ready(Some(keys(&store, SSH_MACHINE))),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!(
        answer.state,
        crate::fleet_record_guard::ResultState::Applied
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_accepted_grants"),
        1
    );
}

#[test]
fn a_reserved_record_id_visits_its_own_card_without_preparing_the_record() {
    let (_root, store) = agent_vault("hour-answer-only-reserved");
    let reserved = new_card(&store, "agent-A", NOW);
    let other = new_card(&store, "agent-B", NOW);
    let body = claim(&store, &reserved, None, NOW);
    claim(&store, &other, None, NOW);
    let key = crate::store::fleet_records::RecordKey {
        id: body["grant"]["hour"]["grant_id"].as_str().unwrap().into(),
        digest: "unprepared".into(),
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.observe_agent_card_delivery(&key, FLEET, reserved.expires_at_ms as u64)
        })
        .unwrap();
    marked(&store, &reserved, DELIVERY_END + 1);
    assert!(state(&store, &other).active);
    assert_eq!(state(&store, &other).until, None);
    assert_eq!(rows(&store, "secret_prepared_records"), 2);
    assert_eq!(rows(&store, "secret_pending_answers"), 0);
}

#[tokio::test]
async fn a_guard_recheck_at_the_deadline_marks_the_card_of_the_held_record() {
    let (root, store) = agent_vault("hour-answer-only-recheck");
    enable_guard(&store);
    let card = new_card(&store, "agent-A", NOW);
    let other = new_card(&store, "agent-B", NOW);
    let body = claim(&store, &card, Some("filed"), NOW);
    claim(&store, &other, Some("unrelated"), NOW);
    let deadline = card.expires_at_ms;
    let (_, record) = permanent(&body, "filed", deadline - 1);
    refused_grant(&store, &record, deadline - 1, None).await;
    assert!(state(&store, &card).until.is_none());

    let store = reopen(&root, store);
    FleetRecordGuard::new(SSH_MACHINE.into())
        .recheck(
            &store,
            || deadline as u64,
            crate::fleet_record_guard::Recheck::Retry,
            ready(Some(keys(&store, SSH_MACHINE))),
            &IgnoreReports,
        )
        .await
        .unwrap();
    marked(&store, &card, DELIVERY_END + 1);
    assert!(state(&store, &other).until.is_none());
}
