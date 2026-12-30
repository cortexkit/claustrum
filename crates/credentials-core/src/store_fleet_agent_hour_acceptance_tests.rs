use super::*;
use crate::store::fleet_records::RecordAnswer;
use crate::test_support::fleet_records::sign_as_list;
use cortexkit_fleet_records::{fingerprint, DeviceKey, KeyBook};

#[path = "store_fleet_agent_hour_use_tests.rs"]
mod hour_use_tests;

struct Book(Vec<DeviceKey>);

impl KeyBook for Book {
    fn device(&self, id: &str) -> Option<DeviceKey> {
        self.0
            .iter()
            .find(|key| fingerprint(&key.public_key) == id)
            .cloned()
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

fn device(signer: &SigningKey, removed_after: Option<u64>) -> DeviceKey {
    DeviceKey {
        public_key: signer
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        registered_at_ms: 0,
        removed_after,
    }
}

fn book() -> Book {
    Book(vec![device(&approver(), None)])
}

async fn deliver(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    at: i64,
    book: Option<Book>,
) -> RecordAnswer {
    guard
        .deliver(store, bytes, || at as u64, ready(book), &IgnoreReports)
        .await
        .unwrap()
}

async fn recheck(guard: &FleetRecordGuard, store: &EncryptedStore, at: i64, book: Book) {
    guard
        .recheck(
            store,
            || at as u64,
            Recheck::Retry,
            ready(Some(book)),
            &IgnoreReports,
        )
        .await
        .unwrap();
}

fn assert_applied(store: &EncryptedStore, at: i64) {
    assert_eq!(rows(store, "fleet_secret_grant_use"), 1);
    assert!(matches!(
        ask(store, at, false, FleetCardMode::Unknown),
        FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
    ));
}

fn ask_for(store: &EncryptedStore, agent: &str, now: i64, epoch: u64) -> OpenCard {
    let mut scope = asking();
    scope.scope_ref = agent.into();
    scope.epoch = epoch;
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    call.agent_id = Some(agent.into());
    waiting(
        store
            .fleet_agent_use_with_card_mode(
                SSH_MACHINE,
                VerifiedAgentStamp::Head {
                    scope: &scope,
                    agent_id: Some(agent),
                },
                &scope,
                &call,
                false,
                FleetCardMode::GrantHour,
                || now,
            )
            .unwrap(),
    )
}

#[tokio::test]
async fn unrelated_held_grants_keep_only_their_ordinary_delivery_deadline() {
    use crate::test_support::fleet_records::{device_grant, grant_input};

    let (_root, store) = vault("hour-scheduler-unrelated-grant");
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let mut input = grant_input("aa".repeat(16), SSH_MACHINE);
    input.expires_at_ms = Some(NOW + 100);
    let end = (NOW + DAY) as u64;
    let (bot_key, bot) = device_grant(input, FLEET, (NOW + 1) as u64, end, &approver());
    assert_eq!(
        deliver(&guard, &store, &bot, NOW, None)
            .await
            .reason
            .as_deref(),
        Some("keybook_unavailable")
    );
    // The scheduler needs only this record's header. Unreadable unrelated container bytes
    // would fail the check if it tried to decode them to look for an hour.
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_record_containers SET container=x'00' WHERE record_id=?1",
                [&bot_key.id],
            )
        })
        .unwrap();
    assert_eq!(
        guard
            .recheck_work(&store, NOW as u64)
            .unwrap()
            .next_deadline_ms,
        Some(end + 1)
    );

    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    // Sharing a reserved ID isn't enough: this record predates the actual source grant.
    let (_, _, wrong) = signed_hour(&body, NOW - 1);
    assert_eq!(
        deliver(&guard, &store, &wrong, NOW, None)
            .await
            .reason
            .as_deref(),
        Some("keybook_unavailable")
    );
    assert_eq!(
        guard
            .recheck_work(&store, NOW as u64)
            .unwrap()
            .next_deadline_ms,
        Some((NOW + HOUR) as u64)
    );
    assert_eq!(state(&store, &card).pinned, None);
}

#[tokio::test]
async fn either_order_waits_for_the_scheduled_start_without_a_second_card() {
    for feed_first in [true, false] {
        let (_root, store) = vault("hour-acceptance-start");
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
        let issued = NOW + 300_001;
        let (_, _, signed) = signed_hour(&body, issued);
        let answer = choice(&body, reserved(&body), &signed);
        if feed_first {
            page(&store, &answer, NOW + 1).unwrap();
        }
        let held = deliver(&guard, &store, &signed, NOW + 1, Some(book())).await;
        assert_eq!(held.reason.as_deref(), Some("answer_pending"));
        assert_eq!(state(&store, &card).pinned.is_some(), feed_first);
        assert_eq!(
            guard
                .recheck_work(&store, (NOW + 1) as u64)
                .unwrap()
                .next_deadline_ms,
            Some(issued as u64)
        );
        assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
        if !feed_first {
            page(&store, &answer, NOW + 1).unwrap();
        }
        assert_eq!(state(&store, &card), settled(&signed, issued + HOUR));
        assert_eq!(
            waiting(ask(&store, issued - 1, false, FleetCardMode::Unknown)),
            card
        );
        assert_eq!(rows(&store, "secret_agent_cards"), 1);
        recheck(&guard, &store, issued - 1, book()).await;
        assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
        let scheduled = guard.recheck_work(&store, (issued - 1) as u64).unwrap();
        assert_eq!(scheduled.next_deadline_ms, Some(issued as u64));
        recheck(&guard, &store, issued, book()).await;
        assert_applied(&store, issued);
    }
}

#[tokio::test]
async fn a_first_delivery_after_the_question_deadline_waits_for_the_feed_across_restart() {
    let (root, store) = vault("hour-acceptance-late-delivery");
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    let now = card.expires_at_ms;
    let (_, _, signed) = signed_hour(&body, now - 1);
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let held = deliver(&guard, &store, &signed, now, Some(book())).await;
    assert_eq!(held.reason.as_deref(), Some("answer_pending"));
    let marked = state(&store, &card);
    assert!(marked.active);
    assert_eq!(marked.end, Some(DELIVERY_END + 1));
    assert_eq!(marked.pinned, None);
    assert_eq!(marked.settled, None);

    let store = reopen(&root, store);
    page(&store, &choice(&body, reserved(&body), &signed), now).unwrap();
    assert!(store.fleet_card_answer_containers(now).unwrap().is_empty());
    recheck(&guard, &store, now, book()).await;
    assert_applied(&store, now);
}

#[tokio::test]
async fn a_late_press_survives_housekeeping_but_not_a_superseding_generation() {
    for feed_first in [false, true] {
        for superseded in [false, true] {
            let (root, store) = vault("hour-acceptance-late-press");
            let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
            let at = card.expires_at_ms;
            let (_, _, signed) = signed_hour(&body, at - 1);
            let answer = choice(&body, reserved(&body), &signed);
            ask_for(&store, "unrelated-agent", at, 1);
            store.sweep_agent_card_filings(at, false).unwrap();
            if superseded {
                assert_ne!(
                    waiting(ask(&store, at, false, FleetCardMode::GrantHour)),
                    card
                );
            }
            let store = reopen(&root, store);
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            if feed_first {
                page(&store, &answer, at).unwrap();
                let store = reopen(&root, store);
                let stored = store.fleet_card_answer_containers(at).unwrap();
                if superseded {
                    assert!(stored.is_empty());
                    assert_eq!(
                        deliver(&guard, &store, &signed, at, Some(book()))
                            .await
                            .reason
                            .as_deref(),
                        Some("not_prepared")
                    );
                } else {
                    assert_eq!(stored.as_slice(), std::slice::from_ref(&signed));
                    assert_eq!(
                        deliver(&guard, &store, &stored[0], at, Some(book()))
                            .await
                            .state,
                        ResultState::Applied
                    );
                    assert_eq!(
                        deliver(&guard, &store, &signed, at, None).await.state,
                        ResultState::Applied
                    );
                    assert_applied(&store, at);
                }
            } else {
                let held = deliver(&guard, &store, &signed, at, Some(book())).await;
                assert_eq!(
                    held.reason.as_deref(),
                    Some(if superseded {
                        "not_prepared"
                    } else {
                        "answer_pending"
                    })
                );
                page(&store, &answer, at).unwrap();
                recheck(&guard, &store, at, book()).await;
                assert_eq!(
                    rows(&store, "fleet_secret_grant_use"),
                    i64::from(!superseded)
                );
            }
        }
    }
}

#[tokio::test]
async fn unknown_pinned_signer_schedules_key_retry_despite_a_verified_signature() {
    let (_root, store) = vault("hour-acceptance-unknown-signer");
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    let at = NOW + 2;
    let (record, payload, other) = signed_hour(&body, at);
    let exact = sign_filed_grant(&record, &payload, &second_device());
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    assert_eq!(
        deliver(&guard, &store, &other, at - 1, Some(book()))
            .await
            .reason
            .as_deref(),
        Some("answer_pending")
    );
    page(&store, &choice(&body, reserved(&body), &exact), at - 1).unwrap();
    let pending = deliver(&guard, &store, &exact, at - 1, Some(book())).await;
    assert_eq!(pending.reason.as_deref(), Some("signer_unknown"));
    let work = guard.recheck_work(&store, (at - 1) as u64).unwrap();
    assert!(work.retry);
    assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
    assert_eq!(
        state(&store, &card).pinned.as_deref(),
        Some(exact.as_slice())
    );

    let both = Book(vec![
        device(&second_device(), None),
        device(&approver(), None),
    ]);
    keys_with_second(&store, SSH_MACHINE, Some(21), 22);
    recheck(&guard, &store, at + 1, both).await;
    assert_applied(&store, at + 1);
    let retained = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT container FROM fleet_record_containers WHERE record_id=?1",
                [reserved(&body)],
                |r| r.get::<_, Vec<u8>>(0),
            )
        })
        .unwrap();
    assert_eq!(retained, exact);
}

fn list_without_record(single: &[u8], body: &Value, at: i64) -> Vec<u8> {
    let (_, _, first) = signed_hour(body, at + 1);
    let (_, _, second) = signed_hour(body, at + 2);
    let list = sign_as_list(&[&first, &second], &[], &approver()).remove(0);
    let listed: Value = serde_json::from_slice(&list).unwrap();
    let target: Value = serde_json::from_slice(single).unwrap();
    // Keep the other two records' valid list signature, which does not cover this record.
    String::from_utf8(list)
        .unwrap()
        .replace(&listed["record"].to_string(), &target["record"].to_string())
        .replace(
            &listed["payload"].to_string(),
            &target["payload"].to_string(),
        )
        .into_bytes()
}

#[tokio::test]
async fn an_invalid_unanswered_container_cannot_change_the_winner_of_racing_deliveries() {
    let (_root, store) = vault("hour-acceptance-racing-signatures");
    let (card, body) = filed(&store, true, FleetCardMode::GrantHour);
    let at = NOW + 2;
    let (record, payload, exact) = signed_hour(&body, at);
    let invalid = list_without_record(&exact, &body, at);
    let alternative = sign_filed_grant(&record, &payload, &second_device());
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    assert_eq!(
        deliver(&guard, &store, &invalid, at - 1, Some(book()))
            .await
            .reason
            .as_deref(),
        Some("signature_invalid")
    );
    assert_eq!(state(&store, &card).pinned, None);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secret_prepared_records WHERE active=1"
        ),
        2
    );
    page(&store, &choice(&body, reserved(&body), &exact), at - 1).unwrap();
    assert_materialized(&store, &card, &body, &record, &payload);

    // Let both deliveries get to their key reads before either completes the write.
    let barrier = tokio::sync::Barrier::new(2);
    let read = || async {
        barrier.wait().await;
        Some(Book(vec![
            device(&second_device(), None),
            device(&approver(), None),
        ]))
    };
    let (other, winner) = tokio::join!(
        guard.deliver(&store, &alternative, || at as u64, read(), &IgnoreReports),
        guard.deliver(&store, &exact, || at as u64, read(), &IgnoreReports),
    );
    let other = other.unwrap();
    assert!(
        other.state == ResultState::Applied || other.reason.as_deref() == Some("answer_pending")
    );
    assert_eq!(winner.unwrap().state, ResultState::Applied);
    assert_applied(&store, at);
    assert_eq!(
        deliver(&guard, &store, &exact, at, None).await.state,
        ResultState::Applied,
    );
    let retained = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT container FROM fleet_record_containers WHERE record_id=?1",
                [reserved(&body)],
                |r| r.get::<_, Vec<u8>>(0),
            )
        })
        .unwrap();
    assert_eq!(retained, exact);
}

#[tokio::test]
async fn only_the_pinned_single_or_list_signature_can_accept_the_hour() {
    for form in ["single", "list", "missing_digest", "removed"] {
        for delay in ["first", "recheck", "restart"] {
            let (root, store) = vault("hour-acceptance-answer-signature");
            let (card, body) = filed(&store, true, FleetCardMode::GrantHour);
            let issued = NOW + 1;
            let at = issued + 1;
            let (record, payload, single) = signed_hour(&body, issued);
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let (exact, verify_with) = match form {
                "single" => (single.clone(), book()),
                "list" => (
                    sign_as_list(&[&single], &["0a".repeat(32)], &approver())
                        .pop()
                        .unwrap(),
                    book(),
                ),
                "missing_digest" => (list_without_record(&single, &body, issued), book()),
                "removed" => (
                    sign_filed_grant(&record, &payload, &second_device()),
                    Book(vec![
                        device(&approver(), None),
                        device(&second_device(), Some(at as u64)),
                    ]),
                ),
                _ => unreachable!(),
            };
            let invalid = matches!(form, "missing_digest" | "removed");
            if invalid {
                assert_eq!(
                    deliver(&guard, &store, &single, at, Some(book()))
                        .await
                        .reason
                        .as_deref(),
                    Some("answer_pending")
                );
            }
            page(&store, &choice(&body, reserved(&body), &exact), at).unwrap();
            let store = if delay == "first" {
                let result = deliver(&guard, &store, &exact, at, Some(verify_with)).await;
                if invalid {
                    assert_eq!(
                        result.reason.as_deref(),
                        Some(if form == "removed" {
                            "signer_removed"
                        } else {
                            "signature_invalid"
                        })
                    );
                } else {
                    assert_eq!(result.state, ResultState::Applied);
                }
                store
            } else {
                let result = deliver(&guard, &store, &exact, at, None).await;
                assert_eq!(result.reason.as_deref(), Some("keybook_unavailable"));
                assert_eq!(state(&store, &card), settled(&exact, issued + HOUR));
                assert_materialized(&store, &card, &body, &record, &payload);
                let store = if delay == "restart" {
                    reopen(&root, store)
                } else {
                    store
                };
                recheck(&guard, &store, at, verify_with).await;
                store
            };
            if invalid {
                assert!(!state(&store, &card).active, "{form} {delay}");
                assert_eq!(state(&store, &card).pinned, None);
                assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
                assert_ne!(
                    deliver(&guard, &store, &single, at, Some(book()))
                        .await
                        .state,
                    ResultState::Applied
                );
                assert_ne!(
                    waiting(ask(&store, at, true, FleetCardMode::GrantHour)),
                    card
                );
            } else {
                assert_applied(&store, at);
            }
        }
    }
}

fn attempts(store: &EncryptedStore, card: &OpenCard) -> i64 {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT attempts FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[tokio::test]
async fn recovery_and_claim_distinguish_held_answers_from_other_records() {
    for (match_hour, known_key) in [(true, true), (true, false), (false, true), (false, false)] {
        let (root, store) = vault("hour-acceptance-lost");
        let (card, body) = filed(&store, true, FleetCardMode::GrantHour);
        let [filed] = store.filed_cards(NOW).unwrap().try_into().unwrap();
        let (_, _, earlier) = signed_hour(&body, if match_hour { NOW } else { NOW - 1 });
        let (_, _, winner) = signed_hour(&body, NOW);
        let now = NOW + 1;
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());

        // Lose the card between selecting a recovery candidate and making its claim.
        assert!(store.forget_lost_card(&filed, now).unwrap());
        assert!(store
            .agent_card_filing_candidates(now)
            .unwrap()
            .contains(&card.request_id));
        let result = deliver(&guard, &store, &earlier, now, known_key.then(book)).await;
        assert_eq!(
            result.reason.as_deref(),
            Some(match (match_hour, known_key) {
                (_, false) => "keybook_unavailable",
                (true, true) => "answer_pending",
                (false, true) => "not_prepared",
            })
        );
        assert!(state(&store, &card).active);
        assert_eq!(state(&store, &card).pinned, None);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM secret_prepared_records WHERE active=1"
            ),
            2
        );
        let claim = store
            .claim_agent_card_filing(&card.request_id, now, true, false)
            .unwrap();
        assert_eq!(claim.is_none(), match_hour);
        assert_eq!(attempts(&store, &card), if match_hour { 1 } else { 2 });
        if let Some(claim) = claim {
            assert!(claim.retry);
            assert_eq!(claim.body, body);
        }
        let store = reopen(&root, store);
        page(&store, &choice(&body, reserved(&body), &winner), now).unwrap();
        if match_hour {
            assert!(store.fleet_card_answer_containers(now).unwrap().is_empty());
            recheck(&guard, &store, now, book()).await;
        } else {
            assert_eq!(
                deliver(&guard, &store, &winner, now, Some(book()))
                    .await
                    .state,
                ResultState::Applied
            );
        }
        assert_applied(&store, now);
    }
}

#[tokio::test]
async fn an_answer_held_before_lost_detection_blocks_open_recovery_but_not_closed_withdrawal() {
    let (_root, store) = vault("hour-acceptance-closed-recovery");
    let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
    let [filed] = store.filed_cards(NOW).unwrap().try_into().unwrap();
    let (_, _, signed) = signed_hour(&body, NOW);
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    assert_eq!(
        deliver(&guard, &store, &signed, NOW, None)
            .await
            .reason
            .as_deref(),
        Some("keybook_unavailable")
    );
    assert!(store.filed_cards(NOW).unwrap().is_empty());
    assert!(!store.forget_lost_card(&filed, NOW).unwrap());
    assert!(!store.end_closed_card(&filed, NOW).unwrap());

    // Model a lost filing reply followed by a higher asking epoch closing the card.
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE secret_agent_cards SET active=0, card_id=NULL WHERE request_id=?1",
                [&card.request_id],
            )
        })
        .unwrap();
    let claim = store
        .claim_agent_card_filing(&card.request_id, NOW, true, false)
        .unwrap()
        .unwrap();
    assert_eq!(claim.body, body);
    assert!(!state(&store, &card).active);
    assert!(store
        .claim_agent_card_filing(&card.request_id, NOW, true, false)
        .unwrap()
        .is_none());
}

/// Fill the set of cards kept open only to receive an answer after their question deadline.
/// The tests deliver answers only for cards filed through the normal APIs.
fn fill_late_pool(store: &EncryptedStore, size: i64, deadline: i64) {
    store.fenced_write(|tx| {
        for n in 0..size {
            let id = format!("pool-{n:03}");
            let source = format!("source-{id}");
            let body = serde_json::to_vec(&json!({"grant":{"hour":{"grant_id":format!("hour-{id}"),"from":source}}})).unwrap();
            tx.execute("INSERT INTO secret_filed_requests
                 (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
                 VALUES (?1,x'00','pool',?2,'fleet')", params![id, deadline])?;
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
                 VALUES (?1,'pool','pool',x'00',x'00',?2,?3,1,?4,'key','{}')",
                 params![source, DELIVERY_END, id, AGENT_SECRET_INCARNATION])?;
        }
        Ok(())
    }).unwrap();
}

fn kept(store: &EncryptedStore) -> i64 {
    count(
        store,
        "SELECT count(*) FROM secret_agent_cards WHERE active=1
                   AND settled_card_id IS NULL AND answer_until_ms IS NOT NULL",
    )
}

#[tokio::test]
async fn the_257th_mark_is_enforced_before_a_feed_answer_or_a_guard_delivery() {
    for (feed_first, key_available) in [(true, true), (false, true), (false, false)] {
        for incoming_lowest in [true, false] {
            let (root, store) = vault("hour-acceptance-limit");
            let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
            let at = card.expires_at_ms;
            fill_late_pool(&store, 256, if incoming_lowest { at + 1 } else { at - 1 });
            assert_eq!(kept(&store), 256);
            let (_, _, signed) = signed_hour(&body, at - 1);
            let answer = choice(&body, reserved(&body), &signed);
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            if feed_first {
                page(&store, &answer, at).unwrap();
                assert_eq!(state(&store, &card).pinned.is_some(), !incoming_lowest);
            } else {
                let result = deliver(&guard, &store, &signed, at, key_available.then(book)).await;
                assert_eq!(
                    result.reason.as_deref(),
                    Some(if !key_available {
                        "keybook_unavailable"
                    } else if incoming_lowest {
                        "not_prepared"
                    } else {
                        "answer_pending"
                    })
                );
            }
            assert_eq!(state(&store, &card).active, !incoming_lowest);
            assert_eq!(
                kept(&store),
                if feed_first && !incoming_lowest {
                    255
                } else {
                    256
                }
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT active FROM secret_agent_cards WHERE request_id='pool-000'"
                ),
                i64::from(incoming_lowest)
            );
            let store = reopen(&root, store);
            page(&store, &answer, at).unwrap();
            let result = deliver(&guard, &store, &signed, at, Some(book())).await;
            if incoming_lowest {
                assert_eq!(result.reason.as_deref(), Some("not_prepared"));
                assert_eq!(state(&store, &card).pinned, None);
                assert_eq!(count(&store, "SELECT count(*) FROM secret_prepared_records WHERE binding_name='key' AND record_digest!='pool'"), 1);
                assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
            } else {
                assert_eq!(result.state, ResultState::Applied);
                assert_applied(&store, at);
                assert_eq!(
                    count(
                        &store,
                        "SELECT active FROM secret_agent_cards WHERE request_id='pool-000'"
                    ),
                    0
                );
            }
        }
    }
}

fn push_page(store: &EncryptedStore, answers: &[Value], at: i64, complete: bool) {
    let since = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            since,
            since + 1,
            complete,
            (&[], &[]),
            answers,
            || at,
        )
        .unwrap();
}

#[tokio::test]
async fn signed_hours_in_feed_order_free_places_before_the_next_record_even_with_pagination() {
    for lowest_first in [true, false] {
        for split in [true, false] {
            let (_root, store) = vault("hour-acceptance-feed-order");
            let lowest = ask_for(&store, "agent-B", NOW, 1);
            let low_body = store
                .claim_agent_card_filing(&lowest.request_id, NOW, false, false)
                .unwrap()
                .unwrap()
                .body;
            store
                .record_agent_card_filing(&lowest.request_id, Some("filed-B"), false, false)
                .unwrap();
            let incoming = ask_for(&store, "agent-A", NOW + 1, 1);
            let new_body = file(&store, &incoming, false);
            store
                .sweep_agent_card_filings(lowest.expires_at_ms, false)
                .unwrap();
            fill_late_pool(&store, 255, lowest.expires_at_ms + 1);
            assert_eq!(kept(&store), 256);
            assert_eq!(state(&store, &incoming).end, None);

            let at = incoming.expires_at_ms;
            let (_, _, low_signed) = signed_hour(&low_body, lowest.expires_at_ms - 1);
            let (_, _, new_signed) = signed_hour(&new_body, at - 1);
            let mut low = choice(&low_body, reserved(&low_body), &low_signed);
            low["elicitation_id"] = json!("filed-B");
            let new = choice(&new_body, reserved(&new_body), &new_signed);
            let ordered = if lowest_first { [low, new] } else { [new, low] };
            if split {
                push_page(&store, &ordered[..1], at, false);
                push_page(&store, &ordered[1..], at, true);
            } else {
                push_page(&store, &ordered, at, true);
            }
            assert_eq!(kept(&store), 255);
            assert!(state(&store, &incoming).pinned.is_some());
            assert_eq!(state(&store, &lowest).active, lowest_first);
            assert_eq!(state(&store, &lowest).pinned.is_some(), lowest_first);
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let low_result = deliver(&guard, &store, &low_signed, at, Some(book())).await;
            assert_eq!(
                low_result.reason.as_deref(),
                if lowest_first {
                    None
                } else {
                    Some("not_prepared")
                }
            );
            assert_eq!(
                deliver(&guard, &store, &new_signed, at, Some(book()))
                    .await
                    .state,
                ResultState::Applied
            );
            assert_eq!(
                rows(&store, "fleet_secret_grant_use"),
                if lowest_first { 2 } else { 1 }
            );
        }
    }
}

#[tokio::test]
async fn one_millisecond_beyond_the_start_skew_is_final_even_with_a_second_signature() {
    for feed_first in [false, true] {
        let (root, store) = vault("hour-acceptance-future-refusal");
        let (card, body) = filed(&store, false, FleetCardMode::GrantHour);
        let at = NOW + 300_001;
        let (record, payload, earlier) = signed_hour(&body, at);
        let exact = sign_filed_grant(&record, &payload, &second_device());
        let answer = choice(&body, reserved(&body), &exact);
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        if feed_first {
            page(&store, &answer, NOW).unwrap();
        }
        let refused = deliver(
            &guard,
            &store,
            if feed_first { &exact } else { &earlier },
            NOW,
            Some(Book(vec![
                device(&approver(), None),
                device(&second_device(), None),
            ])),
        )
        .await;
        assert_eq!(refused.reason.as_deref(), Some("issued_in_future"));
        let store = reopen(&root, store);
        if !feed_first {
            page(&store, &answer, at).unwrap();
        }
        let new = waiting(ask(&store, at, false, FleetCardMode::GrantHour));
        assert_ne!(new, card);
        assert!(!state(&store, &card).active);
        assert_eq!(state(&store, &card).pinned, None);
        assert_eq!(
            deliver(&guard, &store, &exact, at, Some(book()))
                .await
                .reason
                .as_deref(),
            Some("issued_in_future")
        );
        assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
    }
}
