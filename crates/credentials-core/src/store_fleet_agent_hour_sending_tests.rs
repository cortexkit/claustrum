use super::*;
use crate::fleet_record_guard::{FleetReport, ReportSink, VerifiedAgentStamp};
use crate::store::{FleetAgentUse, FleetAgentUseAttempt, OpenCard};
use crate::test_support::fleet_records::sign_filed_grant;
use std::future::ready;

fn hour(store: &EncryptedStore, now: i64) -> OpenCard {
    let scope = asking();
    let call = agent_call(scope.clone(), api_target("/v1/models"));
    let result = store
        .fleet_agent_use_with_card_mode(
            SSH_MACHINE,
            VerifiedAgentStamp::Head {
                scope: &scope,
                agent_id: Some("agent-A"),
            },
            &scope,
            &call,
            false,
            FleetCardMode::GrantHour,
            || now,
        )
        .unwrap();
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = result
    else {
        panic!("expected a current card")
    };
    card
}

fn active(store: &EncryptedStore, card: &OpenCard) -> bool {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT active FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[test]
fn unsupported_unsent_end_checks_the_attempt_count_and_generation() {
    for race in ["no race", "counted attempt", "new generation"] {
        let (_root, store) = agent_vault("end-unsupported-unsent");
        let card = hour(&store, NOW);
        let [selected] = store
            .agent_card_filing_plan(NOW)
            .unwrap()
            .try_into()
            .ok()
            .unwrap();
        assert_eq!(selected.attempts, 0);
        match race {
            "counted attempt" => {
                store
                    .claim_agent_card_filing(&card.request_id, NOW, false, false)
                    .unwrap()
                    .unwrap();
            }
            "new generation" => execute(
                &store,
                "UPDATE secret_agent_card_generations SET generation=generation+1",
            ),
            _ => {}
        }
        store
            .end_unsupported_hour_filing(&selected.request_id, NOW, selected.attempts)
            .unwrap();
        assert_eq!(active(&store, &card), race != "no race", "{race}");
        if race == "no race" {
            let next = hour(&store, NOW + 1);
            assert_ne!(next.request_id, card.request_id);
            assert_eq!(next.expires_at_ms, card.expires_at_ms + 1);
        }
    }
}

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

#[tokio::test]
async fn ending_lost_or_failed_hour_filing_rechecks_the_attempt_answer_and_deadline() {
    const FILED: &str = "filed-fixture";
    for failed in [false, true] {
        for race in [
            "no race",
            "new attempt",
            "held",
            "settled",
            "answer-only",
            "deadline",
        ] {
            let (_root, store) = agent_vault("end-lost-or-failed-hour");
            let card = hour(&store, NOW);
            let id = &card.request_id;
            let first = store
                .claim_agent_card_filing(id, NOW, false, false)
                .unwrap()
                .unwrap();
            let attempts = if failed {
                store
                    .claim_agent_card_filing(id, NOW, true, false)
                    .unwrap()
                    .unwrap()
                    .attempts
            } else {
                store
                    .record_agent_card_filing(id, Some(FILED), false, false)
                    .unwrap();
                let [filed] = store.filed_cards(NOW).unwrap().try_into().unwrap();
                assert!(store.forget_lost_card(&filed, NOW).unwrap());
                let [selected] = store
                    .agent_card_filing_plan(NOW)
                    .unwrap()
                    .try_into()
                    .ok()
                    .unwrap();
                selected.attempts
            };
            assert_eq!(attempts, if failed { 2 } else { 1 });
            let now = match race {
                "new attempt" => {
                    let newer = store
                        .claim_agent_card_filing(id, NOW, true, false)
                        .unwrap()
                        .unwrap();
                    assert_eq!(newer.attempts, attempts + 1);
                    if !failed {
                        store
                            .record_agent_card_filing(id, Some(FILED), true, false)
                            .unwrap();
                        let [filed] = store.filed_cards(NOW).unwrap().try_into().unwrap();
                        assert!(store.forget_lost_card(&filed, NOW).unwrap());
                    }
                    NOW
                }
                "held" | "settled" => {
                    let grant = &first.body["grant"];
                    let alt = &grant["alternatives"][0];
                    let record = decoded(&alt["record_b64url"]);
                    let fields: Value = serde_json::from_slice(&record).unwrap();
                    let container =
                        sign_filed_grant(&record, &decoded(&alt["payload_b64url"]), &approver());
                    if race == "held" {
                        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
                        let reply = guard
                            .deliver(
                                &store,
                                &container,
                                || NOW as u64,
                                ready(None::<FleetKeyBook>),
                                &IgnoreReports,
                            )
                            .await
                            .unwrap();
                        assert_eq!(reply.reason.as_deref(), Some("keybook_unavailable"));
                    } else {
                        let answer = json!({"kind":"grant", "state":"answered", "elicitation_id":FILED, "grant":grant,
                            "answered_choice_id":format!("grant:{}", fields["id"].as_str().unwrap()),
                            "answered_at_ms":NOW, "grant_container_b64url":URL_SAFE_NO_PAD.encode(container)});
                        store
                            .apply_consent_answers_page_with_agent_cards(
                                0,
                                1,
                                true,
                                (&[], &[]),
                                &[answer],
                                || NOW,
                            )
                            .unwrap();
                        assert_eq!(
                            count(&store, "SELECT count(*) FROM secret_pending_answers"),
                            1
                        );
                    }
                    NOW
                }
                "answer-only" => {
                    store
                        .sweep_agent_card_filings(card.expires_at_ms, true)
                        .unwrap();
                    assert_eq!(count(&store, "SELECT count(*) FROM secret_agent_cards WHERE active=1 AND answer_until_ms IS NOT NULL AND settled_card_id IS NULL"), 1);
                    NOW
                }
                "deadline" => card.expires_at_ms,
                _ => NOW,
            };
            if failed {
                store.end_failed_hour_retry(id, now, attempts).unwrap();
            } else {
                store
                    .end_unsupported_hour_filing(id, now, attempts)
                    .unwrap();
            }
            assert_eq!(
                active(&store, &card),
                race != "no race",
                "failed={failed} race={race}"
            );
            if race == "settled" {
                assert_eq!(
                    count(&store, "SELECT count(*) FROM secret_pending_answers"),
                    1
                );
            }
            if race == "no race" {
                assert!(store.agent_card_filing_candidates(NOW).unwrap().is_empty());
            }
        }
    }
}
