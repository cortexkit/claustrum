use super::*;
use crate::fleet_record_guard::{FleetReport, ReportSink, ResultState, VerifiedAgentStamp};
use crate::store::{FleetAgentUse, FleetAgentUseAttempt, OpenCard};
use crate::test_support::fleet_records::sign_filed_grant;
use std::future::ready;

const DAY: i64 = 86_400_000;
const DELIVERY_END: i64 = NOW + 7 * DAY;

fn ask(store: &EncryptedStore, agent: &str, epoch: u64, workers: bool) -> OpenCard {
    let mut scope = asking();
    scope.scope_ref = agent.into();
    scope.epoch = epoch;
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(agent),
    };
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    call.agent_id = Some(agent.into());
    if workers {
        call.coverage = "agent_and_workers".into();
    }
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = store
        .fleet_agent_use_with_card_mode(
            SSH_MACHINE,
            stamp,
            &scope,
            &call,
            false,
            FleetCardMode::GrantHour,
            || NOW,
        )
        .unwrap()
    else {
        panic!("expected a new-format card");
    };
    card
}

fn file(store: &EncryptedStore, card: &OpenCard, filed: Option<&str>, retry: bool) -> Value {
    let attempt = store
        .claim_agent_card_filing(&card.request_id, NOW, retry, false)
        .unwrap()
        .unwrap();
    assert_eq!(attempt.retry, retry);
    store
        .record_agent_card_filing(&card.request_id, filed, retry, false)
        .unwrap();
    attempt.body
}

fn reopen(root: &TestTempDir, store: EncryptedStore) -> EncryptedStore {
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([71; 32])).unwrap()
}

fn permanent(body: &Value, id: &str, press: i64, index: usize) -> (Value, Vec<u8>) {
    let alternative = &body["grant"]["alternatives"][index];
    let record = decoded(&alternative["record_b64url"]);
    let payload = decoded(&alternative["payload_b64url"]);
    let grant: Value = serde_json::from_slice(&record).unwrap();
    let signed = sign_filed_grant(&record, &payload, &approver());
    (
        json!({"kind":"grant", "state":"answered", "elicitation_id":id,
        "grant":{"local_statement_b64url":body["grant"]["local_statement_b64url"]},
        "answered_at_ms":press, "answered_choice_id":format!("grant:{}", grant["id"].as_str().unwrap()),
        "grant_container_b64url":URL_SAFE_NO_PAD.encode(&signed)}),
        signed,
    )
}

fn page(store: &EncryptedStore, records: &[Value], now: i64) {
    let since = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            since,
            since + 1,
            true,
            (&[], &[]),
            records,
            || now,
        )
        .unwrap();
    assert_eq!(store.access_answers_cursor().unwrap(), since + 1);
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    active: bool,
    filed: Option<String>,
    settled: Option<String>,
    until: Option<i64>,
    active_preparations: i64,
    withdrawals: i64,
}

fn state(store: &EncryptedStore, card: &OpenCard) -> State {
    store.store.with_conn(|conn| conn.query_row(
        "SELECT active, card_id, settled_card_id, answer_until_ms,
                (SELECT count(*) FROM secret_prepared_records p WHERE p.request_id=c.request_id AND p.active=1),
                (SELECT count(*) FROM secret_agent_card_withdrawals w WHERE w.request_id=c.request_id)
           FROM secret_agent_cards c WHERE request_id=?1",
        [&card.request_id],
        |r| Ok(State { active: r.get(0)?, filed: r.get(1)?, settled: r.get(2)?,
            until: r.get(3)?, active_preparations: r.get(4)?, withdrawals: r.get(5)? }),
    )).unwrap()
}

fn pinned(store: &EncryptedStore, card: &OpenCard) -> Vec<u8> {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT container FROM secret_pending_answers WHERE request_id=?1",
                [&card.request_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[test]
fn known_filed_id_needs_its_own_exact_statement_but_unknown_id_can_use_it() {
    let (_root, store) = agent_vault("hour-identity-filed");
    let a = ask(&store, "agent-A", 1, true);
    let b = ask(&store, "agent-B", 1, true);
    let a_body = file(&store, &a, Some("a"), false);
    let b_body = file(&store, &b, Some("b"), false);
    let a_open = state(&store, &a);
    let b_open = state(&store, &b);
    let (other_statement, _) = permanent(&b_body, "a", NOW + 1, 0);
    let (mut missing, _) = permanent(&a_body, "a", NOW + 1, 0);
    missing.as_object_mut().unwrap().remove("grant");
    let (mut changed_bytes, _) = permanent(&a_body, "a", NOW + 1, 0);
    let mut statement = decoded(&a_body["grant"]["local_statement_b64url"]);
    statement.push(b' ');
    changed_bytes["grant"]["local_statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(statement));

    for rejected in [other_statement, missing, changed_bytes] {
        page(&store, &[rejected], NOW + 1);
        assert_eq!(state(&store, &a), a_open);
        assert_eq!(state(&store, &b), b_open);
        assert_eq!(rows(&store, "secret_pending_answers"), 0);
    }

    let (winner, signed) = permanent(&a_body, "unseen", NOW + 1, 0);
    page(&store, &[winner], NOW + 2);
    let a_settled = state(&store, &a);
    assert!(a_settled.active);
    assert_eq!(a_settled.settled.as_deref(), Some("unseen"));
    assert_eq!(a_settled.active_preparations, 1);
    assert_eq!(a_settled.withdrawals, 1);
    assert_eq!(state(&store, &b), b_open);
    assert_eq!(
        store.fleet_card_answer_containers(NOW + 2).unwrap(),
        [signed]
    );
}

#[test]
fn a_closed_filed_card_id_cannot_be_used_with_another_cards_statement() {
    let (_root, store) = agent_vault("hour-identity-closed");
    let a = ask(&store, "agent-A", 1, false);
    let b = ask(&store, "agent-B", 1, false);
    file(&store, &a, Some("a"), false);
    let b_body = file(&store, &b, Some("b"), false);
    let replacement = ask(&store, "agent-A", 2, false);
    assert_ne!(replacement.request_id, a.request_id);
    let (a_closed, b_open) = (state(&store, &a), state(&store, &b));
    assert!(!a_closed.active);
    assert_eq!(a_closed.filed.as_deref(), Some("a"));
    let (wrong_card, _) = permanent(&b_body, "a", NOW + 1, 0);
    page(&store, &[wrong_card], NOW + 1);
    assert_eq!(state(&store, &a), a_closed);
    assert_eq!(state(&store, &b), b_open);
    assert_eq!(rows(&store, "secret_pending_answers"), 0);
}

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

#[tokio::test]
async fn settled_id_from_a_lost_reply_keeps_its_identity_across_restart() {
    for retried in [false, true] {
        let (root, store) = agent_vault("hour-identity-lost");
        let a = ask(&store, "agent-A", 1, true);
        let b = ask(&store, "agent-B", 1, true);
        let c = ask(&store, "agent-C", 1, true);
        let a_body = file(&store, &a, None, false);
        if retried {
            assert_eq!(file(&store, &a, None, true), a_body);
        }
        let b_body = file(&store, &b, Some("b"), false);
        let c_body = file(&store, &c, Some("c"), false);
        let store = reopen(&root, store);
        let now = a.expires_at_ms;
        let (answer, signed) = permanent(&a_body, "x", now - 1, 0);
        page(&store, &[answer], now);
        let (a_settled, b_open) = (state(&store, &a), state(&store, &b));
        assert!(a_settled.active);
        assert_eq!(a_settled.filed, None);
        assert_eq!(a_settled.settled.as_deref(), Some("x"));
        assert_eq!(a_settled.active_preparations, 1);
        assert_eq!(a_settled.withdrawals, 0);
        let waiting = FleetRecordGuard::new(SSH_MACHINE.into())
            .deliver(
                &store,
                &signed,
                || now as u64,
                ready(None::<FleetKeyBook>),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(waiting.reason.as_deref(), Some("keybook_unavailable"));

        let (replay, _) = permanent(&b_body, "x", now - 1, 0);
        page(&store, std::slice::from_ref(&replay), now);
        assert_eq!(state(&store, &a), a_settled);
        assert_eq!(state(&store, &b), b_open);
        assert_eq!(pinned(&store, &a), signed);

        let store = reopen(&root, store);
        let (unrelated, other) = permanent(&c_body, "c", now - 1, 1);
        page(&store, &[replay, unrelated], now);
        assert_eq!(state(&store, &a), a_settled);
        assert_eq!(state(&store, &b), b_open);
        assert_eq!(state(&store, &c).settled.as_deref(), Some("c"));
        assert_eq!(rows(&store, "secret_pending_answers"), 2);
        assert_eq!(pinned(&store, &a), signed);
        assert_eq!(pinned(&store, &c), other);
        assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
    }
}

#[tokio::test]
async fn a_saved_permanent_answer_does_not_count_as_first_delivery_to_the_guard() {
    for workers in [false, true] {
        for arrives in [DELIVERY_END, DELIVERY_END + 1] {
            let (root, store) = agent_vault("hour-identity-delivery-end");
            execute(
                &store,
                "INSERT INTO secret_switch_runs
                (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
                VALUES ('fixture-run', 'single', x'00', 1, 1)",
            );
            let card = ask(&store, "agent-A", 1, workers);
            let body = file(&store, &card, Some("filed"), false);
            let press = card.expires_at_ms - 1;
            let (record, signed) = permanent(&body, "filed", press, usize::from(workers));
            store
                .sweep_agent_card_filings(card.expires_at_ms, false)
                .unwrap();
            let store = reopen(&root, store);
            page(&store, &[record], card.expires_at_ms + 1);
            assert_eq!(state(&store, &card).until, Some(DELIVERY_END + 1));
            assert_eq!(rows(&store, "fleet_held_records"), 0);
            assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);

            let store = reopen(&root, store);
            store.sweep_agent_card_filings(DELIVERY_END, false).unwrap();
            assert!(state(&store, &card).active);
            assert_eq!(
                store.fleet_card_answer_containers(DELIVERY_END).unwrap(),
                std::slice::from_ref(&signed)
            );
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let book = keys(&store, SSH_MACHINE);
            let result = guard
                .deliver(
                    &store,
                    &signed,
                    || arrives as u64,
                    ready(Some(book)),
                    &IgnoreReports,
                )
                .await
                .unwrap();
            if arrives == DELIVERY_END {
                assert_eq!(result.state, ResultState::Applied);
                assert_eq!(rows(&store, "fleet_secret_grant_use"), 1);
            } else {
                assert_eq!(result.state, ResultState::Refused);
                assert_eq!(result.reason.as_deref(), Some("window_ended"));
                assert_eq!(rows(&store, "fleet_secret_grant_use"), 0);
            }
        }
    }
}
