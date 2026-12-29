use rusqlite::types::Value as SqlValue;

use super::*;
use crate::store::{fleet_records::FleetRecordTransaction, taxonomy_tests::rig};

const NOW: i64 = 1_000_000;
/// The deadline of every card here.
const UNTIL: i64 = NOW + 600_000;

/// One filed card of each kind, written straight into its table. Request ids are the names of
/// the kinds, and card ids `el-<kind>`.
const FILED: &str = "
    INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', 'fleet', 0);
    INSERT INTO secret_filed_requests
        (request_id, statement_bytes, statement_sha256, request_expires_at_ms, mode, filing_destination)
        VALUES ('secret', X'7B7D', 'digest', 1600000, 'fleet', '{}');
    INSERT INTO secret_agent_cards (request_id, fleet_id, computer_id, secret_name, incarnation,
        asking_owner, asking_kind, asking_ref, asking_epoch, coverage, request_body, expires_at_ms,
        local_program, attempts, card_id)
        VALUES ('secret', 'fleet', 'machine', 'key', 'incarnation', 'owner', 'worker', 'W', 1,
            'scope', X'7B7D', 1600000, 0, 1, 'el-secret');
    INSERT INTO access_requests (request_id, request_key, op_bytes, op_sha256, kind, statement_bytes,
        statement_sha256, state, requester_actor, created_at_ms, expires_at_ms, card_state, elicitation_id)
        VALUES ('access', 'access-key', X'7B7D', 'op', 'grant', X'7B7D', 'statement', 'pending',
            'operator_app:alfonso-desktop', 0, 1600000, 'open', 'el-access');
    INSERT INTO fleet_join (singleton, fleet_id, joined_at_ms) VALUES (1, 'fleet', 0);
    INSERT INTO fleet_join_cards
        (card_key, fleet_id, request, deliver_until_ms, state, card_id, bots, keys)
        VALUES ('join', 'fleet', X'7B7D', 1600000, 'filed', 'el-join', 1, 0);
    INSERT INTO fleet_join_card_records VALUES ('join-record', 'digest', 'join');
    INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes,
        payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id, card_state, state)
        VALUES ('proposal', 'agent', 7, 'app', 'bot', X'7B7D', X'7B7D', 1600000, 'filed', 1,
            'el-bot', 'open', 'filed');
    INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest, record, payload,
        deliver_until_ms, incarnation, binding_name, destination)
        VALUES ('switch-record', 'digest', 'digest', X'7B7D', X'7B7D', 1600000, 'incarnation', 'key', '{}');
    INSERT INTO secret_switch_runs
        (run_id, role, inventory_baseline, card_request, card_id, card_filing_state, committed_at_ms)
        VALUES ('switch', 'single', X'7B7D', X'7B7D', 'el-switch', 'filed', 1);
    INSERT INTO secret_switch_run_records (run_id, record_id, record_digest)
        VALUES ('switch', 'switch-record', 'digest');
";

/// Each kind with SQL that ends its card in every way that a later card could contradict:
/// answered or declined, withdrawn, and another card in its place.
const ENDED: [(FiledCardKind, &[&str]); 5] = [
    (
        FiledCardKind::Secret,
        &[
            "UPDATE secret_agent_cards SET settled_card_id = 'el-secret'",
            "UPDATE secret_agent_cards SET active = 0",
            "UPDATE secret_agent_cards SET card_id = 'el-other'",
        ],
    ),
    (
        FiledCardKind::Access,
        &[
            "UPDATE access_requests SET state = 'approved', card_state = 'withdraw_owed'",
            "UPDATE access_requests SET state = 'refused', card_state = 'closed'",
            "UPDATE access_requests SET card_state = 'closed'",
        ],
    ),
    (
        FiledCardKind::Join,
        &[
            "UPDATE fleet_join_cards SET state = 'answered'",
            "UPDATE fleet_join_cards SET state = 'withdrawing'",
            "UPDATE fleet_join_cards SET card_id = 'el-other'",
        ],
    ),
    (
        FiledCardKind::Bot,
        &[
            "UPDATE bot_grant_proposals SET card_state = 'answered'",
            "UPDATE bot_grant_proposals SET state = 'withdrawn'",
            "UPDATE bot_grant_proposals SET card_id = 'el-other'",
        ],
    ),
    (
        FiledCardKind::Switch,
        &[
            "UPDATE secret_switch_runs SET card_filing_state = 'answered'",
            "UPDATE secret_switch_runs SET card_filing_state = 'declined'",
            "UPDATE secret_switch_runs SET card_id = 'el-other'",
        ],
    ),
];

fn filed(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(label, 61);
    sql(&store, FILED);
    (root, store)
}

fn sql(store: &EncryptedStore, statements: &str) {
    store
        .with_raw_conn(|conn| conn.execute_batch(statements))
        .unwrap();
}

fn card(kind: FiledCardKind) -> FiledCard {
    let request = match kind {
        FiledCardKind::Secret => "secret",
        FiledCardKind::Access => "access",
        FiledCardKind::Join => "join",
        FiledCardKind::Bot => "bot",
        FiledCardKind::Switch => "switch",
    };
    FiledCard {
        kind,
        request: request.into(),
        card_id: format!("el-{request}"),
    }
}

/// The whole row of a card.
fn row(store: &EncryptedStore, kind: FiledCardKind) -> Vec<SqlValue> {
    let CardTable { table, request, .. } = kind.table();
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                &format!("SELECT * FROM {table} WHERE {request} = ?1"),
                [card(kind).request],
                |row| {
                    (0..row.as_ref().column_count())
                        .map(|i| row.get(i))
                        .collect()
                },
            )
        })
        .unwrap()
}

#[test]
fn every_kind_of_card_is_listed_until_its_deadline() {
    let (_root, store) = filed("lost-cards-list");
    assert_eq!(
        store.filed_cards(NOW).unwrap(),
        FiledCardKind::ALL.map(card)
    );
    assert_eq!(store.filed_cards(UNTIL - 1).unwrap().len(), 5);
    // A bot's card still counts in the millisecond of its deadline.
    assert_eq!(
        store.filed_cards(UNTIL).unwrap(),
        [card(FiledCardKind::Bot)]
    );
    assert!(store.filed_cards(UNTIL + 1).unwrap().is_empty());
}

#[test]
fn a_lost_card_is_forgotten_only_while_the_request_holds_exactly_this_card() {
    for kind in FiledCardKind::ALL {
        let (_root, store) = filed("lost-cards-forget");
        let before = row(&store, kind);
        let other = FiledCard {
            card_id: "el-other".into(),
            ..card(kind)
        };
        assert!(!store.forget_lost_card(&other, NOW).unwrap(), "{kind:?}");
        assert!(
            !store.forget_lost_card(&card(kind), UNTIL + 1).unwrap(),
            "{kind:?}"
        );
        assert_eq!(row(&store, kind), before, "{kind:?}");

        assert!(
            store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
        let left: Vec<_> = FiledCardKind::ALL
            .into_iter()
            .filter(|other| *other != kind)
            .map(card)
            .collect();
        assert_eq!(store.filed_cards(NOW).unwrap(), left);
        assert!(
            !store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
        assert!(
            !store.end_closed_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
        // The request itself and its deadline are as before.
        let after = row(&store, kind);
        assert!(after.contains(&SqlValue::Integer(UNTIL)) || kind == FiledCardKind::Switch);
        assert!(after.contains(&SqlValue::Blob(b"{}".to_vec())), "{kind:?}");
    }
}

#[test]
fn a_card_that_ended_meanwhile_is_neither_filed_again_nor_ended_again() {
    for (kind, ways) in ENDED {
        for way in ways {
            let (_root, store) = filed("lost-cards-ended");
            sql(&store, way);
            let before = row(&store, kind);
            assert!(!store.forget_lost_card(&card(kind), NOW).unwrap(), "{way}");
            assert!(!store.end_closed_card(&card(kind), NOW).unwrap(), "{way}");
            assert_eq!(row(&store, kind), before, "{way}");
        }
    }
}

#[test]
fn a_signed_record_that_arrived_before_the_feed_shows_that_the_card_is_answered() {
    for (kind, record) in [
        (FiledCardKind::Join, "join-record"),
        (FiledCardKind::Bot, "bot"),
        (FiledCardKind::Switch, "switch-record"),
    ] {
        let (_root, store) = filed("lost-cards-record");
        sql(
            &store,
            &format!(
                "INSERT INTO fleet_held_records (record_id, record_digest, kind, fleet_id, phase, answer)
                 VALUES ('{record}', 'digest', 'grant', 'fleet', 'held', '{{}}')"
            ),
        );
        assert!(!store.filed_cards(NOW).unwrap().contains(&card(kind)));
        assert!(
            !store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
    }

    // An accepted record ends every lasting choice of a head's card.
    let (_root, store) = filed("lost-cards-head");
    sql(
        &store,
        "UPDATE secret_agent_cards SET head_agent_id = 'agent';
         INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest, record,
            payload, deliver_until_ms, request_id, incarnation, binding_name, destination)
            VALUES ('choice', 'digest', 'digest', X'7B7D', X'7B7D', 1600000, 'secret', 'incarnation', 'key', '{}');",
    );
    let head = card(FiledCardKind::Secret);
    assert!(store.filed_cards(NOW).unwrap().contains(&head));
    sql(
        &store,
        "UPDATE secret_prepared_records SET active = 0 WHERE record_id = 'choice'",
    );
    assert!(!store.forget_lost_card(&head, NOW).unwrap());
}

#[test]
fn a_card_that_closed_long_ago_ends_without_a_new_one() {
    let (_root, store) = filed("lost-cards-closed");
    for kind in FiledCardKind::ALL {
        assert!(store.end_closed_card(&card(kind), NOW).unwrap(), "{kind:?}");
    }
    assert!(store.filed_cards(NOW).unwrap().is_empty());
    // No filing step has anything to send.
    assert!(store.agent_card_filing_candidates(NOW).unwrap().is_empty());
    assert!(store.access_filing_candidates(|| NOW).unwrap().is_empty());
    assert!(!store.fleet_join_card_unfiled().unwrap());
    assert!(!store.fleet_join_card_due(NOW).unwrap());
    assert!(store.open_bot_grant_proposal("bot", NOW).unwrap().is_none());
    assert_eq!(store.secret_switch_card_pending(NOW).unwrap(), None);
    // Nor is there a card to take back.
    assert!(store.agent_card_withdrawals(NOW).unwrap().is_empty());
    assert!(store.access_withdrawals().unwrap().is_empty());
    assert!(store.fleet_join_withdrawals(NOW).unwrap().is_empty());
    assert!(store.bot_card_withdrawals(NOW).unwrap().is_empty());
}

#[test]
fn every_filing_step_sends_a_forgotten_card_again() {
    let (_root, store) = filed("lost-cards-unsent");
    for kind in FiledCardKind::ALL {
        assert!(
            store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
    }
    let secret = store
        .claim_agent_card_filing("secret", NOW, true, true)
        .unwrap()
        .expect("an earlier attempt doesn't stand in the way");
    // As a retry it repeats the stored bytes and reads the feed once more after the reply.
    assert!(secret.retry);
    assert_eq!(secret.body, serde_json::json!({}));
    assert_eq!(store.access_filing_candidates(|| NOW).unwrap().len(), 1);
    assert!(store
        .claim_fleet_join_card(NOW, true)
        .unwrap()
        .is_some_and(|attempt| attempt.card_key == "join"));
    let bot = store.open_bot_grant_proposal("bot", NOW).unwrap().unwrap();
    assert_eq!((bot.card_id, bot.attempted), (None, false));
    assert!(store
        .claim_secret_switch_card_filing(NOW, true)
        .unwrap()
        .is_some_and(|attempt| attempt.run_id == "switch"));

    // The new card is followed like any other.
    store
        .record_agent_card_filing("secret", Some("el-again"), true, false)
        .unwrap();
    let again = FiledCard {
        card_id: "el-again".into(),
        ..card(FiledCardKind::Secret)
    };
    assert_eq!(
        store.filed_cards(NOW).unwrap(),
        std::slice::from_ref(&again)
    );
    // What Approvals said about the first card doesn't touch the second one.
    assert!(!store
        .forget_lost_card(&card(FiledCardKind::Secret), NOW)
        .unwrap());
    // It can be lost and filed as often as Approvals goes back.
    assert!(store.forget_lost_card(&again, NOW).unwrap());
    assert!(store
        .claim_agent_card_filing("secret", NOW, true, false)
        .unwrap()
        .is_some());
}

#[test]
fn a_request_that_ends_before_its_lost_card_is_sent_again_sends_nothing() {
    let (_root, store) = filed("lost-cards-over");
    for kind in FiledCardKind::ALL {
        assert!(
            store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
    }
    sql(&store, "UPDATE secret_agent_cards SET active = 0");
    assert!(store.agent_card_filing_candidates(NOW).unwrap().is_empty());
    assert!(store
        .claim_agent_card_filing("secret", NOW, true, false)
        .unwrap()
        .is_none());

    store.sweep_access_requests(|| UNTIL).unwrap();
    assert!(store.access_filing_candidates(|| UNTIL).unwrap().is_empty());
    assert!(store.access_withdrawals().unwrap().is_empty());

    store
        .fenced_write(|tx| {
            let records = FleetRecordTransaction::for_read(tx, &store);
            records.end_join_card("join", NOW)?;
            records.end_bot_cards_of_former_fleet()
        })
        .unwrap();
    assert!(!store.fleet_join_card_unfiled().unwrap());
    assert!(store.fleet_join_withdrawals(NOW).unwrap().is_empty());
    assert!(store.open_bot_grant_proposal("bot", NOW).unwrap().is_none());
    assert!(store.bot_card_withdrawals(NOW).unwrap().is_empty());
}

#[test]
fn a_lost_card_is_not_shown_again_on_a_computer_that_left_the_account() {
    let (_root, store) = filed("lost-cards-removed");
    sql(
        &store,
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)",
    );
    assert!(!store
        .forget_lost_card(&card(FiledCardKind::Bot), NOW)
        .unwrap());
    for kind in [
        FiledCardKind::Secret,
        FiledCardKind::Join,
        FiledCardKind::Switch,
    ] {
        assert!(
            store.forget_lost_card(&card(kind), NOW).unwrap(),
            "{kind:?}"
        );
    }
    assert!(store
        .claim_agent_card_filing("secret", NOW, true, false)
        .unwrap()
        .is_none());
    assert!(store.claim_fleet_join_card(NOW, true).unwrap().is_none());
    assert!(store
        .claim_secret_switch_card_filing(NOW, true)
        .unwrap()
        .is_none());
}

#[test]
fn the_store_lets_only_an_open_bot_card_become_unsent() {
    let (_root, store) = filed("lost-cards-bot-trigger");
    for refused in [
        "UPDATE bot_grant_proposals SET state = 'pending'",
        "UPDATE bot_grant_proposals SET state = 'pending', card_state = 'none'",
        "UPDATE bot_grant_proposals SET state = 'pending', card_id = NULL",
    ] {
        let error = store
            .with_raw_conn(|conn| conn.execute_batch(refused))
            .unwrap_err();
        assert!(error.to_string().contains("cannot reopen"), "{error}");
    }
    sql(
        &store,
        "UPDATE bot_grant_proposals SET card_state = 'answered'",
    );
    assert!(store
        .with_raw_conn(|conn| conn.execute_batch(
            "UPDATE bot_grant_proposals SET state = 'pending', card_state = 'none', card_id = NULL"
        ))
        .is_err());
}
