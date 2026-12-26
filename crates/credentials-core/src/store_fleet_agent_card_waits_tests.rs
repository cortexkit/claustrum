//! A card for a saved secret that the person answers hours later: how long it waits, what a
//! late yes gives, and which card gives way when too many are open. Every clock is given.

use super::*;
use std::time::Duration;

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const TEN_MINUTES: i64 = 10 * MINUTE;

/// Send the only open card at `now`. `sign_in` and `day` are what the daemon found out about
/// Approvals and the apps.
fn send_at(store: &EncryptedStore, card_id: &str, now: i64, sign_in: bool, day: bool) -> Value {
    let (id, _) = open_card(store);
    let attempt = store
        .claim_agent_card_filing(&id, now, false, sign_in, day)
        .unwrap()
        .unwrap();
    store
        .record_agent_card_filing(&id, Some(card_id), false, false)
        .unwrap();
    attempt.body
}

fn feed_at(store: &EncryptedStore, record: Value, now: i64) {
    let since = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            since,
            since + 1,
            true,
            (&[], &[]),
            &[record],
            || now,
        )
        .unwrap();
}

/// The paired phone's signed `duration` for the card, dated `issued`, as it arrives at `now`.
fn answer_at(vault: &Vault, card_id: &str, body: &Value, duration: &str, issued: i64, now: i64) {
    let statement = local_statement(body);
    let id = parsed(&statement)["request_id"].as_str().unwrap().to_owned();
    let signed = envelope_issued(&id, &statement, duration, &approver_fingerprint(), issued);
    let mut record = allow_record(card_id, &signed);
    if body["kind"] == "grant" {
        record["kind"] = json!("grant");
        record["answered_choice_id"] = json!(duration);
    }
    feed_at(&vault.store, record, now);
    vault
        .store
        .settle_fleet_card_answers_with_clock(&keys(&vault.store, SSH_MACHINE), now, || now)
        .unwrap();
}

/// Say yes to the lasting choice at `index`, and let its signed record arrive at `now`.
async fn allow_at(vault: &Vault, card_id: &str, body: &Value, index: usize, now: i64) {
    let (record, payload) = alternative(body, index);
    let container = sign_filed_grant(&record, &payload, &approver());
    let id = parsed(&record)["id"].as_str().unwrap().to_owned();
    feed_at(
        &vault.store,
        json!({"state":"answered", "kind":"grant", "elicitation_id":card_id,
            "answered_choice_id":format!("grant:{id}"),
            "grant_container_b64url":URL_SAFE_NO_PAD.encode(&container)}),
        now,
    );
    let answer = FleetRecordGuard::new(SSH_MACHINE.into())
        .deliver(
            &vault.store,
            &container,
            || now as u64,
            std::future::ready(Some(keys(&vault.store, SSH_MACHINE))),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!((answer.state, answer.reason), (ResultState::Applied, None));
}

/// The card that a repeat of the call waits for.
fn waits_for(vault: &Vault, now: i64) -> (String, i64) {
    let scope = vault.scope();
    let stamp = match vault.asks {
        Asks::Head => VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: Some("agent-A"),
        },
        Asks::Worker => VerifiedAgentStamp::Worker {
            scope: &scope,
            linked_parent: None,
            on_behalf_of_agent: Some("agent-A"),
        },
    };
    let answer = vault
        .store
        .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &vault.call(), || now)
        .unwrap();
    let FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    } = answer
    else {
        panic!("a card is open");
    };
    (card.request_id, card.expires_at_ms)
}

/// Every place that holds the end of the open card, which must agree.
fn end_of_card(store: &EncryptedStore) -> i64 {
    let (card, filed): (i64, i64) = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT c.expires_at_ms, f.request_expires_at_ms FROM secret_agent_cards c
                   JOIN secret_filed_requests f USING(request_id) WHERE c.active = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    let statement = parsed(&open_card(store).1);
    assert_eq!(statement["request_expires_at_ms"], card);
    assert_eq!(filed, card);
    card
}

#[test]
fn a_card_with_prepared_permissions_waits_a_day_only_if_approvals_can_show_it() {
    for sign_in in [false, true] {
        for day in [false, true] {
            let vault = Vault::new("day-card-gate", Asks::Head);
            assert_eq!(vault.ask(NOW, false), None);
            let (id, end) = waits_for(&vault, NOW);
            assert_eq!(end, NOW + TEN_MINUTES);
            // Approvals can come back some time after the call. The end counts from the call.
            let sent_at = NOW + 5 * MINUTE;
            let body = send_at(&vault.store, "card", sent_at, sign_in, day);
            let end = NOW + if day { DAY } else { TEN_MINUTES };
            assert_eq!(end_of_card(&vault.store), end);
            assert_eq!(waits_for(&vault, sent_at), (id.clone(), end));
            let statement = parsed(&local_statement(&body));
            assert_eq!(statement["request_expires_at_ms"], end);
            assert_eq!(statement["request_id"], id.as_str());
            let action = if sign_in { "sign_in" } else { "use" };
            assert_eq!(asked_for(&body).0, [action, action]);
            for index in 0..2 {
                let (record, payload) = alternative(&body, index);
                let (record, payload) = (parsed(&record), parsed(&payload));
                // Approvals ends a card when the first of its records can't be delivered.
                if day {
                    assert_eq!(record["deliver_until_ms"], sent_at + DAY);
                }
                let written_at = if day || sign_in { sent_at } else { NOW };
                let hour = (index == 0).then_some(written_at + HOUR);
                assert_eq!(payload["expires_at_ms"], json!(hour));
            }

            // A later attempt sends the same card, whatever Approvals can do by then.
            let vault = vault.restarted();
            execute(
                &vault.store,
                "UPDATE secret_agent_cards SET card_id=NULL, recovery_attempted=1",
            );
            let again = vault
                .store
                .claim_agent_card_filing(&id, sent_at + 1, true, !sign_in, !day)
                .unwrap()
                .unwrap();
            assert!(again.retry);
            assert_eq!(again.body, body);
            assert_eq!(end_of_card(&vault.store), end);
        }
    }
}

/// Only what is prepared with the card can run out before a late yes. The statement alone needs
/// nothing new from Approvals.
#[test]
fn a_workers_card_waits_a_day_and_ssh_and_sudo_cards_wait_ten_minutes() {
    let vault = Vault::new("day-card-worker", Asks::Worker);
    assert_eq!(waits_for(&vault, NOW).1, NOW + DAY);
    let body = send_at(&vault.store, "card", NOW, false, false);
    assert_eq!(body["kind"], "secret_use");
    assert_eq!(end_of_card(&vault.store), NOW + DAY);

    let (_root, store) = setup("day-card-ssh", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    send_at(&store, "card", NOW, true, true);
    assert_eq!(end_of_card(&store), NOW + TEN_MINUTES);

    let (_root, store) = setup("day-card-sudo", SUDO_MACHINE);
    seed_sudo(&store);
    assert_eq!(use_sudo(&store), None);
    send_at(&store, "card", NOW, true, true);
    assert_eq!(end_of_card(&store), NOW + TEN_MINUTES);
}

#[test]
fn a_use_finds_its_card_until_a_day_has_passed_and_after_a_restart() {
    for asks in [Asks::Head, Asks::Worker] {
        let mut vault = Vault::new("day-card-repeat", asks);
        let (id, _) = waits_for(&vault, NOW);
        let body = send_at(&vault.store, "card", NOW, false, true);
        let filed = open_card(&vault.store);
        for at in [NOW + 1, NOW + TEN_MINUTES, NOW + 5 * HOUR, NOW + DAY - 1] {
            // The passes of the daemon close and delete what is over.
            vault.store.closed_card_step_done(NOW - 2 * DAY);
            vault.store.sweep_agent_card_filings(at, true).unwrap();
            assert_eq!(waits_for(&vault, at), (id.clone(), NOW + DAY));
            assert_eq!(open_card(&vault.store), filed);
            vault = vault.restarted();
        }
        let prepared = count(
            &vault.store,
            "SELECT COUNT(*) FROM secret_prepared_records WHERE active = 1",
        );
        assert_eq!(
            prepared,
            body["grant"]["alternatives"]
                .as_array()
                .map_or(0, |choices| choices.len() as i64)
        );
        let next = waits_for(&vault, NOW + DAY);
        assert_ne!(next.0, id);
        assert_eq!(count(&vault.store, "SELECT COUNT(*) FROM secret_agent_cards"), 2);
    }
}

#[test]
fn a_yes_after_five_hours_counts_from_the_yes() {
    let yes = NOW + 5 * HOUR;
    for asks in [Asks::Head, Asks::Worker] {
        for (duration, length) in [("once", TEN_MINUTES), ("session", DAY)] {
            let vault = Vault::new("day-card-late-yes", asks);
            waits_for(&vault, NOW);
            let body = send_at(&vault.store, "card", NOW, false, true);
            answer_at(&vault, "card", &body, duration, yes, yes);
            assert_eq!(
                count(&vault.store, "SELECT expires_at_ms FROM secret_grants"),
                yes + length,
                "{duration}"
            );
            assert_eq!(vault.released(yes + length - 1)["status"], "released");
            let vault = Vault::new("day-card-late-yes-over", asks);
            waits_for(&vault, NOW);
            let body = send_at(&vault.store, "card", NOW, false, true);
            answer_at(&vault, "card", &body, duration, yes, yes);
            assert_eq!(vault.ask(yes + length, false), None, "{duration}");
        }
    }
}

/// An answer can't be older than its request, give or take the clock of the device. Both
/// lengths of a card tell when it was asked for.
#[test]
fn an_answer_may_be_dated_120_seconds_before_the_request_and_not_earlier() {
    for (day, now) in [(false, NOW), (true, NOW), (true, NOW + 5 * HOUR)] {
        for (behind, counts) in [(120_000, true), (120_001, false)] {
            let vault = Vault::new("day-card-issue-time", Asks::Head);
            waits_for(&vault, NOW);
            let body = send_at(&vault.store, "card", NOW, false, day);
            answer_at(&vault, "card", &body, "session", NOW - behind, now);
            assert_eq!(
                count(&vault.store, "SELECT COUNT(*) FROM secret_grants"),
                i64::from(counts),
                "waits a day: {day}, {behind} ms before the request"
            );
        }
    }
}

/// The hour of the prepared permission began when the card was filed.
#[tokio::test]
async fn a_late_lasting_yes_counts_and_a_late_hour_gives_nothing() {
    let yes = NOW + 5 * HOUR;
    let vault = Vault::new("day-card-late-lasting", Asks::Head);
    waits_for(&vault, NOW);
    let body = send_at(&vault.store, "card", NOW, false, true);
    allow_at(&vault, "card", &body, 1, yes).await;
    assert_eq!(vault.released(yes + 30 * DAY)["status"], "released");

    let vault = Vault::new("day-card-late-hour", Asks::Head);
    let (id, _) = waits_for(&vault, NOW);
    let body = send_at(&vault.store, "card", NOW, false, true);
    allow_at(&vault, "card", &body, 0, yes).await;
    // The person is asked again.
    assert_eq!(vault.ask(yes, false), None);
    assert_ne!(open_card(&vault.store).0, id);
}

#[test]
fn a_late_yes_gives_nothing_after_the_secret_changed() {
    for change in [
        "UPDATE agent_secrets SET origin='https://other.example.test'",
        "UPDATE agent_secrets SET incarnation='000000000000000000000000000000ff'",
        "UPDATE agent_secrets SET state='corrupt'",
        "DELETE FROM agent_secrets",
    ] {
        let vault = Vault::new("day-card-changed", Asks::Head);
        waits_for(&vault, NOW);
        let body = send_at(&vault.store, "card", NOW, false, true);
        execute(&vault.store, change);
        let yes = NOW + 5 * HOUR;
        answer_at(&vault, "card", &body, "session", yes, yes);
        assert_eq!(
            count(&vault.store, "SELECT COUNT(*) FROM secret_grants"),
            0,
            "{change}"
        );
        // Nothing is left to answer, so the card is taken back until its end.
        assert_eq!(open_cards(&vault.store), 0, "{change}");
    }
}

/// 10:00 the card, 10:30 the removal of an older permission, 11:00 "Until you revoke it".
#[tokio::test]
async fn a_removal_between_question_and_answer_does_not_take_the_new_permission() {
    let vault = Vault::new("day-card-removal", Asks::Head);
    waits_for(&vault, NOW - DAY);
    let older = send_at(&vault.store, "older", NOW - DAY, false, true);
    allow_at(&vault, "older", &older, 1, NOW - DAY + MINUTE).await;
    let removed_id = vault.listed()[0]["grant_id"].as_str().unwrap().to_owned();

    assert_eq!(vault.ask(NOW, true), None);
    let body = send_at(&vault.store, "newer", NOW, false, true);
    let removed = vault
        .store
        .with_fleet_record_transaction(|tx| {
            crate::fleet_record_guard::remove_secret_grant(
                tx,
                &removed_id,
                Some(SSH_MACHINE),
                (NOW + 30 * MINUTE) as u64,
            )
        })
        .unwrap();
    assert_eq!(removed, crate::fleet_record_guard::SecretRemoval::Removed);
    allow_at(&vault, "newer", &body, 1, NOW + HOUR).await;
    for vault in [vault.restarted()] {
        assert_eq!(vault.released(NOW + HOUR + 1)["status"], "released");
        assert_eq!(vault.listed().len(), 1);
    }
}

/// The open cards by the command that each one asks for, in the order of filing.
fn open_steps(store: &EncryptedStore) -> Vec<String> {
    store
        .store
        .with_conn(|conn| {
            conn.prepare(
                "SELECT f.statement_bytes FROM secret_agent_cards c
                   JOIN secret_filed_requests f USING(request_id)
                  WHERE c.active = 1 ORDER BY c.request_id",
            )?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap()
        .iter()
        .map(|statement| {
            let statement = parsed(statement);
            let step = statement["command"].as_str().unwrap();
            let step = step.strip_prefix("ssh alice@127.0.0.1 step-").unwrap();
            format!("{}.{step}", statement["scope"]["ref"].as_str().unwrap())
        })
        .collect()
}

async fn seconds(millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
}

#[tokio::test(start_paused = true)]
async fn the_oldest_card_that_no_call_waited_for_during_30_seconds_gives_way() {
    let (_root, store) = setup("card-gives-way", SSH_MACHINE);
    let ask = |scope, step, at| sign_at(&store, &request_from(scope, step), NOW + at);
    let refused = Err(agent_secret::SecretError::PendingLimit.into());
    let open = Ok(approval_required());
    // The oldest card of all belongs to another scope.
    assert_eq!(ask(1, 0, 0), open);
    for step in 0..8 {
        assert_eq!(ask(0, step, 1 + step as i64), open);
    }
    for (index, id) in store
        .agent_card_filing_candidates(NOW)
        .unwrap()
        .iter()
        .enumerate()
    {
        store
            .claim_agent_card_filing(id, NOW, false, false, false)
            .unwrap()
            .unwrap();
        store
            .record_agent_card_filing(id, Some(&format!("card-{index}")), false, false)
            .unwrap();
    }
    seconds(29_999).await;
    assert_eq!(ask(0, 8, 20), refused);
    assert_eq!(ask(0, 0, 20), open);
    seconds(1).await;
    // Step 0 has just been asked for again, so step 1 is the oldest that nobody waits for.
    assert_eq!(ask(0, 8, 21), open);
    let steps = |expected: &[&str]| assert_eq!(open_steps(&store), expected);
    steps(&["H1.0", "H0.0", "H0.2", "H0.3", "H0.4", "H0.5", "H0.6", "H0.7", "H0.8"]);
    // Approvals gets its card back, as one that is over.
    assert_eq!(store.agent_card_withdrawals(NOW + 21).unwrap(), ["card-2"]);

    // A yes that is still being checked keeps its card.
    let (id, statement): (String, Vec<u8>) = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT request_id, statement_bytes FROM secret_agent_cards
                   JOIN secret_filed_requests USING(request_id) WHERE card_id = 'card-3'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    let answer = envelope(&id, &statement, "once", &approver_fingerprint());
    feed(&store, allow_record("card-3", &answer));
    assert_eq!(ask(0, 9, 22), open);
    steps(&["H1.0", "H0.0", "H0.2", "H0.4", "H0.5", "H0.6", "H0.7", "H0.8", "H0.9"]);

    // The request that gave way gets a new card when its program asks again.
    assert_eq!(ask(0, 1, 23), open);
    steps(&["H1.0", "H0.0", "H0.2", "H0.5", "H0.6", "H0.7", "H0.8", "H0.9", "H0.1"]);
}

#[tokio::test(start_paused = true)]
async fn after_a_start_an_open_card_counts_as_asked_for_during_30_seconds() {
    let (root, store) = setup("card-gives-way-restart", SSH_MACHINE);
    for step in 0..8 {
        sign_at(&store, &request_from(0, step), NOW + step as i64).unwrap();
    }
    seconds(60_000).await;
    let vault = Vault {
        root,
        store,
        asks: Asks::Head,
    }
    .restarted();
    let ask = || sign_at(&vault.store, &request_from(0, 8), NOW + 10);
    seconds(29_999).await;
    assert_eq!(ask(), Err(agent_secret::SecretError::PendingLimit.into()));
    seconds(1).await;
    assert_eq!(ask(), Ok(approval_required()));
    assert_eq!(open_steps(&vault.store)[0], "H0.1");
}
