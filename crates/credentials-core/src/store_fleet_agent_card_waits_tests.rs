//! A card for a saved secret that the person answers hours later: which cards wait that long,
//! what a late yes gives, and which card gives way when too many are open. Every clock is given.

use super::*;
use std::time::Duration;

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const TEN_MINUTES: i64 = 10 * MINUTE;

/// Send the only open card at `now`.
fn send_at(store: &EncryptedStore, card_id: &str, now: i64) -> Value {
    let (id, _) = open_card(store);
    let attempt = store
        .claim_agent_card_filing(&id, now, false, false)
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
    let id = parsed(&statement)["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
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

/// A card with prepared permissions offers an hour that began with the card, so it can't wait
/// for a day. The local choices of the other cards begin with the yes.
#[test]
fn only_a_card_without_prepared_permissions_waits_a_day() {
    for (asks, kind, wait) in [
        (Asks::Head, "grant", TEN_MINUTES),
        (Asks::Worker, "secret_use", DAY),
    ] {
        let vault = Vault::new("day-card-kinds", asks);
        let (id, end) = waits_for(&vault, NOW);
        assert_eq!(end, NOW + wait);
        // The end counts from the call, also when Approvals comes back some time later.
        let body = send_at(&vault.store, "card", NOW + MINUTE);
        assert_eq!(body["kind"], kind);
        assert_eq!(end_of_card(&vault.store), end);
        assert_eq!(waits_for(&vault, end - 1), (id.clone(), end));
        assert_ne!(waits_for(&vault, end).0, id);
    }

    let (_root, store) = setup("day-card-ssh", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    assert_eq!(end_of_card(&store), NOW + TEN_MINUTES);

    let (_root, store) = setup("day-card-sudo", SUDO_MACHINE);
    seed_sudo(&store);
    assert_eq!(use_sudo(&store), None);
    assert_eq!(end_of_card(&store), NOW + TEN_MINUTES);
}

#[test]
fn a_use_finds_its_card_until_a_day_has_passed_and_after_a_restart() {
    let mut vault = Vault::new("day-card-repeat", Asks::Worker);
    let (id, _) = waits_for(&vault, NOW);
    send_at(&vault.store, "card", NOW);
    let filed = open_card(&vault.store);
    for at in [NOW + 1, NOW + TEN_MINUTES, NOW + 5 * HOUR, NOW + DAY - 1] {
        // The passes of the daemon close and delete what is over.
        vault.store.closed_card_step_done(NOW - 2 * DAY);
        vault.store.sweep_agent_card_filings(at, true).unwrap();
        assert_eq!(waits_for(&vault, at), (id.clone(), NOW + DAY));
        assert_eq!(open_card(&vault.store), filed);
        vault = vault.restarted();
    }
    assert_ne!(waits_for(&vault, NOW + DAY).0, id);
    assert_eq!(
        count(&vault.store, "SELECT COUNT(*) FROM secret_agent_cards"),
        2
    );
}

/// Approvals went back to an earlier copy of its store. The card is sent again as it was.
#[test]
fn a_card_that_approvals_lost_keeps_its_end() {
    let vault = Vault::new("day-card-lost", Asks::Worker);
    let (id, end) = waits_for(&vault, NOW);
    let body = send_at(&vault.store, "card", NOW);
    let at = NOW + 5 * HOUR;
    let [card] = &vault.store.filed_cards(at).unwrap()[..] else {
        panic!("one card is open");
    };
    assert!(vault.store.forget_lost_card(card, at).unwrap());
    let again = vault
        .store
        .claim_agent_card_filing(&id, at, true, false)
        .unwrap()
        .unwrap();
    assert_eq!(again.body, body);
    assert_eq!(end_of_card(&vault.store), end);
}

#[test]
fn a_yes_after_five_hours_counts_from_the_yes() {
    let yes = NOW + 5 * HOUR;
    for (duration, length) in [("once", TEN_MINUTES), ("session", DAY)] {
        let late = |now| {
            let vault = Vault::new("day-card-late-yes", Asks::Worker);
            waits_for(&vault, NOW);
            let body = send_at(&vault.store, "card", NOW);
            answer_at(&vault, "card", &body, duration, yes, yes);
            assert_eq!(
                count(&vault.store, "SELECT expires_at_ms FROM secret_grants"),
                yes + length,
                "{duration}"
            );
            vault.ask(now, false)
        };
        let released = late(yes + length - 1).expect("the yes still counts");
        assert_eq!(released["status"], "released");
        assert_eq!(late(yes + length), None, "{duration}");
    }
}

/// An answer can't be older than its request, give or take the clock of the device. Both
/// lengths of a card tell when it was asked for.
#[test]
fn an_answer_may_be_dated_120_seconds_before_the_request_and_not_earlier() {
    for (asks, now) in [
        (Asks::Head, NOW),
        (Asks::Worker, NOW),
        (Asks::Worker, NOW + 5 * HOUR),
    ] {
        for (behind, counts) in [(120_000, true), (120_001, false)] {
            let vault = Vault::new("day-card-issue-time", asks);
            waits_for(&vault, NOW);
            let body = send_at(&vault.store, "card", NOW);
            answer_at(&vault, "card", &body, "session", NOW - behind, now);
            assert_eq!(
                count(&vault.store, "SELECT COUNT(*) FROM secret_grants"),
                i64::from(counts),
                "a Fonso's own card: {}, {behind} ms before the request",
                asks == Asks::Head
            );
        }
    }
}

#[test]
fn a_late_yes_gives_nothing_after_the_secret_changed() {
    for change in [
        "UPDATE agent_secrets SET origin='https://other.example.test'",
        "UPDATE agent_secrets SET incarnation='000000000000000000000000000000ff'",
        "UPDATE agent_secrets SET state='corrupt'",
        "DELETE FROM agent_secrets",
    ] {
        let vault = Vault::new("day-card-changed", Asks::Worker);
        waits_for(&vault, NOW);
        let body = send_at(&vault.store, "card", NOW);
        if change.contains("SET incarnation") {
            execute(&vault.store, "DELETE FROM agent_secret_rules");
        }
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

/// The card, the removal of an older permission for the same Fonso and secret, and only then
/// "Until you revoke it". The new permission counts, although its record was prepared with the
/// card, before the removal.
#[tokio::test]
async fn a_removal_between_question_and_answer_does_not_take_the_new_permission() {
    let vault = Vault::new("day-card-removal", Asks::Head);
    waits_for(&vault, NOW - DAY);
    let older = send_at(&vault.store, "older", NOW - DAY);
    allow_at(&vault, "older", &older, 1, NOW - DAY + MINUTE).await;
    let removed_id = vault.listed()[0]["grant_id"].as_str().unwrap().to_owned();

    assert_eq!(vault.ask(NOW, true), None);
    let body = send_at(&vault.store, "newer", NOW);
    let removed = vault
        .store
        .with_fleet_record_transaction(|tx| {
            crate::fleet_record_guard::remove_secret_grant(
                tx,
                &removed_id,
                Some(SSH_MACHINE),
                (NOW + 3 * MINUTE) as u64,
                None,
            )
        })
        .unwrap();
    assert_eq!(removed, crate::fleet_record_guard::SecretRemoval::Removed);
    // The older one no longer counts, and the question is still open.
    let newer = parsed(&local_statement(&body))["request_id"].clone();
    assert_eq!(newer, waits_for(&vault, NOW + 4 * MINUTE).0.as_str());
    allow_at(&vault, "newer", &body, 1, NOW + 6 * MINUTE).await;
    let vault = vault.restarted();
    assert_eq!(vault.released(NOW + 30 * DAY)["status"], "released");
    let new_id = parsed(&alternative(&body, 1).0)["id"].clone();
    assert!(vault.listed().iter().any(|grant| {
        grant["grant_id"]
            .as_str()
            .is_some_and(|id| id.contains(new_id.as_str().unwrap()))
    }));
}

/// The same for a local answer, hours later.
#[tokio::test]
async fn a_removal_does_not_take_a_late_yes_for_a_day() {
    let vault = Vault::new("day-card-removal-local", Asks::Worker);
    waits_for(&vault, NOW - HOUR);
    let older = send_at(&vault.store, "older", NOW - HOUR);
    answer_at(&vault, "older", &older, "session", NOW - HOUR, NOW - HOUR);
    let removed_id: String = vault
        .store
        .store
        .with_conn(|conn| conn.query_row("SELECT grant_id FROM secret_grants", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(vault.ask(NOW, true), None);
    let body = send_at(&vault.store, "newer", NOW);
    let removed = vault
        .store
        .secret_permissions_revoke_on_machine(
            &removed_id,
            "reserved:cingulate",
            NOW + 30 * MINUTE,
            Some(SSH_MACHINE),
        )
        .unwrap();
    assert_eq!(removed["outcome"], "revoked");
    assert_eq!(vault.ask(NOW + 31 * MINUTE, false), None);
    answer_at(&vault, "newer", &body, "session", NOW + HOUR, NOW + HOUR);
    assert_eq!(vault.released(NOW + HOUR + DAY - 1)["status"], "released");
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

async fn millis(millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
}

#[tokio::test(start_paused = true)]
async fn the_oldest_card_that_no_call_waited_for_during_30_seconds_gives_way() {
    let (_root, store) = setup("card-gives-way", SSH_MACHINE);
    // The vault has been running for a while.
    millis(120_000).await;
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
            .claim_agent_card_filing(id, NOW, false, false)
            .unwrap()
            .unwrap();
        store
            .record_agent_card_filing(id, Some(&format!("card-{index}")), false, false)
            .unwrap();
    }
    millis(29_999).await;
    assert_eq!(ask(0, 8, 20), refused);
    assert_eq!(ask(0, 0, 20), open);
    millis(1).await;
    // Step 0 has just been asked for again, so step 1 is the oldest that nobody waits for.
    assert_eq!(ask(0, 8, 21), open);
    let steps = |expected: &[&str]| assert_eq!(open_steps(&store), expected);
    steps(&[
        "H1.0", "H0.0", "H0.2", "H0.3", "H0.4", "H0.5", "H0.6", "H0.7", "H0.8",
    ]);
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
    steps(&[
        "H1.0", "H0.0", "H0.2", "H0.4", "H0.5", "H0.6", "H0.7", "H0.8", "H0.9",
    ]);

    // The request that gave way gets a new card when its program asks again.
    assert_eq!(ask(0, 1, 23), open);
    steps(&[
        "H1.0", "H0.0", "H0.2", "H0.5", "H0.6", "H0.7", "H0.8", "H0.9", "H0.1",
    ]);
}

/// Eight open cards of one scope that nobody asks for again, in a vault that has been running
/// for `running` milliseconds.
async fn eight_cards(tag: &str, running: u64) -> Vault {
    let (root, store) = setup(tag, SSH_MACHINE);
    millis(running).await;
    for step in 0..8 {
        sign_at(&store, &request_from(0, step), NOW + step as i64).unwrap();
    }
    Vault {
        root,
        store,
        asks: Asks::Head,
        coverage: "scope",
    }
}

/// Whether a ninth request gets its card at `now`.
fn ninth_gets_a_card(vault: &Vault, now: i64) -> bool {
    match sign_at(&vault.store, &request_from(0, 8), now) {
        Ok(_) => {
            assert_eq!(open_steps(&vault.store)[0], "H0.1");
            true
        }
        Err(refusal) => {
            assert_eq!(refusal, agent_secret::SecretError::PendingLimit.into());
            assert_eq!(open_steps(&vault.store)[0], "H0.0");
            false
        }
    }
}

/// Let time pass on both clocks with the daemon's passes, and return the time then.
async fn passes(vault: &Vault, mut now: i64, mut left: u64) -> i64 {
    while left > 0 {
        let step = left.min(10_000);
        millis(step).await;
        now += step as i64;
        left -= step;
        vault.store.unasked_agent_cards(now).unwrap();
    }
    now
}

/// Nobody could ask while the vault was stopped, so it waits before it takes a card back.
#[tokio::test(start_paused = true)]
async fn no_card_gives_way_during_two_minutes_after_a_start() {
    let vault = eight_cards("card-gives-way-start", 0).await;
    let now = passes(&vault, NOW, 119_999).await;
    assert!(!ninth_gets_a_card(&vault, now));
    let now = passes(&vault, now, 1).await;
    assert!(ninth_gets_a_card(&vault, now));

    let vault = eight_cards("card-gives-way-restart", 120_000).await;
    let now = passes(&vault, NOW, 60_000).await;
    let vault = vault.restarted();
    // The first pass after the start sees the cards, whenever they were filed.
    vault.store.unasked_agent_cards(now + 3 * MINUTE).unwrap();
    let now = passes(&vault, now + 3 * MINUTE, 119_999).await;
    assert!(!ninth_gets_a_card(&vault, now));
    let now = passes(&vault, now, 1).await;
    assert!(ninth_gets_a_card(&vault, now));
}

/// The computer slept. On some systems the clock that never goes back stands still then, and
/// on others it goes on.
#[tokio::test(start_paused = true)]
async fn no_card_gives_way_during_two_minutes_after_the_computer_woke_up() {
    for (slept, on_steady_clock, stood_still) in [
        (60_000, false, false),
        (60_001, false, true),
        (60_001, true, true),
        // Longer than the pause, and shorter than the ten minutes of these cards.
        (5 * MINUTE, false, true),
    ] {
        let vault = eight_cards("card-gives-way-wake", 120_000).await;
        let now = passes(&vault, NOW, 60_000).await + slept;
        if on_steady_clock {
            millis(slept as u64).await;
        }
        assert_eq!(ninth_gets_a_card(&vault, now), !stood_still, "{slept}");
        if stood_still {
            let now = passes(&vault, now, 119_999).await;
            assert!(!ninth_gets_a_card(&vault, now), "{slept}");
            let now = passes(&vault, now, 1).await;
            assert!(ninth_gets_a_card(&vault, now), "{slept}");
        }
    }
}
