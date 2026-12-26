//! The daemon's filing pass for the secrets switch's re-approval card, against a stand-in
//! Approvals.

use super::*;
use credentials_core::{
    fleet_record_guard::FleetRecordGuard,
    store::{fleet_records::VerifiedHead, GrantCardFilingOutcome},
};

const SWITCH_CAPABILITIES: &[&str] = &["grant-card-alternatives/v1", "grant-card-batch/v1"];

/// A forwarding vault with `heads` permanent head permissions on `review-key`, prepared
/// for the switch. Returns the run id; the run is not committed yet.
fn switch_seed(f: &Fixture, heads: usize, now: i64) -> String {
    switch_seed_on_machine(f, MIGRATION_MACHINE, heads, now)
}

fn switch_seed_on_machine(f: &Fixture, machine: &str, heads: usize, now: i64) -> String {
    seed_review_key(f);
    f.rig
        .db()
        .execute(
            "INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current',?1,0)",
            [MIGRATION_FLEET],
        )
        .unwrap();
    let verified: Vec<VerifiedHead> = (0..heads)
        .map(|n| VerifiedHead {
            agent_id: format!("agent_switch_{n}"),
            display_name: format!("Head {n}"),
        })
        .collect();
    for head in &verified {
        f.rig
            .db()
            .execute(
                "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                     scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                     envelope_sha256, agent_id)
                 SELECT ?1, name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                        'permanent', 0, 1, 'hash', ?1 FROM agent_secrets WHERE name = 'review-key'",
                [&head.agent_id],
            )
            .unwrap();
    }
    let guard = FleetRecordGuard::new(machine.into());
    let preparation = guard
        .prepare_secret_switch(&f.rig.store, now, &verified)
        .unwrap()
        .unwrap();
    assert_eq!(
        preparation.entries.iter().filter(|e| e.is_mapped()).count(),
        heads
    );
    f.stand
        .set_catalog_modules(fleet_agent_catalog(SWITCH_CAPABILITIES));
    f.answer(ANSWERS, page(0, vec![]));
    preparation.run_id
}

fn commit(f: &Fixture, run_id: &str, now: i64) {
    let changed = f
        .rig
        .db()
        .execute(
            "UPDATE secret_switch_runs SET committed_at_ms = ?2 WHERE run_id = ?1",
            rusqlite::params![run_id, now],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn stored_body(f: &Fixture, run_id: &str) -> Value {
    let bytes: Vec<u8> = f
        .rig
        .db()
        .query_row(
            "SELECT card_request FROM secret_switch_runs WHERE run_id = ?1",
            [run_id],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn switch_state(f: &Fixture, run_id: &str) -> (String, Option<String>) {
    f.rig
        .db()
        .query_row(
            "SELECT card_filing_state, card_id FROM secret_switch_runs WHERE run_id = ?1",
            [run_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

/// Claim the card as a pass would, and lose Approvals' reply.
fn lose_first_reply(f: &Fixture, now: i64) -> Value {
    let attempt = f
        .rig
        .store
        .claim_secret_switch_card_filing(now, false)
        .unwrap()
        .unwrap();
    assert!(!attempt.retry);
    f.rig
        .store
        .record_secret_switch_card_filing(&attempt.run_id, GrantCardFilingOutcome::Unknown)
        .unwrap();
    attempt.body
}

fn methods_in_order(f: &Fixture) -> Vec<String> {
    f.stand
        .ledger()
        .into_iter()
        .filter_map(|event| match event {
            Ledger::Request { method, .. } if [ANSWERS, FILINGS].contains(&method.as_str()) => {
                Some(method)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn switch_card_files_only_after_commit_and_when_approvals_reads_the_batch_form() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let run = switch_seed(&f, 2, now);
    let mut ack = Some(0);
    f.answer(FILINGS, card_reply("switch-card"));
    fleet_agent_card_pass(&f, &mut ack).await;
    assert!(
        f.requests(FILINGS).is_empty(),
        "nothing is filed before the commit"
    );

    commit(&f, &run, now);
    for missing in SWITCH_CAPABILITIES {
        let provides: Vec<_> = SWITCH_CAPABILITIES
            .iter()
            .copied()
            .filter(|cap| cap != missing)
            .collect();
        f.stand.set_catalog_modules(fleet_agent_catalog(&provides));
        fleet_agent_card_pass(&f, &mut ack).await;
        assert!(f.requests(FILINGS).is_empty(), "{missing} is required");
        assert_eq!(switch_state(&f, &run), ("unfiled".into(), None));
    }

    f.stand
        .set_catalog_modules(fleet_agent_catalog(SWITCH_CAPABILITIES));
    fleet_agent_card_pass(&f, &mut ack).await;
    let body = stored_body(&f, &run);
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(&body));
    assert_eq!(body["kind"], "grant");
    assert_eq!(body["dedup_key"], run.as_str());
    assert!(body.get("expires_in_ms").is_none());
    let entries = body["grant"]["records"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let record = decoded_card_field(&entry["record_b64url"]);
        assert_eq!(record["computers"], json!([MIGRATION_MACHINE]));
    }
    assert_eq!(
        switch_state(&f, &run),
        ("filed".into(), Some("switch-card".into()))
    );
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(
        f.requests(FILINGS).len(),
        1,
        "a filed card is not filed again"
    );
}

#[tokio::test]
async fn a_single_record_files_an_ordinary_card_without_the_batch_capability() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let run = switch_seed(&f, 1, now);
    commit(&f, &run, now);
    f.stand
        .set_catalog_modules(fleet_agent_catalog(&["grant-card-alternatives/v1"]));
    f.answer(FILINGS, card_reply("switch-card"));
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    let filed = f.requests(FILINGS);
    assert_eq!(filed, [stored_body(&f, &run)]);
    assert!(filed[0]["grant"]["record_b64url"].is_string());
    assert!(filed[0]["grant"].get("records").is_none());
}

#[tokio::test]
async fn a_lost_switch_filing_is_retried_only_after_the_feed_and_the_feed_is_read_again() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let run = switch_seed(&f, 2, now);
    commit(&f, &run, now);
    let body = lose_first_reply(&f, now);
    f.answer(FILINGS, card_reply("retry-card"));

    // An unreadable feed could hide a settlement, so nothing is filed.
    f.answer(ANSWERS, Reply::Permanent("fed_not_exposed".into()));
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert!(f.requests(FILINGS).is_empty());
    assert_eq!(switch_state(&f, &run), ("attempted".into(), None));

    f.answer(ANSWERS, page(0, vec![]));
    let before = methods_in_order(&f).len();
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(
        f.requests(FILINGS),
        [body],
        "the retry re-sends the exact card"
    );
    assert_eq!(methods_in_order(&f)[before..], [ANSWERS, FILINGS, ANSWERS]);
    assert_eq!(
        switch_state(&f, &run),
        ("filed".into(), Some("retry-card".into()))
    );
}

#[tokio::test]
async fn a_switch_card_settled_after_a_lost_reply_is_never_filed_again() {
    for (state, choice, expected) in [
        ("answered", Some("allow"), "answered"),
        ("answered", Some("decline"), "declined"),
        ("expired", None, "expired"),
    ] {
        let f = Fixture::new().await;
        let now = wall_now_ms();
        let run = switch_seed(&f, 2, now);
        commit(&f, &run, now);
        let body = lose_first_reply(&f, now);
        let mut settled = json!({"elicitation_id": "settled-card", "state": state,
            "kind": "grant", "grant": body["grant"].clone()});
        if let Some(choice) = choice {
            settled["answered_choice_id"] = json!(choice);
        }
        f.answer(ANSWERS, page(1, vec![settled]));
        f.answer(FILINGS, card_reply("duplicate-card"));
        let mut ack = Some(0);
        fleet_agent_card_pass(&f, &mut ack).await;
        assert!(f.requests(FILINGS).is_empty(), "{expected}: not refiled");
        assert_eq!(
            switch_state(&f, &run),
            (expected.into(), Some("settled-card".into()))
        );
        let active: i64 = f
            .rig
            .db()
            .query_row(
                "SELECT count(*) FROM secret_prepared_records WHERE active = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active, if expected == "declined" { 0 } else { 2 });

        f.answer(ANSWERS, page(1, vec![]));
        fleet_agent_card_pass(&f, &mut ack).await;
        assert!(
            f.requests(FILINGS).is_empty(),
            "{expected}: still not refiled"
        );
    }
}

#[tokio::test]
async fn a_withdrawn_switch_card_is_filed_again() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let run = switch_seed(&f, 2, now);
    commit(&f, &run, now);
    f.answer(FILINGS, card_reply("first-card"));
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS).len(), 1);

    f.answer(
        ANSWERS,
        page(
            1,
            vec![json!({"elicitation_id": "first-card", "state": "withdrawn"})],
        ),
    );
    f.answer(FILINGS, card_reply("second-card"));
    fleet_agent_card_pass(&f, &mut ack).await;
    let filed = f.requests(FILINGS);
    assert_eq!(filed.len(), 2);
    assert_eq!(filed[0], filed[1]);
    assert_eq!(
        switch_state(&f, &run),
        ("filed".into(), Some("second-card".into()))
    );
}

/// The switch's re-approval cards as Approvals receives them, recorded from the real filing
/// pass: the batch card (`grant.records`, behind `grant-card-batch/v1`) for two mapped
/// permissions, and the ordinary single-record card when only one maps.
#[tokio::test]
async fn switch_card_reader_samples_from_the_filing_pass() {
    let mut cases = Vec::new();
    for (case, heads) in [("batch", 2), ("single-record", 1)] {
        let f = Fixture::new().await;
        let now = wall_now_ms();
        let run = switch_seed_on_machine(&f, SAMPLE_MACHINE, heads, now);
        commit(&f, &run, now);
        f.answer(FILINGS, card_reply("switch-card"));
        let mut ack = Some(0);
        fleet_agent_card_pass(&f, &mut ack).await;
        let filed = f.requests(FILINGS);
        assert_eq!(filed, [stored_body(&f, &run)]);
        let grant = &filed[0]["grant"];
        if heads == 1 {
            assert!(grant["record_b64url"].is_string());
            assert!(grant.get("records").is_none());
        } else {
            assert_eq!(grant["records"].as_array().unwrap().len(), heads);
        }
        cases.push(json!({"case":case, "method":FILINGS, "params":filed[0]}));
    }
    crate::secret_fleet_samples::pin("switch-cards.json", &Value::Array(cases), &[b"fixture-key"]);
}
