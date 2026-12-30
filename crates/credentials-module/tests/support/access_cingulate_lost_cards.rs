//! Approvals went back to an earlier copy of its store: the vault asks about its open cards
//! after a new connection and files again those that are gone.

use super::*;
use std::sync::atomic::AtomicUsize;

const GET: &str = "consent.get";
const PLUGIN_CARD: &str = "el-plugin";

/// What Approvals says about every card: that it has it, or this refusal.
fn standing(f: &Fixture, refusal: Option<&'static str>) {
    f.answer(
        GET,
        Reply::Handler(Responder(Arc::new(move |params| {
            let reply = match refusal {
                Some(code) => Reply::RouteRefusal(code.into()),
                None => {
                    Reply::Ok(json!({"elicitation_id":params["elicitation_id"], "state":"pending"}))
                }
            };
            Box::pin(async move { reply })
        }))),
    );
}

fn asked(f: &Fixture) -> Vec<String> {
    f.requests(GET)
        .iter()
        .map(|params| {
            let id = params["elicitation_id"].as_str().unwrap();
            assert_eq!(params, &json!({"elicitation_id":id}));
            id.to_owned()
        })
        .collect()
}

/// One pass on this client's connection. Another client is another connection.
async fn pass_on(f: &Fixture, client: &OutboundClient) {
    wait_for_signal(run_pass(
        &Cingulate::new(client),
        &f.rig.store,
        f.rig.routes.phone_requests(),
        &mut Some(0),
    ))
    .await;
}

/// A plugin's request with an open card, before the vault has any connection to Approvals.
async fn plugin_card() -> (Fixture, AccessRequestFiling) {
    let f = Fixture::new().await;
    let filing = f.seed(KEY, "api:plugin", wall_now_ms());
    f.rig
        .store
        .record_access_filing(&filing.request_id, PLUGIN_CARD, wall_now_ms)
        .unwrap();
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(FILINGS, card_reply("el-again"));
    (f, filing)
}

fn plugin_is_open(id: &str) -> (String, String, Option<String>) {
    card_state("pending", "open", Some(id))
}

#[tokio::test]
async fn each_kind_of_card_is_asked_about_once_on_a_connection_and_a_lost_one_is_sent_again() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    let now = wall_now_ms();
    fleet_agent_card_use(&f, fleet_agent_card_head("H", 1), "scope", now);
    f.seed(KEY, "api:plugin", now);
    let switch = json!({"kind":"grant", "dedup_key":"switch", "grant":{}});
    f.rig
        .db()
        .execute_batch(&format!(
            "INSERT INTO fleet_join (singleton, fleet_id, joined_at_ms)
                VALUES (1, '{MIGRATION_FLEET}', {now});
             INSERT INTO fleet_join_cards
                (card_key, fleet_id, request, deliver_until_ms, state, card_id, bots, keys)
                VALUES ('join', '{MIGRATION_FLEET}', x'7b7d', {until}, 'filed', 'el-join', 1, 0);
             INSERT INTO bot_grant_proposals (proposal_id, agent_id, app_id, app_slug, grant_id,
                record_bytes, payload_bytes, deliver_until_ms, filing, last_attempt_ms, card_id,
                card_state, state)
                VALUES ('proposal', 'review-agent', 20418, 'example', 'bot', x'00', x'00', {until},
                    'filed', 1, 'el-bot', 'open', 'filed');
             INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest, record,
                payload, deliver_until_ms, incarnation, binding_name, destination)
                VALUES ('switch-record', 'digest', 'digest', x'00', x'00', {until}, 'incarnation',
                    'review-key', '{{}}');
             INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, card_request, card_id,
                card_filing_state, committed_at_ms)
                VALUES ('switch', 'single', x'00', CAST('{switch}' AS BLOB), 'el-switch', 'filed', 1);
              INSERT INTO secret_switch_run_records (run_id, record_id, record_digest)
                VALUES ('switch', 'switch-record', 'digest');",
            until = now + 3_600_000,
        ))
        .unwrap();
    let filed = Arc::new(AtomicUsize::new(0));
    f.answer(
        FILINGS,
        Reply::Handler(Responder(Arc::new(move |_| {
            let id = format!("el-{}", filed.fetch_add(1, SeqCst) + 1);
            Box::pin(async move { card_reply(&id) })
        }))),
    );
    standing(&f, None);

    // The start of the vault counts as a new connection. The two cards that this pass files
    // are known to be there.
    let first = f.client();
    pass_on(&f, &first).await;
    pass_on(&f, &first).await;
    let old = ["el-join", "el-bot", "el-switch"];
    assert_eq!(asked(&f), old);
    let sent = f.requests(FILINGS);
    assert_eq!(sent.len(), 2);

    standing(&f, Some("elicitation_not_owner"));
    pass_on(&f, &first).await;
    assert_eq!(asked(&f).len(), 3, "once on each connection");

    let second = f.client();
    pass_on(&f, &second).await;
    assert_eq!(
        asked(&f)[3..],
        ["el-1", "el-2", "el-join", "el-bot", "el-switch"]
    );
    // The same requests, byte for byte. The join and the bots have filing steps of their own.
    assert_eq!(
        f.requests(FILINGS)[2..],
        [sent[0].clone(), switch, sent[1].clone()]
    );
    let states = |sql: &str| -> (String, Option<String>) {
        f.rig
            .db()
            .query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
    };
    assert_eq!(
        states("SELECT CAST(active AS TEXT), card_id FROM secret_agent_cards"),
        ("1".into(), Some("el-3".into()))
    );
    assert_eq!(
        states("SELECT card_filing_state, card_id FROM secret_switch_runs"),
        ("filed".into(), Some("el-4".into()))
    );
    assert_eq!(f.card(KEY), plugin_is_open("el-5"));
    assert_eq!(
        states("SELECT state, card_id FROM fleet_join_cards"),
        ("unfiled".into(), None)
    );
    assert_eq!(
        states("SELECT state, card_id FROM bot_grant_proposals"),
        ("pending".into(), None)
    );

    pass_on(&f, &second).await;
    assert_eq!(asked(&f).len(), 8);
    assert_eq!(f.requests(FILINGS).len(), 5);
}

#[tokio::test(start_paused = true)]
async fn an_unclear_answer_leaves_the_card_and_is_asked_again_once_after_a_minute() {
    for unclear in [
        Reply::RouteRefusal("consent_unavailable".into()),
        Reply::RouteRefusal("unknown_method".into()),
        Reply::Ok(json!({"error":{"code":"elicitation_not_owner", "class":"transient"}})),
        Reply::Ok(json!({"elicitation_id":"el-other", "state":"pending"})),
    ] {
        let (f, _) = plugin_card().await;
        f.answer(GET, unclear);
        let client = f.client();
        for (wait_ms, times) in [(0, 1), (59_999, 1), (1, 2), (600_000, 2)] {
            tokio::time::advance(Duration::from_millis(wait_ms)).await;
            pass_on(&f, &client).await;
            assert_eq!(asked(&f), vec![PLUGIN_CARD; times]);
        }
        assert_eq!(f.card(KEY), plugin_is_open(PLUGIN_CARD));
        assert!(f.requests(FILINGS).is_empty());

        standing(&f, Some("elicitation_not_owner"));
        pass_on(&f, &client).await;
        assert_eq!(asked(&f).len(), 2, "nothing more on this connection");
        pass_on(&f, &f.client()).await;
        assert_eq!(asked(&f).len(), 3);
        assert_eq!(f.card(KEY), plugin_is_open("el-again"));
    }
}

#[tokio::test(start_paused = true)]
async fn the_check_waits_for_the_feed_and_asks_nothing_while_no_card_is_open() {
    let f = Fixture::new().await;
    standing(&f, Some("elicitation_not_owner"));
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(FILINGS, card_reply(PLUGIN_CARD));
    let client = f.client();
    pass_on(&f, &client).await;
    // A card filed on this connection doesn't need the question either.
    f.seed(KEY, "api:plugin", wall_now_ms());
    pass_on(&f, &client).await;
    pass_on(&f, &client).await;
    assert_eq!(f.card(KEY), plugin_is_open(PLUGIN_CARD));
    assert!(asked(&f).is_empty());

    // Its answer may be in the feed, so the feed comes first.
    let client = f.client();
    f.answer(ANSWERS, Reply::RouteRefusal("consent_unavailable".into()));
    pass_on(&f, &client).await;
    assert!(asked(&f).is_empty());
    assert_eq!(f.card(KEY), plugin_is_open(PLUGIN_CARD));
    f.answer(ANSWERS, page(0, vec![]));
    pass_on(&f, &client).await;
    assert_eq!(asked(&f), [PLUGIN_CARD]);
    assert_eq!(f.requests(FILINGS).len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_request_that_ends_while_approvals_is_asked_is_not_filed_again() {
    for (end, left) in [
        (
            "UPDATE access_requests SET state = 'refused', card_state = 'withdraw_owed'",
            card_state("refused", "withdraw_owed", Some(PLUGIN_CARD)),
        ),
        (
            "UPDATE access_requests SET card_state = 'closed'",
            card_state("pending", "closed", Some(PLUGIN_CARD)),
        ),
    ] {
        let (f, _) = plugin_card().await;
        let rig = Arc::clone(&f.rig);
        f.answer(
            GET,
            Reply::Handler(Responder(Arc::new(move |_| {
                rig.db().execute_batch(end).unwrap();
                Box::pin(async { Reply::RouteRefusal("elicitation_not_owner".into()) })
            }))),
        );
        pass_on(&f, &f.client()).await;
        assert_eq!(asked(&f), [PLUGIN_CARD]);
        assert_eq!(f.card(KEY), left);
        assert!(f.requests(FILINGS).is_empty());
    }
}

/// The pass reads an empty feed, and `later` is what a second read brings.
fn feed_then(f: &Fixture, later: Reply) {
    let read = AtomicUsize::new(0);
    f.answer(
        ANSWERS,
        Reply::Handler(Responder(Arc::new(move |_| {
            let reply = match read.fetch_add(1, SeqCst) {
                0 => page(0, vec![]),
                _ => later.clone(),
            };
            Box::pin(async move { reply })
        }))),
    );
}

#[tokio::test(start_paused = true)]
async fn a_card_that_closed_long_ago_ends_by_the_feed_or_without_an_answer() {
    // Its end is in the feed after all.
    let (f, filing) = plugin_card().await;
    standing(&f, Some("elicitation_not_found"));
    let declined = settled(PLUGIN_CARD, &filing.statement_b64url, "decline");
    feed_then(&f, page(1, vec![declined]));
    pass_on(&f, &f.client()).await;
    assert_eq!(f.requests(ANSWERS).len(), 2);
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some(PLUGIN_CARD))
    );
    assert!(f.requests(FILINGS).is_empty());

    // Nothing is known about its end.
    let (f, _) = plugin_card().await;
    standing(&f, Some("elicitation_not_found"));
    let client = f.client();
    pass_on(&f, &client).await;
    assert_eq!(f.requests(ANSWERS).len(), 2);
    pass_on(&f, &client).await;
    pass_on(&f, &f.client()).await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "closed", Some(PLUGIN_CARD))
    );
    assert_eq!(asked(&f), [PLUGIN_CARD]);
    assert!(f.requests(FILINGS).is_empty());

    // Without the feed the vault can't know, so the card stays.
    let (f, _) = plugin_card().await;
    standing(&f, Some("elicitation_not_found"));
    feed_then(&f, Reply::RouteRefusal("consent_unavailable".into()));
    pass_on(&f, &f.client()).await;
    assert_eq!(f.card(KEY), plugin_is_open(PLUGIN_CARD));
}

#[tokio::test(start_paused = true)]
async fn an_approvals_whose_feed_is_behind_is_followed_from_its_own_position() {
    let (f, filing) = plugin_card().await;
    f.rig
        .store
        .apply_access_answers_page(0, 900, true, &[], wall_now_ms)
        .unwrap();
    standing(&f, Some("elicitation_not_owner"));

    // A page that has nothing and promises more would never end.
    let endless = json!({"records": [], "cursor": 500, "continuation": 500});
    f.answer(ANSWERS, Reply::Ok(endless));
    let client = f.client();
    pass_on(&f, &client).await;
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 900);
    assert!(asked(&f).is_empty());

    f.answer(ANSWERS, page(500, vec![]));
    pass_on(&f, &client).await;
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 500);
    assert_eq!(f.requests(ACK).last(), Some(&json!({"cursor":500})));
    assert_eq!(f.card(KEY), plugin_is_open("el-again"));

    // The answer to the new card has a number that the vault had already passed.
    let answer = settled("el-again", &filing.statement_b64url, "decline");
    f.answer(ANSWERS, page(501, vec![answer]));
    pass_on(&f, &client).await;
    assert_eq!(f.requests(ANSWERS).last(), Some(&json!({"since":500})));
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some("el-again"))
    );
}
