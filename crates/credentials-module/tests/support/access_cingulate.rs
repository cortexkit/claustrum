use std::{collections::HashMap, sync::Mutex};

use super::*;
use crate::{
    operator_op_tests::Rig,
    tests::federation_fixture_support::{
        self as support, wait_for_signal, wait_until, Held, Ledger, Reply, Responder,
        SharedCallosumStandIn,
    },
    AbortOnDrop,
};
use credentials_core::{
    admin_ops::ADMIN_OP_SCHEMA_V2,
    audit::{AuditCtx, AuditOp},
    store::{AccessRequestOutcome, SecretHomeRole},
};
use tokio::sync::Barrier;

const KEY: &str = "desktop-request_1";
const FILINGS: &str = "consent.request";
const ANSWERS: &str = "consent.answers";
const ACK: &str = "consent.ack";
const WITHDRAW: &str = "consent.withdraw";
const UNAVAILABLE: &str = "card_unavailable";
const HOME: &str = "fed-computer:22222222222222222222222222222222";

fn op(selector: &str) -> Value {
    json!({"op":"admin.grant_create_v2", "v":ADMIN_OP_SCHEMA_V2,
        "principal_kind":"reserved", "principal_id":"fixture",
        "selector_kind":"exact", "selector":selector, "operation":"read"})
}

struct Fixture {
    rig: Arc<Rig>,
    stand: SharedCallosumStandIn,
    _root: credentials_core::test_support::TestTempDir,
}

impl Fixture {
    async fn new() -> Self {
        let rig = Arc::new(Rig::new(vec![]));
        let root = support::temp_root("access-cingulate");
        let stand = SharedCallosumStandIn::start(&root).await;
        let fixture = Self {
            rig,
            stand,
            _root: root,
        };
        fixture.rig.admin.home().attach_outbound(fixture.client());
        fixture
            .rig
            .store
            .set_secret_dev_desktop_approvals_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDevDesktopApprovalsSet),
            )
            .unwrap();
        fixture.rig.bind_desktop().await;
        fixture.answer(ACK, Reply::Ok(json!({"ok":true})));
        fixture
    }

    fn client(&self) -> OutboundClient {
        OutboundClient::for_daemon(
            self.stand.connection_file(),
            "claustrum",
            Some("access-nonce"),
        )
    }

    fn answer(&self, method: &str, reply: Reply) {
        self.stand.answer(support::TARGET_MODULE, method, reply);
    }

    fn requests(&self, method: &str) -> Vec<Value> {
        self.stand
            .ledger()
            .into_iter()
            .filter_map(|event| match event {
                Ledger::Request {
                    target,
                    method: got,
                    params,
                } if got == method => {
                    assert_eq!(target, "cingulate");
                    Some(params)
                }
                _ => None,
            })
            .collect()
    }

    fn desktop_request(&self) -> JoinHandle<Value> {
        let rig = Arc::clone(&self.rig);
        tokio::spawn(async move {
            let reply = rig
                .request(
                    "operator.request",
                    json!({"request_key":KEY,"op":op("api:fixture")}),
                )
                .await;
            serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
        })
    }

    fn seed(&self, key: &str, selector: &str, now: i64) -> AccessRequestFiling {
        let request = self
            .rig
            .store
            .request_access(key, &serde_json::from_value(op(selector)).unwrap(), || now)
            .unwrap();
        let AccessRequestOutcome::File(filing) = request else {
            panic!("expected committed filing")
        };
        filing
    }

    fn card(&self, key: &str) -> (String, String, Option<String>) {
        card(&self.rig, key)
    }

    fn start_task(&self) -> AbortOnDrop {
        AbortOnDrop(spawn(
            Arc::clone(&self.rig.store),
            self.client(),
            Arc::clone(self.rig.routes.access_card_wake()),
        ))
    }
}

fn card(rig: &Rig, key: &str) -> (String, String, Option<String>) {
    rig.db()
        .query_row(
            "SELECT state, card_state, elicitation_id FROM access_requests WHERE request_key = ?",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn card_state(state: &str, card: &str, id: Option<&str>) -> (String, String, Option<String>) {
    (state.into(), card.into(), id.map(str::to_owned))
}

fn card_reply(id: &str) -> Reply {
    Reply::Ok(json!({"elicitation_id":id}))
}

fn page(cursor: i64, records: Vec<Value>) -> Reply {
    Reply::Ok(json!({"cursor":cursor,"records":records}))
}

fn settled(id: &str, statement: &str, choice: &str) -> Value {
    json!({"elicitation_id":id, "kind":"vault_access", "state":"answered",
        "answered_choice_id":choice, "vault_access":{"statement_b64url":statement}})
}

#[tokio::test(start_paused = true)]
async fn same_key_retries_committed_request_and_dedupes_concurrent_filings() {
    let f = Fixture::new().await;
    f.answer(FILINGS, Reply::RouteRefusal("kind_unavailable".into()));
    for _ in 0..2 {
        assert_eq!(
            wait_for_signal(f.desktop_request()).await.unwrap()["error"]["code"],
            UNAVAILABLE
        );
        assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    }

    let pending = Arc::new(Mutex::new(HashMap::new()));
    let cards = Arc::clone(&pending);
    let gate = Arc::new(Barrier::new(2));
    let rig = Arc::clone(&f.rig);
    f.answer(FILINGS, Reply::Handler(Responder(Arc::new(move |params| {
        let rig = Arc::clone(&rig);
        let gate = Arc::clone(&gate);
        let cards = Arc::clone(&cards);
        Box::pin(async move {
            let statement = params["vault_access"]["statement_b64url"].as_str().unwrap();
            let stored: Vec<u8> = rig.db().query_row("SELECT statement_bytes FROM access_requests WHERE request_key = ?", [KEY], |row| row.get(0)).unwrap();
            assert_eq!(params, json!({"kind":"vault_access", "vault_access":{"statement_b64url":BASE64_URL_SAFE_NO_PAD.encode(stored)}}));
            let id = {
                let mut cards = cards.lock().unwrap();
                let next = format!("card-{}", cards.len());
                cards.entry(statement.to_string()).or_insert(next).clone()
            };
            gate.wait().await;
            card_reply(&id)
        })
    }))));
    let first = f.desktop_request();
    let second = f.desktop_request();
    let reply = wait_for_signal(first).await.unwrap();
    assert_eq!(wait_for_signal(second).await.unwrap(), reply);
    assert!(reply.get("approval_required").is_some());
    assert_eq!(pending.lock().unwrap().len(), 1);
    assert_eq!(f.card(KEY), card_state("pending", "open", Some("card-0")));
    assert_eq!(wait_for_signal(f.desktop_request()).await.unwrap(), reply);
    let sent = f.requests(FILINGS);
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().all(|params| params == &sent[0]));
}

fn remote(f: &Fixture, complete: bool) {
    if complete {
        f.rig
            .store
            .set_federation_self_member_audited(
                "fed-computer:33333333333333333333333333333333",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
    }
    f.rig
        .store
        .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert!(
        matches!(
            f.rig.store.secret_home_role(),
            SecretHomeRole::Remote { .. }
        ) == complete
    );
    assert!(
        matches!(
            f.rig.store.secret_home_role(),
            SecretHomeRole::RemoteSetupIncomplete { .. }
        ) != complete
    );
}

#[tokio::test(start_paused = true)]
async fn role_switch_during_filing_records_debt_and_restarts_failed_withdrawal() {
    let f = Fixture::new().await;
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let request = f.desktop_request();
    held.arrived().await;
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    remote(&f, true);
    held.release(card_reply("card-home"));
    assert!(wait_for_signal(request)
        .await
        .unwrap()
        .get("approval_required")
        .is_some());
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("card-home"))
    );

    let approval = wait_for_signal(
        f.rig
            .request("access.approve", json!({"envelope_b64url":"e30"})),
    )
    .await;
    let reply: Value = serde_json::from_slice(&approval.body).unwrap();
    assert_eq!(reply["result"]["error"]["code"], "secret_home_elsewhere");

    f.answer(ANSWERS, page(5, vec![]));
    f.answer(WITHDRAW, Reply::RouteRefusal("unavailable".into()));
    let client = f.client();
    wait_for_signal(run_pass(
        &Cingulate::new(&client),
        &f.rig.store,
        &mut Some(0),
    ))
    .await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("card-home"))
    );
    f.answer(WITHDRAW, card_reply("card-home"));
    let _task = f.start_task();
    wait_until(|| f.card(KEY).1 == "closed").await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "closed", Some("card-home"))
    );
    assert_eq!(
        f.requests(WITHDRAW),
        vec![json!({"elicitation_id":"card-home"}); 2]
    );
}

#[tokio::test(start_paused = true)]
async fn live_open_cards_are_withdrawn_on_both_remote_roles() {
    for complete in [true, false] {
        let f = Fixture::new().await;
        f.answer(FILINGS, card_reply("card-local"));
        assert!(wait_for_signal(f.desktop_request())
            .await
            .unwrap()
            .get("approval_required")
            .is_some());
        assert_eq!(
            f.card(KEY),
            card_state("pending", "open", Some("card-local"))
        );
        remote(&f, complete);
        f.answer(ANSWERS, page(0, vec![]));
        f.answer(WITHDRAW, card_reply("card-local"));
        let client = f.client();
        wait_for_signal(run_pass(
            &Cingulate::new(&client),
            &f.rig.store,
            &mut Some(0),
        ))
        .await;
        assert_eq!(
            f.requests(WITHDRAW),
            [json!({"elicitation_id":"card-local"})]
        );
        assert_eq!(
            f.card(KEY),
            card_state("pending", "closed", Some("card-local"))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn lost_filing_reply_then_decline_records_the_id_and_refuses() {
    let f = Fixture::new().await;
    f.answer(FILINGS, Reply::Stall);
    let request = f.desktop_request();
    wait_until(|| f.requests(FILINGS).len() == 1).await;
    let filed = f.requests(FILINGS).pop().unwrap();
    let statement = filed["vault_access"]["statement_b64url"].as_str().unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(
        wait_for_signal(request).await.unwrap()["error"]["code"],
        UNAVAILABLE
    );
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));

    f.answer(
        ANSWERS,
        page(1, vec![settled("lost-card", statement, "decline")]),
    );
    let client = f.client();
    let active = wait_for_signal(run_pass(
        &Cingulate::new(&client),
        &f.rig.store,
        &mut Some(0),
    ))
    .await;
    assert!(!active);
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some("lost-card"))
    );
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(f.requests(ACK), [json!({"cursor":1})]);
    assert_eq!(
        f.rig
            .db()
            .query_row("SELECT count(*) FROM read_grants", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

fn extras(f: &Fixture) -> Vec<(String, String)> {
    let db = f.rig.db();
    let mut stmt = db.prepare("SELECT elicitation_id, card_state FROM access_request_extra_cards ORDER BY elicitation_id").unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn allow_feed_and_retry_reply_can_arrive_in_either_order_without_approving() {
    for feed_first in [true, false] {
        let f = Fixture::new().await;
        f.answer(FILINGS, Reply::Stall);
        let first = f.desktop_request();
        wait_until(|| f.requests(FILINGS).len() == 1).await;
        let filed = f.requests(FILINGS).pop().unwrap();
        let statement = filed["vault_access"]["statement_b64url"].as_str().unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(
            wait_for_signal(first).await.unwrap()["error"]["code"],
            UNAVAILABLE
        );

        let held = Held::new();
        f.answer(FILINGS, Reply::Hold(held.clone()));
        let second = f.desktop_request();
        held.arrived().await;
        f.answer(
            ANSWERS,
            page(1, vec![settled("card-a", statement, "allow")]),
        );
        let client = f.client();
        let cingulate = Cingulate::new(&client);
        let mut acked = Some(0);
        if feed_first {
            wait_for_signal(read_feed(&cingulate, &f.rig.store, &mut acked))
                .await
                .unwrap();
            assert_eq!(f.card(KEY), card_state("pending", "closed", Some("card-a")));
        }
        held.release(card_reply("card-b"));
        assert!(wait_for_signal(second)
            .await
            .unwrap()
            .get("approval_required")
            .is_some());

        if feed_first {
            assert_eq!(extras(&f), [("card-b".into(), "withdraw_owed".into())]);
            f.answer(ANSWERS, page(1, vec![]));
            f.answer(WITHDRAW, card_reply("card-b"));
            wait_for_signal(run_pass(&cingulate, &f.rig.store, &mut acked)).await;
            assert_eq!(f.card(KEY), card_state("pending", "closed", Some("card-a")));
            assert_eq!(extras(&f), [("card-b".into(), "closed".into())]);
            assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"card-b"})]);
        } else {
            wait_for_signal(run_pass(&cingulate, &f.rig.store, &mut acked)).await;
            assert_eq!(f.card(KEY), card_state("pending", "open", Some("card-b")));
            assert_eq!(extras(&f), [("card-a".into(), "closed".into())]);
            assert!(f.requests(WITHDRAW).is_empty());
        }
        assert_eq!(f.requests(FILINGS), [filed.clone(), filed]);
        assert_eq!(
            f.rig
                .db()
                .query_row("SELECT count(*) FROM read_grants", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[tokio::test(start_paused = true)]
async fn reversed_replies_keep_the_first_recorded_id_and_withdraw_only_the_extra() {
    let f = Fixture::new().await;
    let first = Held::new();
    f.answer(FILINGS, Reply::Hold(first.clone()));
    let first_call = f.desktop_request();
    first.arrived().await;
    // The stand-in can issue a new pending card after the older one settles,
    // even while the older filing reply is still in transit.
    f.answer(FILINGS, card_reply("newer"));
    let newer = wait_for_signal(f.desktop_request()).await.unwrap();
    assert!(newer.get("approval_required").is_some());
    first.release(card_reply("older"));
    assert_eq!(wait_for_signal(first_call).await.unwrap(), newer);
    assert_eq!(f.card(KEY), card_state("pending", "open", Some("newer")));
    assert_eq!(extras(&f), [("older".into(), "withdraw_owed".into())]);

    let held = Held::new();
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(WITHDRAW, Reply::Hold(held.clone()));
    let task = f.start_task();
    held.arrived().await;
    remote(&f, true);
    f.rig.store.sweep_access_requests(wall_now_ms).unwrap();
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("newer"))
    );
    f.answer(WITHDRAW, Reply::RouteRefusal("unavailable".into()));
    held.release(card_reply("older"));
    wait_until(|| extras(&f) == [("older".into(), "closed".into())]).await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("newer"))
    );
    drop(task);
}

#[tokio::test(start_paused = true)]
async fn restart_resumes_continuation_and_retries_ack_only_after_commit() {
    let f = Fixture::new().await;
    let filing = f.seed(KEY, "api:tracked", wall_now_ms());
    let tombstone = f.seed("desktop-request_2", "api:tombstone", wall_now_ms());
    f.rig
        .store
        .record_access_filing(&tombstone.request_id, "known-id", wall_now_ms)
        .unwrap();
    let partial = json!({"cursor":7,"continuation":7,"records":[
        settled("unmatched", "e30", "decline"),
        json!({"elicitation_id":"unknown-id","state":"expired","settled_at":123}),
        json!({"elicitation_id":"known-id","state":"expired","settled_at":124}),
    ]});
    let second = Held::new();
    let held = second.clone();
    f.answer(
        ANSWERS,
        Reply::Handler(Responder(Arc::new(move |params| {
            let partial = partial.clone();
            let held = held.clone();
            Box::pin(async move {
                match params["since"].as_i64() {
                    Some(0) => Reply::Ok(partial),
                    Some(7) => Reply::Hold(held),
                    _ => panic!("unexpected answers cursor: {params}"),
                }
            })
        }))),
    );
    let rig = Arc::clone(&f.rig);
    f.answer(
        ACK,
        Reply::Handler(Responder(Arc::new(move |params| {
            let rig = Arc::clone(&rig);
            Box::pin(async move {
                assert_eq!(params, json!({"cursor":7}));
                assert_eq!(rig.store.access_answers_cursor().unwrap(), 7);
                assert_eq!(
                    card(&rig, "desktop-request_2"),
                    card_state("pending", "closed", Some("known-id"))
                );
                Reply::RouteRefusal("ack_unavailable".into())
            })
        }))),
    );
    let task = f.start_task();
    second.arrived().await;
    assert_eq!(
        f.requests(ANSWERS),
        [json!({"since":0}), json!({"since":7})]
    );
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    drop(task);

    f.answer(
        ANSWERS,
        page(
            20,
            vec![settled("tracked", &filing.statement_b64url, "decline")],
        ),
    );
    let rig = Arc::clone(&f.rig);
    f.answer(
        ACK,
        Reply::Handler(Responder(Arc::new(move |params| {
            let rig = Arc::clone(&rig);
            Box::pin(async move {
                let cursor = rig.store.access_answers_cursor().unwrap();
                assert_eq!(params, json!({"cursor":cursor}));
                if cursor == 20 {
                    assert_eq!(
                        card(&rig, KEY),
                        card_state("refused", "closed", Some("tracked"))
                    );
                } else {
                    assert_eq!(cursor, 7);
                }
                Reply::Ok(json!({"ok":true}))
            })
        }))),
    );
    let new_client = f.client();
    wait_for_signal(run_pass(
        &Cingulate::new(&new_client),
        &f.rig.store,
        &mut Some(0),
    ))
    .await;
    assert_eq!(
        f.requests(ANSWERS),
        [json!({"since":0}), json!({"since":7}), json!({"since":7})]
    );
    assert_eq!(
        f.requests(ACK),
        [
            json!({"cursor":7}),
            json!({"cursor":7}),
            json!({"cursor":20})
        ]
    );
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 20);
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some("tracked"))
    );
    assert!(f.requests(FILINGS).is_empty());
}

#[tokio::test(start_paused = true)]
async fn answers_timeout_still_sweeps_files_and_withdraws() {
    let f = Fixture::new().await;
    let old = wall_now_ms() - 3_600_001;
    let expired = f.seed(KEY, "api:expired", old);
    f.rig
        .store
        .record_access_filing(&expired.request_id, "card-expired", || old)
        .unwrap();
    f.seed("desktop-request_2", "api:unfiled", wall_now_ms());
    f.answer(ANSWERS, Reply::Stall);
    f.answer(FILINGS, card_reply("card-new"));
    f.answer(WITHDRAW, card_reply("card-expired"));
    let _task = f.start_task();
    wait_until(|| f.requests(ANSWERS).len() == 1).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(f.requests(ANSWERS).len(), 1);
    assert!(f.requests(FILINGS).is_empty());
    tokio::time::advance(Duration::from_secs(10)).await;
    wait_until(|| f.card(KEY).1 == "closed").await;
    assert_eq!(
        f.card(KEY),
        card_state("expired", "closed", Some("card-expired"))
    );
    assert_eq!(
        f.card("desktop-request_2"),
        card_state("pending", "open", Some("card-new"))
    );
    assert_eq!(f.requests(ANSWERS).len(), 1);
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(
        f.requests(WITHDRAW),
        [json!({"elicitation_id":"card-expired"})]
    );
    assert!(f.requests(ACK).is_empty());
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn idle_does_not_poll_and_an_operator_request_restarts_passes() {
    let f = Fixture::new().await;
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(FILINGS, card_reply("card-wake"));
    let (waiting, mut observed) = tokio::sync::watch::channel((0, false));
    let rig = Arc::clone(&f.rig);
    let client = f.client();
    let _task = AbortOnDrop(tokio::spawn(async move {
        let mut passes = 0;
        run(
            &rig.store,
            &client,
            rig.routes.access_card_wake(),
            |active| {
                passes += 1;
                waiting.send_replace((passes, active));
            },
        )
        .await;
    }));
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 1))
            .await
            .unwrap(),
        (1, false)
    );
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(10)).await;
    }
    assert_eq!(f.requests(ANSWERS), [json!({"since":0})]);

    assert!(wait_for_signal(f.desktop_request())
        .await
        .unwrap()
        .get("approval_required")
        .is_some());
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 2))
            .await
            .unwrap(),
        (2, true)
    );
    assert_eq!(f.requests(ANSWERS).len(), 2);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 3))
            .await
            .unwrap(),
        (3, true)
    );
    assert_eq!(f.requests(ANSWERS).len(), 3);
}
