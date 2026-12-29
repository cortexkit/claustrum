//! A card for a saved secret that no call waits for any more: the vault tells Approvals,
//! which then gives a late answer to the chat that asked.

use super::super::{
    fleet_ssh::{seed_ssh_key, ssh_sign, ssh_sign_params},
    subject_names::FixedClock,
};
use super::*;
use credentials_core::{
    agent_secret::{AskingScope, SecretSender, SecretUse, UseTarget},
    fleet_record_guard::VerifiedAgentStamp,
    store::{FleetAgentUse, FleetAgentUseAttempt, FleetCardMode, OpenCard},
};
use subc_protocol::{
    scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
    Principal,
};

const DETACH: &str = "consent.detach";
const DETACH_CAPABILITY: &str = "consent-detach-vault/v1";
const SECOND: Duration = Duration::from_secs(1);
/// The card id in every recorded sample.
const SAMPLE_CARD: &str = "el_1";
const SAMPLE_SUMS: &str = include_str!("../fixtures/cingulate/vault-late-answers-v1/SHA256SUMS");

fn samples() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/cingulate/vault-late-answers-v1/cases.json"
    ))
    .unwrap()
}

fn catalog(detach: bool) -> Vec<Value> {
    let mut capabilities = FLEET_AGENT_CARD_CAPABILITIES.to_vec();
    capabilities.extend(detach.then_some(DETACH_CAPABILITY));
    fleet_agent_catalog(&capabilities)
}

/// Approvals' reply for a card that is still open.
fn detached(id: &str) -> Reply {
    Reply::Ok(json!({"elicitation_id":id, "state":"pending", "detached":true}))
}

fn answer_detach(f: &Fixture) {
    f.stand.set_catalog_modules(catalog(true));
    f.answer(
        DETACH,
        Reply::Handler(Responder(Arc::new(|params| {
            let id = params["elicitation_id"].as_str().unwrap().to_owned();
            Box::pin(async move { detached(&id) })
        }))),
    );
}

fn detach_calls(f: &Fixture) -> Vec<String> {
    let calls = f.requests(DETACH);
    calls
        .iter()
        .map(|params| {
            let id = params["elicitation_id"].as_str().unwrap();
            assert_eq!(params, &json!({"elicitation_id":id}));
            id.to_owned()
        })
        .collect()
}

fn worker_stamp() -> ScopeStamp {
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let mut attributes = ScopeAttributes::new();
    attributes.on_behalf_of_agent = Some("review-agent".into());
    ScopeStamp::new(owner.clone(), "W1", 1, ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(owner, "H", 1)))
        .with_parent_state(Some(ParentState::Linked))
        .with_attributes(attributes)
}

impl Answers {
    async fn with_detach() -> Self {
        let t = Self::new().await;
        answer_detach(&t.f);
        t
    }

    async fn pass_after(&mut self, time: Duration) {
        tokio::time::advance(time).await;
        self.pass().await;
    }

    fn ask(&self, stamp: impl serde::Serialize) {
        fleet_agent_card_use(&self.f, stamp, "scope", self.now);
    }
}

#[tokio::test(start_paused = true)]
async fn a_card_counts_as_waited_for_until_30_seconds_after_its_last_call() {
    let mut t = Answers::with_detach().await;
    let head = fleet_agent_card_head("H", 1);
    let card = card_id(&t.file(&head, "scope", t.now).await);

    // Two minutes of a waiting program.
    for _ in 0..24 {
        t.pass_after(5 * SECOND).await;
        t.ask(&head);
    }
    assert_eq!(detach_calls(&t.f), [""; 0]);
    t.pass_after(30 * SECOND - Duration::from_millis(1)).await;
    assert_eq!(detach_calls(&t.f), [""; 0]);
    t.pass_after(Duration::from_millis(1)).await;
    assert_eq!(detach_calls(&t.f), std::slice::from_ref(&card));

    // Once is enough, also when the program asks again and then stops again.
    t.pass_after(60 * SECOND).await;
    t.ask(&head);
    t.pass().await;
    t.pass_after(60 * SECOND).await;
    assert_eq!(detach_calls(&t.f), std::slice::from_ref(&card));
    assert_eq!(t.filings(), 1);
    assert!(t.card_active(&card));
}

fn enable_hour_cards(t: &Answers, detach: bool) {
    let mut capabilities = FLEET_AGENT_CARD_CAPABILITIES.to_vec();
    capabilities.extend(detach.then_some(DETACH_CAPABILITY));
    capabilities.push("grant-hour/v1");
    let mut modules = fleet_agent_catalog(&capabilities);
    modules[0]["state"] = json!("running");
    t.f.stand.set_catalog_modules(modules);
    t.f.answer(APP_FEATURES, apps(&[("desktop", &[])]));
}

fn prepare_hour_card(t: &Answers, agent: &str, now: i64) -> OpenCard {
    let scope = AskingScope {
        owner: "prefrontal".into(),
        kind: "head".into(),
        scope_ref: agent.into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(agent),
    };
    let call = SecretUse {
        name: "review-key".into(),
        sender: SecretSender::Aft,
        scope: scope.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(agent.into()),
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            host: "x.test".into(),
            port: 443,
            path: "/repos/a".into(),
            query: None,
        },
    };
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) =
        t.f.rig
            .store
            .fleet_agent_use_with_card_mode(
                t.machine,
                stamp,
                &scope,
                &call,
                false,
                FleetCardMode::GrantHour,
                || now,
            )
            .unwrap()
    else {
        panic!("expected a new-format head card");
    };
    card
}

async fn detach_while_a_previous_detach_is_in_flight(mark_answer_only: bool) {
    let mut t = Answers::with_detach().await;
    enable_hour_cards(&t, true);
    let first = prepare_hour_card(&t, "first-agent", t.now);
    let second = prepare_hour_card(&t, "second-agent", t.now + 1);
    assert!(first.request_id < second.request_id);
    let _before_deadline = FixedClock::at(first.expires_at_ms - 1);
    t.pass().await;
    let filed = |card: &OpenCard| -> String {
        t.f.rig
            .db()
            .query_row(
                "SELECT card_id FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| r.get(0),
            )
            .unwrap()
    };
    let (first_id, second_id) = (filed(&first), filed(&second));
    assert_eq!(t.filings(), 2);
    assert!(t
        .f
        .requests(FILINGS)
        .iter()
        .all(|body| body["grant"]["hour"].is_object()));
    assert!(detach_calls(&t.f).is_empty());

    let (entered, first_in_flight) = tokio::sync::oneshot::channel();
    let (release, finish_detach) = tokio::sync::oneshot::channel();
    let gate = Mutex::new(Some((entered, finish_detach)));
    t.f.answer(
        DETACH,
        Reply::Handler(Responder(Arc::new(move |params| {
            let id = params["elicitation_id"].as_str().unwrap().to_owned();
            let gate = gate.lock().unwrap().take();
            Box::pin(async move {
                if let Some((entered, finish)) = gate {
                    entered.send(id.clone()).unwrap();
                    finish.await.unwrap();
                }
                detached(&id)
            })
        }))),
    );

    tokio::time::advance(30 * SECOND).await;
    let mut ack = t.ack;
    let transition =
        async {
            assert_eq!(wait_for_signal(first_in_flight).await.unwrap(), first_id);
            if mark_answer_only {
                // Both cards were selected before the first detach. Prepare an unrelated card
                // at the second card's deadline, then restore the earlier clock before replying.
                let _at_deadline = FixedClock::at(second.expires_at_ms);
                prepare_hour_card(&t, "unrelated-agent", second.expires_at_ms);
                let answer_only: bool = t.f.rig.db().query_row(
                "SELECT active=1 AND settled_card_id IS NULL AND answer_until_ms IS NOT NULL
                   FROM secret_agent_cards WHERE request_id=?1",
                [&second.request_id], |r| r.get(0),
            ).unwrap();
                assert!(answer_only);
            }
            assert!(t.f.rig.store.agent_card_is_unasked(&second.request_id));
            release.send(()).unwrap();
        };
    tokio::join!(fleet_agent_card_pass(&t.f, &mut ack), transition);
    let expected = if mark_answer_only {
        vec![first_id]
    } else {
        vec![first_id, second_id]
    };
    assert_eq!(detach_calls(&t.f), expected);
}

#[tokio::test(start_paused = true)]
async fn the_detach_pass_skips_a_selected_card_that_became_answer_only() {
    detach_while_a_previous_detach_is_in_flight(true).await;
}

#[tokio::test(start_paused = true)]
async fn the_detach_pass_sends_both_selected_cards_when_both_stay_open() {
    detach_while_a_previous_detach_is_in_flight(false).await;
}

#[tokio::test(start_paused = true)]
async fn head_worker_sudo_and_ssh_cards_are_each_detached_when_their_own_calls_stop() {
    // In both orders, so that the calls of each kind outlast those of another one.
    each_card_is_detached_when_its_calls_stop([0, 1, 2, 3]).await;
    each_card_is_detached_when_its_calls_stop([3, 2, 1, 0]).await;
}

async fn each_card_is_detached_when_its_calls_stop(kinds: [usize; 4]) {
    let mut t = Answers::with_detach().await;
    seed_sudo(&t.f);
    seed_ssh_key(&t.f);
    let head = fleet_agent_card_head("H", 1);
    let sudo = sudo_params(&head, "printf first");
    let ssh = ssh_sign_params(&head);
    let ask = |t: &Answers, kind: usize| match kind {
        0 => t.ask(&head),
        1 => t.ask(worker_stamp()),
        2 => waits_for_card(&t.f, &t.use_reply(&sudo, t.now)),
        _ => waits_for_card(&t.f, &ssh_sign(&t.f, &ssh, t.now)),
    };
    let mut cards = Vec::new();
    for kind in kinds {
        ask(&t, kind);
        t.pass().await;
        cards.push(card_id(t.f.requests(FILINGS).last().unwrap()));
    }
    assert_eq!(t.filings(), 4);

    for still_asked in (0..4).rev() {
        // The calls for one more card stop, and the others go on.
        for _ in 0..6 {
            t.pass_after(5 * SECOND).await;
            for kind in &kinds[..still_asked] {
                ask(&t, *kind);
            }
        }
        let expected: Vec<_> = cards[still_asked..].iter().rev().cloned().collect();
        assert_eq!(detach_calls(&t.f), expected);
    }
    assert_eq!(t.filings(), 4);
}

/// Counts the passes of the real background task.
struct Task {
    _task: AbortOnDrop,
    passes: tokio::sync::watch::Receiver<usize>,
}

impl Task {
    fn start(f: &Fixture) -> Self {
        let (done, passes) = tokio::sync::watch::channel(0);
        let rig = Arc::clone(&f.rig);
        let client = f.client();
        let task = tokio::spawn(async move {
            run(&rig.store, &client, rig.routes.phone_requests(), |_| {
                done.send_modify(|passes| *passes += 1);
            })
            .await;
        });
        Self {
            _task: AbortOnDrop(task),
            passes,
        }
    }

    async fn passed(&mut self, passes: usize) {
        let done = wait_for_signal(self.passes.wait_for(|done| *done >= passes));
        assert_eq!(*done.await.unwrap(), passes);
    }
}

#[tokio::test(start_paused = true)]
async fn after_a_start_the_task_detaches_an_old_card_30_seconds_later_without_polling() {
    let t = Answers::with_detach().await;
    let sample = &samples()["answered_after"];
    let _clock = FixedClock::at(1_800_000_000_000);
    // The card is in the database, and this process has never been asked for it.
    seed_recorded_card(&t.f, sample);
    let mut task = Task::start(&t.f);
    task.passed(1).await;

    // Another wake moves the ordinary passes to 7, 17, 27 and 37 seconds after the start.
    tokio::time::advance(7 * SECOND).await;
    t.f.rig.routes.phone_requests().wake().notify_one();
    task.passed(2).await;
    for passes in [3, 4] {
        tokio::time::advance(10 * SECOND).await;
        task.passed(passes).await;
    }
    assert_eq!(detach_calls(&t.f), [""; 0]);
    tokio::time::advance(3 * SECOND).await;
    task.passed(5).await;
    assert_eq!(detach_calls(&t.f), [SAMPLE_CARD]);

    // After that the task keeps its ordinary pace.
    for passes in [6, 7, 8, 9] {
        tokio::time::advance(10 * SECOND).await;
        task.passed(passes).await;
    }
    assert_eq!(detach_calls(&t.f), [SAMPLE_CARD]);
}

#[tokio::test(start_paused = true)]
async fn cards_of_bots_automations_and_plugins_are_never_detached() {
    let mut t = Answers::with_detach().await;
    let store = Arc::clone(&t.f.rig.store);

    // A plugin that asks to be let into the vault.
    let plugin = t.f.seed(KEY, "api:plugin", t.now);
    store
        .record_access_filing(&plugin.request_id, "plugin-card", wall_now_ms)
        .unwrap();
    t.f.rig
        .db()
        .execute(
            "INSERT INTO bot_grant_proposals
                 (proposal_id, agent_id, app_id, app_slug, grant_id, record_bytes, payload_bytes,
                  deliver_until_ms, filing, card_id, card_state, state)
             VALUES ('proposal', 'review-agent', 20418, 'example', ?1, x'00', x'00', ?2,
                     'filed', 'bot-card', 'open', 'filed')",
            rusqlite::params![format!("{:032x}", 2), t.now + 3_600_000],
        )
        .unwrap();
    // An automation's saved key.
    let asked = crate::secret_use::serve_flow_approval_on_machine(
        &store,
        Some(t.machine),
        Some(&Principal::Reserved {
            module_id: "basal".into(),
        }),
        &json!({"name":"review-key", "methods":["GET"],
            "client_features":["flow-install-grants"],
            "flow":{"flow_id":"daily-fetch", "version":7, "code_hash":"a".repeat(64),
                "install_id":"install-A"},
            "target":{"scheme":"https", "host":"x.test", "port":443, "path":"/repos/a"}}),
        || t.now,
    );
    let crate::secret_use::UseAnswer::Reply(asked) = asked else {
        panic!("expected a reply to the automation");
    };
    // Its card is filed by the module that asked, from the permission in this reply.
    assert!(asked["grant"]["record_b64url"].is_string(), "{asked}");

    let head = fleet_agent_card_head("H", 1);
    let card = card_id(&t.file(&head, "scope", t.now).await);
    for _ in 0..12 {
        t.pass_after(10 * SECOND).await;
    }
    assert_eq!(detach_calls(&t.f), [card]);
    let open = |sql: &str| t.count(&format!("SELECT count(*) FROM {sql}"));
    assert_eq!(open("access_requests WHERE card_state = 'open'"), 1);
    assert_eq!(open("bot_grant_proposals WHERE card_state = 'open'"), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_returned_by_detach_counts_once_beside_the_feed() {
    // A signed permission.
    let mut t = Answers::with_detach().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    let (record_id, _, _) = alternative(&body, 0);
    let signed = container(&body, 0, &t.device);
    let answer = grant_answer(&card_id(&body), &record_id, &signed);
    t.f.answer(DETACH, Reply::Ok(answer.clone()));
    t.pass_after(30 * SECOND).await;
    let waiting = "SELECT count(*) FROM secret_pending_answers";
    assert_eq!(t.count(waiting), 1);
    let store = Arc::clone(&t.f.rig.store);
    assert_eq!(
        store.fleet_card_answer_containers(t.now).unwrap(),
        std::slice::from_ref(&signed)
    );
    t.feed(vec![answer]).await;
    assert_eq!(t.count(waiting), 1);
    assert_eq!(t.deliver(&signed).await, (ResultState::Applied, None));
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 1);
    t.pass_after(60 * SECOND).await;
    assert_eq!(detach_calls(&t.f), [card_id(&body)]);

    // A signed "for a day".
    let mut t = Answers::with_detach().await;
    let body = t.file(&head, "scope", t.now).await;
    let signed = envelope(&body, "session", t.now, &t.fingerprint(), &t.device);
    let answer = local_answer(&card_id(&body), "session", &signed);
    t.f.answer(DETACH, Reply::Ok(answer.clone()));
    t.pass_after(30 * SECOND).await;
    let store = Arc::clone(&t.f.rig.store);
    for _ in 0..2 {
        store.settle_fleet_card_answers(&t.keys(), t.now).unwrap();
        assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 1);
        t.feed(vec![answer.clone()]).await;
    }
    assert_eq!(detach_calls(&t.f), [card_id(&body)]);
}

async fn file_hour_card(t: &mut Answers, agent: &str) -> (OpenCard, Value) {
    let card = prepare_hour_card(t, agent, t.now);
    t.pass().await;
    let body = t.f.requests(FILINGS).last().cloned().unwrap();
    assert!(body["grant"]["hour"].is_object());
    assert!(t.card_active(&card_id(&body)));
    (card, body)
}

fn hour_card_permanent_answer(t: &Answers, body: &Value) -> (Value, Vec<u8>) {
    let (choice, _, _) = alternative(body, 0);
    let signed = container(body, 0, &t.device);
    let mut record = grant_answer(&card_id(body), &choice, &signed);
    record["grant"] = body["grant"].clone();
    (record, signed)
}

#[tokio::test(start_paused = true)]
async fn recorded_press_times_reach_the_agent_card_feed_path() {
    let choices: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/grant-hour-v1/key-card-other-choices.json"
    ))
    .unwrap();
    let login: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/grant-hour-v1/login-card-in-its-last-hour.json"
    ))
    .unwrap();
    for (sample, press) in [
        (
            &choices["local-desktop"]["until-you-revoke-it"],
            1_700_000_300_000_i64,
        ),
        (&login["local-desktop"], 1_700_084_600_000_i64),
    ] {
        let mut t = Answers::new().await;
        enable_hour_cards(&t, false);
        t.now = 1_700_000_000_000;
        let _at_filing = FixedClock::at(t.now);
        let (card, body) = file_hour_card(&mut t, "recorded-press").await;
        assert_eq!(card.expires_at_ms, 1_700_086_400_000);
        let mut record = sample["requester_get"]["reply"]["result"].clone();
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_at_ms"], press);
        // Fit the recorded answer to this vault's synthetic card and signer without changing
        // when Approvals said it was answered.
        let (local, signed) = hour_card_permanent_answer(&t, &body);
        for field in [
            "elicitation_id",
            "answered_choice_id",
            "grant_container_b64url",
            "grant",
        ] {
            record[field] = local[field].clone();
        }
        let late = card.expires_at_ms + 1;
        let _after_deadline = FixedClock::at(late);
        t.feed(vec![record]).await;
        assert_eq!(
            t.f.rig.store.fleet_card_answer_containers(late).unwrap(),
            [signed]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn invalid_press_times_void_only_their_own_answers_and_do_not_break_the_page() {
    let mut t = Answers::new().await;
    enable_hour_cards(&t, false);
    let _clock = FixedClock::at(t.now);
    let mut records = Vec::new();
    let mut voided = Vec::new();
    let deadline = t.now + 86_400_000;
    let invalid = [
        None,
        Some(json!({"bad":true})),
        Some(json!(-1)),
        Some(json!(deadline)),
        Some(json!(deadline + 1)),
    ];
    for (i, time) in invalid.into_iter().enumerate() {
        let (card, body) = file_hour_card(&mut t, &format!("invalid-time-{i}")).await;
        assert_eq!(card.expires_at_ms, deadline);
        let (mut answer, _) = hour_card_permanent_answer(&t, &body);
        if let Some(time) = time {
            answer["answered_at_ms"] = time;
        }
        records.push(answer);
        voided.push(card);
    }
    let (pending_card, pending_body) = file_hour_card(&mut t, "pending-winner").await;
    let (mut pending, _) = hour_card_permanent_answer(&t, &pending_body);
    pending["state"] = json!("pending");
    pending["answered_at_ms"] = json!(t.now);
    records.push(pending);

    let (expired_card, expired_body) = file_hour_card(&mut t, "expired-winner").await;
    records.push(
        json!({"elicitation_id":card_id(&expired_body), "state":"expired", "settled_at":t.now}),
    );

    let old = t
        .file(fleet_agent_card_head("old-control", 1), "scope", t.now)
        .await;
    let (old_choice, _, _) = alternative(&old, 1);
    let signed = container(&old, 1, &t.device);
    records.push(grant_answer(&card_id(&old), &old_choice, &signed));
    t.feed(records).await;

    let db = t.f.rig.db();
    for card in voided {
        let (active, preparations): (bool, i64) = db
            .query_row(
                "SELECT c.active, (SELECT count(*) FROM secret_prepared_records p
                    WHERE p.request_id=c.request_id AND p.active=1)
               FROM secret_agent_cards c WHERE c.request_id=?1",
                [&card.request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((active, preparations), (false, 0));
    }
    let pending: (bool, Option<String>) = db
        .query_row(
            "SELECT active, settled_card_id FROM secret_agent_cards WHERE request_id=?1",
            [&pending_card.request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(pending, (true, None));
    let expired: (bool, Option<String>) = db
        .query_row(
            "SELECT active, settled_card_id FROM secret_agent_cards WHERE request_id=?1",
            [&expired_card.request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(expired, (false, None));
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 1);
    assert_eq!(
        t.f.rig.store.fleet_card_answer_containers(t.now).unwrap(),
        [signed]
    );
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_detach_permanent_answer_without_a_valid_press_time_waits_for_the_feed() {
    // A clock set back before 1970 reads zero. Even then the press is valid.
    for (time, valid) in [(Some(0), true), (None, false), (Some(-1), false)] {
        let mut t = Answers::with_detach().await;
        enable_hour_cards(&t, true);
        let _clock = FixedClock::at(t.now);
        let (_, body) = file_hour_card(&mut t, "detach-press").await;
        let (mut record, signed) = hour_card_permanent_answer(&t, &body);
        if let Some(time) = time {
            record["answered_at_ms"] = json!(time);
        }
        t.f.answer(DETACH, Reply::Ok(record.clone()));
        t.pass_after(30 * SECOND).await;
        assert_eq!(detach_calls(&t.f), [card_id(&body)]);
        assert!(t.card_active(&card_id(&body)));
        let expected = if valid { vec![signed.clone()] } else { vec![] };
        let store = Arc::clone(&t.f.rig.store);
        assert_eq!(store.fleet_card_answer_containers(t.now).unwrap(), expected);
        record["answered_at_ms"] = json!(t.now);
        t.feed(vec![record]).await;
        assert_eq!(store.fleet_card_answer_containers(t.now).unwrap(), [signed]);
    }
}

/// The vault tells Approvals once for each card that no program waits for its answer. When
/// Approvals has lost the card, it has lost that too, so the new card needs the call again.
#[tokio::test(start_paused = true)]
async fn a_card_that_was_lost_and_filed_again_is_detached_again() {
    let mut t = Answers::with_detach().await;
    let has_card = |id: &Value| Reply::Ok(json!({"elicitation_id":id, "state":"pending"}));
    t.f.answer(
        "consent.get",
        Reply::Handler(Responder(Arc::new(move |params| {
            let reply = has_card(&params["elicitation_id"]);
            Box::pin(async move { reply })
        }))),
    );
    let card = card_id(&t.file(&fleet_agent_card_head("H", 1), "scope", t.now).await);
    t.pass_after(30 * SECOND).await;
    assert_eq!(detach_calls(&t.f), std::slice::from_ref(&card));

    t.f.answer(
        "consent.get",
        Reply::RouteRefusal("elicitation_not_owner".into()),
    );
    t.pass_after(10 * SECOND).await;
    assert_eq!(t.filings(), 2);
    assert_eq!(detach_calls(&t.f), [card.clone(), card]);
}

#[tokio::test(start_paused = true)]
async fn an_expired_card_is_not_detached() {
    let mut t = Answers::with_detach().await;
    t.file(&fleet_agent_card_head("H", 1), "scope", t.now).await;
    tokio::time::advance(60 * SECOND).await;
    let end = t.count("SELECT expires_at_ms FROM secret_agent_cards WHERE active = 1");
    let unasked = |now| t.f.rig.store.unasked_agent_cards(now).unwrap().len();
    assert_eq!(unasked(end - 1), 1);
    assert_eq!(unasked(end), 0);
}

/// Approvals would refuse this card, so the caller must not wait for it.
#[tokio::test(start_paused = true)]
async fn a_key_with_a_port_files_no_card_while_approvals_cannot_show_it() {
    let mut t = Answers::with_detach().await;
    let store = &t.f.rig.store;
    store.set_port_rules_ready(true);
    seed_service_key(&t.f, "nas", Some(8443));
    store.set_port_rules_ready(false);
    let mut params = review_key_params(fleet_agent_card_head("H", 1), "scope");
    params["name"] = json!("nas");
    params["target"]["port"] = json!(8443);
    let reply = t.use_reply(&params, t.now);
    assert_eq!(reply["error"]["code"], "secret_port_unsupported");
    t.pass().await;
    assert_eq!(t.filings(), 0);
}

/// An answered card stays open here until its signed permission arrives.
#[tokio::test(start_paused = true)]
async fn an_answered_card_whose_permission_is_on_its_way_is_not_detached() {
    let mut t = Answers::with_detach().await;
    let body = t.file(&fleet_agent_card_head("H", 1), "scope", t.now).await;
    let card = card_id(&body);
    let (record_id, _, _) = alternative(&body, 0);
    let signed = container(&body, 0, &t.device);
    t.feed(vec![grant_answer(&card, &record_id, &signed)]).await;
    assert!(t.card_active(&card));
    t.pass_after(60 * SECOND).await;
    assert_eq!(detach_calls(&t.f), [""; 0]);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_detached_before_approvals_declares_it() {
    let mut t = Answers::with_detach().await;
    t.f.stand.set_catalog_modules(catalog(false));
    let head = fleet_agent_card_head("H", 1);
    let card = card_id(&t.file(&head, "scope", t.now).await);
    for _ in 0..6 {
        t.pass_after(10 * SECOND).await;
    }
    assert_eq!(detach_calls(&t.f), [""; 0]);
    t.f.stand.set_catalog_modules(catalog(true));
    t.pass_after(10 * SECOND).await;
    assert_eq!(detach_calls(&t.f), [card]);
}

#[tokio::test(start_paused = true)]
async fn a_lasting_refusal_of_detach_is_not_repeated_and_a_failed_call_is() {
    let recorded = samples()["without_a_chat"]["detach"]["reply"].clone();
    assert_eq!(recorded["error"]["code"], "elicitation_requester_refused");
    for refusal in [
        Reply::Ok(recorded),
        Reply::RouteRefusal("elicitation_requester_refused".into()),
        Reply::RouteRefusal("elicitation_not_found".into()),
    ] {
        let mut t = Answers::with_detach().await;
        t.f.answer(DETACH, refusal);
        let head = fleet_agent_card_head("H", 1);
        let card = card_id(&t.file(&head, "scope", t.now).await);
        t.pass_after(30 * SECOND).await;
        for _ in 0..3 {
            t.pass_after(10 * SECOND).await;
        }
        assert_eq!(detach_calls(&t.f), std::slice::from_ref(&card));
        assert!(t.card_active(&card));
    }

    // One call for each pass of the real task until one gets through.
    let mut t = Answers::with_detach().await;
    let head = fleet_agent_card_head("H", 1);
    let card = card_id(&t.file(&head, "scope", t.now).await);
    let mut task = Task::start(&t.f);
    task.passed(1).await;
    for passes in [2, 3] {
        tokio::time::advance(10 * SECOND).await;
        task.passed(passes).await;
    }
    t.f.answer(DETACH, Reply::RouteRefusal("consent_unavailable".into()));
    for (passes, reply) in [
        (4, None),
        (5, Some(card_reply("another-card"))),
        (6, Some(detached(&card))),
        (7, None),
        (8, None),
    ] {
        if let Some(reply) = reply {
            t.f.answer(DETACH, reply);
        }
        tokio::time::advance(10 * SECOND).await;
        task.passed(passes).await;
        assert_eq!(detach_calls(&t.f), vec![card.clone(); passes.min(6) - 3]);
    }
}

/// Store a recorded card as this vault keeps a card that it filed.
fn seed_recorded_card(f: &Fixture, case: &Value) {
    assert_eq!(case["file"]["method"], FILINGS);
    let body = &case["file"]["params"];
    let filed = &case["file"]["reply"]["result"]["elicitation_id"];
    assert_eq!(filed, SAMPLE_CARD);
    let bytes = statement(body);
    let asked: Value = serde_json::from_slice(&bytes).unwrap();
    let request_id = asked["request_id"].as_str().unwrap();
    let text = |pointer: &str| asked.pointer(pointer).unwrap().as_str().unwrap();
    let expires = asked["request_expires_at_ms"].as_i64().unwrap();
    let machine = text("/member_id").strip_prefix("fed-computer:").unwrap();
    let head = (body["kind"] == "grant").then(|| text("/agent_id"));
    let db = f.rig.db();
    db.execute(
        "INSERT INTO secret_filed_requests (request_id, statement_bytes, statement_sha256,
             request_expires_at_ms, mode, filing_destination) VALUES (?1, ?2, ?3, ?4, 'fleet', ?5)",
        rusqlite::params![
            request_id,
            bytes,
            sha256_hex(&bytes),
            expires,
            asked["use"].to_string()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO secret_agent_cards (request_id, fleet_id, computer_id, head_agent_id,
             secret_name, incarnation, asking_owner, asking_kind, asking_ref, asking_epoch,
             coverage, request_body, expires_at_ms, local_program, card_id, attempts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'scope', ?11, ?12, 0, ?13, 1)",
        rusqlite::params![
            request_id,
            MIGRATION_FLEET,
            machine,
            head,
            text("/secret/name"),
            text("/secret/incarnation"),
            text("/scope/owner"),
            text("/scope/kind"),
            text("/scope/ref"),
            asked["scope"]["epoch"].as_i64().unwrap(),
            serde_json::to_vec(body).unwrap(),
            expires,
            SAMPLE_CARD,
        ],
    )
    .unwrap();
    for index in 0..body["grant"]["alternatives"].as_array().map_or(0, Vec::len) {
        let (record_id, record, payload) = alternative(body, index);
        let terms: Value = serde_json::from_slice(&record).unwrap();
        db.execute(
            "INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest,
                 record, payload, deliver_until_ms, request_id, generation, incarnation,
                 binding_name, destination) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, '{}')",
            rusqlite::params![
                record_id,
                sha256_hex(&record),
                terms["payload_digest"].as_str().unwrap(),
                record,
                payload,
                terms["deliver_until_ms"].as_i64().unwrap(),
                request_id,
                text("/secret/incarnation"),
                text("/secret/name"),
            ],
        )
        .unwrap();
    }
}

#[test]
fn the_vendored_late_answer_samples_are_the_reviewed_ones() {
    assert_eq!(
        sha256_hex(SAMPLE_SUMS.as_bytes()),
        "fdb65375895d945412c3a3a711ab3624bc5d0c9831aeca17e33d18addf004ead"
    );
    let set = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/cingulate/vault-late-answers-v1");
    for line in SAMPLE_SUMS.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        assert_eq!(
            sha256_hex(&std::fs::read(set.join(name)).unwrap()),
            expected
        );
    }
}

/// The vault's side of every recorded card that it may detach: the call it sends, and what it
/// makes of Approvals' reply and of the record that the feed brings later.
#[tokio::test(start_paused = true)]
async fn the_vault_replays_the_recorded_late_answers() {
    let samples = samples();
    for (name, now) in [
        ("answered_after", 1_800_000_000_000),
        ("answered_before", 1_800_000_000_000),
        ("expired_after", 1_800_000_000_000),
        ("worker", 1_700_000_000_000),
    ] {
        let case = &samples[name];
        let mut t = Answers::with_detach().await;
        let _clock = FixedClock::at(now);
        seed_recorded_card(&t.f, case);
        assert_eq!(case["detach"]["method"], DETACH);
        t.f.answer(DETACH, Reply::Ok(case["detach"]["reply"]["result"].clone()));
        t.pass().await;
        t.pass_after(30 * SECOND).await;
        t.pass_after(60 * SECOND).await;
        assert_eq!(t.f.requests(DETACH), [case["detach"]["params"].clone()]);

        let settled_by_reply = name == "answered_before";
        let answers = "SELECT count(*) FROM secret_pending_answers";
        assert_eq!(t.count(answers), i64::from(settled_by_reply), "{name}");
        assert!(t.card_active(SAMPLE_CARD), "{name}");

        // The feed shows a settled card as `consent.get` does. `worker` records no such read.
        let record = if settled_by_reply {
            &case["detach"]["reply"]["result"]
        } else {
            &case["requester_get"]["reply"]["result"]
        };
        if record.is_null() {
            assert_eq!(name, "worker");
            continue;
        }
        t.feed(vec![record.clone()]).await;
        if name == "expired_after" {
            assert_eq!(t.count("SELECT sum(active) FROM secret_agent_cards"), 0);
        } else {
            assert_eq!(
                t.f.rig.store.fleet_card_answer_containers(now).unwrap(),
                [decoded(&record["grant_container_b64url"])],
                "{name}"
            );
        }
    }
}
