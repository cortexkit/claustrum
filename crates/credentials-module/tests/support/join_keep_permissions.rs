//! After `fleet.adopt`, the daemon files one card that asks to keep the computer's
//! permissions: through the real routes, against stand-ins for Approvals, Agents and
//! Projects, Service Connections' callers and GitHub. The last test records the samples
//! in `tests/fixtures/join-keep-permissions-v1`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::path::Path;

use super::*;
use crate::{
    access_cingulate::join, manifest_propose::tests::deliver_approved,
    tests::federation_fixture_support::wait_until,
};
use credentials_core::{
    agent_secret::{
        deposit_plaintext, AskingScope, FlowIdentity, SecretFlowApproval, SecretMaterial,
        SecretPut, UseTarget,
    },
    fleet_record_guard::{AgentPermissionDuration, SecretPreparation, VerifiedAgentStamp},
    store::fleet_records::JoinStep,
};

const JOINED: &str = "0000000000000000000000000000001f";
const MEMBER: &str = "fed-computer:0000000000000000000000000000002a";
const KEY: &str = "search-key";
const KEY_VALUE: &[u8] = b"fixture-search-key";
const FILINGS: &str = "consent.request";
const HEADS: &str = "agent.fleet_identity";
const CARD: &str = "join-card-1";
/// Everything that the card needs from Approvals, and agents' own cards.
const CAPABILITIES: &[&str] = &[
    "grant-payload-v2/v1",
    "grant-card-alternatives/v1",
    "grant-card-batch/v1",
    "secret-use-envelope/v1",
    "secret-use-statement-fleet/v1",
];

/// Approvals' answers to cards that hold keys, beside the bot cards of [`Approvals`].
#[derive(Default)]
struct Cards {
    /// What the vault sent, in order.
    filed: Vec<Value>,
    withdrawn: Vec<String>,
    lose_replies: bool,
}

struct Joining {
    rig: Rig,
    cards: Arc<Mutex<Cards>>,
}

fn catalog(capabilities: &[&str]) -> Vec<Value> {
    vec![json!({"module_id":"cingulate", "capabilities":{"provides":capabilities}})]
}

impl Joining {
    /// A computer with two bots, one in two repositories, and one saved key that `ONE`'s
    /// Fonso, `TWO`'s Fonso with its workers and an automation may use.
    async fn new() -> Self {
        let rig = Rig::new().await;
        rig.stand.set_catalog_modules(catalog(CAPABILITIES));
        let cards = Arc::new(Mutex::new(Cards::default()));
        let (filing, bots) = (Arc::clone(&cards), Arc::clone(&rig.approvals));
        rig.answer(FILINGS, move |params| {
            let mut cards = filing.lock().unwrap();
            cards.filed.push(params.clone());
            let id = if params["grant"].get("records").is_some() {
                let joined = cards
                    .filed
                    .iter()
                    .filter(|card| card["grant"].get("records").is_some())
                    .map(|card| card["dedup_key"].clone())
                    .collect::<std::collections::HashSet<_>>();
                format!("join-card-{}", joined.len())
            } else if params["grant"].get("alternatives").is_some() {
                "agent-card".into()
            } else {
                return bots.lock().unwrap().request(params);
            };
            if cards.lose_replies {
                return Reply::Ok(json!({}));
            }
            Reply::Ok(json!({"elicitation_id":id}))
        });
        let (withdrawing, bots) = (Arc::clone(&cards), Arc::clone(&rig.approvals));
        rig.answer("consent.withdraw", move |params| {
            let id = params["elicitation_id"].as_str().unwrap().to_owned();
            let mut cards = withdrawing.lock().unwrap();
            cards.withdrawn.push(id.clone());
            if id.starts_with("card-") {
                return bots.lock().unwrap().withdraw(params);
            }
            Reply::Ok(json!({"elicitation_id":id, "state":"withdrawn"}))
        });
        rig.answer(HEADS, |_| {
            Reply::Ok(json!({"agents":[
                {"agentId":ONE.agent, "displayName":"Ada"},
                {"agentId":TWO.agent, "displayName":"Lin"},
            ]}))
        });
        // Each test registers the approving device's key itself. While the lists of paired
        // devices and keys can't be read, the vault doesn't take that key away again.
        for method in ["callosum.paired_devices_read", "callosum.peer_keys_read"] {
            rig.answer(method, |_| Reply::RouteRefusal("busy".into()));
        }
        rig.execute(&format!(
            "UPDATE secret_permission_state SET mode = 'fleet';
             INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms,
                 catch_up_after_receipt_id, caught_up_receipt_id) VALUES ('switch', 'single', x'00', 1, 0, 1);
             INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', '{MEMBER}', 0);
             INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                 VALUES ('{GRANT_FLEET}', 1, x'00', '{MEMBER}', json_array('{MEMBER}'), 'current', 1),
                        ('{JOINED}', 1, x'00', '{MEMBER}', json_array('{MEMBER}'), 'current', 1);"
        ));
        let joining = Self { rig, cards };
        joining.rig.look(ONE, &[ALPHA, BETA]).await;
        joining.rig.look(TWO, &[GAMMA]).await;
        for card in ["card-1", "card-2"] {
            joining.rig.settle(card, "answered", Some("allow"));
            joining.rig.deliver(card).await;
        }
        joining.save_key();
        joining.allow_fonso(ONE.agent, false).await;
        joining.allow_fonso(TWO.agent, true).await;
        joining.allow_automation().await;
        joining.rig.pass().await;
        joining.cards.lock().unwrap().filed.clear();
        joining
    }

    fn save_key(&self) {
        self.rig
            .store
            .secret_put_audited(
                &SecretPut {
                    name: KEY.into(),
                    kind: "agent_api_key".into(),
                    host: Some("api.search.test".into()),
                    port: None,
                    path_prefix: Some("/v1".into()),
                    location: Some("authorization_bearer".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD.encode(
                        deposit_plaintext(&SecretMaterial::ApiKey(
                            credentials_core::secret::Secret::new(KEY_VALUE.to_vec()),
                        ))
                        .expose(),
                    ),
                },
                "fixture",
            )
            .unwrap();
    }

    async fn allow(&self, input: SecretPreparation<'_>) {
        let guard = self.rig.surface.fleet_record_guard().unwrap();
        let built = guard
            .prepare_secret_permission(&self.rig.store, NOW, input)
            .unwrap();
        // The answer of the Fonso's own card isn't part of these tests.
        self.rig.execute(&format!(
            "UPDATE secret_prepared_records SET request_id = NULL, generation = NULL
              WHERE record_id = '{}'",
            built.record_id
        ));
        deliver_approved(&self.rig.store, &built.record_bytes, &built.payload_bytes).await;
    }

    async fn allow_fonso(&self, agent: &str, workers: bool) {
        let scope = AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: agent.into(),
            epoch: 1,
        };
        self.allow(SecretPreparation::Agent {
            name: KEY,
            stamp: VerifiedAgentStamp::Head {
                scope: &scope,
                agent_id: Some(agent),
            },
            duration: AgentPermissionDuration::Permanent { workers },
            request_id: agent,
            generation: 1,
        })
        .await;
    }

    async fn allow_automation(&self) {
        self.allow(SecretPreparation::FlowSecret(&SecretFlowApproval {
            name: KEY.into(),
            flow: FlowIdentity {
                flow_id: "flow_web_index".into(),
                install_id: "install_web_index".into(),
                version: 3,
                code_hash: "f".repeat(64),
            },
            target: UseTarget::ApiKey {
                scheme: "https".into(),
                port: 443,
                query: None,
                host: "api.search.test".into(),
                path: "/v1".into(),
            },
            methods: Some(vec!["GET".into()]),
        }))
        .await;
    }

    async fn op(&self, module: &str, method: &str, params: Value) -> Value {
        let (kind, body) = self.rig.call_as(reserved(module), method, params).await;
        assert_eq!(kind, FrameType::Response, "{body}");
        body["result"].clone()
    }

    async fn adopt(&self, fleet: &str) -> Value {
        self.op("entorhinal", "fleet.adopt", json!({"fleet":fleet}))
            .await
    }

    async fn records_arrive(&self, fleet: &str) {
        let request = self.rig.store.test_fleet_catch_up_question(fleet).unwrap();
        let reply = self
            .op(
                "callosum",
                "fleet.records_caught_up",
                json!({"through":7, "fleet_id":fleet, "request":request}),
            )
            .await;
        assert_eq!(reply, json!({}));
    }

    async fn join(&self) {
        assert_eq!(
            self.adopt(JOINED).await,
            json!({"fleet":JOINED, "adopted":true})
        );
        self.records_arrive(JOINED).await;
    }

    /// One attempt of the daemon's task.
    async fn tend(&self) -> bool {
        let outbound = self.rig.admin.home().outbound().unwrap();
        wait_for_signal(join::tend(
            &self.rig.surface,
            outbound,
            self.rig.routes.phone_requests(),
        ))
        .await
    }

    fn start(&self) -> crate::AbortOnDrop {
        let outbound = self.rig.admin.home().outbound().unwrap().clone();
        crate::AbortOnDrop(tokio::spawn(
            join::start(
                &self.rig.surface,
                outbound,
                Arc::clone(self.rig.routes.phone_requests()),
            )
            .expect("this computer has a machine id"),
        ))
    }

    fn filed(&self) -> Vec<Value> {
        self.cards.lock().unwrap().filed.clone()
    }

    fn withdrawn(&self) -> Vec<String> {
        self.cards.lock().unwrap().withdrawn.clone()
    }

    fn join_card_state(&self) -> Option<String> {
        use rusqlite::OptionalExtension;
        Connection::open(&self.rig.path)
            .unwrap()
            .query_row(
                "SELECT state FROM fleet_join_cards ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        Connection::open(&self.rig.path)
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// The settled card as Approvals' feed brings it.
    fn answer(&self, id: &str, choice: &str, card: &Value) -> Value {
        let record = json!({
            "elicitation_id":id, "kind":"grant", "state":"answered",
            "answered_choice_id":choice, "grant":card["grant"], "settled_at":NOW,
        });
        self.rig.approvals.lock().unwrap().feed.push(record.clone());
        record
    }

    async fn signed_records_arrive(&self, card: &Value) {
        for entry in card["grant"]["records"].as_array().unwrap() {
            let bytes = |field: &str| {
                URL_SAFE_NO_PAD
                    .decode(entry[field].as_str().unwrap())
                    .unwrap()
            };
            deliver_approved(
                &self.rig.store,
                &bytes("record_b64url"),
                &bytes("payload_b64url"),
            )
            .await;
        }
    }

    /// `secret.use` by the Fonso's head.
    fn use_key(&self, agent: &str) -> Value {
        use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
        let stamp = ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            agent,
            1,
            ScopeKind::Head,
        )
        .with_attributes(ScopeAttributes::new().with_agent_id(Some(agent.into())));
        let answer = crate::secret_use::serve_on_machine(
            &self.rig.store,
            Some(GRANT_MACHINE),
            Some(&Principal::Reserved {
                module_id: "aft".into(),
            }),
            &json!({"name":KEY, "stamp":stamp, "coverage":"scope",
                "target":{"scheme":"https","host":"api.search.test","path":"/v1/find"}}),
            || NOW,
        );
        let crate::secret_use::UseAnswer::Reply(reply) = answer else {
            panic!("expected a secret.use reply");
        };
        reply
    }

    async fn active(&self) -> Value {
        self.op("plexus", "bot_grants.active", json!({})).await
    }
}

fn holders(card: &Value) -> Vec<String> {
    card["grant"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entry| {
            let payload: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(entry["payload_b64url"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(payload["decision"], "keep_existing");
            payload["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let holder = &row["holder"];
                    format!(
                        "{} {}",
                        holder["agent_id"]
                            .as_str()
                            .or(holder["flow_id"].as_str())
                            .unwrap(),
                        row["resource"]["key"]
                            .as_str()
                            .unwrap_or(row["subject"]["id"].as_str().unwrap()),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[tokio::test]
async fn the_card_after_a_join_is_filed_by_itself_and_after_a_restart() {
    let j = Joining::new().await;
    let before = j.active().await["bindings"].clone();
    let task = j.start();
    assert_eq!(
        j.adopt(JOINED).await,
        json!({"fleet":JOINED, "adopted":true})
    );
    assert_eq!(j.active().await["bindings"], json!([]));
    drop(task);
    j.records_arrive(JOINED).await;
    assert!(j.filed().is_empty());

    let task = j.start();
    wait_until(|| j.join_card_state().as_deref() == Some("filed")).await;
    let filed = j.filed();
    assert_eq!(filed.len(), 1);
    assert_eq!(
        holders(&filed[0]),
        [
            format!("{} github:{ALPHA}", ONE.agent),
            format!("{} github:{BETA}", ONE.agent),
            format!("{} github:{GAMMA}", TWO.agent),
            format!("{} {KEY}", ONE.agent),
            format!("{} {KEY}", TWO.agent),
            format!("flow_web_index {KEY}"),
        ]
    );
    drop(task);

    // The answer and its records need nothing from the task.
    j.answer(CARD, "allow", &filed[0]);
    j.rig.pass().await;
    j.signed_records_arrive(&filed[0]).await;
    assert_eq!(j.active().await["bindings"], before);
    assert_eq!(j.use_key(ONE.agent)["status"], "released");
    let _task = j.start();
    wait_until(|| j.count("SELECT count(*) FROM fleet_join") == 0).await;
    assert_eq!(j.filed().len(), 1, "asked once");
}

#[tokio::test]
async fn a_card_that_approvals_lost_is_sent_again_and_one_that_closed_long_ago_is_not() {
    for (refusal, sent, state) in [
        ("elicitation_not_owner", 2, "filed"),
        ("elicitation_not_found", 1, "expired"),
    ] {
        let j = Joining::new().await;
        j.join().await;
        assert!(j.tend().await);
        assert_eq!(j.join_card_state().as_deref(), Some("filed"));
        j.rig.answer("consent.get", move |params| {
            if params["elicitation_id"] == CARD {
                Reply::RouteRefusal(refusal.into())
            } else {
                Reply::Ok(json!({"elicitation_id":params["elicitation_id"], "state":"pending"}))
            }
        });
        j.rig.reconnect().await;
        j.rig.pass().await;
        assert!(j.tend().await);
        let filed = j.filed();
        assert_eq!(filed.len(), sent, "{refusal}");
        assert!(filed.iter().all(|card| *card == filed[0]));
        assert_eq!(j.join_card_state().as_deref(), Some(state));
        assert!(j.withdrawn().is_empty());
    }
}

#[tokio::test]
async fn an_approvals_that_cannot_show_the_card_yet_loses_nothing() {
    let j = Joining::new().await;
    j.adopt(JOINED).await;
    let waiting = j.rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(waiting["status"], "pending");
    assert_eq!(waiting["card_id"], Value::Null);
    assert!(
        j.filed().is_empty(),
        "nothing is sent before the records arrive"
    );
    j.records_arrive(JOINED).await;

    for missing in [
        "grant-payload-v2/v1",
        "grant-card-alternatives/v1",
        "grant-card-batch/v1",
    ] {
        let provides: Vec<_> = CAPABILITIES
            .iter()
            .copied()
            .filter(|cap| *cap != missing)
            .collect();
        j.rig.stand.set_catalog_modules(catalog(&provides));
        assert!(!j.tend().await, "{missing}");
    }
    j.rig.stand.set_catalog_modules(vec![]);
    assert!(!j.tend().await, "no Approvals");
    assert!(j.filed().is_empty());

    // Each permission can still be asked for singly.
    j.rig
        .stand
        .set_catalog_modules(catalog(&["grant-payload-v2/v1"]));
    let single = j.rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(single["grant_id"], waiting["grant_id"]);
    assert_eq!(single["card_id"], "card-3");

    j.rig.stand.set_catalog_modules(catalog(CAPABILITIES));
    j.rig.answer(HEADS, |_| Reply::RouteRefusal("busy".into()));
    assert!(!j.tend().await, "the live Fonsos can't be read");
    j.rig.answer(HEADS, |_| {
        Reply::Ok(json!({"agents":[{"agentId":ONE.agent, "displayName":"Ada"}]}))
    });
    assert!(j.tend().await);
    j.rig.pass().await;
    assert_eq!(j.withdrawn(), ["card-3"], "one card for each permission");
    let filed = j.filed();
    assert_eq!(
        holders(filed.last().unwrap()),
        [
            format!("{} github:{ALPHA}", ONE.agent),
            format!("{} github:{BETA}", ONE.agent),
            format!("{} {KEY}", ONE.agent),
            format!("flow_web_index {KEY}"),
        ],
        "the other Fonso isn't live any more"
    );
}

#[tokio::test]
async fn a_key_on_the_open_card_is_not_asked_for_a_second_time() {
    let j = Joining::new().await;
    j.join().await;
    // Asked for before the card is made: the Fonso's own card gives way.
    assert_eq!(j.use_key(ONE.agent)["status"], "approval_required");
    j.rig.pass().await;
    assert_eq!(j.filed().len(), 1);
    assert!(j.tend().await);
    j.rig.pass().await;
    assert_eq!(j.withdrawn(), ["agent-card"]);

    let open = "SELECT count(*) FROM secret_agent_cards WHERE active = 1";
    let card = j.filed().last().unwrap().clone();
    for agent in [ONE.agent, TWO.agent] {
        let reply = j.use_key(agent);
        assert_eq!(reply["status"], "approval_required");
        assert_eq!(reply["request_id"], card["dedup_key"], "it names the card");
        assert!(reply["expires_at_ms"].as_i64().unwrap() > NOW);
    }
    assert_eq!(j.count(open), 0, "the card already asks for both");
    assert_eq!(
        j.use_key("agent_example_new")["status"],
        "approval_required"
    );
    assert_eq!(j.count(open), 1, "somebody who isn't on it gets a card");
}

#[tokio::test]
async fn a_no_to_the_same_fonso_and_key_after_the_join_takes_it_off_the_card() {
    let j = Joining::new().await;
    j.join().await;
    assert_eq!(j.use_key(ONE.agent)["status"], "approval_required");
    j.rig.pass().await;
    let own = j.filed()[0].clone();
    j.answer("agent-card", "decline", &own);
    j.rig.pass().await;
    assert!(j.tend().await);
    assert!(!holders(j.filed().last().unwrap()).contains(&format!("{} {KEY}", ONE.agent)));
}

#[tokio::test]
async fn going_back_withdraws_a_card_whose_filing_reply_was_lost() {
    let j = Joining::new().await;
    j.join().await;
    j.cards.lock().unwrap().lose_replies = true;
    assert!(!j.tend().await);
    assert_eq!(j.join_card_state().as_deref(), Some("attempted"));
    j.cards.lock().unwrap().lose_replies = false;

    j.adopt(GRANT_FLEET).await;
    assert_eq!(j.join_card_state().as_deref(), Some("withdrawing"));
    assert!(j.tend().await);
    assert_eq!(j.join_card_state().as_deref(), Some("withdrawn"));
    assert_eq!(j.withdrawn(), [CARD]);
    let filed = j.filed();
    assert_eq!(filed.len(), 2, "the same request brings the card's id");
    assert_eq!(filed[0]["dedup_key"], filed[1]["dedup_key"]);
    j.records_arrive(GRANT_FLEET).await;
    assert_eq!(j.use_key(ONE.agent)["status"], "released");
    assert_eq!(
        j.rig.store.fleet_join_step(NOW).unwrap(),
        JoinStep::Due,
        "only the log is left"
    );
    assert_eq!(j.rig.store.sweep_fleet_join(NOW).unwrap().len(), 1);
    assert_eq!(j.rig.store.fleet_join_step(NOW).unwrap(), JoinStep::Nothing);
}

const SAMPLES: &str = "tests/fixtures/join-keep-permissions-v1";

/// Everything an app and Approvals see of a join with two bots and three holders of a key.
#[tokio::test]
async fn join_keep_permissions_samples_are_pinned() {
    let mut cases = Vec::new();
    for choice in ["allow", "decline"] {
        let j = Joining::new().await;
        let mut case = |name: &str, exchange: Value| {
            let mut exchange = exchange;
            exchange["case"] = json!(format!("{name}-{choice}"));
            if choice == "allow" || name.starts_with("after") || name == "answer" {
                cases.push(exchange);
            }
        };
        let propose = params(ONE, &[ALPHA, BETA]);
        let exchange = |caller: &str, method: &str, params: &Value, result: &Value| json!({"caller":caller, "method":method, "params":params, "result":result});

        case(
            "before-active",
            exchange(
                "reserved:plexus",
                "bot_grants.active",
                &json!({}),
                &j.active().await,
            ),
        );
        case(
            "adopt",
            exchange(
                "reserved:entorhinal",
                "fleet.adopt",
                &json!({"fleet":JOINED}),
                &j.adopt(JOINED).await,
            ),
        );
        case(
            "propose-while-records-are-awaited",
            exchange(
                "reserved:plexus",
                OP,
                &propose,
                &j.rig.look(ONE, &[ALPHA, BETA]).await,
            ),
        );
        j.records_arrive(JOINED).await;
        assert!(j.tend().await);
        let filed = j.filed();
        assert_eq!(filed.len(), 1);
        let card = &filed[0];
        case(
            "filing",
            exchange("claustrum", FILINGS, card, &json!({"elicitation_id":CARD})),
        );
        case(
            "propose-while-the-card-is-open",
            exchange(
                "reserved:plexus",
                OP,
                &propose,
                &j.rig.look(ONE, &[ALPHA, BETA]).await,
            ),
        );
        case(
            "active-while-the-card-is-open",
            exchange(
                "reserved:plexus",
                "bot_grants.active",
                &json!({}),
                &j.active().await,
            ),
        );
        let reply = j.use_key(ONE.agent);
        assert_eq!(reply["status"], "approval_required");
        assert_eq!(reply["request_id"], card["dedup_key"]);

        let answer = j.answer(CARD, choice, card);
        case("answer", json!({"feed_record":answer}));
        j.rig.pass().await;
        if choice == "allow" {
            j.signed_records_arrive(card).await;
        }
        j.rig.store.sweep_fleet_join(NOW).unwrap();
        case(
            "after-active",
            exchange(
                "reserved:plexus",
                "bot_grants.active",
                &json!({}),
                &j.active().await,
            ),
        );
        case(
            "after-propose",
            exchange(
                "reserved:plexus",
                OP,
                &propose,
                &j.rig.look(ONE, &[ALPHA, BETA]).await,
            ),
        );
        case(
            "after-permissions",
            exchange(
                "reserved:cingulate",
                "permissions.list",
                &json!({}),
                &j.op("cingulate", "permissions.list", json!({})).await,
            ),
        );
        assert_eq!(j.count("SELECT count(*) FROM fleet_join"), 0);
    }
    crate::secret_fleet_samples::pin_in(
        SAMPLES,
        "samples.json",
        &Value::Array(cases),
        &[KEY_VALUE],
    );
    assert!(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(SAMPLES)
    .join("README.md")
    .exists());
}
