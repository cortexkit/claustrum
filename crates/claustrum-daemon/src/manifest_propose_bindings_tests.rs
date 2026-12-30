use std::{collections::BTreeMap, sync::Mutex};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    admin_auth::AdminMacKey,
    engine::RefreshEngine,
    key::{MasterKey, MASTER_KEY_LEN},
    oauth::OAuthCredential,
    record::VaultRecord,
    refresh_adapters::{HttpResponse, RefreshError},
};
use rusqlite::Connection;
use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};

use super::super::tests::{deliver_approved_at, GRANT_FLEET, GRANT_MACHINE};
use super::*;
use crate::{
    access_cingulate::{run_pass, Cingulate},
    federation::RouteCaller,
    tests::federation_fixture_support::{
        self as support, wait_for_signal, Reply, Responder, SharedCallosumStandIn,
    },
};

#[path = "manifest_propose_groups_tests.rs"]
mod groups;
#[path = "../../credentials-module/tests/support/join_keep_permissions.rs"]
mod join_permissions;
#[path = "manifest_propose_bindings_samples.rs"]
mod samples;

const NOW: i64 = 1_794_355_300_123;
const HOUR_MS: i64 = 60 * 60 * 1_000;

#[derive(Clone, Copy)]
struct TestBot {
    agent: &'static str,
    app_id: i64,
    slug: &'static str,
}

const ONE: TestBot = TestBot {
    agent: "agent_example_one",
    app_id: 20418,
    slug: "example-one-alfonso",
};
const TWO: TestBot = TestBot {
    agent: "agent_example_two",
    app_id: 20419,
    slug: "example-two-alfonso",
};

const THREE: TestBot = TestBot {
    agent: "agent_example_three",
    app_id: 20420,
    slug: "example-three-alfonso",
};
const BOTS: [TestBot; 3] = [ONE, TWO, THREE];

/// GitHub as each App sees it.
#[derive(Default)]
struct Github {
    installations: Mutex<BTreeMap<i64, Installation>>,
    down: Mutex<bool>,
    listing_reads: Mutex<usize>,
    installation_reads: Mutex<usize>,
}

struct Installation {
    slug: &'static str,
    selection: &'static str,
    suspended: bool,
    permissions: Value,
    repos: Vec<(String, bool)>,
}

impl Github {
    fn change(&self, bot: TestBot, change: impl FnOnce(&mut Installation)) {
        change(
            self.installations
                .lock()
                .unwrap()
                .get_mut(&bot.app_id)
                .unwrap(),
        );
    }

    fn reply(status: u16, body: Value) -> Result<HttpResponse, RefreshError> {
        Ok(HttpResponse {
            status,
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

#[async_trait]
impl HttpTransport for Github {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        if !url.contains("&page=") {
            *self.installation_reads.lock().unwrap() += 1;
        }
        if *self.down.lock().unwrap() {
            return Self::reply(503, json!({"message":"synthetic outage"}));
        }
        let installations = self.installations.lock().unwrap();
        let Some((_, page)) = url.split_once("&page=") else {
            let listed: Vec<_> = installations
                .iter()
                .map(|(id, app)| {
                    json!({
                        "id":id, "client_id":format!("client-{id}"), "app_slug":app.slug,
                        "app_id":id, "account":{"login":"example-org"},
                        "permissions":app.permissions, "repository_selection":app.selection,
                        "suspended_at":app.suspended.then_some("2026-01-01T00:00:00Z"),
                    })
                })
                .collect();
            return Self::reply(200, json!(listed));
        };
        *self.listing_reads.lock().unwrap() += 1;
        let page: usize = page.parse().unwrap();
        let token = headers
            .iter()
            .find_map(|(name, value)| (*name == "Authorization").then_some(*value))
            .unwrap();
        let id: i64 = token
            .strip_prefix("Bearer token-")
            .unwrap()
            .parse()
            .unwrap();
        let app = &installations[&id];
        let repos: Vec<_> = app
            .repos
            .iter()
            .skip((page - 1) * 100)
            .take(100)
            .map(|(name, archived)| json!({"full_name":name, "private":true, "archived":archived}))
            .collect();
        Self::reply(
            200,
            json!({"total_count":app.repos.len(), "repositories":repos}),
        )
    }

    async fn post(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        let id = url.rsplit('/').nth(1).unwrap();
        Self::reply(
            201,
            json!({"token":format!("token-{id}"), "expires_at":"2100-01-01T00:00:00Z"}),
        )
    }
}

/// Approvals as its contract describes it: one open card for a dedup key, a withdrawal
/// that leaves an answered card alone, and a feed of settled cards.
#[derive(Default)]
struct Approvals {
    cards: Vec<Card>,
    feed: Vec<Value>,
    lose_replies: bool,
    withdraw_fails: bool,
    /// The next filed card finds the person approving this older one.
    approve_on_filing: Option<String>,
}

struct Card {
    id: String,
    dedup_key: String,
    state: &'static str,
    record: String,
    payload: String,
}

impl Card {
    fn repos(&self) -> Vec<String> {
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&self.payload).unwrap()).unwrap();
        payload["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let key = row["resource"]["key"].as_str().unwrap();
                key.strip_prefix("github:").unwrap().to_owned()
            })
            .collect()
    }

    /// Each row of the card as the person reads it: the repository and its groups.
    fn labels(&self) -> Vec<(String, Vec<String>)> {
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&self.payload).unwrap()).unwrap();
        let groups = payload["rows"].as_array().unwrap().iter().map(|row| {
            let groups = row["groups"].as_array().unwrap().iter();
            groups
                .map(|group| group["label"].as_str().unwrap().to_owned())
                .collect()
        });
        self.repos().into_iter().zip(groups).collect()
    }
}

impl Approvals {
    fn request(&mut self, params: &Value) -> Reply {
        if let Some(id) = self.approve_on_filing.take() {
            self.settle(&id, "answered", Some("allow"));
        }
        let key = params["dedup_key"].as_str().unwrap();
        let open = self
            .cards
            .iter()
            .find(|card| card.state == "open" && card.dedup_key == key);
        let id = match open {
            Some(card) => card.id.clone(),
            None => {
                let id = format!("card-{}", self.cards.len() + 1);
                self.cards.push(Card {
                    id: id.clone(),
                    dedup_key: key.into(),
                    state: "open",
                    record: params["grant"]["record_b64url"].as_str().unwrap().into(),
                    payload: params["grant"]["payload_b64url"].as_str().unwrap().into(),
                });
                id
            }
        };
        if self.lose_replies {
            // A reply without the card's id is as good as none.
            return Reply::Ok(json!({}));
        }
        Reply::Ok(json!({"elicitation_id":id}))
    }

    fn withdraw(&mut self, params: &Value) -> Reply {
        if self.withdraw_fails {
            return Reply::RouteRefusal("withdraw_unavailable".into());
        }
        let id = params["elicitation_id"].as_str().unwrap().to_owned();
        if self.card(&id).state == "open" {
            self.settle(&id, "withdrawn", None);
        }
        Reply::Ok(json!({"elicitation_id":id, "state":self.card(&id).state}))
    }

    /// A card that this copy of Approvals' store doesn't have belongs to nobody.
    fn get(&self, params: &Value) -> Reply {
        let id = params["elicitation_id"].as_str().unwrap();
        match self.card(id).state {
            "lost" => Reply::RouteRefusal("elicitation_not_owner".into()),
            state => Reply::Ok(json!({"elicitation_id":id, "state":state})),
        }
    }

    fn card(&self, id: &str) -> &Card {
        self.cards.iter().find(|card| card.id == id).unwrap()
    }

    fn settle(&mut self, id: &str, state: &'static str, choice: Option<&str>) {
        let card = self.cards.iter_mut().find(|card| card.id == id).unwrap();
        assert_eq!(card.state, "open");
        card.state = state;
        self.feed.push(json!({
            "elicitation_id":id, "kind":"grant", "state":state, "answered_choice_id":choice,
            "grant":{"record_b64url":card.record}, "settled_at":NOW,
        }));
    }

    fn answers(&self, params: &Value) -> Reply {
        let since = usize::try_from(params["since"].as_i64().unwrap()).unwrap();
        Reply::Ok(json!({"cursor":self.feed.len(), "records":self.feed[since..]}))
    }
}

struct Rig {
    store: Arc<EncryptedStore>,
    surface: Arc<crate::ReadSurface>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    routes: Arc<crate::RouteEpochs>,
    stand: SharedCallosumStandIn,
    github: Arc<Github>,
    approvals: Arc<Mutex<Approvals>>,
    path: std::path::PathBuf,
    clock: Option<i64>,
    _roots: [credentials_core::test_support::TestTempDir; 2],
}

impl Drop for Rig {
    fn drop(&mut self) {
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(self.clock);
    }
}

fn plexus() -> RouteCaller {
    reserved("plexus")
}

fn reserved(module: &str) -> RouteCaller {
    RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(Some(
        Principal::Reserved {
            module_id: module.into(),
        },
    )))
}

fn params(bot: TestBot, repos: &[&str]) -> Value {
    json!({"agent_id":bot.agent, "app_id":bot.app_id, "app_slug":bot.slug, "repos":repos})
}

impl Rig {
    async fn new() -> Self {
        const SEED: u8 = 203;
        let (_, store, path, vault_root) = crate::tests::tmp_surface_with_store(SEED);
        let github = Arc::new(Github::default());
        let db = Connection::open(&path).unwrap();
        for bot in BOTS {
            let id = format!("github_app:{}", bot.slug);
            let credential = OAuthCredential {
                access_token: "previous-token".to_owned().into(),
                refresh_token: include_str!(
                    "../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
                )
                .to_owned()
                .into(),
                expires_at_ms: Some(0),
                token_url: String::new(),
                client_id: Some(format!("client-{}", bot.app_id)),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec![],
            };
            let record =
                VaultRecord::new_oauth("test", "github_app", credential, b"previous".to_vec());
            store.create(&id, &record).unwrap();
            db.execute(
                "UPDATE credentials SET github_app_id = ?2, github_app_agent = ?3,
                    github_app_slug = ?4, github_app_created_at_ms = 0 WHERE credential_id = ?1",
                rusqlite::params![id, bot.app_id.to_string(), bot.agent, bot.slug],
            )
            .unwrap();
            github.installations.lock().unwrap().insert(
                bot.app_id,
                Installation {
                    slug: bot.slug,
                    selection: "selected",
                    suspended: false,
                    permissions: json!({"contents":"write", "metadata":"read"}),
                    repos: ["Example-Org/Alpha", "example-org/beta", "example-org/gamma"]
                        .map(|name| (name.to_owned(), false))
                        .into(),
                },
            );
        }
        db.execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
            [GRANT_FLEET],
        )
        .unwrap();
        drop(db);
        store.set_authorization_mode_for_test("grants").unwrap();
        store.fleet_records_caught_up(GRANT_FLEET, 0).unwrap();

        let stand_root = support::temp_root("bot-grant-lists");
        let stand = SharedCallosumStandIn::start(&stand_root).await;
        stand.set_catalog_modules(vec![json!({
            "module_id":"cingulate", "capabilities":{"provides":["grant-payload-v2/v1"]},
        })]);
        let approvals = Arc::new(Mutex::new(Approvals::default()));
        let rig = Self::assemble(
            SEED,
            store,
            path,
            stand,
            github,
            approvals,
            [vault_root, stand_root],
        );
        rig.answer_approvals("consent.request", Approvals::request);
        rig.answer_approvals("consent.withdraw", Approvals::withdraw);
        rig.answer_approvals("consent.answers", |approvals, params| {
            approvals.answers(params)
        });
        rig.answer_approvals("consent.ack", |_, _| Reply::Ok(json!({"ok":true})));
        rig.answer("agent.github_identity", |params| {
            let bot = BOTS
                .into_iter()
                .find(|bot| params["agent_id"] == bot.agent)
                .unwrap();
            Reply::Ok(json!({
                "github_identity":{
                    "kind":"app", "app_id":bot.app_id, "app_slug":bot.slug,
                    "credential_ref":format!("github_app:{}", bot.slug), "coauthor_line":"",
                },
                "agent_generation":1, "generation":1, "incarnation":"example", "projectId":null,
            }))
        });
        rig
    }

    fn assemble(
        seed: u8,
        store: Arc<EncryptedStore>,
        path: std::path::PathBuf,
        stand: SharedCallosumStandIn,
        github: Arc<Github>,
        approvals: Arc<Mutex<Approvals>>,
        roots: [credentials_core::test_support::TestTempDir; 2],
    ) -> Self {
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![],
            Arc::new(crate::test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let admin = Arc::new(crate::admin_surface::AdminSurface::new(
            Arc::clone(&engine),
            AdminMacKey::derive(&key),
            [0; 32],
            key.key_id(),
        ));
        admin.home().attach_outbound(OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("access-nonce"),
        ));
        let limiter = crate::FetchLimiter::new(crate::Caps::default());
        let surface = Arc::new(
            crate::ReadSurface::new(engine, limiter).with_fleet_record_machine(Some(GRANT_MACHINE)),
        );
        *surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
        Self {
            store,
            surface,
            admin,
            routes: Arc::default(),
            stand,
            github,
            approvals,
            path,
            clock: crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(NOW)),
            _roots: roots,
        }
    }

    fn answer(&self, method: &str, answer: impl Fn(&Value) -> Reply + Send + Sync + 'static) {
        self.stand.answer(
            support::TARGET_MODULE,
            method,
            Reply::Handler(Responder(Arc::new(move |params| {
                let reply = answer(&params);
                Box::pin(async move { reply })
            }))),
        );
    }

    fn answer_approvals(
        &self,
        method: &str,
        answer: impl Fn(&mut Approvals, &Value) -> Reply + Send + Sync + 'static,
    ) {
        let approvals = Arc::clone(&self.approvals);
        self.answer(method, move |params| {
            answer(&mut approvals.lock().unwrap(), params)
        });
    }

    async fn call_as(
        &self,
        caller: RouteCaller,
        method: &str,
        params: Value,
    ) -> (FrameType, Value) {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            1,
            1,
            1,
            serde_json::to_vec(&json!({"method":method, "params":params})).unwrap(),
        )
        .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        // Boxed because the dispatcher's own future fills most of a test thread's stack.
        wait_for_signal(Box::pin(crate::dispatch_request(
            crate::RouteRequest::decode(frame),
            &tx,
            &self.surface,
            &self.admin,
            caller,
            crate::SecretCarrier::NotRequired,
            &self.routes,
        )))
        .await
        .unwrap();
        let frame = rx.recv().await.unwrap();
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }

    async fn look(&self, bot: TestBot, repos: &[&str]) -> Value {
        let (kind, body) = self.call_as(plexus(), OP, params(bot, repos)).await;
        assert_eq!(kind, FrameType::Response, "{body}");
        body["result"].clone()
    }

    async fn pass(&self) {
        let outbound = self.admin.home().outbound().unwrap();
        wait_for_signal(run_pass(
            &Cingulate::new(outbound),
            &self.store,
            self.routes.phone_requests(),
            &mut Some(0),
        ))
        .await;
    }

    /// Approvals restarts, so the route to it closes and the next call opens a new one.
    async fn reconnect(&self) {
        assert!(self.stand.goodbye_routes("cingulate").await > 0);
        self.stand
            .reply_fence(self.admin.home().outbound().unwrap())
            .await;
    }

    /// What the person sees: the repositories on each open card.
    fn open_cards(&self) -> Vec<(String, Vec<String>)> {
        let approvals = self.approvals.lock().unwrap();
        approvals
            .cards
            .iter()
            .filter(|card| card.state == "open")
            .map(|card| (card.id.clone(), card.repos()))
            .collect()
    }

    fn settle(&self, card: &str, state: &'static str, choice: Option<&str>) {
        self.approvals.lock().unwrap().settle(card, state, choice);
    }

    /// The signed record of an approved card arrives over Connected Devices.
    async fn deliver(&self, card: &str) {
        let (record, payload) = {
            let approvals = self.approvals.lock().unwrap();
            let card = approvals.card(card);
            (
                URL_SAFE_NO_PAD.decode(&card.record).unwrap(),
                URL_SAFE_NO_PAD.decode(&card.payload).unwrap(),
            )
        };
        let now = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.get().unwrap();
        deliver_approved_at(&self.store, &record, &payload, now as u64).await;
    }

    fn at(&self, now: i64) {
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(now));
    }

    fn card_rows(&self) -> i64 {
        Connection::open(&self.path)
            .unwrap()
            .query_row("SELECT count(*) FROM bot_grant_proposals", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn execute(&self, sql: &str) {
        Connection::open(&self.path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

fn card(id: &str, repos: &[&str]) -> (String, Vec<String>) {
    (id.into(), repos.iter().map(|&repo| repo.into()).collect())
}

fn statuses(reply: &Value) -> Vec<&str> {
    reply["repos"]
        .as_array()
        .unwrap_or_else(|| panic!("{reply}"))
        .iter()
        .map(|repo| {
            repo.get("code")
                .unwrap_or(&repo["status"])
                .as_str()
                .unwrap()
        })
        .collect()
}

const ALPHA: &str = "example-org/alpha";
const BETA: &str = "example-org/beta";
const GAMMA: &str = "example-org/gamma";

#[tokio::test]
async fn a_bot_card_that_approvals_lost_is_filed_again_without_another_call() {
    let rig = Rig::new().await;
    rig.answer_approvals("consent.get", |approvals, params| approvals.get(params));
    let first = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(first["card_id"], "card-1");
    rig.look(TWO, &[GAMMA]).await;
    rig.pass().await;
    let open = [card("card-1", &[ALPHA]), card("card-2", &[GAMMA])];
    assert_eq!(rig.open_cards(), open);

    // Approvals goes back to a copy from between the two cards. The first reply after that
    // is lost, too.
    {
        let mut approvals = rig.approvals.lock().unwrap();
        approvals.cards[1].state = "lost";
        approvals.lose_replies = true;
    }
    rig.reconnect().await;
    rig.pass().await;
    let open = [card("card-1", &[ALPHA]), card("card-3", &[GAMMA])];
    assert_eq!(rig.open_cards(), open);
    rig.approvals.lock().unwrap().lose_replies = false;
    rig.pass().await;
    rig.pass().await;
    assert_eq!(rig.open_cards(), open);
    {
        let approvals = rig.approvals.lock().unwrap();
        let (lost, again) = (approvals.card("card-2"), approvals.card("card-3"));
        assert_eq!(lost.dedup_key, again.dedup_key);
        assert_eq!(lost.record, again.record);
        assert_eq!(lost.payload, again.payload);
    }
    assert_eq!(rig.look(TWO, &[GAMMA]).await["card_id"], "card-3");
    assert_eq!(rig.look(ONE, &[ALPHA]).await, first);
    assert_eq!(rig.card_rows(), 2);
}

#[tokio::test]
async fn two_repositories_share_one_card_and_a_third_replaces_it() {
    let rig = Rig::new().await;
    let first = rig.look(ONE, &[BETA, "Example-Org/ALPHA"]).await;
    assert_eq!(
        first,
        json!({
            "status":"pending", "proposal_id":first["proposal_id"], "grant_id":first["grant_id"],
            "card_id":"card-1", "repos":[
                {"repo":BETA, "status":"pending"},
                {"repo":"Example-Org/ALPHA", "status":"pending"},
            ],
        })
    );
    assert_eq!(rig.open_cards(), [card("card-1", &[ALPHA, BETA])]);
    assert_eq!(*rig.github.listing_reads.lock().unwrap(), 1);
    let again = rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(again["grant_id"], first["grant_id"]);
    assert_eq!(rig.open_cards(), [card("card-1", &[ALPHA, BETA])]);

    let grown = rig.look(ONE, &[ALPHA, BETA, GAMMA]).await;
    assert_ne!(grown["grant_id"], first["grant_id"]);
    assert_eq!(grown["card_id"], "card-2");
    assert_eq!(rig.open_cards(), [card("card-2", &[ALPHA, BETA, GAMMA])]);

    // The other bot has a card of its own.
    let other = rig.look(TWO, &[]).await;
    assert_eq!(other, json!({"status":"none", "repos":[]}));
    assert_eq!(rig.open_cards().len(), 1);
}

#[tokio::test]
async fn an_empty_list_takes_the_card_back_and_a_failed_withdrawal_is_repeated() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    rig.approvals.lock().unwrap().withdraw_fails = true;
    *rig.github.down.lock().unwrap() = true;
    let none = json!({"status":"none", "repos":[]});
    assert_eq!(
        rig.look(ONE, &[]).await,
        none,
        "an empty list needs no GitHub"
    );
    assert_eq!(rig.open_cards().len(), 1);
    rig.pass().await;
    assert_eq!(rig.open_cards().len(), 1);
    assert!(
        rig.store.access_feed_needed(|| NOW).unwrap(),
        "the passes go on"
    );

    rig.approvals.lock().unwrap().withdraw_fails = false;
    rig.pass().await;
    assert_eq!(rig.open_cards(), []);
    assert!(rig.store.bot_card_withdrawals(NOW).unwrap().is_empty());
    assert!(!rig.store.access_feed_needed(|| NOW).unwrap());
    assert_eq!(rig.look(ONE, &[]).await, none);
}

#[tokio::test]
async fn a_withdrawal_is_not_repeated_past_the_cards_deadline() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    rig.approvals.lock().unwrap().withdraw_fails = true;
    rig.look(ONE, &[]).await;
    let end = NOW + 24 * HOUR_MS;
    assert_eq!(rig.store.bot_card_withdrawals(end).unwrap().len(), 1);
    assert!(rig.store.bot_card_withdrawals(end + 1).unwrap().is_empty());
}

#[tokio::test]
async fn a_declined_repository_is_asked_again_only_after_a_list_without_it() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA, BETA]).await;
    rig.settle("card-1", "answered", Some("decline"));
    rig.pass().await;
    let list = [ALPHA, BETA, GAMMA];
    let after = rig.look(ONE, &list).await;
    assert_eq!(statuses(&after), ["declined", "declined", "pending"]);
    assert_eq!(rig.open_cards(), [card("card-2", &[GAMMA])]);
    assert_eq!(rig.look(ONE, &list).await, after);

    // Another bot's list says nothing about this one.
    rig.look(TWO, &[]).await;
    assert_eq!(rig.look(ONE, &list).await, after);

    let without = rig.look(ONE, &[BETA, GAMMA]).await;
    assert_eq!(statuses(&without), ["declined", "pending"]);
    let again = rig.look(ONE, &list).await;
    assert_eq!(statuses(&again), ["pending", "declined", "pending"]);
    assert_eq!(rig.open_cards(), [card("card-3", &[ALPHA, GAMMA])]);
}

/// The groups come in the order of their ids, which is how the card lists them.
#[tokio::test]
async fn a_first_card_asks_for_test_runs_only_when_the_installation_can_use_them() {
    let runs = "Cancel and repeat test runs";
    let start = "Start test runs and releases";
    for (actions, expected) in [
        ("read", vec!["Change", "Read", "Send"]),
        ("write", vec!["Change", "Read", "Send", start, runs]),
    ] {
        let rig = Rig::new().await;
        rig.github
            .change(ONE, |app| app.permissions["actions"] = json!(actions));
        rig.look(ONE, &[ALPHA, BETA]).await;
        let labels = rig.approvals.lock().unwrap().card("card-1").labels();
        let expected: Vec<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(
            labels,
            [(ALPHA.into(), expected.clone()), (BETA.into(), expected)],
            "actions: {actions}"
        );
        // The three groups are what makes a repository permitted, with or without the rest.
        rig.settle("card-1", "answered", Some("allow"));
        rig.deliver("card-1").await;
        let after = rig.look(ONE, &[ALPHA, BETA]).await;
        assert_eq!(statuses(&after), ["already_bound"; 2]);
    }
}

#[tokio::test]
async fn an_expired_card_is_filed_again_and_is_no_decline() {
    let rig = Rig::new().await;
    let first = rig.look(ONE, &[ALPHA]).await;
    rig.settle("card-1", "expired", None);
    rig.pass().await;
    let second = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(statuses(&second), ["pending"]);
    assert_ne!(first["grant_id"], second["grant_id"]);
    assert_eq!(rig.open_cards(), [card("card-2", &[ALPHA])]);

    // The delivery deadline ends a card even when the feed says nothing.
    rig.at(NOW + 24 * HOUR_MS);
    assert_eq!(rig.look(ONE, &[ALPHA]).await, second);
    rig.at(NOW + 24 * HOUR_MS + 1);
    let third = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(statuses(&third), ["pending"]);
    assert_ne!(third["grant_id"], second["grant_id"]);
}

#[tokio::test]
async fn an_answered_card_stays_until_its_record_arrives() {
    let rig = Rig::new().await;
    let asked = rig.look(ONE, &[ALPHA, BETA]).await;
    rig.settle("card-1", "answered", Some("allow"));
    rig.pass().await;
    for (list, expected) in [
        (vec![ALPHA, BETA, GAMMA], vec!["pending"; 3]),
        (vec![ALPHA], vec!["pending"]),
        (vec![], vec![]),
    ] {
        let reply = rig.look(ONE, &list).await;
        assert_eq!(reply["status"], "pending");
        assert_eq!(statuses(&reply), expected);
        for id in ["proposal_id", "grant_id", "card_id"] {
            assert_eq!(reply[id], asked[id]);
        }
    }
    rig.pass().await;
    assert_eq!(rig.card_rows(), 1);
    assert_eq!(
        rig.approvals.lock().unwrap().card("card-1").state,
        "answered"
    );

    rig.deliver("card-1").await;
    let settled = rig.look(ONE, &[ALPHA, BETA, GAMMA]).await;
    assert_eq!(
        statuses(&settled),
        ["already_bound", "already_bound", "pending"]
    );
    assert_eq!(rig.open_cards(), [card("card-2", &[GAMMA])]);
}

#[tokio::test]
async fn a_lost_filing_reply_never_makes_a_second_card() {
    // The same list again.
    let rig = Rig::new().await;
    rig.approvals.lock().unwrap().lose_replies = true;
    let lost = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(lost["card_id"], Value::Null);
    rig.approvals.lock().unwrap().lose_replies = false;
    let found = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(found["card_id"], "card-1");
    assert_eq!(found["grant_id"], lost["grant_id"]);
    assert_eq!(rig.approvals.lock().unwrap().cards.len(), 1);

    // Another list: the vault learns the lost card's id and takes it back.
    let rig = Rig::new().await;
    rig.approvals.lock().unwrap().lose_replies = true;
    rig.look(ONE, &[ALPHA]).await;
    rig.approvals.lock().unwrap().lose_replies = false;
    rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(rig.open_cards(), [card("card-2", &[ALPHA, BETA])]);
    assert_eq!(rig.approvals.lock().unwrap().cards.len(), 2);

    // An empty list while replies still get lost: a later pass finishes the work.
    let rig = Rig::new().await;
    rig.approvals.lock().unwrap().lose_replies = true;
    rig.look(ONE, &[ALPHA]).await;
    assert_eq!(rig.look(ONE, &[]).await["status"], "none");
    assert_eq!(rig.open_cards().len(), 1);
    rig.approvals.lock().unwrap().lose_replies = false;
    rig.pass().await;
    assert_eq!(rig.open_cards(), []);
    assert_eq!(rig.approvals.lock().unwrap().cards.len(), 1);
}

#[tokio::test]
async fn a_lost_card_that_was_answered_is_not_filed_again() {
    let rig = Rig::new().await;
    rig.approvals.lock().unwrap().lose_replies = true;
    rig.look(ONE, &[ALPHA, BETA]).await;
    rig.approvals.lock().unwrap().lose_replies = false;
    rig.settle("card-1", "answered", Some("decline"));
    rig.look(ONE, &[ALPHA]).await;
    // The feed brought the no while the vault looked for the old card.
    let next = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(statuses(&next), ["declined"]);
    assert_eq!(next["status"], "none");
    assert_eq!(rig.open_cards(), []);
    assert_eq!(rig.approvals.lock().unwrap().cards.len(), 2);
}

#[tokio::test]
async fn one_unusable_repository_does_not_stop_the_others() {
    let rig = Rig::new().await;
    rig.look(TWO, &[GAMMA]).await;
    rig.settle("card-1", "answered", Some("allow"));
    rig.deliver("card-1").await;
    rig.github.change(TWO, |app| {
        app.repos.push(("example-org/shared".into(), false))
    });
    rig.look(TWO, &["example-org/shared"]).await;
    rig.github.change(ONE, |app| {
        app.repos.push(("example-org/old".into(), true));
        app.repos.push(("example-org/shared".into(), false));
    });
    let list = [
        ALPHA,
        "example-org/unknown",
        "example-org/old",
        GAMMA,
        "example-org/shared",
        BETA,
    ];
    let reply = rig.look(ONE, &list).await;
    assert_eq!(
        statuses(&reply),
        [
            "pending",
            "not_installed",
            "archived",
            "bound_to_other_agent",
            "repository_pending_other_agent",
            "pending"
        ]
    );
    assert_eq!(
        reply["repos"][1],
        json!({"repo":"example-org/unknown", "status":"refused", "code":"not_installed", "class":"permanent"})
    );
    assert_eq!(
        rig.open_cards(),
        [
            card("card-2", &["example-org/shared"]),
            card("card-3", &[ALPHA, BETA])
        ]
    );
}

/// No GitHub account has a dot in its name, so these refusals don't depend on which real
/// names the grant library accepts.
#[tokio::test]
async fn a_repository_that_cards_cannot_name_does_not_stop_the_others() {
    let rig = Rig::new().await;
    rig.github.change(ONE, |app| {
        app.repos.push(("Example.Org/Tools".into(), false));
        app.repos.push(("example.org/old".into(), true));
    });
    let list = [
        ALPHA,
        "Example.Org/Tools",
        "example.org/old",
        "example.org/unknown",
        BETA,
    ];
    let reply = rig.look(ONE, &list).await;
    assert_eq!(
        statuses(&reply),
        [
            "pending",
            "repository_unsupported",
            "archived",
            "not_installed",
            "pending"
        ]
    );
    assert_eq!(
        reply["repos"][1],
        json!({"repo":"Example.Org/Tools", "status":"refused", "code":"repository_unsupported", "class":"permanent"})
    );
    assert_eq!(rig.open_cards(), [card("card-1", &[ALPHA, BETA])]);

    let alone = rig.look(ONE, &["Example.Org/Tools"]).await;
    assert_eq!(alone["status"], "none");
    assert_eq!(statuses(&alone), ["repository_unsupported"]);
    assert_eq!(rig.open_cards(), []);
}

#[tokio::test]
async fn a_card_approved_while_its_replacement_is_filed_still_counts() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    {
        // The withdrawal doesn't get through, and the approval lands with the new filing.
        let mut approvals = rig.approvals.lock().unwrap();
        approvals.withdraw_fails = true;
        approvals.approve_on_filing = Some("card-1".into());
    }
    let grown = rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(grown["card_id"], "card-2");
    rig.approvals.lock().unwrap().withdraw_fails = false;
    rig.deliver("card-1").await;
    rig.pass().await;
    assert_eq!(
        rig.approvals.lock().unwrap().card("card-1").state,
        "answered"
    );

    let next = rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(statuses(&next), ["already_bound", "pending"]);
    assert_eq!(rig.open_cards(), [card("card-3", &[BETA])]);
    let covered = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(covered["status"], "none");
    assert_eq!(statuses(&covered), ["already_bound"]);
    assert_eq!(rig.open_cards(), []);
}

#[tokio::test]
async fn a_no_on_a_replaced_card_still_counts() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    rig.settle("card-1", "answered", Some("decline"));
    // The vault hasn't read the feed yet, so it replaces the card.
    rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(rig.store.bot_card_withdrawals(NOW).unwrap().len(), 1);
    rig.pass().await;
    assert!(rig.store.bot_card_withdrawals(NOW).unwrap().is_empty());
    let next = rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(statuses(&next), ["declined", "pending"]);
    assert_eq!(rig.open_cards(), [card("card-3", &[BETA])]);
}

/// The person says no, and the repository leaves the list before the vault has read the
/// answer. The list without it has cleared that no.
#[tokio::test]
async fn a_late_no_doesnt_count_for_a_repository_that_left_the_list() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    rig.settle("card-1", "answered", Some("decline"));
    assert_eq!(rig.look(ONE, &[]).await["status"], "none");
    rig.pass().await;
    let again = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(statuses(&again), ["pending"]);
    assert_eq!(rig.open_cards(), [card("card-2", &[ALPHA])]);

    // It is back before the answer is read, and the new card stays.
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    rig.settle("card-1", "answered", Some("decline"));
    rig.look(ONE, &[]).await;
    let again = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(again["card_id"], "card-2");
    rig.pass().await;
    assert_eq!(rig.look(ONE, &[ALPHA]).await, again);

    // The no still counts for the repository of the same card that stayed.
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA, BETA]).await;
    rig.settle("card-1", "answered", Some("decline"));
    rig.look(ONE, &[BETA]).await;
    rig.pass().await;
    let again = rig.look(ONE, &[ALPHA, BETA]).await;
    assert_eq!(statuses(&again), ["pending", "declined"]);
}

#[tokio::test]
async fn github_trouble_leaves_the_open_card_as_it_is() {
    let rig = Rig::new().await;
    rig.look(ONE, &[ALPHA]).await;
    *rig.github.down.lock().unwrap() = true;
    let refusal = |code: &str, class: &str| json!({"error":{"code":code, "class":class}});
    assert_eq!(
        rig.look(ONE, &[ALPHA, BETA]).await,
        refusal("github_unavailable", "transient")
    );
    *rig.github.down.lock().unwrap() = false;
    rig.github.change(ONE, |app| app.suspended = true);
    assert_eq!(
        rig.look(ONE, &[BETA]).await,
        refusal("installation_unusable", "permanent")
    );
    assert_eq!(rig.open_cards(), [card("card-1", &[ALPHA])]);
}

#[tokio::test]
async fn an_installation_with_1000_repositories_is_read_and_1001_are_too_many() {
    for selection in ["all", "selected"] {
        let rig = Rig::new().await;
        rig.github.change(ONE, |app| {
            app.selection = selection;
            app.repos = (1..=1_000)
                .map(|n| (format!("example-org/repo-{n}"), false))
                .collect();
        });
        let last = rig.look(ONE, &["example-org/repo-1000"]).await;
        assert_eq!(statuses(&last), ["pending"]);
        assert_eq!(*rig.github.listing_reads.lock().unwrap(), 10);
        rig.github.change(ONE, |app| {
            app.repos.push(("example-org/repo-1001".into(), false));
        });
        assert_eq!(
            rig.look(ONE, &["example-org/repo-1"]).await,
            json!({"error":{"code":"installation_too_large", "class":"permanent"}})
        );
    }
}

/// Names of the longest form that GitHub allows, 39 characters for an account and 100 for a
/// repository, in the order that a card lists them.
fn long_names(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("{}/{}{n:04}", "o".repeat(39), "r".repeat(96)))
        .collect()
}

fn long_card(id: &str, names: &[String]) -> (String, Vec<String>) {
    (id.into(), names.to_vec())
}

impl Rig {
    fn install(&self, names: &[String]) {
        self.github.change(ONE, |app| {
            app.repos = names.iter().map(|name| (name.clone(), false)).collect();
        });
    }

    async fn look_at(&self, names: &[String]) -> Value {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.look(ONE, &names).await
    }
}

#[tokio::test]
async fn a_card_asks_for_64_repositories_and_the_65th_waits_for_the_next() {
    for (answer, settled) in [("allow", "already_bound"), ("decline", "declined")] {
        let rig = Rig::new().await;
        let names = long_names(65);
        rig.install(&names);

        // 64 fit, and one more changes nothing about the card.
        let full = rig.look_at(&names[..64]).await;
        assert_eq!(statuses(&full), ["pending"; 64]);
        assert_eq!(rig.open_cards(), [long_card("card-1", &names[..64])]);
        let one_more = rig.look_at(&names).await;
        assert_eq!(statuses(&one_more), ["pending"; 65]);
        assert_eq!(one_more["grant_id"], full["grant_id"]);
        assert_eq!(rig.open_cards(), [long_card("card-1", &names[..64])]);

        rig.settle("card-1", "answered", Some(answer));
        rig.pass().await;
        if answer == "allow" {
            rig.deliver("card-1").await;
        }
        let rest = rig.look_at(&names).await;
        assert_eq!(rest["card_id"], "card-2");
        assert_eq!(statuses(&rest)[..64], [settled; 64]);
        assert_eq!(statuses(&rest)[64], "pending");
        assert_eq!(rig.open_cards(), [long_card("card-2", &names[64..])]);
        assert_eq!(rig.look_at(&names).await, rest);
    }
}

#[tokio::test]
async fn a_long_list_selects_in_request_order_and_signs_in_repository_order() {
    let rig = Rig::new().await;
    let names = long_names(65);
    rig.install(&names);
    let archived = "example-org/archived";
    rig.github
        .change(ONE, |app| app.repos.push((archived.into(), true)));
    let mut requested: Vec<String> = names.iter().rev().cloned().collect();
    requested.insert(1, "example-org/not-installed".into());
    requested.insert(32, archived.into());

    let reply = rig.look_at(&requested).await;
    assert_eq!(reply["repos"][0]["repo"], names[64].as_str());
    let mut expected = ["pending"; 67];
    expected[1] = "not_installed";
    expected[32] = "archived";
    assert_eq!(statuses(&reply), expected);
    assert_eq!(rig.open_cards(), [long_card("card-1", &names[1..])]);

    let reordered: Vec<_> = requested.iter().rev().cloned().collect();
    let kept = rig.look_at(&reordered).await;
    assert_eq!(kept["grant_id"], reply["grant_id"]);
    assert_eq!(rig.open_cards(), [long_card("card-1", &names[1..])]);

    rig.settle("card-1", "answered", Some("allow"));
    rig.pass().await;
    rig.deliver("card-1").await;
    let rest = rig.look_at(&requested).await;
    for status in &mut expected[..66] {
        if *status == "pending" {
            *status = "already_bound";
        }
    }
    assert_eq!(statuses(&rest), expected);
    assert_eq!(rig.open_cards(), [long_card("card-2", &names[..1])]);
    rig.settle("card-2", "answered", Some("decline"));
    rig.pass().await;
    let done = rig.look_at(&requested).await;
    expected[66] = "declined";
    assert_eq!(statuses(&done), expected);
    assert_eq!(done["status"], "none");
}

#[tokio::test]
async fn a_byte_limited_card_keeps_its_prefix_when_a_shorter_waiting_row_moves_first() {
    let rig = Rig::new().await;
    let long = long_names(65);
    let short: Vec<_> = (0..65).map(|n| format!("example-org/s{n:02}")).collect();
    let installed: Vec<_> = long.iter().chain(&short).cloned().collect();
    rig.install(&installed);
    rig.github.change(ONE, |app| {
        app.permissions = json!({
            "contents":"write", "actions":"write", "issues":"write",
            "pull_requests":"write", "metadata":"read"
        });
    });

    // Measure both row sizes with the same grant fields and groups as the card under test.
    rig.look(ONE, &[&short[0], &long[0]]).await;
    let (room, short_cost, long_cost) = {
        let approvals = rig.approvals.lock().unwrap();
        let bytes = URL_SAFE_NO_PAD
            .decode(&approvals.card("card-1").payload)
            .unwrap();
        let payload: Value = serde_json::from_slice(&bytes).unwrap();
        let [short_cost, long_cost] = [0, 1].map(|i| payload["rows"][i].to_string().len() + 1);
        // Charge every row for a comma, then recover the fixed overhead from the two rows.
        (
            65_536 - bytes.len() + short_cost + long_cost,
            short_cost,
            long_cost,
        )
    };
    assert!(short_cost < long_cost);
    let count = room / long_cost;
    assert!(
        (1..64).contains(&count),
        "the byte limit must bind before the row limit"
    );
    // Replace just enough long rows that a short row fits in the remaining space, but a
    // long row still does not.
    let shorter = short_cost
        .saturating_sub(room % long_cost)
        .div_ceil(long_cost - short_cost);
    let mut requested: Vec<_> = long[1..][..count - shorter].iter().rev().cloned().collect();
    requested.extend(short[1..][..shorter].iter().cloned());
    let mut selected = requested.clone();
    selected.sort_unstable();
    requested.extend([long[0].clone(), short[0].clone()]);

    let first = rig.look_at(&requested).await;
    assert_eq!(statuses(&first), vec!["pending"; requested.len()]);
    assert_eq!(rig.open_cards(), [long_card("card-2", &selected)]);
    let grant_id = first["grant_id"].as_str().unwrap();
    let saved: Vec<String> = Connection::open(&rig.path)
        .unwrap()
        .prepare("SELECT repo FROM bot_grant_proposal_repos WHERE grant_id = ?1 ORDER BY repo")
        .unwrap()
        .query_map([grant_id], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(saved, selected);

    requested.rotate_right(1);
    let kept = rig.look_at(&requested).await;
    assert_eq!(kept["grant_id"], grant_id);
    assert_eq!(rig.open_cards(), [long_card("card-2", &selected)]);

    // Without the long waiting row, the same card plus the short row really does fit.
    assert_eq!(requested.pop().as_deref(), Some(long[0].as_str()));
    let grown = rig.look_at(&requested).await;
    assert_ne!(grown["grant_id"], grant_id);
    selected.insert(0, short[0].clone());
    assert_eq!(rig.open_cards(), [long_card("card-3", &selected)]);
}

/// More names than fit on one card are declined, and none of them is asked again.
#[tokio::test]
async fn declined_repositories_beyond_the_first_64_stay_declined() {
    let rig = Rig::new().await;
    let names = long_names(66);
    rig.install(&names);
    for (card, asked) in [("card-1", 0..64), ("card-2", 64..65)] {
        rig.look_at(&names[..65]).await;
        assert_eq!(rig.open_cards(), [long_card(card, &names[asked])]);
        rig.settle(card, "answered", Some("decline"));
        rig.pass().await;
    }
    let none = rig.look_at(&names[..65]).await;
    assert_eq!(none["status"], "none");
    assert_eq!(statuses(&none), ["declined"; 65]);

    let new = rig.look_at(&names).await;
    assert_eq!(statuses(&new)[..65], ["declined"; 65]);
    assert_eq!(statuses(&new)[65], "pending");
    assert_eq!(rig.open_cards(), [long_card("card-3", &names[65..])]);
}

#[tokio::test]
async fn a_full_card_is_replaced_only_when_something_on_it_is_settled() {
    let rig = Rig::new().await;
    let names = long_names(65);
    rig.install(&names);
    let full = rig.look_at(&names[1..]).await;
    assert_eq!(rig.open_cards(), [long_card("card-1", &names[1..])]);

    // The new name comes before all the others.
    let grown = rig.look_at(&names).await;
    assert_eq!(statuses(&grown), ["pending"; 65]);
    assert_eq!(grown["grant_id"], full["grant_id"]);
    assert_eq!(rig.open_cards(), [long_card("card-1", &names[1..])]);

    // A repository of the card is gone, so the next card asks for the first 64 that are left.
    let left = &names[..64];
    let replaced = rig.look_at(left).await;
    assert_ne!(replaced["grant_id"], full["grant_id"]);
    assert_eq!(rig.open_cards(), [long_card("card-2", left)]);
}

#[tokio::test]
async fn a_list_may_have_1000_repositories_and_not_1001() {
    let rig = Rig::new().await;
    let names = long_names(1_001);
    rig.install(&names[..1_000]);
    let reply = rig.look_at(&names[..1_000]).await;
    assert_eq!(statuses(&reply), ["pending"; 1_000]);
    assert_eq!(rig.open_cards(), [long_card("card-1", &names[..64])]);

    let (kind, body) = rig
        .call_as(
            plexus(),
            OP,
            json!({"agent_id":ONE.agent, "app_id":ONE.app_id, "app_slug":ONE.slug, "repos":names}),
        )
        .await;
    assert_eq!(
        (kind, &body["code"]),
        (FrameType::Error, &json!("invalid_params"))
    );
}

/// The longest list that the parameters allow gets its answer, and neither it nor the longest
/// possible answer comes near the smaller of the two frame limits.
#[tokio::test]
async fn the_longest_list_and_its_longest_answer_fit_in_a_frame() {
    let long = |letter: &str, length: usize| letter.repeat(length);
    // The parameters allow a longer account name than GitHub does.
    let names: Vec<String> = (0..MAX_INSTALLATION_REPOSITORIES)
        .map(|n| {
            format!(
                "{}/{}{n:04}",
                long("o", REPO_PART_LENGTH_LIMIT),
                long("r", REPO_PART_LENGTH_LIMIT - 4)
            )
        })
        .collect();
    let rig = Rig::new().await;
    let refused = rig.look_at(&names).await;
    assert_eq!(statuses(&refused), vec!["not_installed"; names.len()]);

    let (agent, slug) = (long("a", AGENT_ID_LENGTH_LIMIT), long("s", 100));
    assert!(valid_bot(&agent, i64::MAX, &slug) && !valid_bot(&agent, 1, &long("s", 101)));
    let request = json!({"method":OP, "params":{
        "agent_id":agent, "app_id":i64::MAX, "app_slug":slug, "repos":names,
    }});
    let longest = |name: &String| {
        [
            Status::Pending,
            Status::AlreadyBound,
            Status::Declined,
            Status::NotInstalled,
            Status::Archived,
            Status::Unsupported,
            Status::BoundToOtherAgent,
            Status::PendingOtherAgent,
        ]
        .map(|status| repository_reply(name, status))
        .into_iter()
        .max_by_key(|entry| entry.to_string().len())
        .unwrap()
    };
    let id = long("i", 64);
    let answer = json!({"result":{
        "status":"pending", "proposal_id":id, "grant_id":id, "card_id":id,
        "repos":names.iter().map(longest).collect::<Vec<_>>(),
    }});
    assert!(answer.to_string().len() > refused.to_string().len());
    for (frame, body) in [("request", request), ("answer", answer)] {
        let bytes = body.to_string().len();
        assert!(
            bytes < subc_protocol::MAX_DELIVERED_FRAME_LEN / 8,
            "{frame}: {bytes}"
        );
    }
}

#[tokio::test]
async fn bad_lists_are_invalid_params() {
    let rig = Rig::new().await;
    let with = |field: &str, value: Value| {
        let mut params = params(ONE, &[ALPHA]);
        params[field] = value;
        params
    };
    let mut missing = params(ONE, &[]);
    missing.as_object_mut().unwrap().remove("repos");
    for bad in [
        params(ONE, &[ALPHA, "Example-Org/Alpha"]),
        params(ONE, &["example-org"]),
        params(ONE, &["example-org/.."]),
        params(ONE, &["example-org/a/b"]),
        with("repos", json!([1])),
        with("repo", json!(ALPHA)),
        with("app_id", json!(0)),
        with("app_slug", json!("Not A Slug")),
        with("agent_id", json!("bad/id")),
        json!([ONE.agent, ONE.app_id, ONE.slug, []]),
        missing,
    ] {
        let (kind, body) = rig.call_as(plexus(), OP, bad.clone()).await;
        assert_eq!(kind, FrameType::Error, "{bad}: {body}");
        assert_eq!(body["code"], "invalid_params");
        assert!(body.get("class").is_none());
    }
    assert_eq!(rig.card_rows(), 0);
}

#[tokio::test]
async fn only_service_connections_reaches_the_operation_and_only_in_grants_mode() {
    let rig = Rig::new().await;
    let unknown = rig
        .call_as(
            reserved("aft"),
            "credential.get",
            json!({"handle":"unknown"}),
        )
        .await;
    let nobody = crate::federation::ingress::ScopedCaller::hand_only(None);
    for caller in [
        RouteCaller::Principal(nobody),
        reserved("aft"),
        reserved("prefrontal"),
        RouteCaller::Refused,
        RouteCaller::Phone("a".repeat(64).into()),
    ] {
        // The same answer as for an unknown id, although the parameters are malformed.
        assert_eq!(
            rig.call_as(caller, OP, json!({"bad":"shape"})).await,
            unknown
        );
    }
}
