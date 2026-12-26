use super::*;
use crate::manifest_propose::groups::OP as GROUPS;

#[path = "manifest_propose_groups_samples.rs"]
mod samples;
#[path = "permissions_start_row_tests.rs"]
mod start_row;

const RUNS: &str = "Cancel and repeat test runs";
const START: &str = "Start test runs and releases";
const LATER: i64 = NOW + HOUR_MS;

impl Rig {
    async fn groups(&self) -> Value {
        let (kind, body) = self.call_as(plexus(), GROUPS, json!({})).await;
        assert_eq!(kind, FrameType::Response, "{body}");
        body["result"].clone()
    }

    fn set_actions(&self, bot: TestBot, level: &str) {
        self.github
            .change(bot, |app| app.permissions["actions"] = json!(level));
    }

    fn installation_reads(&self) -> usize {
        *self.github.installation_reads.lock().unwrap()
    }

    /// The person approves the newest card, and its signed record arrives.
    async fn approve(&self, card: &str) {
        self.settle(card, "answered", Some("allow"));
        self.deliver(card).await;
    }

    /// A bot that got Read, Change and Send for these repositories before the other groups
    /// existed.
    async fn with_old_permission(&self, bot: TestBot, repos: &[&str]) {
        let asked = self.look(bot, repos).await;
        self.approve(asked["card_id"].as_str().unwrap()).await;
    }

    /// Bots with old permissions whose Apps have got `actions: write` since.
    async fn upgraded(bots: &[(TestBot, &[&str])]) -> Self {
        let rig = Self::new().await;
        for (bot, repos) in bots {
            rig.with_old_permission(*bot, repos).await;
        }
        for (bot, _) in bots {
            rig.set_actions(*bot, "write");
        }
        rig.at(LATER);
        rig
    }

    fn labels(&self, card: &str) -> Vec<(String, Vec<String>)> {
        self.approvals.lock().unwrap().card(card).labels()
    }

    async fn permissions(&self) -> Vec<Value> {
        let caller = reserved("cingulate");
        let (_, body) = self.call_as(caller, "permissions.list", json!({})).await;
        body["result"]["grants"].as_array().unwrap().clone()
    }

    async fn remove(&self, id: &str) -> Value {
        let caller = reserved("cingulate");
        let (_, body) = self
            .call_as(caller, "permissions.revoke", json!({"id":id}))
            .await;
        body["result"].clone()
    }

    async fn bindings(&self) -> Value {
        let (_, body) = self.call_as(plexus(), "bot_grants.active", json!({})).await;
        body["result"].clone()
    }
}

fn pending(card: &str, rows: usize) -> Value {
    json!({"status":"pending", "card_id":card, "rows":rows})
}

fn none() -> Value {
    json!({"status":"none", "rows":0})
}

fn both(repo: &str) -> (String, Vec<String>) {
    (repo.into(), vec![START.into(), RUNS.into()])
}

#[tokio::test]
async fn manifest_propose_groups_asks_for_all_bots_on_one_card_with_only_the_new_groups() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA, BETA]), (TWO, &[GAMMA])]).await;
    assert_eq!(rig.groups().await, pending("card-3", 3));
    assert_eq!(rig.labels("card-3"), [both(ALPHA), both(BETA), both(GAMMA)]);
    assert_eq!(rig.open_cards().len(), 1);

    // The same call again, also when it reads GitHub again: the same card.
    assert_eq!(rig.groups().await, pending("card-3", 3));
    rig.at(LATER + HOUR_MS);
    assert_eq!(rig.groups().await, pending("card-3", 3));
    assert_eq!(rig.approvals.lock().unwrap().cards.len(), 3);
}

#[tokio::test]
async fn manifest_propose_groups_asks_nothing_for_an_installation_without_the_permission() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[GAMMA])]).await;
    rig.set_actions(TWO, "read");
    assert_eq!(rig.groups().await, pending("card-3", 1));
    assert_eq!(rig.labels("card-3"), [both(ALPHA)]);

    // A bot whose App is no longer installed or is suspended can't use a group either.
    rig.github.change(ONE, |app| app.suspended = true);
    rig.at(LATER + HOUR_MS);
    assert_eq!(rig.groups().await, none());
    assert_eq!(rig.open_cards(), []);
}

#[tokio::test]
async fn manifest_propose_groups_replaces_the_card_when_a_bot_is_added() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    assert_eq!(rig.groups().await, pending("card-2", 1));
    rig.at(NOW);
    rig.with_old_permission(TWO, &[GAMMA]).await;
    rig.set_actions(TWO, "write");
    rig.at(LATER + 1);
    assert_eq!(rig.groups().await, pending("card-4", 2));
    assert_eq!(rig.open_cards(), [card("card-4", &[ALPHA, GAMMA])]);
    assert_eq!(
        rig.approvals.lock().unwrap().card("card-2").state,
        "withdrawn"
    );
}

#[tokio::test]
async fn the_database_allows_one_open_card_for_new_groups() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    let copy = Connection::open(&rig.path).unwrap().execute(
        "INSERT INTO bot_grant_proposals (proposal_id, grant_id, record_bytes, payload_bytes,
            deliver_until_ms, filing, card_state, state)
         SELECT 'copy', 'copy', record_bytes, payload_bytes, deliver_until_ms, 'pending', 'none',
            'pending' FROM bot_grant_proposals WHERE app_id IS NULL",
        [],
    );
    assert!(copy.unwrap_err().to_string().contains("UNIQUE"));
}

#[tokio::test]
async fn manifest_propose_groups_never_asks_again_for_a_declined_group() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[GAMMA])]).await;
    rig.groups().await;
    rig.settle("card-3", "answered", Some("decline"));
    rig.pass().await;
    assert_eq!(rig.groups().await, none());

    // Another repository is asked alone.
    rig.with_old_permission_now(ONE, BETA).await;
    let asked = rig.groups().await;
    let card = asked["card_id"].as_str().unwrap();
    assert_eq!(rig.labels(card), [both(BETA)]);
}

impl Rig {
    /// Give a bot Read, Change and Send for one more repository, whatever its App can do.
    async fn with_old_permission_now(&self, bot: TestBot, repo: &str) {
        self.set_actions(bot, "read");
        self.with_old_permission(bot, &[repo]).await;
        self.set_actions(bot, "write");
        let now = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.get().unwrap();
        self.at(now + HOUR_MS);
    }
}

#[tokio::test]
async fn a_yes_to_new_groups_leaves_the_first_grant_and_one_binding_for_each_bot() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[GAMMA])]).await;
    let before = rig.bindings().await;
    rig.groups().await;
    rig.approve("card-3").await;
    assert_eq!(rig.groups().await, none());

    let grants: i64 = Connection::open(&rig.path)
        .unwrap()
        .query_row("SELECT count(*) FROM fleet_accepted_grants", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(grants, 3, "the first two grants are still there");
    // The view for routing has no groups. A second grant neither repeats a bot or a
    // repository there nor changes the view.
    assert_eq!(rig.bindings().await, before);
    assert_eq!(
        before["bindings"],
        json!([
            {"service":"github", "agent":ONE.agent, "identity":"github_app:example-one-alfonso", "resources":[ALPHA]},
            {"service":"github", "agent":TWO.agent, "identity":"github_app:example-two-alfonso", "resources":[GAMMA]},
        ])
    );
    let labels: Vec<_> = rig
        .permissions()
        .await
        .iter()
        .map(|row| row["scope_label"].clone())
        .collect();
    let text = json!(labels).to_string();
    for label in ["Read, Change, Send", RUNS, START] {
        assert_eq!(text.matches(label).count(), 2, "{label}: {text}");
    }
    let covered = rig.look(ONE, &[ALPHA]).await;
    assert_eq!(statuses(&covered), ["already_bound"]);
}

#[tokio::test]
async fn an_answered_group_card_stays_until_its_record_arrives() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    rig.settle("card-2", "answered", Some("allow"));
    rig.pass().await;
    rig.with_old_permission_now(TWO, GAMMA).await;
    assert_eq!(rig.groups().await, pending("card-2", 1));
    rig.at(LATER);
    rig.deliver("card-2").await;
    rig.at(LATER + HOUR_MS);
    let asked = rig.groups().await;
    assert_eq!(
        rig.labels(asked["card_id"].as_str().unwrap()),
        [both(GAMMA)]
    );
}

#[tokio::test]
async fn manifest_propose_groups_reads_each_installation_once_an_hour() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[GAMMA])]).await;
    let start = rig.installation_reads();
    for (at, reads) in [
        (LATER, 2),
        (LATER, 2),
        (LATER + HOUR_MS - 1, 2),
        (LATER + HOUR_MS, 4),
    ] {
        rig.at(at);
        assert_eq!(rig.groups().await, pending("card-3", 2));
        assert_eq!(rig.installation_reads() - start, reads, "at {at}");
    }
    // `manifest.propose_bindings` reads the installation anyway, and its look counts.
    let now = LATER + 2 * HOUR_MS;
    rig.at(now);
    rig.look(ONE, &[ALPHA]).await;
    let after_look = rig.installation_reads();
    rig.groups().await;
    assert_eq!(
        rig.installation_reads() - after_look,
        1,
        "only the other bot"
    );
}

#[tokio::test]
async fn a_failed_installation_read_counts_for_five_minutes_and_keeps_the_rows() {
    const MINUTE_MS: i64 = 60 * 1_000;
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    let down = LATER + HOUR_MS;
    rig.at(down);
    *rig.github.down.lock().unwrap() = true;
    let start = rig.installation_reads();
    for (at, reads) in [
        (down, 1),
        (down + 5 * MINUTE_MS - 1, 1),
        (down + 5 * MINUTE_MS, 2),
    ] {
        rig.at(at);
        assert_eq!(rig.groups().await, pending("card-2", 1), "at {at}");
        assert_eq!(rig.installation_reads() - start, reads, "at {at}");
    }
    // Nothing is asked for a bot whose installation was never read.
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    *rig.github.down.lock().unwrap() = true;
    assert_eq!(rig.groups().await, none());
    *rig.github.down.lock().unwrap() = false;
    rig.at(LATER + 5 * MINUTE_MS);
    assert_eq!(rig.groups().await, pending("card-2", 1));
}

/// One bot with 64 repositories and another with ten: the first 64 rows by bot and name are
/// asked, and the last ten after the answer.
async fn seventy_four_rows() -> Rig {
    let rig = Rig::new().await;
    let names: Vec<String> = (0..74)
        .map(|n| format!("example-org/repo-{n:02}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for (bot, repos) in [(ONE, &names[..64]), (TWO, &names[64..])] {
        rig.github.change(bot, |app| {
            app.repos = repos.iter().map(|&name| (name.into(), false)).collect();
        });
        rig.with_old_permission(bot, repos).await;
        rig.set_actions(bot, "write");
    }
    rig.at(LATER);
    rig
}

#[tokio::test]
async fn a_group_card_holds_64_rows_and_the_rest_waits_for_the_next() {
    let rig = seventy_four_rows().await;
    assert_eq!(rig.groups().await, pending("card-3", 64));
    let asked = rig.open_cards();
    assert_eq!(asked[0].1.len(), 64);

    // One more waiting row doesn't replace a full card that a person may be reading.
    rig.github.change(THREE, |app| {
        app.repos = vec![("example-org/repo-99".into(), false)]
    });
    rig.at(NOW);
    rig.with_old_permission(THREE, &["example-org/repo-99"])
        .await;
    rig.set_actions(THREE, "write");
    rig.at(LATER + 1);
    assert_eq!(rig.groups().await, pending("card-3", 64));
    assert_eq!(rig.open_cards(), asked);

    rig.approve("card-3").await;
    assert_eq!(rig.groups().await["rows"], 11);
}

#[tokio::test]
async fn only_service_connections_reaches_manifest_propose_groups() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    let unknown = json!({"result":{"error":{"code":"not_found", "class":"permanent"}}});
    for caller in [
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(None)),
        reserved("aft"),
        reserved("cingulate"),
        RouteCaller::Refused,
        RouteCaller::Phone("a".repeat(64).into()),
    ] {
        let (_, body) = rig.call_as(caller, GROUPS, json!({"bad":"shape"})).await;
        assert_eq!(body, unknown);
    }
    assert_eq!(rig.open_cards(), []);
    for bad in [json!({"agent_id":ONE.agent}), json!([]), json!(null)] {
        let (kind, body) = rig.call_as(plexus(), GROUPS, bad).await;
        assert_eq!(
            (kind, &body["code"]),
            (FrameType::Error, &json!("invalid_params"))
        );
    }
}

/// Before the switch to fleet permissions only the vault that holds the secrets files cards.
#[tokio::test]
async fn manifest_propose_groups_ignores_the_old_secrets_home_after_the_switch() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    let mode = |mode: &str| {
        rig.execute(&format!(
            "INSERT OR REPLACE INTO settings (name, value, updated_at_ms)
             VALUES ('secrets.home_member', 'fed-computer:{}', 0);
             UPDATE secret_permission_state SET mode = '{mode}'",
            "3".repeat(32)
        ));
    };
    mode("forwarded");
    let elsewhere = rig.groups().await;
    assert_eq!(elsewhere["error"]["code"], "not_found");
    assert_eq!(rig.open_cards(), []);
    mode("fleet");
    assert_eq!(rig.groups().await, pending("card-2", 1));
}

/// A yes must not outlive a permission that was removed while the vault was off.
#[tokio::test]
async fn manifest_propose_groups_waits_while_removals_may_be_on_their_way() {
    let refused = json!({"error":{"code":"grant_revocations_pending", "class":"transient"}});
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    assert_eq!(rig.groups().await, refused);
    assert_eq!(rig.open_cards().len(), 1);

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.execute(&format!(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES ('{GRANT_FLEET}', 1)
         ON CONFLICT(fleet_id) DO UPDATE SET paused = 1"
    ));
    assert_eq!(rig.groups().await, refused);
    assert_eq!(rig.open_cards(), []);
}

/// A bot that is gone takes its rows off the card, and its App key signs no filing.
#[tokio::test]
async fn a_deleted_bot_leaves_the_group_card() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[GAMMA])]).await;
    rig.approvals.lock().unwrap().lose_replies = true;
    rig.groups().await;
    rig.approvals.lock().unwrap().lose_replies = false;
    rig.execute(
        "UPDATE credentials SET state = 'retired' WHERE credential_id = 'github_app:example-two-alfonso'",
    );
    let after = rig.groups().await;
    assert_eq!(after["rows"], 1);
    assert_eq!(rig.open_cards().len(), 1);
    assert_eq!(
        rig.labels(after["card_id"].as_str().unwrap()),
        [both(ALPHA)]
    );
}

/// How a person who said no gets the groups after all: they remove the bot's row on the
/// Permissions page and approve the card for the repository that follows.
#[tokio::test]
async fn removing_the_bots_row_and_approving_its_new_card_brings_declined_groups_back() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    rig.settle("card-2", "answered", Some("decline"));
    rig.pass().await;
    assert_eq!(rig.groups().await, none());

    let id = rig.permissions().await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(rig.remove(&id).await, json!({"outcome":"revoked"}));
    assert_eq!(rig.bindings().await["bindings"], json!([]));
    // Service Connections sees a repository without a permission, and asks as for a new one.
    let asked = rig.look(ONE, &[ALPHA]).await;
    let card = asked["card_id"].as_str().unwrap();
    let groups = &rig.labels(card)[0].1;
    assert!(groups.contains(&RUNS.into()) && groups.contains(&START.into()));
    rig.approve(card).await;
    let labels = json!(rig.permissions().await).to_string();
    assert!(labels.contains(START) && labels.contains(RUNS), "{labels}");
    assert_eq!(rig.groups().await, none());

    // The no is forgotten with that yes: a group that the bot loses later is asked again.
    let declined: i64 = Connection::open(&rig.path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM bot_grant_declined_groups",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(declined, 0);
}
