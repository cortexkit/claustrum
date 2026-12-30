//! The Permissions page's separate bot permission rows, and the lists and removals
//! that Approvals replays.

use std::{fs, path::Path};

use credentials_core::store::{
    fleet_records::LocalRevokeSubmission,
    grant_revoke::{GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke},
};

use super::*;

const MAIN: &str =
    "fleet:agent:agent_example_one|bot:github_app:20418|repository:github:example-org/alpha";
const MAIN_KEY: &str =
    "agent:agent_example_one|bot:github_app:20418|repository:github:example-org/alpha";
const START_ID: &str = "fleet:agent:agent_example_one|bot:github_app:20418|repository:github:example-org/alpha#github.group.start_runs";
const DELETE_ID: &str = "fleet:agent:agent_example_one|bot:github_app:20418|repository:github:example-org/alpha#github.group.delete_comments";
const DELETE: &str = "Delete harmful comments from strangers";
const LABEL_ID: &str = "fleet:agent:agent_example_one|bot:github_app:20418|repository:github:example-org/alpha#github.group.label_issues";
const LABEL: &str = "Set labels on other people's issues";

/// A removal that Approvals sends over the message bus.
#[derive(Clone, Copy)]
struct Event<'a> {
    revoke_id: &'a str,
    id: &'a str,
    requested_at_ms: i64,
    /// The grant that the page named, for a removal on all computers.
    all_computers: Option<&'a str>,
}

impl Event<'_> {
    fn body(&self) -> Value {
        let mut body = json!({
            "revoke_id":self.revoke_id, "module":"claustrum", "grant_id":self.id,
            "requested_at_ms":self.requested_at_ms,
        });
        if let Some(grant_id) = self.all_computers {
            body["fleet"] =
                json!({"scope":"all_computers", "grant_id":grant_id, "row_key":MAIN_KEY});
        }
        body
    }
}

impl Rig {
    /// Read, Change and Send accepted at `NOW`, the two newer groups at `LATER`.
    async fn with_both_grants() -> Self {
        let rig = Self::upgraded(&[(ONE, &[ALPHA])]).await;
        rig.groups().await;
        rig.approve("card-2").await;
        rig
    }

    async fn rows(&self) -> Vec<(String, String)> {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        self.permissions()
            .await
            .iter()
            .map(|row| (text(&row["id"]), text(&row["scope_label"])))
            .collect()
    }

    fn unsigned_removals(&self) -> Vec<Value> {
        // Removals by call are built once the vault knows this computer's id.
        self.store
            .prepare_local_fleet_revokes(GRANT_MACHINE)
            .unwrap();
        let mut found = Vec::new();
        let mut after = String::new();
        while let Some(next) = self
            .store
            .next_local_fleet_revoke(GRANT_MACHINE, &after)
            .unwrap()
        {
            after = next.record_id;
            found.push(next.record_json);
        }
        let accepted = self.accepted_grants();
        found.sort_by_key(|record| {
            let first = record["cancels"][0]["grant_id"].as_str().unwrap();
            accepted.iter().position(|id| id == first)
        });
        found
    }

    fn event(&self, event: Event<'_>) -> Value {
        self.event_and_removals(event).0
    }

    /// Apply a removal event, let Connected Devices take what there is to sign, and return
    /// the vault's confirmation and the removals it hands over for signing.
    fn event_and_removals(&self, event: Event<'_>) -> (Value, Vec<Value>) {
        let request = GrantRevokeRequest {
            account: "acct",
            revoke_id: event.revoke_id,
            module: "claustrum",
            grant_id: event.id,
            granted_at_ms: None,
            requested_at_ms: event.requested_at_ms,
            device_checked: false,
            fleet: event.all_computers.map(|grant_id| ReviewedGrantRevoke {
                grant_id,
                row_key: MAIN_KEY,
                fleet_id: None,
            }),
        };
        let apply = || {
            self.store
                .apply_grant_revoke(&request, Some(GRANT_MACHINE))
                .unwrap()
        };
        let mut result = apply();
        let removals = self.unsigned_removals();
        if result == GrantRevokeApplication::AwaitingProof {
            for record in &removals {
                let id = record["id"].as_str().unwrap();
                self.store
                    .finish_local_fleet_revoke_fixture(id, LocalRevokeSubmission::Accepted)
                    .unwrap();
            }
            self.store.finalize_pending_grant_revokes().unwrap();
            result = apply();
        }
        let GrantRevokeApplication::Confirmed(confirmation) = result else {
            panic!("unconfirmed: {result:?}")
        };
        (
            serde_json::from_slice(&confirmation.bytes).unwrap(),
            removals,
        )
    }
}

fn main_row(label: &str) -> (String, String) {
    (MAIN.into(), label.into())
}

fn all_rows() -> [(String, String); 2] {
    [
        main_row(&format!("Read, Change, Send, {RUNS}")),
        (START_ID.into(), START.into()),
    ]
}

#[tokio::test]
async fn permissions_start_row_has_its_own_time_and_no_fleet_member() {
    let rig = Rig::with_both_grants().await;
    assert_eq!(rig.rows().await, all_rows());
    let listed = rig.permissions().await;
    let newest = rig.accepted_grants()[1].clone();
    assert_eq!(listed[0]["fleet"]["grant_id"], newest);
    assert_eq!(
        listed[1],
        json!({
            "module":"claustrum", "id":START_ID, "agent_id":ONE.agent,
            "holder":{"kind":"agent", "agent_id":ONE.agent},
            "subject_label":format!("{} in {ALPHA}", ONE.slug),
            "scope_label":START, "scope":"fleet-grant", "granted_at_ms":LATER,
            "service":"github", "ends_with_row":MAIN,
        })
    );
}

impl Rig {
    /// The ids of the accepted grants, oldest first.
    fn accepted_grants(&self) -> Vec<String> {
        Connection::open(&self.path)
            .unwrap()
            .prepare("SELECT grant_id FROM fleet_accepted_grants ORDER BY accepted_at_ms")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

/// Removing only the row for starting keeps repeating, and the vault doesn't ask for it at
/// its next look.
#[tokio::test]
async fn removing_the_permissions_start_row_keeps_repeating_and_is_a_no() {
    for by_event in [false, true] {
        let rig = Rig::with_both_grants().await;
        if by_event {
            let confirmation = rig.event(Event {
                revoke_id: "rvk_start",
                id: START_ID,
                requested_at_ms: LATER,
                all_computers: None,
            });
            assert_eq!(confirmation["outcome"], "revoked");
        } else {
            assert_eq!(rig.remove(START_ID).await, json!({"outcome":"revoked"}));
        }
        assert_eq!(rig.rows().await, all_rows()[..1]);
        let newest = rig.accepted_grants()[1].clone();
        assert_eq!(
            rig.unsigned_removals()[0]["cancels"],
            json!([{"grant_id":newest, "row_key":MAIN_KEY, "action_id":"github.actions.workflow.dispatch"}])
        );
        rig.at(LATER + HOUR_MS);
        assert_eq!(rig.groups().await, none(), "by event: {by_event}");
        assert_eq!(rig.open_cards(), []);

        // The way back: remove the bot's row, and approve the card that follows.
        assert_eq!(rig.remove(MAIN).await, json!({"outcome":"revoked"}));
        assert_eq!(rig.rows().await, []);
        let asked = rig.look(ONE, &[ALPHA]).await;
        rig.approve(asked["card_id"].as_str().unwrap()).await;
        assert_eq!(rig.rows().await, all_rows());
    }
}

/// The page names only the newest grant, and a removal by event compares each grant's own
/// acceptance.
#[tokio::test]
async fn removing_the_permissions_main_row_by_event_ends_every_grant_accepted_before_it() {
    let rig = Rig::with_both_grants().await;
    let newest = rig.accepted_grants()[1].clone();
    for (revoke_id, id) in [("rvk_early", MAIN), ("rvk_early_start", START_ID)] {
        let early = Event {
            revoke_id,
            id,
            requested_at_ms: NOW - 1,
            all_computers: None,
        };
        assert_eq!(rig.event(early)["outcome"], "kept_regranted");
    }
    assert_eq!(rig.rows().await, all_rows());
    let all = Event {
        revoke_id: "rvk_all",
        id: MAIN,
        requested_at_ms: LATER,
        all_computers: Some(&newest),
    };
    let confirmation = rig.event(all);
    assert_eq!(confirmation["outcome"], "revoked");
    assert!(confirmation["fleet_revoke"]["id"].is_string());
    assert_eq!(rig.rows().await, []);

    // Asked for between the two approvals: only the first grant ends.
    for all_computers in [false, true] {
        let rig = Rig::with_both_grants().await;
        let first = rig.accepted_grants()[0].clone();
        let late = Event {
            revoke_id: "rvk_late",
            id: MAIN,
            requested_at_ms: LATER - 1,
            all_computers: all_computers.then_some(&first),
        };
        assert_eq!(rig.event(late)["outcome"], "revoked");
        assert_eq!(
            rig.rows().await,
            [main_row(RUNS), (START_ID.into(), START.into())]
        );
    }
}

/// Records requests and replies. Random ids and the digests that depend on them become
/// counters, and the wall-clock time of applying an event becomes a fixed one.
struct Recorder {
    cases: Vec<Value>,
    fixed: Vec<(String, String)>,
    removal_at_ms: i64,
}

impl Recorder {
    fn after(approval_ms: i64) -> Self {
        Self {
            cases: Vec::new(),
            fixed: Vec::new(),
            removal_at_ms: approval_ms + 1_000,
        }
    }

    async fn list(&mut self, rig: &Rig, case: &str) {
        self.provider_call(rig, case, "permissions.list", json!({}))
            .await;
    }

    async fn remove(&mut self, rig: &Rig, case: &str, id: &str) {
        let earlier = rig.unsigned_removals().len();
        self.provider_call(rig, case, "permissions.revoke", json!({"id":id}))
            .await;
        let removals = rig.unsigned_removals().split_off(earlier);
        self.sign(removals);
    }

    async fn provider_call(&mut self, rig: &Rig, case: &str, method: &str, params: Value) {
        let (kind, body) = rig
            .call_as(reserved("cingulate"), method, params.clone())
            .await;
        assert_eq!(kind, FrameType::Response);
        self.push(json!({
            "case":case, "request":{"method":method, "params":params}, "reply":body,
        }));
    }

    fn event(&mut self, rig: &Rig, case: &str, event: Event<'_>) {
        let (mut confirmation, removals) = rig.event_and_removals(event);
        confirmation["applied_at_ms"] = json!(self.removal_at_ms);
        self.push(json!({"case":case, "event":event.body(), "confirmation":confirmation}));
        self.sign(removals);
    }

    /// Add the removals that the vault hands to Connected Devices for signing.
    fn sign(&mut self, mut removals: Vec<Value>) {
        // Two actions of the same grant have random record ids. Compare by
        // action within a grant, not by the order the ids happened to get.
        removals.sort_by_key(|r| r["cancels"][0]["action_id"].as_str().map(str::to_owned));
        for removal in &mut removals {
            removal["issued_at_ms"] = json!(self.removal_at_ms);
        }
        let mut last = self.cases.pop().unwrap();
        last["signed_removals"] = json!(removals);
        self.push(last);
    }

    fn push(&mut self, case: Value) {
        self.fix(&case);
        let mut text = case.to_string();
        for (id, fixed) in &self.fixed {
            text = text.replace(id, fixed);
        }
        self.cases.push(serde_json::from_str(&text).unwrap());
    }

    fn fix(&mut self, value: &Value) {
        match value {
            Value::Object(members) => members.values().for_each(|value| self.fix(value)),
            Value::Array(items) => items.iter().for_each(|value| self.fix(value)),
            Value::String(text) => {
                let random = matches!(text.len(), 32 | 64)
                    && text.bytes().all(|b| b.is_ascii_hexdigit())
                    && ![GRANT_FLEET, GRANT_MACHINE].contains(&text.as_str());
                let known = |(seen, fixed): &(String, String)| seen == text || fixed == text;
                if random && !self.fixed.iter().any(known) {
                    // The leading `c` keeps a counter apart from the fleet and computer ids.
                    let width = text.len() - 1;
                    let count = self.fixed.len() + 1;
                    self.fixed
                        .push((text.clone(), format!("c{count:0width$x}")));
                }
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn permissions_start_row_samples_are_pinned() {
    let mut record = Recorder::after(LATER);
    let rig = Rig::with_both_grants().await;
    record.list(&rig, "list-before").await;
    record.remove(&rig, "remove-start-row", START_ID).await;
    record.list(&rig, "list-after-removing-the-start-row").await;
    record
        .remove(&rig, "remove-start-row-again", START_ID)
        .await;

    let rig = Rig::with_both_grants().await;
    record.remove(&rig, "remove-main-row", MAIN).await;
    record.list(&rig, "list-after-removing-the-main-row").await;

    let rig = Rig::with_both_grants().await;
    let start = Event {
        revoke_id: "rvk_start",
        id: START_ID,
        requested_at_ms: LATER + 1,
        all_computers: None,
    };
    record.event(&rig, "event-start-row", start);
    record.list(&rig, "list-after-event-start-row").await;

    let rig = Rig::with_both_grants().await;
    let main = Event {
        revoke_id: "rvk_main",
        id: MAIN,
        requested_at_ms: LATER + 1,
        all_computers: None,
    };
    record.event(&rig, "event-main-row", main);
    record.list(&rig, "list-after-event-main-row").await;

    let rig = Rig::with_both_grants().await;
    let newest = rig.accepted_grants()[1].clone();
    let all = Event {
        revoke_id: "rvk_all",
        all_computers: Some(&newest),
        ..main
    };
    record.event(&rig, "event-main-row-on-all-computers", all);
    record
        .list(&rig, "list-after-event-main-row-on-all-computers")
        .await;

    let rig = Rig::with_both_grants().await;
    let gone = "f".repeat(32);
    let gone = Event {
        revoke_id: "rvk_gone",
        all_computers: Some(&gone),
        ..main
    };
    record.event(&rig, "event-names-a-grant-that-is-gone", gone);
    record
        .list(&rig, "list-after-event-names-a-grant-that-is-gone")
        .await;

    let rig = Rig::with_both_grants().await;
    let first = rig.accepted_grants()[0].clone();
    let between = Event {
        revoke_id: "rvk_between",
        requested_at_ms: LATER - 1,
        all_computers: Some(&first),
        ..main
    };
    record.event(&rig, "event-asked-before-the-second-approval", between);
    record
        .list(&rig, "list-after-event-asked-before-the-second-approval")
        .await;

    pin("permissions-start-row-v1", &record.cases);
}

#[tokio::test]
async fn six_and_seven_groups_fill_the_first_card_by_size_before_the_row_limit() {
    check_card_size("read", &["Change", LABEL, "Read", "Send", START, RUNS]).await;
    check_card_size(
        "write",
        &["Change", DELETE, LABEL, "Read", "Send", START, RUNS],
    )
    .await;
}

async fn check_card_size(pulls: &str, expected: &[&str]) {
    let rig = Rig::new().await;
    let repos = long_names(65);
    rig.install(&repos);
    rig.github.change(ONE, |app| {
        app.permissions["pull_requests"] = json!(pulls);
        for scope in ["issues", "actions"] {
            app.permissions[scope] = json!("write");
        }
    });
    let asked = rig.look_at(&repos).await;
    assert_eq!(statuses(&asked), ["pending"; 65]);
    let labels = rig.labels("card-1");
    let count = labels.len();
    assert!((33..64).contains(&count));
    assert_eq!(rig.open_cards(), [long_card("card-1", &repos[..count])]);
    // These names are all the same length. One more row must cross the actual
    // byte limit; a smaller fixed cap would make people answer extra cards.
    let payload = URL_SAFE_NO_PAD
        .decode(&rig.approvals.lock().unwrap().card("card-1").payload)
        .unwrap();
    let decoded: Value = serde_json::from_slice(&payload).unwrap();
    let one_more = 1 + serde_json::to_vec(&decoded["rows"][0]).unwrap().len();
    assert!(payload.len() <= 65_536 && payload.len() + one_more > 65_536);
    for (_, groups) in labels {
        assert_eq!(groups, expected);
    }
    assert_eq!(rig.look_at(&repos).await, asked);
    assert_eq!(rig.open_cards(), [long_card("card-1", &repos[..count])]);
    rig.approve("card-1").await;
    let rest = rig.look_at(&repos).await;
    assert_eq!(statuses(&rest)[..count], vec!["already_bound"; count]);
    assert_eq!(statuses(&rest)[count..], vec!["pending"; 65 - count]);
    assert_eq!(rig.open_cards(), [long_card("card-2", &repos[count..])]);
    rig.approve("card-2").await;
    assert_eq!(statuses(&rig.look_at(&repos).await), ["already_bound"; 65]);
    assert!(rig.open_cards().is_empty());
}

#[tokio::test]
async fn the_first_bot_card_shows_comment_deletion_only_with_both_writes() {
    for (issues, pulls) in [("write", "read"), ("read", "write"), ("write", "write")] {
        let rig = Rig::new().await;
        rig.github.change(ONE, |app| {
            app.permissions["issues"] = json!(issues);
            app.permissions["pull_requests"] = json!(pulls);
            app.permissions["actions"] = json!("write");
        });
        rig.look(ONE, &[ALPHA]).await;
        let mut labels = vec!["Change", "Read", "Send", START, RUNS];
        let can_delete = issues == "write" && pulls == "write";
        if issues == "write" {
            labels.insert(1, LABEL);
        }
        if can_delete {
            labels.insert(1, DELETE);
        }
        assert_eq!(
            rig.labels("card-1"),
            [(
                ALPHA.into(),
                labels.into_iter().map(str::to_owned).collect()
            )]
        );
        rig.approve("card-1").await;
        assert_eq!(
            rig.permissions()
                .await
                .iter()
                .any(|row| row["id"] == LABEL_ID),
            issues == "write"
        );
        assert_eq!(
            rig.permissions()
                .await
                .iter()
                .any(|row| row["id"] == DELETE_ID),
            can_delete
        );
        assert_eq!(rig.groups().await, none());
    }
}

#[tokio::test]
async fn permissions_delete_comments_row_samples_are_pinned() {
    let mut record = Recorder::after(LATER + 3 * HOUR_MS);
    for event in [false, true] {
        let rig = Rig::with_both_grants().await;
        let before = rig.permissions().await;
        let mut at = LATER;
        for (issues, pulls) in [("read", "write"), ("write", "read"), ("write", "write")] {
            at += HOUR_MS;
            rig.at(at);
            rig.github.change(ONE, |app| {
                app.permissions["issues"] = json!(issues);
                app.permissions["pull_requests"] = json!(pulls);
            });
            if issues == "read" {
                assert_eq!(rig.groups().await, none());
            } else if pulls == "read" {
                // Declining the new label permission leaves the original comment-only
                // approval and its published replies unchanged.
                assert_eq!(rig.groups().await, pending("card-3", 1));
                assert_eq!(rig.labels("card-3"), [(ALPHA.into(), vec![LABEL.into()])]);
                rig.settle("card-3", "answered", Some("decline"));
                rig.pass().await;
                assert_eq!(rig.groups().await, none());
            }
        }
        assert_eq!(rig.groups().await, pending("card-4", 1));
        assert_eq!(rig.labels("card-4"), [(ALPHA.into(), vec![DELETE.into()])]);
        assert_eq!(rig.permissions().await, before);
        rig.approve("card-4").await;
        let rows = rig.permissions().await;
        assert_eq!(rows.len(), 3);
        let separate = rows.iter().find(|row| row["id"] == DELETE_ID).unwrap();
        assert_eq!(separate["granted_at_ms"], at);
        assert!(separate.get("fleet").is_none());
        assert_eq!(
            separate["subject_label"],
            format!("example-one-alfonso in {ALPHA}")
        );
        assert_eq!(separate["scope_label"], DELETE);
        assert_eq!(rig.groups().await, none());
        if event {
            record.list(&rig, "before-event").await;
            record.event(
                &rig,
                "event-delete-comments",
                Event {
                    revoke_id: "rvk_comments",
                    id: DELETE_ID,
                    requested_at_ms: at + 1,
                    all_computers: None,
                },
            );
        } else {
            record.list(&rig, "before-remove").await;
            record
                .remove(&rig, "remove-delete-comments", DELETE_ID)
                .await;
        }
        let removals = record.cases.last().unwrap()["signed_removals"]
            .as_array()
            .unwrap();
        assert_eq!(removals.len(), 2);
        for (removal, action) in removals
            .iter()
            .zip(["comment_delete", "review_comment_delete"])
        {
            assert_eq!(removal["cancels"].as_array().unwrap().len(), 1);
            assert_eq!(removal["cancels"][0]["action_id"], action);
            assert_eq!(removal["cancels"][0]["row_key"], MAIN_KEY);
        }
        assert_eq!(rig.permissions().await, before);
        assert_eq!(
            rig.groups().await,
            none(),
            "removal must not refile the card"
        );
        record
            .list(&rig, if event { "after-event" } else { "after-remove" })
            .await;
    }
    pin("permissions-delete-comments-v1", &record.cases);
}

#[tokio::test]
async fn issue_labels_are_offered_on_one_card_across_bots_and_not_granted_by_filing() {
    let rig = Rig::upgraded(&[(ONE, &[ALPHA, BETA]), (TWO, &[GAMMA])]).await;
    assert_eq!(rig.groups().await, pending("card-3", 3));
    rig.approve("card-3").await;
    let before = rig.permissions().await;
    for bot in [ONE, TWO] {
        rig.github.change(bot, |app| {
            app.permissions["issues"] = json!("write");
            app.permissions["pull_requests"] = json!("read");
        });
    }
    rig.at(LATER + HOUR_MS);
    assert_eq!(rig.groups().await, pending("card-4", 3));
    assert_eq!(
        rig.labels("card-4"),
        [ALPHA, BETA, GAMMA].map(|repo| (repo.into(), vec![LABEL.into()]))
    );
    assert_eq!(rig.open_cards().len(), 1);
    assert_eq!(rig.permissions().await, before);
    rig.settle("card-4", "answered", Some("decline"));
    rig.pass().await;
    rig.at(LATER + 2 * HOUR_MS);
    assert_eq!(rig.groups().await, none());
    assert_eq!(rig.permissions().await, before);
}

#[tokio::test]
async fn permissions_issue_labels_have_their_own_card_row_and_cancellation() {
    for event in [false, true] {
        let rig = Rig::with_both_grants().await;
        let before = rig.permissions().await;
        let at = LATER + HOUR_MS;
        rig.at(at);
        rig.github.change(ONE, |app| {
            app.permissions["issues"] = json!("write");
            app.permissions["pull_requests"] = json!("read");
        });
        assert_eq!(rig.groups().await, pending("card-3", 1));
        assert_eq!(rig.labels("card-3"), [(ALPHA.into(), vec![LABEL.into()])]);
        assert_eq!(rig.permissions().await, before);
        rig.approve("card-3").await;
        let rows = rig.permissions().await;
        assert_eq!(rows.len(), before.len() + 1);
        let row = rows.iter().find(|row| row["id"] == LABEL_ID).unwrap();
        assert_eq!(row["scope_label"], LABEL);
        assert_eq!(row["subject_label"], format!("{} in {ALPHA}", ONE.slug));
        assert!(row.get("fleet").is_none());
        assert_eq!(rig.groups().await, none());
        let removals = if event {
            let (reply, removals) = rig.event_and_removals(Event {
                revoke_id: "rvk_label",
                id: LABEL_ID,
                requested_at_ms: at + 1,
                all_computers: None,
            });
            assert_eq!(reply["outcome"], "revoked");
            removals
        } else {
            assert_eq!(rig.remove(LABEL_ID).await, json!({"outcome":"revoked"}));
            rig.unsigned_removals()
        };
        assert_eq!(removals.len(), 1);
        assert_eq!(
            removals[0]["cancels"],
            json!([{
                "grant_id":rig.accepted_grants()[2], "row_key":MAIN_KEY, "action_id":"issue_label"
            }])
        );
        assert_eq!(rig.permissions().await, before);
        assert_eq!(rig.groups().await, none());
    }
}

#[tokio::test]
async fn permissions_github_links_samples_are_pinned() {
    let mut record = Recorder::after(LATER + HOUR_MS);
    for remove_extra in [false, true] {
        let rig = Rig::with_both_grants().await;
        rig.at(LATER + HOUR_MS);
        rig.github.change(ONE, |app| {
            app.permissions["issues"] = json!("write");
            app.permissions["pull_requests"] = json!("write");
        });
        assert_eq!(rig.groups().await, pending("card-3", 1));
        rig.approve("card-3").await;
        let rows = rig.permissions().await;
        assert_eq!(rows.len(), 4);
        for (row, id) in rows.iter().zip([MAIN, DELETE_ID, LABEL_ID, START_ID]) {
            assert_eq!(row["id"], id);
            assert_eq!(row["service"], "github");
            assert_eq!(
                row.get("ends_with_row"),
                (id != MAIN).then_some(&json!(MAIN))
            );
        }
        if remove_extra {
            record.list(&rig, "before-extra").await;
            record.remove(&rig, "revoke-extra", DELETE_ID).await;
            assert_eq!(
                record.cases.last().unwrap()["reply"]["result"],
                json!({"outcome":"revoked"})
            );
            record.list(&rig, "after-extra").await;
            assert_eq!(rig.permissions().await.len(), 3);
            let reply = rig.remove(MAIN).await;
            assert_eq!(
                reply,
                json!({"outcome":"revoked","ended":[START_ID,LABEL_ID]})
            );
        } else {
            record.list(&rig, "before-main").await;
            record.remove(&rig, "revoke-main", MAIN).await;
            assert_eq!(
                record.cases.last().unwrap()["reply"]["result"],
                json!({"outcome":"revoked","ended":[START_ID,DELETE_ID,LABEL_ID]})
            );
            record.list(&rig, "after-main").await;
        }
        assert!(rig.permissions().await.is_empty());
        assert_eq!(rig.remove(MAIN).await, json!({"outcome":"not_found"}));
    }
    pin("permissions-github-links-v1", &record.cases);
}

fn pin(directory: &str, cases: &[Value]) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(directory);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!(
        "{}  cases.json\n",
        credentials_core::agent_policy::policy_sha256(bytes.as_bytes())
    );
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(dir.join("cases.json"), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join("cases.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
