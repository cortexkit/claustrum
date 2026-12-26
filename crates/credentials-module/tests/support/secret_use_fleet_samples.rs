//! Replies of the real handlers to `secret.use` and `secret.ssh_sign` in fleet mode, recorded
//! for the modules that wait for the vault's own card.

use super::{
    super::fleet_ssh::{seed_ssh_key, ssh_sign_params, SSH_KEY},
    fleet_local::{seed_site_login, settle_local},
    *,
};
use crate::secret_phone::APPROVAL_TEST_CLOCK_MS;
use credentials_core::store::{ReleaseRequest, SealedRelease};
use subc_protocol::Principal;

#[path = "secret_sign_in_release_samples.rs"]
mod sign_in_release_samples;

const SAMPLES: &str = "tests/fixtures/secret-use-fleet-v1";
const NOW: i64 = 1_766_000_000_000;
/// How long a caller waits before it repeats its call.
const REPEAT_MS: i64 = 2_000;
const CARD_MS: i64 = 600_000;

/// Holds the clock of the filing pass and the feed at [`NOW`].
struct FixedClock(Option<i64>);

impl FixedClock {
    fn new() -> Self {
        Self(APPROVAL_TEST_CLOCK_MS.replace(Some(NOW)))
    }
}

impl Drop for FixedClock {
    fn drop(&mut self) {
        APPROVAL_TEST_CLOCK_MS.set(self.0);
    }
}

/// One vault, and the calls one module made to it.
struct Story {
    t: Answers,
    caller: &'static str,
    method: &'static str,
    params: Value,
    steps: Vec<Value>,
}

impl Story {
    async fn new(caller: &'static str, method: &'static str, params: Value) -> Self {
        Self::on(Answers::new().await, caller, method, params)
    }

    fn on(mut t: Answers, caller: &'static str, method: &'static str, params: Value) -> Self {
        t.now = NOW;
        seed_sudo(&t.f);
        seed_ssh_key(&t.f);
        seed_site_login(&t.f);
        Self {
            t,
            caller,
            method,
            params,
            steps: Vec::new(),
        }
    }

    async fn key_use() -> Self {
        let params = review_key_params(fleet_agent_card_head("H", 1), "scope");
        Self::new("aft", "secret.use", params).await
    }

    /// Make the call at `at` and record it as `step`. Returns the reply inside `result`.
    fn call(&mut self, step: &str, at: i64) -> Value {
        let reply = serve(&self.t.f, self.caller, self.method, &self.params, at);
        self.steps.push(json!({
            "step": step, "at_ms": at,
            "request": {"method": self.method, "params": self.params},
            "response": crate::wrap_result(&reply),
        }));
        reply
    }

    /// File the vault's card as its own pass does, and return the body sent to Approvals.
    async fn filed(&mut self) -> Value {
        self.t.pass().await;
        self.t.f.requests(FILINGS).last().cloned().unwrap()
    }

    /// The first call and the card it files, whose request the reply must name.
    async fn asked(&mut self) -> (Value, Value) {
        let reply = self.call("first_use", NOW);
        let filed = self.filed().await;
        let statement: Value = serde_json::from_slice(&statement(&filed)).unwrap();
        assert_eq!(
            reply,
            json!({"status": "approval_required", "request_id": statement["request_id"],
                "expires_at_ms": NOW + CARD_MS})
        );
        (reply, filed)
    }

    async fn decline(&mut self, card: &Value) {
        let kind = &card["kind"];
        self.t
            .feed(vec![
                json!({"kind":kind, "state":"answered", "elicitation_id":card_id(card),
                "answered_choice_id":"decline"}),
            ])
            .await;
    }

    fn cards(&self) -> i64 {
        self.t.count("SELECT count(*) FROM secret_agent_cards")
    }

    fn finish(self, case: &str) -> Value {
        json!({"case": case, "caller": format!("reserved:{}", self.caller), "steps": self.steps})
    }
}

fn serve(f: &Fixture, caller: &str, method: &str, params: &Value, at: i64) -> Value {
    use crate::secret_use::{serve_on_machine, serve_ssh_sign_on_machine, UseAnswer};
    let principal = Principal::Reserved {
        module_id: caller.into(),
    };
    let store = &f.rig.store;
    let answer = if method == "secret.ssh_sign" {
        serve_ssh_sign_on_machine(
            store,
            Some(MIGRATION_MACHINE),
            Some(&principal),
            params,
            || at,
        )
    } else {
        serve_on_machine(
            store,
            Some(MIGRATION_MACHINE),
            Some(&principal),
            params,
            || at,
        )
    };
    let UseAnswer::Reply(reply) = answer else {
        panic!("{method} refused the parameters");
    };
    reply
}

fn declined() -> Value {
    json!({"error":{"code":"pending_limit","class":"transient","reason":"declined"}})
}

async fn approved_for_an_hour() -> Value {
    let mut story = Story::key_use().await;
    let (first, card) = story.asked().await;
    assert_eq!(story.call("repeat", NOW + REPEAT_MS), first);
    assert_eq!(story.cards(), 1, "a repeat files no second card");

    let (id, record, _) = alternative(&card, 0);
    let signed = container(&card, 0, &story.t.device);
    story
        .t
        .feed(vec![grant_answer(&card_id(&card), &id, &signed)])
        .await;
    // Until the vault has checked the signed answer, the same card is still open. Its end is
    // now the time by which this answer must be there.
    let checking = story.call("repeat_while_the_answer_is_checked", NOW + 2 * REPEAT_MS);
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(checking["request_id"], first["request_id"]);
    assert_eq!(checking["expires_at_ms"], record["deliver_until_ms"]);
    assert_eq!(story.cards(), 1);

    assert_eq!(story.t.deliver(&signed).await, (ResultState::Applied, None));
    for (step, at) in [
        ("released", NOW + 3 * REPEAT_MS),
        ("next_use", NOW + CARD_MS),
    ] {
        assert_eq!(story.call(step, at)["status"], "released");
    }
    story.finish("approved_for_an_hour")
}

async fn approved_once(caller: &'static str, params: Value, case: &str) -> Value {
    let mut story = Story::new(caller, "secret.use", params).await;
    let (first, card) = story.asked().await;
    settle_local(&mut story.t, &card, "once").await;
    let released = story.call("released", NOW + REPEAT_MS);
    assert_eq!(released["status"], "released");
    let next = story.call("next_use", NOW + 2 * REPEAT_MS);
    assert_eq!(next["status"], "approval_required");
    assert_ne!(next["request_id"], first["request_id"]);
    story.finish(case)
}

async fn said_no(caller: &'static str, params: Value, case: &str) -> Value {
    let mut story = Story::new(caller, "secret.use", params).await;
    let (first, card) = story.asked().await;
    story.decline(&card).await;
    assert_eq!(story.call("declined", NOW + REPEAT_MS), declined());
    assert_eq!(story.call("still_declined", NOW + 59_999), declined());
    assert_eq!(story.cards(), 1);
    let next = story.call("new_request_after_the_pause", NOW + 60_000);
    assert_eq!(next["status"], "approval_required");
    assert_ne!(next["request_id"], first["request_id"]);
    story.finish(case)
}

async fn too_many_open() -> Value {
    let mut story = Story::key_use().await;
    let head = fleet_agent_card_head("H", 1);
    for n in 0..8 {
        let sudo = sudo_params(&head, &format!("printf {n}"));
        let reply = serve(&story.t.f, "aft", "secret.use", &sudo, NOW);
        assert_eq!(reply["status"], "approval_required");
    }
    let refused = json!({"error":{"code":"pending_limit","class":"transient"}});
    assert_eq!(story.call("with_8_open_requests", NOW), refused);
    assert_eq!(story.cards(), 8);
    story.finish("too_many_open")
}

async fn ran_out() -> Value {
    let mut story = Story::key_use().await;
    let (first, _) = story.asked().await;
    assert_eq!(story.call("last_repeat", NOW + CARD_MS - 1), first);
    let next = story.call("repeat_after_the_end", NOW + CARD_MS);
    assert_eq!(next["status"], "approval_required");
    assert_eq!(next["expires_at_ms"], NOW + 2 * CARD_MS);
    assert_ne!(next["request_id"], first["request_id"]);
    assert_eq!(story.cards(), 2);
    story.finish("card_ran_out")
}

async fn local_program(method: &'static str, params: Value, done: &str, case: &str) -> Value {
    let mut story = Story::new("aft", method, params).await;
    let (first, card) = story.asked().await;
    assert_eq!(story.call("repeat", NOW + REPEAT_MS), first);
    assert_eq!(story.cards(), 1);
    settle_local(&mut story.t, &card, "once").await;
    let answer = story.call(done, NOW + 2 * REPEAT_MS);
    assert_eq!(answer["status"], done);
    story.finish(case)
}

async fn no_card() -> Value {
    let mut story = Story::key_use().await;
    story
        .t
        .f
        .rig
        .db()
        .execute("DELETE FROM settings WHERE name = 'fleet.current'", [])
        .unwrap();
    for (step, at) in [("first_use", NOW), ("repeat", NOW + REPEAT_MS)] {
        assert_eq!(story.call(step, at), json!({"status": "approval_required"}));
    }
    assert_eq!(story.cards(), 0);
    story.finish("no_card")
}

/// Replace the random end of each request id by its place in the set, so that the bytes stay
/// the same. The first ten characters are the time of the request.
fn with_fixed_request_ids(samples: &[Value]) -> Vec<Value> {
    let mut ids: Vec<String> = Vec::new();
    for step in samples
        .iter()
        .flat_map(|case| case["steps"].as_array().unwrap())
    {
        if let Some(id) = step["response"]["result"]["request_id"].as_str() {
            if !ids.iter().any(|known| known == id) {
                ids.push(id.to_owned());
            }
        }
    }
    let mut text = serde_json::to_string(samples).unwrap();
    for (n, id) in ids.iter().enumerate() {
        text = text.replace(id, &format!("{}{:016}", &id[..10], n + 1));
    }
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn secret_use_fleet_samples_are_the_replies_of_the_vault() {
    let _clock = FixedClock::new();
    let head = fleet_agent_card_head("H", 1);
    let key = review_key_params(&head, "scope");
    let login = json!({"name":"review-login", "stamp":head,
        "target":{"origin":"https://x.test"}});
    let samples = [
        approved_for_an_hour().await,
        approved_once("aft", key.clone(), "approved_once").await,
        said_no("aft", key, "declined").await,
        too_many_open().await,
        ran_out().await,
        no_card().await,
        local_program(
            "secret.use",
            sudo_params(&head, "printf fixture"),
            "released",
            "sudo",
        )
        .await,
        local_program(
            "secret.ssh_sign",
            ssh_sign_params(&head),
            "signed",
            "ssh_sign",
        )
        .await,
        approved_once("cerebellum", login.clone(), "site_login_approved_once").await,
        said_no("cerebellum", login, "site_login_declined").await,
    ];
    pin(SAMPLES, &with_fixed_request_ids(&samples));
}

#[tokio::test]
async fn a_decline_of_an_ssh_or_sudo_use_is_named_too() {
    let _clock = FixedClock::new();
    let head = fleet_agent_card_head("H", 1);
    for (method, params) in [
        ("secret.use", sudo_params(&head, "printf fixture")),
        ("secret.ssh_sign", ssh_sign_params(&head)),
    ] {
        let mut story = Story::new("aft", method, params).await;
        let (_, card) = story.asked().await;
        story.decline(&card).await;
        assert_eq!(story.call("declined", NOW + REPEAT_MS), declined());
    }
}

#[tokio::test]
async fn each_reply_names_the_card_of_its_own_call() {
    let _clock = FixedClock::new();
    let mut story = Story::key_use().await;
    let head = fleet_agent_card_head("H", 1);
    let calls = [
        (
            "secret.use",
            review_key_params(&head, "scope"),
            "review-key",
        ),
        ("secret.use", sudo_params(&head, "printf one"), "printf one"),
        ("secret.use", sudo_params(&head, "printf two"), "printf two"),
        ("secret.ssh_sign", ssh_sign_params(&head), SSH_KEY),
    ];
    let mut named = Vec::new();
    for round in 0..2 {
        for (method, params, about) in &calls {
            let reply = serve(&story.t.f, "aft", method, params, NOW + round * REPEAT_MS);
            let statement: Vec<u8> = story
                .t
                .f
                .rig
                .db()
                .query_row(
                    "SELECT f.statement_bytes FROM secret_agent_cards c
                       JOIN secret_filed_requests f USING(request_id)
                      WHERE c.active = 1 AND c.request_id = ?1",
                    [reply["request_id"].as_str().unwrap()],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(String::from_utf8(statement).unwrap().contains(about));
            named.push(reply);
        }
    }
    let (first, repeated) = named.split_at(calls.len());
    assert_eq!(first, repeated);
    story.t.pass().await;
    assert_eq!(story.cards(), 4);
}

/// The reason and the card belong to the two modules that wait on this computer. A module
/// that may not use secrets, an automation and another computer get the bytes they always
/// got.
#[tokio::test]
async fn other_callers_and_forwarded_calls_learn_neither_the_card_nor_the_no() {
    use credentials_core::{
        agent_secret::SecretSender,
        federation::{MemberGrantOperation, MemberGrantSelector},
    };
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    const PAIRING: &str = "fixture-pairing";
    let _clock = FixedClock::new();
    let mut story = Story::key_use().await;
    story
        .t
        .f
        .rig
        .store
        .create_member_grant_audited(
            ASKER,
            MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None,
            PAIRING,
        )
        .unwrap();
    let head = fleet_agent_card_head("H", 1);
    let forwarded = |story: &Story, ssh: bool, params: &Value, nonce: u8| {
        let nonce = format!("{nonce:032x}");
        let request = ReleaseRequest {
            requester: ASKER,
            pairing_id: PAIRING,
            nonce: &nonce,
            aad: b"fixture",
        };
        let store = &story.t.f.rig.store;
        let seal = |_: &Value| -> Result<SealedRelease, ()> { panic!("nothing is released") };
        let answer = if ssh {
            crate::secret_use::serve_ssh_sign_forwarded(
                store,
                SecretSender::Aft,
                params,
                &request,
                seal,
                || NOW + REPEAT_MS,
            )
        } else {
            crate::secret_use::serve_forwarded(
                store,
                SecretSender::Aft,
                params,
                &request,
                seal,
                || NOW + REPEAT_MS,
            )
        };
        let crate::secret_use::ForwardedUseAnswer::Reply(reply) = answer else {
            panic!("expected a forwarded reply");
        };
        reply
    };
    // A run of an automation, in the form that Automations sends it.
    let mut run = json!({"name":"review-key", "stamp":head, "method":"GET",
        "target":{"scheme":"https","host":"x.test","path":"/repos/a"}});
    run["stamp"]["attributes"] = json!({
        "agent_id":"review-agent", "flow_id":"daily-fetch", "flow_version":7,
        "flow_install_id":"install-A", "flow_code_hash":"0".repeat(64)
    });
    let unchanged = |story: &Story, round: u8| {
        for caller in ["cingulate", "prefrontal", "basal", "callosum"] {
            let params = if caller == "basal" {
                &run
            } else {
                &story.params
            };
            for method in ["secret.use", "secret.ssh_sign"] {
                let reply = serve(&story.t.f, caller, method, params, NOW + REPEAT_MS);
                assert_eq!(
                    reply,
                    json!({"error":{"code":"not_found","class":"permanent"}}),
                    "{caller} {method}"
                );
            }
        }
        for (n, (ssh, params)) in [
            (false, story.params.clone()),
            (false, sudo_params(&head, "printf fixture")),
            (true, ssh_sign_params(&head)),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                forwarded(story, *ssh, params, round * 8 + n as u8),
                json!({"status":"approval_required"})
            );
        }
    };
    let (_, card) = story.asked().await;
    unchanged(&story, 0);
    story.decline(&card).await;
    assert_eq!(story.call("declined", NOW + REPEAT_MS), declined());
    unchanged(&story, 1);
}

fn pin(set: &str, samples: &[Value]) {
    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(set);
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    let sums = format!(
        "{}  README.md\n{}  samples.json\n",
        sha256_hex(&readme),
        sha256_hex(bytes.as_bytes())
    );
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(dir.join("samples.json"), &bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
    }
    for (file, expected) in [("samples.json", bytes), ("SHA256SUMS", sums)] {
        assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), expected);
    }
}
