//! Replacing and clearing a Fonso's bot in Agents and Projects.

use credentials_core::store::agent_moves::fixtures;
use sha2::{Digest, Sha256};

use super::*;
use crate::tests::federation_fixture_support::{
    self as support, Held, Ledger, Reply, SharedCallosumStandIn,
};

const CAPABILITY: &str = "agent-github-identity-cas/v1";
/// The App that the recorded identities name.
const OLD_APP: u64 = 314159;
const OLD_ID: &str = "github_app:fern-bot";
const READ: &str = "agent.github_identity";
const WHERE: &str = "agent.where";
const WRITE: &str = "agent.set_github_identity";

/// A recorded `agent.where` answer.
fn place(name: &str) -> Reply {
    let records: Vec<Value> = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/entorhinal-agent-moves-v1/replies.json"
    ))
    .unwrap();
    let record = &records.iter().find(|r| r["name"] == name).unwrap()["record"];
    let body = match record["reply_bytes"].as_str() {
        Some(bytes) => serde_json::from_str(bytes).unwrap(),
        None => record["reply"].clone(),
    };
    entorhinal_reply(&body)
}

fn no_holder() -> Reply {
    let Reply::Ok(mut place) = place("where-unclaimed") else {
        unreachable!()
    };
    place["epoch"] = json!(3);
    Reply::Ok(place)
}

/// The recorded answer of `agent.github_identity` for a Fonso with this kind of identity.
fn identity(kind: &str) -> Reply {
    let index = match kind {
        "app" => 1,
        "user_token" => 2,
        "none" => 3,
        "unknown" => 4,
        "gone" => 5,
        _ => unreachable!(),
    };
    entorhinal_reply(&entorhinal_records(ENTORHINAL_IDENTITY_READS)[index]["reply"])
}

type Change = fn(&World);

struct World {
    rig: Rig,
    peer: SharedCallosumStandIn,
    _root: TestTempDir,
}

impl World {
    /// Agents and Projects names the old App, the Fonso lives here and the swap is supported.
    async fn new(steps: Vec<Step>) -> Self {
        let rig = Rig::ready_to_prepare(steps, false);
        let root = support::temp_root("github-app-replace");
        let peer = SharedCallosumStandIn::start(&root).await;
        assert!(rig.admin.home().attach_outbound(OutboundClient::for_daemon(
            peer.connection_file(),
            "claustrum",
            Some("fixture-nonce")
        )));
        let world = Self {
            rig,
            peer,
            _root: root,
        };
        world.capability(true);
        world.answer(READ, identity("app"));
        world.answer(WHERE, place("where-held-here"));
        world
    }

    fn answer(&self, method: &str, reply: Reply) {
        self.peer.answer(support::TARGET_MODULE, method, reply);
    }

    fn capability(&self, present: bool) {
        let provides = if present {
            json!(["agent-identity-changes/v1", CAPABILITY])
        } else {
            json!(["agent-identity-changes/v1"])
        };
        self.peer.set_catalog_modules(vec![
            // Another module's capability says nothing about Agents and Projects.
            json!({"module_id": "cingulate", "capabilities": {"provides": [CAPABILITY]}}),
            json!({"module_id": "entorhinal", "capabilities": {"provides": provides}}),
        ]);
    }

    fn outbound(&self) -> &OutboundClient {
        self.rig.admin.home().outbound().unwrap()
    }

    fn asked(&self) -> Vec<String> {
        self.peer.methods("entorhinal")
    }

    fn writes(&self) -> Vec<Value> {
        self.peer
            .ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::Request { method, params, .. } if method == WRITE => Some(params),
                _ => None,
            })
            .collect()
    }

    /// Store the old App the way `put` does, then set what the vault learned about it from GitHub.
    fn hold(&self, id: &str, app_id: Option<u64>) {
        let record =
            VaultRecord::new_static(CredentialKind::Opaque, "test", b"hand-added".to_vec(), None);
        self.rig.store.create(id, &record).unwrap();
        self.rig
            .db
            .execute(
                "UPDATE credentials SET github_app_id = ?1, github_app_slug = ?2 WHERE credential_id = ?3",
                rusqlite::params![
                    app_id.map(|app| app.to_string()),
                    app_id.and(id.strip_prefix("github_app:")),
                    id
                ],
            )
            .unwrap();
    }

    fn hold_remotely(&self) {
        self.rig
            .db
            .execute(
                "INSERT INTO remote_records (credential_id, home_member, incarnation, kind, \
                 last_home_version, last_home_state, created_at_ms, updated_at_ms) \
                 VALUES (?1, 'another-vault', ?2, 'oauth', 1, 'active', 0, 0)",
                [OLD_ID.to_owned(), "0".repeat(32)],
            )
            .unwrap();
    }

    async fn refuses_a_new_app(&self, prefix: &str, case: &str) {
        let reply = self.rig.call(PREPARE).await;
        assert_eq!(reply.0, FrameType::Error, "{case}");
        assert_refused(reply, prefix);
        assert!(
            self.rig.http.requests.lock().unwrap().is_empty(),
            "{case}: GitHub was asked"
        );
        assert!(self.writes().is_empty(), "{case}: an identity was sent");
    }

    fn seed_bot(&self) {
        seed_app(&self.rig, false);
    }

    fn removed(&self) -> RemovedApp {
        RemovedApp::read(&self.rig.store, MANAGED_ID).unwrap()
    }
}

fn remove(id: &str) -> String {
    json!({"op": "admin.remove", "v": 1, "id": id}).to_string()
}

fn soon() -> Instant {
    Instant::now() + crate::federation::ADMIN_OP_BUDGET
}

#[test]
fn github_app_identity_samples_match_their_checksums() {
    let folder = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/vectors/agent-github-identity-v1.2");
    let digest = |name: &str| {
        format!(
            "{:x}",
            Sha256::digest(std::fs::read(folder.join(name)).unwrap())
        )
    };
    assert_eq!(
        digest("SHA256SUMS"),
        "3f8000b8e9cd2e60a4602ae636c9f15d38e60ed2d746333ba2332e50b79cc7ba"
    );
    let sums = std::fs::read_to_string(folder.join("SHA256SUMS")).unwrap();
    let mut pinned = vec!["SHA256SUMS".to_owned(), "SOURCE".to_owned()];
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(digest(name), sum, "{name}");
        pinned.push(name.to_owned());
    }
    let mut files: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    pinned.sort();
    assert_eq!(files, pinned);
}

#[test]
fn github_app_identity_recorded_reads_decode() {
    use crate::manifest_identity::{decode_identity_reply, IdentityRefusal, IdentityReply};
    let outcomes: Vec<_> = entorhinal_records(ENTORHINAL_IDENTITY_READS)
        .into_iter()
        .map(|record| {
            assert_eq!(record["op"], READ);
            match decode_identity_reply(record["reply"].clone()).unwrap() {
                IdentityReply::Success(read) => match read.github_identity {
                    Some(GithubIdentity::App { app_id, .. }) => {
                        assert_eq!(app_id, OLD_APP as i64);
                        "app"
                    }
                    Some(GithubIdentity::UserToken { .. }) => "user_token",
                    None => "none",
                },
                IdentityReply::Refused(IdentityRefusal::UnknownAgent { .. }) => "unknown",
                IdentityReply::Refused(IdentityRefusal::Gone { .. }) => "gone",
                IdentityReply::Refused(_) => "other",
            }
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            "app",
            "app",
            "user_token",
            "none",
            "unknown",
            "gone",
            "gone"
        ]
    );
}

#[tokio::test]
async fn github_app_prepare_names_the_bot_that_a_new_one_replaces() {
    for here in ["where-held-here", "where-unclaimed"] {
        let world = World::new(vec![]).await;
        world.answer(WHERE, place(here));
        let (frame, reply) = world.rig.call(PREPARE).await;
        assert_eq!(frame, FrameType::Response, "{here}: {reply}");
        assert_eq!(reply["result"]["status"], "absent");
        assert_eq!(reply["result"]["replaces"], "fern-bot");
        // Asking changes nothing yet, neither at GitHub nor in Agents and Projects.
        assert_eq!(world.asked(), [READ, WHERE]);
        assert!(world.rig.http.requests.lock().unwrap().is_empty());
    }

    // Without an identity nothing is replaced, wherever the Fonso lives.
    let world = World::new(vec![]).await;
    world.capability(false);
    world.answer(READ, identity("none"));
    world.answer(WHERE, place("where-stale"));
    let (_, reply) = world.rig.call(PREPARE).await;
    assert_eq!(reply["result"]["status"], "absent");
    assert!(reply["result"].get("replaces").is_none());
    assert_eq!(world.asked(), [READ]);
}

#[tokio::test]
async fn github_app_prepare_refuses_a_fonso_that_does_not_certainly_live_here() {
    for (name, answer, refusal) in [
        (
            "elsewhere",
            place("where-held-elsewhere"),
            "agent_held_elsewhere/permanent",
        ),
        (
            "archived",
            place("where-archived"),
            "agent_held_elsewhere/permanent",
        ),
        ("moving", place("where-moving"), "invalid_state/permanent"),
        (
            "stale",
            place("where-stale"),
            "agent_residence_unknown/transient",
        ),
        (
            "no holder",
            no_holder(),
            "agent_residence_unknown/transient",
        ),
        ("no answer", Reply::Drop, "identity_unavailable/transient"),
    ] {
        let world = World::new(vec![]).await;
        world.answer(WHERE, answer);
        world.refuses_a_new_app(refusal, name).await;
    }
}

#[tokio::test]
async fn github_app_prepare_refuses_an_identity_it_may_not_replace() {
    for (kind, refusal) in [
        ("user_token", "github_identity_conflict/permanent"),
        ("unknown", "gone/permanent"),
        ("gone", "gone/permanent"),
    ] {
        let world = World::new(vec![]).await;
        world.answer(READ, identity(kind));
        world.refuses_a_new_app(refusal, kind).await;
    }
    let world = World::new(vec![]).await;
    world.answer(READ, Reply::Drop);
    world
        .refuses_a_new_app("identity_unavailable/transient", "no answer")
        .await;
    // Without a connection to the daemon the identity can't be read, either.
    let alone = Rig::ready_to_prepare(vec![], false);
    assert_refused(alone.call(PREPARE).await, "identity_unavailable/transient");
}

#[tokio::test]
async fn github_app_prepare_refuses_without_the_conditional_write_capability() {
    let world = World::new(vec![]).await;
    world.capability(false);
    world
        .refuses_a_new_app("identity_replace_unsupported/permanent", "old module")
        .await;
    world.peer.set_catalog_modules(vec![]);
    world
        .refuses_a_new_app("identity_replace_unsupported/permanent", "not listed")
        .await;
}

#[tokio::test]
async fn github_app_prepare_refuses_while_this_vault_still_has_the_old_app() {
    let held: [(&str, Change); 4] = [
        ("saved by hand", |world| world.hold(OLD_ID, Some(OLD_APP))),
        ("App id not learned yet", |world| world.hold(OLD_ID, None)),
        ("saved under another name", |world| {
            world.hold("github_app:renamed", Some(OLD_APP))
        }),
        ("held by another vault", World::hold_remotely),
    ];
    for (case, hold) in held {
        let world = World::new(vec![]).await;
        hold(&world);
        world
            .refuses_a_new_app("github_app_agent_exists/permanent", case)
            .await;
    }
    // A new App can take the name of a deleted one.
    let world = World::new(vec![]).await;
    world.hold(OLD_ID, Some(OLD_APP + 1));
    let (_, reply) = world.rig.call(PREPARE).await;
    assert_eq!(reply["result"]["replaces"], "fern-bot");
}

/// The answer of Agents and Projects after it stored this identity.
fn stored(identity: &Value) -> Reply {
    let mut reply = entorhinal_records(ENTORHINAL_VAULT_WRITES)[11]["reply"].clone();
    reply["result"]["github_identity"] = identity.clone();
    entorhinal_reply(&reply)
}

fn new_app_steps() -> Vec<Step> {
    vec![
        reply(201, conversion("created-app")),
        app_installation(),
        reply(200, json!({"id": 99})),
    ]
}

#[tokio::test]
async fn github_app_install_replaces_the_old_identity_only_by_its_app_id() {
    let world = World::new(new_app_steps()).await;
    let new = json!({"kind":"app", "app_id":LARGE_APP_ID, "app_slug":"created-app",
        "installation_id":42, "client_id":"fixture-client-id",
        "credential_ref":"github_app:created-app",
        "coauthor_line":"created-app[bot] <99+created-app[bot]@users.noreply.github.com>"});
    world.answer(WRITE, stored(&new));
    assert_result(
        world.rig.call(&create_body(CODE, AGENT, None)).await,
        created("created-app"),
    );
    assert_result(
        world.rig.call(CHECK_INSTALL).await,
        json!({"status":"installed", "identity_error":null}),
    );
    let mut writes = world.writes();
    assert_eq!(writes.len(), 1);
    assert!(writes[0]["request_key"].is_string());
    writes[0].as_object_mut().unwrap().remove("request_key");
    assert_eq!(
        writes[0],
        json!({"agent_id": AGENT, "github_identity": new, "replace_app_id": OLD_APP})
    );
}

#[tokio::test]
async fn github_app_install_checks_the_conditions_again_before_it_replaces() {
    let changes: [(&str, Change); 7] = [
        ("github_app_agent_exists", |world| {
            world.hold(OLD_ID, Some(OLD_APP))
        }),
        ("agent_held_elsewhere", |world| {
            world.answer(WHERE, place("where-held-elsewhere"))
        }),
        ("invalid_state", |world| {
            world.answer(WHERE, place("where-moving"))
        }),
        ("agent_residence_unknown", |world| {
            world.answer(WHERE, place("where-stale"))
        }),
        ("identity_replace_unsupported", |world| {
            world.capability(false)
        }),
        ("github_identity_conflict", |world| {
            world.answer(READ, identity("user_token"))
        }),
        ("gone", |world| world.answer(READ, identity("gone"))),
    ];
    for (error, change) in changes {
        let world = World::new(new_app_steps()).await;
        assert_result(
            world.rig.call(&create_body(CODE, AGENT, None)).await,
            created("created-app"),
        );
        change(&world);
        assert_result(
            world.rig.call(CHECK_INSTALL).await,
            json!({"status":"installed", "identity_error":error}),
        );
        assert!(world.writes().is_empty(), "{error}: an identity was sent");
        assert!(world.rig.store.meta("github_app:created-app").is_ok());
    }

    // Somebody else changed it after the vault's last read.
    let world = World::new(new_app_steps()).await;
    world.answer(
        WRITE,
        entorhinal_reply(&entorhinal_records(ENTORHINAL_VAULT_WRITES)[13]["reply"]),
    );
    world.rig.call(&create_body(CODE, AGENT, None)).await;
    assert_result(
        world.rig.call(CHECK_INSTALL).await,
        json!({"status":"installed", "identity_error":"github_identity_conflict"}),
    );
}

#[tokio::test]
async fn github_app_removal_clears_the_identity_of_exactly_this_app() {
    let world = World::new(vec![]).await;
    world.seed_bot();
    let held = Held::new();
    world.answer(WHERE, Reply::Hold(held.clone()));
    world.answer(
        WRITE,
        entorhinal_reply(&entorhinal_records(ENTORHINAL_VAULT_WRITES)[18]["reply"]),
    );
    let (frame, reply) = support::wait_for_signal(world.rig.call(&remove(MANAGED_ID))).await;
    // The removal is answered while Agents and Projects still owes its answer.
    assert_eq!(frame, FrameType::Response);
    assert_eq!(reply["result"]["removed"], true);
    support::wait_for_signal(held.arrived()).await;
    assert!(world.writes().is_empty());
    held.release(place("where-held-here"));
    support::wait_until(|| !world.writes().is_empty()).await;
    let mut writes = world.writes();
    assert_eq!(writes.len(), 1);
    writes[0].as_object_mut().unwrap().remove("request_key");
    assert_eq!(
        writes[0],
        json!({"agent_id": AGENT, "github_identity": null, "expected_app_id": LARGE_APP_ID})
    );
}

#[tokio::test]
async fn github_app_removal_keeps_the_identity_when_the_fonso_is_not_here() {
    for (answer, expected) in [
        (place("where-held-elsewhere"), Ok(())),
        (place("where-archived"), Ok(())),
        (place("where-moving"), Err("invalid_state")),
        (place("where-stale"), Err("agent_residence_unknown")),
        (no_holder(), Err("agent_residence_unknown")),
        (Reply::Drop, Err("identity_unavailable")),
    ] {
        let world = World::new(vec![]).await;
        world.seed_bot();
        world.answer(WHERE, answer);
        let app = world.removed();
        assert_eq!(
            clear_identity(world.outbound(), &app, soon()).await,
            expected
        );
        assert_eq!(world.asked(), [WHERE]);
    }
}

#[tokio::test]
async fn github_app_removal_without_the_capability_sends_nothing_and_logs_no_id() {
    let capture = Capture::default();
    let _capture = tracing::subscriber::set_default(capture.clone());
    let world = World::new(vec![]).await;
    world.capability(false);
    world.seed_bot();
    capture.0.lock().unwrap().clear();
    let (frame, _) = world.rig.call(&remove(MANAGED_ID)).await;
    assert_eq!(frame, FrameType::Response);
    let line = "could not clear a removed bot's GitHub identity";
    support::wait_until(|| capture.0.lock().unwrap().contains(line)).await;
    let log = capture.0.lock().unwrap().clone();
    assert_eq!(log.matches(line).count(), 1);
    assert!(log.contains("identity_replace_unsupported"));
    for id in [AGENT, MANAGED, &LARGE_APP_ID.to_string()] {
        assert!(!log.contains(id), "the log names {id}");
    }
    assert!(world.writes().is_empty());
}

#[tokio::test]
async fn github_app_removal_of_an_app_without_a_recorded_fonso_clears_nothing() {
    let world = World::new(vec![]).await;
    world.hold(OLD_ID, Some(OLD_APP));
    assert!(RemovedApp::read(&world.rig.store, OLD_ID).is_none());
    let (frame, _) = world.rig.call(&remove(OLD_ID)).await;
    assert_eq!(frame, FrameType::Response);
    assert!(world.asked().is_empty());
}

#[tokio::test]
async fn github_app_released_by_a_move_is_never_cleared_or_replaced() {
    use cortexkit_role_agent_data::Op;
    let world = World::new(vec![]).await;
    let store = &world.rig.store;
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(store);
    let id = "github_app:agent-move";
    let before_release = RemovedApp::read(store, id).unwrap();
    let request = |op, extra| fixtures::request(op, fixtures::CUT, extra);
    store
        .agent_move_begin_prepare(&request(Op::Prepare, json!({})))
        .unwrap();
    for op in [Op::Prepare, Op::Export] {
        store
            .agent_move_finish_source(&request(op, json!({})))
            .unwrap();
    }
    let release = request(Op::Release, json!({"holder": "test-holder"}));
    store.agent_move_finish_local(&release).unwrap();

    assert!(RemovedApp::read(store, id).is_none());
    assert_eq!(world.rig.call(&remove(id)).await.0, FrameType::Error);
    assert!(world.asked().is_empty());
    world.answer(WHERE, place("where-held-elsewhere"));
    assert_eq!(
        clear_identity(world.outbound(), &before_release, soon()).await,
        Ok(())
    );
    assert_eq!(world.asked(), [WHERE]);

    // The vault's own record of the release is enough to refuse a new App, even if Agents
    // and Projects still answers that the Fonso lives here.
    world.answer(WHERE, place("where-held-here"));
    assert_refused(
        world
            .rig
            .call(&move_fixture_app_op("admin.github_app_manifest_prepare"))
            .await,
        "agent_held_elsewhere/permanent",
    );
    assert!(world.writes().is_empty());
    assert!(world.rig.http.requests.lock().unwrap().is_empty());
}
