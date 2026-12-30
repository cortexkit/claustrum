use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::Mutex,
};

use cortexkit_role_agent_data::{errors::ErrorBody, request::Request, Op};
use credentials_core::{
    store::agent_moves::{fixtures, ItemBytes, SourceWork},
    test_support::TestTempDir,
};

use super::*;
use crate::{agent_move_door::Door, policy_token::PolicyTokens};

const APP: &str = "github_app:agent-move";
/// The cut of a restore, which names the archive's cut as its source.
const RESTORE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LATER: &str = "cccccccccccccccccccccccccccccccc";

const STATUS: &str = "agent.move_status";
const ARCHIVE: &str = "agent.archive_status";
const RESTORING: &str = "agent.restore_status";
const WHERE: &str = "agent.where";

type Reply = Result<Value, OutboundError>;

/// A recorded reply's body, as Agents and Projects sent it.
fn body(name: &str) -> Value {
    let records: Vec<Value> = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/entorhinal-agent-moves-v1/replies.json"
    ))
    .unwrap();
    let record = &records
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("no recorded reply {name}"))["record"];
    match record["reply_bytes"].as_str() {
        Some(bytes) => serde_json::from_str(bytes).unwrap(),
        None => record["reply"].clone(),
    }
}

/// A recorded reply as the outbound client returns it.
fn recorded(name: &str) -> Reply {
    let body = body(name);
    match body.get("result") {
        Some(result) => Ok(result.clone()),
        None => Err(refused(body)),
    }
}

fn refused(body: Value) -> OutboundError {
    OutboundError::ModuleRefused {
        code: body["code"].as_str().unwrap().into(),
        message: "recorded refusal".into(),
        refusal: Some(body),
    }
}

/// The recorded `where` reply with one member changed.
fn place(name: &str, member: &str, value: Value) -> Reply {
    let mut place = recorded(name).unwrap();
    place[member] = value;
    Ok(place)
}

fn unreachable() -> Reply {
    Err(OutboundError::Unavailable("no answer".into()))
}

type Hook = Box<dyn FnOnce() + Send>;

/// Agents and Projects with scripted answers. The last answer of a method repeats.
#[derive(Default)]
struct Script {
    answers: Mutex<BTreeMap<&'static str, VecDeque<Reply>>>,
    asked: Mutex<Vec<(&'static str, Value)>>,
    /// Runs once, while a question with this method waits for its answer.
    during: Mutex<Option<(&'static str, Hook)>>,
}

impl Script {
    fn new<const N: usize>(answers: [(&'static str, Reply); N]) -> Arc<Self> {
        let script = Self::default();
        for (method, reply) in answers {
            script
                .answers
                .lock()
                .unwrap()
                .entry(method)
                .or_default()
                .push_back(reply);
        }
        Arc::new(script)
    }

    fn during(self: &Arc<Self>, method: &'static str, hook: impl FnOnce() + Send + 'static) {
        *self.during.lock().unwrap() = Some((method, Box::new(hook)));
    }

    fn asked(&self) -> Vec<(&'static str, Value)> {
        self.asked.lock().unwrap().clone()
    }

    fn methods(&self) -> Vec<&'static str> {
        self.asked().into_iter().map(|(method, _)| method).collect()
    }
}

#[async_trait]
impl AgentsAndProjects for Arc<Script> {
    async fn ask(&self, method: &'static str, params: Value) -> Reply {
        self.asked.lock().unwrap().push((method, params));
        let hook = self.during.lock().unwrap().take_if(|(at, _)| *at == method);
        if let Some((_, hook)) = hook {
            hook();
        }
        let mut answers = self.answers.lock().unwrap();
        let replies = answers
            .get_mut(method)
            .unwrap_or_else(|| panic!("{method} must not be asked"));
        if replies.len() > 1 {
            replies.pop_front().unwrap()
        } else {
            replies[0].clone()
        }
    }
}

/// A vault of one computer.
struct Vault {
    store: Arc<EncryptedStore>,
    db: PathBuf,
    _keep: Box<dyn std::any::Any>,
    _root: TestTempDir,
}

fn vault(seed: u8) -> Vault {
    let (surface, store, db, root) = crate::tests::tmp_surface_with_store(seed);
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    Vault {
        store,
        db,
        _keep: Box::new(surface),
        _root: root,
    }
}

fn prepare(store: &EncryptedStore, request: &Request) -> Vec<ItemBytes> {
    let SourceWork::Items(items) = store.agent_move_begin_prepare(request).unwrap() else {
        panic!("the first prepare returns the streams");
    };
    items
}

/// A source with an App, up to the given step of the vault.
fn source(seed: u8, step: &str) -> (Vault, Vec<ItemBytes>) {
    let vault = vault(seed);
    fixtures::provision(&vault.store);
    let request = |op| fixtures::request(op, fixtures::CUT, json!({}));
    let items = prepare(&vault.store, &request(Op::Prepare));
    if step != "preparing" {
        vault
            .store
            .agent_move_finish_source(&request(Op::Prepare))
            .unwrap();
    }
    if step == "exported" {
        vault
            .store
            .agent_move_finish_source(&request(Op::Export))
            .unwrap();
    }
    assert_eq!(vault.step(fixtures::CUT), step);
    (vault, items)
}

/// A receiver that has staged the App.
fn receiver(seed: u8) -> Vault {
    let (_source, items) = source(seed, "exported");
    let vault = vault(seed + 1);
    vault.import(fixtures::CUT, json!({}), &items);
    vault
}

/// A computer that has staged an archived Fonso's App.
fn restorer(seed: u8) -> Vault {
    let (_source, items) = source(seed, "exported");
    let vault = vault(seed + 1);
    vault.import(RESTORE, json!({"sourceCutId": fixtures::CUT}), &items);
    vault
}

/// The vault does not use the session door to finish a move.
struct NoDoor;

#[async_trait]
impl Door for NoDoor {
    async fn call(&self, method: &str, _: Value) -> Result<Value, ErrorBody> {
        panic!("{method} must not reach the session door");
    }
}

impl Vault {
    fn import(&self, cut: &str, extra: Value, items: &[ItemBytes]) {
        self.store
            .agent_move_import(&fixtures::request(Op::Import, cut, extra), items)
            .unwrap();
        assert_eq!(self.step(cut), "imported");
        assert!(!self.has_app());
    }

    /// A call by the driver, over the vault's own operation.
    async fn driver(&self, op: Op, cut: &str, extra: Value) -> Result<Value, ErrorBody> {
        let body = json!({"method": op.method(),
            "params": fixtures::request(op, cut, extra).params()});
        agent_move::dispatch(
            &serde_json::to_vec(&body).unwrap(),
            &self.store,
            &PolicyTokens::default(),
            &AgentAppWrites::default(),
            &NoDoor,
        )
        .await
    }

    /// The task of a start, over the moves that are open now.
    async fn start(&self, agents: &Arc<Script>) {
        let open = open_moves(&self.store).await.unwrap();
        self.run(open, agents).await;
    }

    async fn run(&self, open: Vec<OpenMove>, agents: &Arc<Script>) {
        run(
            open,
            Arc::clone(&self.store),
            AgentAppWrites::default(),
            Arc::clone(agents),
        )
        .await;
    }

    fn step(&self, cut: &str) -> String {
        step(&self.db, cut)
    }

    fn has_app(&self) -> bool {
        self.store.github_app_present(fixtures::APP_ID).unwrap()
    }

    /// The App can be changed, so it isn't frozen for a move.
    fn app_works(&self) -> bool {
        self.has_app() && self.store.github_app_rotation_check("agent-move").is_ok()
    }

    /// Everything the vault keeps about moves, and the length of its audit log.
    fn moves(&self) -> Vec<String> {
        let db = rusqlite::Connection::open(&self.db).unwrap();
        let mut rows = Vec::new();
        for sql in [
            "SELECT cut_id || side || step || refs || operations
                 || ifnull(export_items, '-') || ifnull(hex(staged_payload), '-')
               FROM agent_moves ORDER BY cut_id",
            "SELECT cut_id || agent_id || ifnull(app_credential_id, '-') || released
                 || ifnull(holder_box, '-') || ifnull(archive, '-')
               FROM agent_move_refs ORDER BY cut_id, agent_id",
            "SELECT 'audit ' || count(*) FROM audit_log",
        ] {
            let mut stmt = db.prepare(sql).unwrap();
            rows.extend(
                stmt.query_map([], |r| r.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        rows
    }
}

fn step(db: &std::path::Path, cut: &str) -> String {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT step FROM agent_moves WHERE cut_id = ?1",
            [cut],
            |r| r.get(0),
        )
        .unwrap()
}

/// Agents and Projects has no record of the cut, neither as a move nor as an archive or
/// restore, and answers `agent.where` with this reply.
fn forgotten(place: Reply) -> Arc<Script> {
    Script::new([
        (STATUS, recorded("unknown-move")),
        (ARCHIVE, recorded("archive-unknown")),
        (RESTORING, recorded("restore-unknown")),
        (WHERE, place),
    ])
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_drops_a_forgotten_staged_app_when_the_fonso_lives_elsewhere() {
    for (seed, name) in [(11, "where-held-elsewhere"), (13, "where-archived")] {
        let target = receiver(seed);
        let blocked = target
            .store
            .github_app_creation_check(fixtures::OTHER_AGENT)
            .unwrap_err();
        assert!(blocked.to_string().contains(fixtures::CUT));

        let agents = forgotten(recorded(name));
        target.start(&agents).await;

        assert_eq!(
            agents.asked(),
            [
                (STATUS, json!({"cut_id": fixtures::CUT})),
                (RESTORING, json!({"cut_id": fixtures::CUT})),
                (WHERE, json!({"agent_id": fixtures::AGENT})),
            ]
        );
        assert_eq!(target.step(fixtures::CUT), "aborted");
        assert!(!target.has_app());
        assert!(
            target.moves().iter().any(|row| row.ends_with("--")),
            "the staged key is gone"
        );
        assert!(!target
            .store
            .github_app_creation_check(fixtures::OTHER_AGENT)
            .unwrap());
        // The slug of the staged App is free again, too.
        fixtures::provision(&target.store);
        assert!(target.app_works());
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_installs_the_staged_app_of_a_finished_move() {
    let target = receiver(15);
    let agents = Script::new([
        (STATUS, recorded("receiver-done")),
        (WHERE, recorded("where-held-here")),
    ]);
    target.start(&agents).await;

    assert_eq!(target.step(fixtures::CUT), "activated");
    assert!(target.app_works());
    // This opens the App's private key.
    target
        .store
        .github_app_install_material(APP, fixtures::AGENT)
        .unwrap();
    let audited: Vec<_> = target
        .store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "agent_move_in")
        .collect();
    assert_eq!(audited.len(), 1);
    assert!(audited[0].actor.ends_with(fixtures::CUT));
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_installs_a_forgotten_staged_app_when_the_fonso_lives_here() {
    let target = receiver(17);
    target.start(&forgotten(recorded("where-held-here"))).await;
    assert_eq!(target.step(fixtures::CUT), "activated");
    assert!(target.app_works());
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_keeps_the_staged_app_while_the_fonsos_place_is_uncertain() {
    let cases = [
        ("unknown Fonso", recorded("where-unknown-agent")),
        ("no holder", recorded("where-unclaimed")),
        ("another move", recorded("where-moving")),
        (
            "another move, held elsewhere",
            place(
                "where-held-elsewhere",
                "moving",
                recorded("where-moving").unwrap()["moving"].clone(),
            ),
        ),
        (
            "not known",
            place("where-held-elsewhere", "known", json!(false)),
        ),
        (
            "no freshness",
            place("where-held-elsewhere", "stale", Value::Null),
        ),
        (
            "new status",
            place("where-held-elsewhere", "status", json!("lent")),
        ),
    ];
    for (index, (name, answer)) in cases.into_iter().enumerate() {
        let target = receiver(19 + 2 * index as u8);
        let before = target.moves();
        let agents = forgotten(answer);
        target.start(&agents).await;
        assert_eq!(target.moves(), before, "{name}");
        assert_eq!(agents.methods(), [STATUS, RESTORING, WHERE], "{name}");
        // The staged key still opens, so a late `activate` installs the App.
        target
            .driver(Op::Activate, fixtures::CUT, json!({}))
            .await
            .unwrap();
        assert!(target.app_works(), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_waits_while_the_answer_is_stale() {
    let stale = [
        recorded("where-stale"),
        place("where-held-elsewhere", "stale", json!(true)),
    ];
    for (index, stale) in stale.into_iter().enumerate() {
        let target = receiver(35 + 2 * index as u8);
        let before = target.moves();
        let agents = Script::new([
            (STATUS, recorded("unknown-move")),
            (RESTORING, recorded("restore-unknown")),
            (WHERE, stale),
            (WHERE, recorded("where-held-elsewhere")),
        ]);
        let (db, unchanged) = (target.db.clone(), target.store.clone());
        // At the second round nothing has changed yet.
        let second = Arc::clone(&agents);
        agents.during(WHERE, move || {
            second.during(WHERE, move || {
                assert_eq!(step(&db, fixtures::CUT), "imported");
                assert!(!unchanged.open_agent_moves().unwrap().is_empty());
            });
        });
        target.start(&agents).await;
        assert_ne!(target.moves(), before);
        assert_eq!(target.step(fixtures::CUT), "aborted");
        assert_eq!(agents.methods().len(), 6);
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_unfreezes_the_app_of_a_fonso_that_stayed() {
    for (seed, step) in [(39, "preparing"), (40, "prepared"), (41, "exported")] {
        let (source, _) = source(seed, step);
        assert!(!source.app_works(), "{step}");
        source.start(&forgotten(recorded("where-held-here"))).await;
        assert_eq!(source.step(fixtures::CUT), "aborted", "{step}");
        assert!(source.app_works(), "{step}");
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_follows_a_recorded_abort_on_both_sides() {
    let (source, _) = source(42, "exported");
    source
        .start(&Script::new([
            (STATUS, recorded("source-aborted")),
            (WHERE, recorded("where-held-here")),
        ]))
        .await;
    assert!(source.app_works());

    let target = receiver(43);
    target
        .start(&Script::new([(STATUS, recorded("receiver-aborted"))]))
        .await;
    assert_eq!(target.step(fixtures::CUT), "aborted");
    assert!(!target.has_app());
}

/// The move of the backup is done, but the Fonso has moved on or was archived since.
#[tokio::test(start_paused = true)]
async fn agent_move_settle_drops_the_staged_app_of_a_done_move_when_the_fonso_has_moved_on() {
    for (seed, now) in [(100, "where-held-elsewhere"), (102, "where-archived")] {
        let target = receiver(seed);
        let agents = Script::new([(STATUS, recorded("receiver-done")), (WHERE, recorded(now))]);
        target.start(&agents).await;
        assert!(!target.has_app(), "{now}");
        assert_eq!(target.step(fixtures::CUT), "aborted", "{now}");
        assert!(!target
            .store
            .github_app_creation_check(fixtures::OTHER_AGENT)
            .unwrap());
    }

    let target = restorer(104);
    let agents = Script::new([
        (STATUS, recorded("unknown-move")),
        (RESTORING, recorded("restore-done")),
        (WHERE, recorded("where-held-elsewhere")),
    ]);
    target.start(&agents).await;
    assert!(!target.has_app());
    assert_eq!(target.step(RESTORE), "aborted");
}

/// The move of the backup was aborted, but the Fonso has left with a later one.
#[tokio::test(start_paused = true)]
async fn agent_move_settle_keeps_the_source_of_an_aborted_move_frozen_when_the_fonso_has_left() {
    for (seed, now) in [
        (106, "where-held-elsewhere"),
        (107, "where-archived"),
        (108, "where-moving"),
    ] {
        let (source, _) = source(seed, "exported");
        let before = source.moves();
        let agents = Script::new([(STATUS, recorded("source-aborted")), (WHERE, recorded(now))]);
        source.start(&agents).await;
        assert_eq!(source.moves(), before, "{now}");
        assert!(!source.app_works(), "{now}");
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_leaves_the_source_frozen_once_the_fonso_has_left() {
    let left = [
        Script::new([(STATUS, recorded("source-released"))]),
        Script::new([
            (STATUS, recorded("unknown-move")),
            (ARCHIVE, recorded("archive-done")),
        ]),
        forgotten(recorded("where-held-elsewhere")),
        forgotten(recorded("where-archived")),
        forgotten(recorded("where-unknown-agent")),
    ];
    for (index, agents) in left.into_iter().enumerate() {
        let (source, _) = source(45 + index as u8, "exported");
        let before = source.moves();
        source.start(&agents).await;
        assert_eq!(source.moves(), before, "{index}");
        assert!(!source.app_works(), "{index}");
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_leaves_a_move_that_is_still_driven() {
    let (source, _) = source(50, "exported");
    let target = receiver(51);
    for (vault, name) in [
        (&source, "source-published"),
        (&target, "receiver-activating"),
    ] {
        let before = vault.moves();
        let agents = Script::new([(STATUS, recorded(name))]);
        vault.start(&agents).await;
        assert_eq!(vault.moves(), before, "{name}");
        assert_eq!(agents.methods(), [STATUS], "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_asks_again_until_agents_and_projects_answers() {
    let transient = |code: &str| {
        Err(refused(
            json!({"code": code, "message": "try again", "detail": null}),
        ))
    };
    let target = receiver(53);
    let agents = Script::new([
        (STATUS, unreachable()),
        (STATUS, transient("storage_unavailable")),
        (STATUS, transient("storage_error")),
        (
            STATUS,
            Err(OutboundError::Refused {
                code: "module_not_running".into(),
                message: "not running".into(),
            }),
        ),
        (STATUS, Ok(json!({"outcome": "cancelled"}))),
        (STATUS, recorded("unknown-move")),
        (RESTORING, unreachable()),
        (RESTORING, recorded("restore-unknown")),
        (WHERE, unreachable()),
        (WHERE, recorded("where-held-here")),
    ]);
    target.start(&agents).await;
    assert_eq!(target.step(fixtures::CUT), "activated");
    assert!(target.app_works());
    let mut expected = vec![STATUS; 5];
    expected.extend([STATUS, RESTORING]);
    expected.extend([STATUS, RESTORING, WHERE]);
    expected.extend([STATUS, RESTORING, WHERE]);
    assert_eq!(agents.methods(), expected);
}

#[test]
fn agent_move_settle_pauses_double_up_to_five_minutes() {
    assert_eq!(longer(FIRST_PAUSE), Duration::from_secs(20));
    for (pause_ms, next_ms) in [
        (149_999, 299_998),
        (150_000, 300_000),
        (150_001, 300_000),
        (300_000, 300_000),
    ] {
        assert_eq!(
            longer(Duration::from_millis(pause_ms)),
            Duration::from_millis(next_ms)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_never_looks_at_a_move_that_begins_after_the_start() {
    let (source, _) = source(55, "exported");
    let agents = Script::new([
        (STATUS, unreachable()),
        (STATUS, recorded("unknown-move")),
        (ARCHIVE, recorded("archive-unknown")),
        (WHERE, recorded("where-held-here")),
    ]);
    let store = Arc::clone(&source.store);
    agents.during(STATUS, move || {
        let later = json!({"cutId": LATER,
            "refs": [{"ref_kind": "agent", "ref": fixtures::OTHER_AGENT}]});
        let later = Request::decode(Op::Prepare.method(), &later).unwrap();
        prepare(&store, &later);
        store.agent_move_finish_source(&later).unwrap();
    });
    source.start(&agents).await;
    assert_eq!(source.step(fixtures::CUT), "aborted");
    assert_eq!(source.step(LATER), "prepared");
    for (method, params) in agents.asked() {
        assert!(!params.to_string().contains(LATER), "{method}");
        assert!(
            !params.to_string().contains(fixtures::OTHER_AGENT),
            "{method}"
        );
    }
}

/// What the driver's call gets after the vault has finished the move itself, next to what
/// it gets when the driver finished the same move and repeats its call.
#[tokio::test(start_paused = true)]
async fn agent_move_settle_keeps_the_answers_of_the_drivers_later_calls() {
    let holder = json!({"holder": "test-holder", "holderBox": RESTORE});
    let restore = json!({"sourceCutId": fixtures::CUT});
    for (index, (op, place, restoring)) in [
        (Op::Activate, "where-held-here", false),
        (Op::Activate, "where-held-here", true),
        (Op::Abort, "where-held-elsewhere", false),
        (Op::Abort, "where-held-elsewhere", true),
    ]
    .into_iter()
    .enumerate()
    {
        let seed = 60 + 4 * index as u8;
        let (settled, driven, cut, extra) = if restoring {
            (restorer(seed), restorer(seed + 2), RESTORE, restore.clone())
        } else {
            (receiver(seed), receiver(seed + 2), fixtures::CUT, json!({}))
        };
        settled.start(&forgotten(recorded(place))).await;
        driven.driver(op, cut, extra.clone()).await.unwrap();
        for op in [op, Op::Activate, Op::Abort] {
            let after = settled.moves();
            assert_eq!(
                settled.driver(op, cut, extra.clone()).await,
                driven.driver(op, cut, extra.clone()).await,
                "{op:?} {cut}"
            );
            assert_eq!(settled.moves(), after, "{op:?} {cut}");
        }
        assert_eq!(
            settled.driver(op, cut, extra).await,
            Ok(json!({})),
            "{op:?} {cut}"
        );
        assert_eq!(settled.has_app(), op == Op::Activate);
    }

    let (settled, _) = source(76, "exported");
    let (driven, _) = source(77, "exported");
    settled.start(&forgotten(recorded("where-held-here"))).await;
    let abort = driven.driver(Op::Abort, fixtures::CUT, json!({})).await;
    assert_eq!(abort, Ok(json!({})));
    assert_eq!(
        settled.driver(Op::Abort, fixtures::CUT, json!({})).await,
        abort
    );
    let released = settled
        .driver(Op::Release, fixtures::CUT, holder.clone())
        .await;
    assert_eq!(
        released,
        driven
            .driver(Op::Release, fixtures::CUT, holder.clone())
            .await
    );
    assert!(settled.app_works());

    // A release that the driver already made is repeated after a start, too.
    let (released, _) = source(78, "exported");
    let first = released
        .driver(Op::Release, fixtures::CUT, holder.clone())
        .await
        .unwrap();
    released.start(&Script::new([])).await;
    assert_eq!(
        released.driver(Op::Release, fixtures::CUT, holder).await,
        Ok(first)
    );
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_leaves_a_move_as_the_driver_finished_it_in_the_meantime() {
    for (seed, place, op) in [
        (80, "where-held-elsewhere", Op::Activate),
        (82, "where-held-here", Op::Abort),
        (84, "where-held-here", Op::Activate),
    ] {
        let target = receiver(seed);
        let agents = forgotten(recorded(place));
        let (store, finished) = (Arc::clone(&target.store), Arc::new(Mutex::new(0)));
        let audits = Arc::clone(&finished);
        agents.during(WHERE, move || {
            store
                .agent_move_finish_local(&fixtures::request(op, fixtures::CUT, json!({})))
                .unwrap();
            *audits.lock().unwrap() = store.read_audit(None).unwrap().len();
        });
        target.start(&agents).await;
        assert_eq!(target.has_app(), op == Op::Activate, "{place} {op:?}");
        assert_eq!(
            target.step(fixtures::CUT),
            if op == Op::Activate {
                "activated"
            } else {
                "aborted"
            }
        );
        assert_eq!(
            target.store.read_audit(None).unwrap().len(),
            *finished.lock().unwrap()
        );
    }

    let (source, _) = source(86, "exported");
    let agents = forgotten(recorded("where-held-here"));
    let store = Arc::clone(&source.store);
    agents.during(WHERE, move || {
        let release =
            fixtures::request(Op::Release, fixtures::CUT, json!({"holder": "test-holder"}));
        store.agent_move_finish_local(&release).unwrap();
    });
    source.start(&agents).await;
    assert_eq!(source.step(fixtures::CUT), "released");
    assert!(!source.has_app());
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_leaves_a_running_archive_to_its_driver() {
    let (source, _) = source(88, "exported");
    let before = source.moves();
    let agents = Script::new([
        (STATUS, recorded("unknown-move")),
        (ARCHIVE, recorded("archive-running")),
        (WHERE, recorded("where-held-here-during-archive")),
    ]);
    source.start(&agents).await;
    assert_eq!(source.moves(), before);
    assert!(!source.app_works());
    assert_eq!(
        source
            .driver(
                Op::Release,
                fixtures::CUT,
                json!({"archive": fixtures::CUT})
            )
            .await,
        Ok(json!({"enforced": true}))
    );
    assert!(!source.has_app());
}

#[tokio::test(start_paused = true)]
async fn agent_move_settle_leaves_a_running_restore_to_its_driver() {
    let target = restorer(89);
    let before = target.moves();
    // Until the restore claims the Fonso, it still counts as archived.
    let agents = Script::new([
        (STATUS, recorded("unknown-move")),
        (RESTORING, recorded("restore-running")),
        (WHERE, recorded("where-archived")),
    ]);
    target.start(&agents).await;
    assert_eq!(target.moves(), before);
    assert_eq!(
        target
            .driver(Op::Activate, RESTORE, json!({"sourceCutId": fixtures::CUT}))
            .await,
        Ok(json!({}))
    );
    assert!(target.app_works());
}

#[tokio::test]
async fn agent_move_settle_judges_archives_restores_and_refusals() {
    use Settlement::{Abort, Activate};
    let open = |side, agents: &[&str]| OpenMove {
        cut_id: fixtures::CUT.into(),
        side,
        agents: agents.iter().map(|agent| (*agent).into()).collect(),
    };
    enum Is {
        Settled(Settlement),
        Left,
        Unclear,
        Later,
    }
    let one = [fixtures::AGENT];
    let both = [fixtures::AGENT, fixtures::OTHER_AGENT];
    let refusal = || Err(refused(json!({"code": "unknown_method", "message": "no"})));
    let undecodable = Err(OutboundError::ModuleRefused {
        code: "unrecognised".into(),
        message: "no body".into(),
        refusal: None,
    });
    let cut = |second: &'static str, answer: Reply, places: Vec<Reply>| {
        let script = Script::new([(STATUS, recorded("unknown-move")), (second, answer)]);
        script.answers.lock().unwrap().insert(WHERE, places.into());
        script
    };
    use MoveSide::{Receiver, Source};
    let here = || recorded("where-held-here");
    let elsewhere = || recorded("where-held-elsewhere");
    let finished = |side: &str, step: &str, place: Reply| {
        Script::new([
            (STATUS, Ok(json!({"side": side, "step": step}))),
            (WHERE, place),
        ])
    };
    for (index, (side, agents, script, expected)) in [
        (
            Receiver,
            &one[..],
            cut(RESTORING, recorded("restore-done"), vec![here()]),
            Is::Settled(Activate),
        ),
        (
            Receiver,
            &one,
            cut(
                RESTORING,
                recorded("restore-failed"),
                vec![recorded("where-archived")],
            ),
            Is::Settled(Abort),
        ),
        (
            Receiver,
            &one,
            cut(RESTORING, recorded("restore-failed"), vec![here()]),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            cut(
                RESTORING,
                recorded("restore-failed"),
                vec![recorded("where-moving")],
            ),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            cut(RESTORING, refusal(), vec![]),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            cut(RESTORING, Ok(json!({})), vec![]),
            Is::Unclear,
        ),
        (
            Source,
            &one,
            cut(ARCHIVE, recorded("archive-failed"), vec![here()]),
            Is::Settled(Abort),
        ),
        (
            Source,
            &one,
            cut(ARCHIVE, recorded("archive-failed"), vec![elsewhere()]),
            Is::Left,
        ),
        (
            Source,
            &one,
            cut(ARCHIVE, recorded("archive-done"), vec![]),
            Is::Left,
        ),
        (Source, &one, cut(ARCHIVE, refusal(), vec![]), Is::Unclear),
        // Fonsos that move together have to agree.
        (
            Receiver,
            &both,
            cut(
                RESTORING,
                recorded("restore-unknown"),
                vec![elsewhere(), elsewhere()],
            ),
            Is::Settled(Abort),
        ),
        (
            Receiver,
            &both,
            cut(
                RESTORING,
                recorded("restore-unknown"),
                vec![elsewhere(), recorded("where-archived")],
            ),
            Is::Settled(Abort),
        ),
        (
            Receiver,
            &both,
            cut(
                RESTORING,
                recorded("restore-unknown"),
                vec![elsewhere(), here()],
            ),
            Is::Unclear,
        ),
        (
            Receiver,
            &both,
            cut(
                RESTORING,
                recorded("restore-unknown"),
                vec![elsewhere(), recorded("where-unknown-agent")],
            ),
            Is::Unclear,
        ),
        (
            Source,
            &both,
            cut(
                ARCHIVE,
                recorded("archive-unknown"),
                vec![here(), elsewhere()],
            ),
            Is::Unclear,
        ),
        // An answer about the other half of the move decides nothing here.
        (
            Receiver,
            &one,
            Script::new([(STATUS, recorded("source-aborted"))]),
            Is::Unclear,
        ),
        (
            Source,
            &one,
            Script::new([(STATUS, recorded("receiver-aborted"))]),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            Script::new([(STATUS, Ok(json!({"side": "receiver", "step": "parked"})))]),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            finished("receiver", "taken_over", here()),
            Is::Settled(Activate),
        ),
        (
            Receiver,
            &one,
            finished("receiver", "taken_over", elsewhere()),
            Is::Settled(Abort),
        ),
        (
            Receiver,
            &one,
            finished("receiver", "done", recorded("where-moving")),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            finished("receiver", "done", recorded("where-stale")),
            Is::Later,
        ),
        (
            Receiver,
            &one,
            cut(RESTORING, recorded("restore-done"), vec![elsewhere()]),
            Is::Settled(Abort),
        ),
        (
            Source,
            &one,
            finished("source", "aborted", recorded("where-stale")),
            Is::Later,
        ),
        (
            Source,
            &one,
            Script::new([(STATUS, Ok(json!({"side": "source", "step": "taken_over"})))]),
            Is::Left,
        ),
        (
            Receiver,
            &one,
            Script::new([(STATUS, refusal())]),
            Is::Unclear,
        ),
        (
            Receiver,
            &one,
            Script::new([(STATUS, undecodable)]),
            Is::Later,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let verdict = judge(&script, &open(side, agents)).await;
        assert!(
            match expected {
                Is::Settled(how) => matches!(verdict, Verdict::Settle(as_, _) if as_ == how),
                Is::Left => matches!(verdict, Verdict::Leave(_)),
                Is::Unclear => matches!(verdict, Verdict::Unclear(_)),
                Is::Later => matches!(verdict, Verdict::AskAgain(_)),
            },
            "case {index}: {verdict:?}"
        );
    }
    for step in OPEN_STEPS {
        for side in [Source, Receiver] {
            let script = Script::new([(STATUS, Ok(json!({"side": side.as_str(), "step": step})))]);
            let verdict = judge(&script, &open(side, &one)).await;
            assert!(matches!(verdict, Verdict::Leave(_)), "{step}: {verdict:?}");
        }
    }
}

/// A real start of the daemon on a restored vault, over a real connection to a service that
/// carries the questions to Agents and Projects.
#[tokio::test]
async fn agent_move_settle_runs_at_a_start_of_the_daemon() {
    use crate::{
        new_vault_mode::tests::Home,
        tests::federation_fixture_support::{
            temp_root, wait_until, Ledger, Reply as Sent, SharedCallosumStandIn, TARGET_MODULE,
        },
    };
    let (_source, items) = source(92, "exported");
    let home = Home::new();
    let store = home.open().await;
    store.set_authorization_mode_for_test("grants").unwrap();
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    store
        .agent_move_import(
            &fixtures::request(Op::Import, fixtures::CUT, json!({})),
            &items,
        )
        .unwrap();
    drop(store);

    let root = temp_root("agent-move-settle");
    let stand = SharedCallosumStandIn::start(&root).await;
    for (method, name) in [
        (STATUS, "unknown-move"),
        (RESTORING, "restore-unknown"),
        (WHERE, "where-held-elsewhere"),
    ] {
        let body = body(name);
        let reply = match body.get("result") {
            Some(result) => Sent::Ok(result.clone()),
            None => Sent::SubscriptionError {
                channel_zero: false,
                body,
            },
        };
        stand.answer(TARGET_MODULE, method, reply);
    }
    let mut start = home
        .start_on(&[], false, None, stand.connection_file().into())
        .await;
    start.serves_routes().await;
    wait_until(|| step(&home.path(), fixtures::CUT) == "aborted").await;
    start.stop().await;

    let asked: Vec<_> = stand
        .ledger()
        .into_iter()
        .filter_map(|row| match row {
            Ledger::Request { target, method, .. } if method.starts_with("agent.") => {
                Some((target, method))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        asked,
        [STATUS, RESTORING, WHERE].map(|method| ("entorhinal".to_owned(), method.to_owned()))
    );
    let store = home.open().await;
    assert!(!store
        .github_app_creation_check(fixtures::OTHER_AGENT)
        .unwrap());
}
