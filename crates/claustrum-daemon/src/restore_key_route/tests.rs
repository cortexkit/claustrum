use super::*;

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, Weak,
    },
};

use cortexkit_restore::{answer::Answer, plan::Plan, run::Phase};
use credentials_core::{
    recovery::{encode_words, recovery_key_id, RestoreKeyAudit},
    store::EncryptedStore,
    test_support::TestTempDir,
};
use subc_protocol::{
    peer::{CallerAttestation, CallerClaim, CallerOrigin},
    Flags, FrameType, Priority,
};
use tokio::{sync::oneshot, task::JoinHandle};

use crate::managed_restore::test_support::{EarlierFixture, ACCOUNT as RESTORE_ACCOUNT, MACHINE};

const ACCOUNT: &str = "01JTESTACCT00000000000000Q";
const OTHER_ACCOUNT: &str = "01JTESTACCT00000000000000R";
const RUN: &str = "rr_9da95001c17845e88500869270afb3aa";
const OTHER_RUN: &str = "rr_9da95001c17845e88500869270afb3ab";
const BACKUP: &str = "acacacacacacacacacacacacacacacac";
const DEVICE: &str = "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";
const COMMIT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NOW: i64 = 1798620000000;

struct Trying {
    request: Value,
    reply: oneshot::Sender<Value>,
}

impl Trying {
    fn id(&self) -> &str {
        self.request["params"]["try"].as_str().unwrap()
    }
    fn params(&self) -> Value {
        json!({"purpose":PURPOSE,"try":self.id()})
    }
}

struct TestServices {
    store: Arc<EncryptedStore>,
    restore_store: Option<Weak<EncryptedStore>>,
    account: Mutex<Option<String>>,
    after_audit: Mutex<Option<String>>,
    tries: mpsc::UnboundedSender<Trying>,
    run_reply: Mutex<Option<Vec<u8>>>,
    queries: mpsc::UnboundedSender<Value>,
    ids: AtomicU64,
}

#[async_trait::async_trait]
impl Services for TestServices {
    fn try_id(&self) -> Option<String> {
        Some(format!(
            "{:032x}",
            self.ids.fetch_add(1, Ordering::Relaxed) + 1
        ))
    }
    fn now_ms(&self) -> i64 {
        NOW
    }
    fn account(&self) -> Result<String, CandidateError> {
        self.account
            .lock()
            .unwrap()
            .clone()
            .ok_or(CandidateError::NoMachineKey)
    }
    fn machine(&self) -> Option<String> {
        Some(MACHINE.into())
    }
    fn store(&self) -> Option<Arc<EncryptedStore>> {
        self.restore_store.as_ref()?.upgrade()
    }
    fn audit(&self, event: RestoreKeyAudit) -> Result<(), Refusal> {
        self.store
            .append_recovery_audit(RecoveryAudit::RestoreKeyServed(event))
            .map_err(|_| Refusal::Store)?;
        if let Some(account) = self.after_audit.lock().unwrap().take() {
            *self.account.lock().unwrap() = Some(account);
        }
        Ok(())
    }
    async fn try_key(&self, id: &str) -> EntryAnswer {
        let (reply, result) = oneshot::channel();
        self.tries
            .send(Trying {
                request: try_call(id).request,
                reply,
            })
            .unwrap();
        result.await.map_or_else(
            |_| EntryAnswer::unavailable(),
            |reply| try_answer(reply.to_string().as_bytes()),
        )
    }
    async fn run(&self, id: &str) -> RunStatus {
        self.queries
            .send(json!(RestoreRunRequest::new(id)))
            .unwrap();
        self.run_reply
            .lock()
            .unwrap()
            .as_deref()
            .map_or(RunStatus::Unavailable, |body| run_status(id, body))
    }
}

struct Rig {
    _root: TestTempDir,
    db: PathBuf,
    handler: Handler<TestServices>,
    tries: mpsc::UnboundedReceiver<Trying>,
    queries: mpsc::UnboundedReceiver<Value>,
}

fn header(channel: u16) -> EnvelopeHeader {
    Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        channel,
        1,
        1,
        Vec::new(),
    )
    .unwrap()
    .header
}

fn caller(module: &str, attested: bool) -> RouteCaller {
    let mut caller =
        crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
            module_id: module.into(),
        }));
    if attested {
        caller.attestation = Some(
            CallerAttestation::new(
                "restore-key-test",
                1,
                1,
                CallerClaim::Own,
                false,
                CallerOrigin::Release,
                "approved",
            )
            .unwrap(),
        );
    }
    RouteCaller::Principal(caller)
}

fn plan(account: &str, manifest_id: &str) -> Plan {
    Plan::from_value(json!({
        "schema":"cortexkit.restore-plan/v1",
        "this_computer":true,
        "here":{"machine_id":"01JTESTACCT00000000000000N"},
        "joined":false,
        "backup":{"device":DEVICE,"manifest_id":manifest_id,"commit_hash":COMMIT,"account_id":account,"made_at_ms":1},
        "modules":[],"secrets":{}
    })).unwrap()
}

fn run_reply(
    account: &str,
    manifest_id: &str,
    state: RunState,
    confirmed_at_ms: Option<i64>,
) -> Value {
    let plan = plan(account, manifest_id);
    json!({"op":"restore.run","run":RUN,"state":state,"confirmed_at_ms":confirmed_at_ms,"plan_sha256":plan.canonical_digest().unwrap(),"plan":plan})
}

fn backup(manifest_id: &str) -> Value {
    json!({"device":DEVICE,"manifest_id":manifest_id,"commit_hash":COMMIT})
}

fn synthetic_key() -> RecoveryKey {
    RecoveryKey::new([0x42; 32])
}

fn words_request(words: &str) -> SecretBytes {
    SecretBytes::new(serde_json::to_vec(&json!({"method":ENTER,"params":{"words":words}})).unwrap())
}

fn code(reply: &Value) -> &str {
    reply["result"]["error"]["code"]
        .as_str()
        .unwrap_or("served")
}

impl Rig {
    fn new() -> Self {
        let (_surface, store, db, root) = crate::tests::tmp_surface_with_store(0xed);
        let routes = Arc::new(RouteEpochs::default());
        routes.install(71, 1);
        routes.install(72, 1);
        let (tries_tx, tries) = mpsc::unbounded_channel();
        let (queries_tx, queries) = mpsc::unbounded_channel();
        let services = Arc::new(TestServices {
            store,
            restore_store: None,
            account: Mutex::new(Some(ACCOUNT.into())),
            after_audit: Mutex::new(None),
            tries: tries_tx,
            run_reply: Mutex::new(None),
            queries: queries_tx,
            ids: AtomicU64::new(0),
        });
        Self {
            _root: root,
            db,
            handler: Handler { routes, services },
            tries,
            queries,
        }
    }

    fn earlier(fixture: &EarlierFixture) -> Self {
        let mut rig = Self::new();
        Arc::get_mut(&mut rig.handler.services)
            .unwrap()
            .restore_store = Some(fixture.store());
        rig.set_account(Some(RESTORE_ACCOUNT));
        rig
    }

    fn serve_run(&self, reply: &RestoreRunReply) {
        self.set_run(Some(serde_json::to_value(reply).unwrap()));
    }

    async fn enter_earlier(&self, run: &str, words: &str) -> EntryAnswer {
        let body = json!({"method":ENTER,"params":{"words":words,"run":run}});
        self.handler
            .enter(
                header(71),
                SecretBytes::new(serde_json::to_vec(&body).unwrap()),
            )
            .await
            .unwrap()
    }

    async fn skip_earlier(&self, run: &str) -> EntryAnswer {
        let body = json!({"method":SKIP,"params":{"run":run}});
        self.handler
            .skip(header(71), body.to_string().as_bytes())
            .await
            .unwrap()
    }

    fn start(&self) -> JoinHandle<EntryAnswer> {
        let handler = Handler {
            routes: Arc::clone(&self.handler.routes),
            services: Arc::clone(&self.handler.services),
        };
        let words = words_request(encode_words(&synthetic_key()).expose());
        tokio::spawn(async move { handler.enter(header(71), words).await.unwrap() })
    }

    async fn fetch_as(&self, caller: RouteCaller, params: Value) -> Value {
        serde_json::from_str(&self.fetch_line_as(caller, &params).await).unwrap()
    }

    async fn fetch_line_as(&self, caller: RouteCaller, params: &Value) -> String {
        let (writer, mut reader) = mpsc::channel(1);
        let raw = serde_json::to_vec(&json!({"method":FETCH,"params":params})).unwrap();
        self.handler
            .dispatch_fetch(header(72), &writer, &caller, params, &raw)
            .await
            .unwrap();
        let frame = reader.try_recv().expect("fetch response");
        String::from_utf8(frame.body).unwrap()
    }

    async fn fetch(&self, params: Value) -> Value {
        self.fetch_as(caller("engram", true), params).await
    }

    async fn accepted(&mut self) {
        let entry = self.start();
        let trying = self.tries.recv().await.unwrap();
        assert_eq!(code(&self.fetch(trying.params()).await), "served");
        trying
            .reply
            .send(wrap_result(json!({"state":"opens"})))
            .unwrap();
        assert!(matches!(entry.await.unwrap(), EntryAnswer::Accepted));
    }

    fn set_run(&self, reply: Option<Value>) {
        *self.handler.services.run_reply.lock().unwrap() =
            reply.map(|r| serde_json::to_vec(&r).unwrap());
    }

    fn set_account(&self, account: Option<&str>) {
        *self.handler.services.account.lock().unwrap() = account.map(str::to_owned);
    }

    fn audit_failure(&self, fail: bool) {
        let sql = if fail {
            "CREATE TRIGGER refuse_restore_release BEFORE INSERT ON audit_log WHEN NEW.op='restore_key_served' BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;"
        } else {
            "DROP TRIGGER refuse_restore_release;"
        };
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn restore_key_candidate_is_single_use_and_replacement_withdraws_the_try() {
    let mut rig = Rig::new();
    let first = rig.start();
    let old = rig.tries.recv().await.unwrap();
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "needs_recovery_key"
    );
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE,"run":RUN})).await),
        "needs_recovery_key"
    );
    assert_eq!(
        code(&rig.fetch_as(caller("motor", true), old.params()).await),
        "not_found"
    );
    assert_eq!(
        code(&rig.fetch_as(caller("engram", false), old.params()).await),
        "not_found"
    );
    assert_eq!(code(&rig.fetch(old.params()).await), "served");
    assert_eq!(code(&rig.fetch(old.params()).await), "needs_recovery_key");

    let second = rig.start();
    let current = rig.tries.recv().await.unwrap();
    assert_eq!(first.await.unwrap().body()["code"], "recovery_unavailable");
    assert_eq!(code(&rig.fetch(old.params()).await), "needs_recovery_key");
    assert_eq!(code(&rig.fetch(current.params()).await), "served");
    let retry = current.params();
    let retained = rig.handler.routes.restore_keys().retained_signal();
    current
        .reply
        .send(wrap_result(json!({"state":"other_key"})))
        .unwrap();
    assert_eq!(second.await.unwrap().body()["code"], "recovery_other_key");
    // A used try already refuses another fetch, even if it still holds the key.
    assert!(retained.has_changed().is_err());
    assert_eq!(code(&rig.fetch(retry).await), "needs_recovery_key");
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "needs_recovery_key"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_candidate_refuses_at_sixty_seconds_and_after_route_close() {
    let mut rig = Rig::new();
    let words = words_request(encode_words(&synthetic_key()).expose());
    let entry = rig.handler.enter(header(71), words);
    tokio::pin!(entry);
    let try_call = tokio::select! {
        trying = rig.tries.recv() => trying.unwrap(),
        _ = &mut entry => panic!("entry returned before asking Engram to try the key"),
    };
    // Leave the entry future unpolled so its own timeout cannot forget the key
    // before fetch checks the candidate's deadline.
    tokio::time::advance(TRY_TIME).await;
    assert_eq!(
        code(&rig.fetch(try_call.params()).await),
        "needs_recovery_key"
    );
    assert_eq!(entry.await.unwrap().body()["code"], "recovery_unavailable");
    let entry = rig.start();
    let try_call = rig.tries.recv().await.unwrap();
    rig.handler.routes.remove(71);
    assert_eq!(entry.await.unwrap().body()["code"], "recovery_unavailable");
    assert_eq!(
        code(&rig.fetch(try_call.params()).await),
        "needs_recovery_key"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_audit_failure_never_answers_and_account_is_rechecked_after_commit() {
    let mut rig = Rig::new();
    let entry = rig.start();
    let trying = rig.tries.recv().await.unwrap();
    let request = trying.params();
    rig.audit_failure(true);
    let refused = rig.fetch(request.clone()).await;
    assert_eq!(code(&refused), "store_error");
    assert!(refused["result"].get("key_b64url").is_none());
    rig.audit_failure(false);
    let served = rig.fetch(request).await;
    let key_id = credentials_core::recovery::recovery_key_id(&synthetic_key());
    assert_eq!(served["result"]["recovery_key_id"], key_id);
    assert!(served["result"]["key_b64url"]
        .as_str()
        .is_some_and(|s| s.len() == 43));
    let rows = rig.handler.services.store.read_audit(None).unwrap();
    let row = rows
        .iter()
        .find(|row| row.op == "restore_key_served")
        .unwrap();
    assert_eq!(row.actor, "reserved:engram");
    assert_eq!(row.credential_id.as_deref(), Some("restore-key-use:try"));
    assert_eq!(row.payload_hash.as_deref(), Some(key_id.as_str()));
    assert!(!format!("{rows:?}").contains(ACCOUNT));
    trying
        .reply
        .send(wrap_result(json!({"state":"opens"})))
        .unwrap();
    assert!(matches!(entry.await.unwrap(), EntryAnswer::Accepted));
    *rig.handler.services.after_audit.lock().unwrap() = Some(OTHER_ACCOUNT.into());
    let refused = rig.fetch(json!({"purpose":PURPOSE})).await;
    assert_eq!(code(&refused), "needs_recovery_key");
    assert!(refused["result"].get("key_b64url").is_none());
    rig.set_account(Some(ACCOUNT));
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "needs_recovery_key"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_run_requires_fresh_confirmed_matching_plan_and_pins_the_last_pick() {
    let mut rig = Rig::new();
    rig.accepted().await;
    let request = json!({"purpose":PURPOSE,"run":RUN});
    let mut stopped = run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2));
    stopped["state"] = json!("stopped");
    let mut wrong_digest = run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2));
    wrong_digest["plan_sha256"] = json!("00".repeat(32));
    let mut wrong_run = run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2));
    wrong_run["run"] = json!(OTHER_RUN);
    for (answer, expected) in [
        (None, "restore_service_unavailable"),
        (
            Some(json!({"op":"restore.run","run":RUN,"error":{"code":"run_unknown"}})),
            "restore_run_not_active",
        ),
        (
            Some(run_reply(ACCOUNT, BACKUP, RunState::Expired, Some(2))),
            "restore_run_not_active",
        ),
        (Some(stopped), "restore_run_not_active"),
        (Some(wrong_digest), "restore_run_not_active"),
        (Some(wrong_run), "restore_run_not_active"),
        (
            Some(run_reply(ACCOUNT, BACKUP, RunState::Running, None)),
            "restore_run_not_active",
        ),
        (
            Some(run_reply(OTHER_ACCOUNT, BACKUP, RunState::Running, Some(2))),
            "plan_changed",
        ),
    ] {
        rig.set_run(answer);
        assert_eq!(code(&rig.fetch(request.clone()).await), expected);
        assert_eq!(
            rig.queries.try_recv().unwrap(),
            json!({"op":"restore.run","run":RUN})
        );
    }
    assert_eq!(
        code(
            &rig.fetch(json!({"purpose":PURPOSE,"backup":backup(BACKUP)}))
                .await
        ),
        "served"
    );
    assert_eq!(
        code(
            &rig.fetch(json!({"purpose":PURPOSE,"backup":backup("later-pick")}))
                .await
        ),
        "served"
    );
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2))));
    assert_eq!(code(&rig.fetch(request.clone()).await), "plan_changed");
    let active = run_reply(ACCOUNT, "later-pick", RunState::Running, Some(2));
    rig.set_run(Some(active.clone()));
    let served = rig.fetch(request.clone()).await;
    assert_eq!(served["result"]["backup"], backup("later-pick"));
    assert_eq!(served["result"]["run"], RUN);
    assert!(served["result"].get("forget_at_ms").is_none());
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "plan_changed"
    );
    assert_eq!(
        code(
            &rig.fetch(json!({"purpose":PURPOSE,"run":"different-run"}))
                .await
        ),
        "plan_changed"
    );
    let mut other_ended = run_reply(ACCOUNT, "later-pick", RunState::Expired, Some(2));
    other_ended["run"] = json!(OTHER_RUN);
    rig.set_run(Some(other_ended));
    assert_eq!(
        code(&rig.fetch(request.clone()).await),
        "restore_run_not_active"
    );
    rig.set_run(Some(active));
    assert_eq!(code(&rig.fetch(request.clone()).await), "served");
    rig.set_run(None);
    assert_eq!(
        code(&rig.fetch(request.clone()).await),
        "restore_service_unavailable"
    );
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Expired, Some(2))));
    assert_eq!(
        code(&rig.fetch(request.clone()).await),
        "restore_run_not_active"
    );
    assert_eq!(code(&rig.fetch(request).await), "needs_recovery_key");
}

#[tokio::test(start_paused = true)]
async fn restore_key_forgets_preview_at_thirty_minutes_and_bound_run_after_poll() {
    let mut rig = Rig::new();
    rig.accepted().await;
    let list = json!({"purpose":PURPOSE});
    tokio::time::advance(state::PREVIEW_TIME - Duration::from_secs(1)).await;
    assert_eq!(code(&rig.fetch(list.clone()).await), "served");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(code(&rig.fetch(list.clone()).await), "needs_recovery_key");

    rig.accepted().await;
    let run = json!({"purpose":PURPOSE,"run":RUN});
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2))));
    assert_eq!(code(&rig.fetch(run.clone()).await), "served");
    rig.queries.try_recv().unwrap();
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Expired, Some(2))));
    rig.queries.recv().await.unwrap();
    assert_eq!(code(&rig.fetch(run).await), "needs_recovery_key");

    rig.accepted().await;
    rig.handler.routes.close_login_routes();
    assert_eq!(code(&rig.fetch(list).await), "needs_recovery_key");
}

#[tokio::test(start_paused = true)]
async fn a_stopped_run_keeps_its_key_for_thirty_minutes_and_a_continued_one_longer() {
    let mut rig = Rig::new();
    let run = json!({"purpose":PURPOSE,"run":RUN});
    let running = run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2));
    let stopped = run_reply(ACCOUNT, BACKUP, RunState::Stopped, Some(2));
    let almost = state::PREVIEW_TIME - Duration::from_secs(1);

    rig.accepted().await;
    rig.set_run(Some(running.clone()));
    assert_eq!(code(&rig.fetch(run.clone()).await), "served");
    for _ in 0..2 {
        rig.set_run(Some(stopped.clone()));
        assert_eq!(
            code(&rig.fetch(run.clone()).await),
            "restore_run_not_active"
        );
        // The wait counts from the stop, not from the last look at the stopped run.
        tokio::time::advance(almost / 2).await;
        assert_eq!(
            code(&rig.fetch(run.clone()).await),
            "restore_run_not_active"
        );
        tokio::time::advance(almost / 2).await;
        rig.set_run(Some(running.clone()));
        assert_eq!(code(&rig.fetch(run.clone()).await), "served");
    }
    tokio::time::advance(state::PREVIEW_TIME * 2).await;
    assert_eq!(code(&rig.fetch(run.clone()).await), "served");

    rig.set_run(Some(stopped));
    assert_eq!(
        code(&rig.fetch(run.clone()).await),
        "restore_run_not_active"
    );
    tokio::time::advance(state::PREVIEW_TIME).await;
    rig.set_run(Some(running));
    assert_eq!(code(&rig.fetch(run).await), "needs_recovery_key");
}

#[tokio::test(start_paused = true)]
async fn restore_key_account_poll_forgets_without_a_fetch() {
    let mut rig = Rig::new();
    rig.accepted().await;
    let mut retained = rig.handler.routes.restore_keys().retained_signal();
    rig.set_account(Some(OTHER_ACCOUNT));
    assert!(retained.changed().await.is_err());
    rig.set_account(Some(ACCOUNT));
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "needs_recovery_key"
    );
}

async fn capture(rig: &Rig, cases: &mut Vec<Value>, case: &str, params: Value, expected: &str) {
    let response = rig
        .fetch_line_as(
            caller(
                if expected == "not_found" {
                    "motor"
                } else {
                    "engram"
                },
                true,
            ),
            &params,
        )
        .await;
    let result: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(code(&result), expected, "{case}");
    cases.push(json!({"case":case, "request_utf8":json!({"method":FETCH,"params":params}).to_string(),"reply_utf8":response}));
}

#[tokio::test(start_paused = true)]
async fn restore_key_v1_wire_recordings() {
    let mut rig = Rig::new();
    let list = json!({"purpose":PURPOSE});
    let pick = json!({"purpose":PURPOSE,"backup":backup(BACKUP)});
    let run = json!({"purpose":PURPOSE,"run":RUN});
    let mut fetch = Vec::new();
    capture(&rig, &mut fetch, "other_module", list.clone(), "not_found").await;
    capture(
        &rig,
        &mut fetch,
        "wrong_purpose",
        json!({"purpose":"other"}),
        "invalid_params",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "backup_and_run",
        json!({"purpose":PURPOSE,"backup":backup(BACKUP),"run":RUN}),
        "invalid_params",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "try_and_run",
        json!({"purpose":PURPOSE,"try":"1".repeat(32),"run":RUN}),
        "invalid_params",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "try_and_backup",
        json!({"purpose":PURPOSE,"try":"1".repeat(32),"backup":backup(BACKUP)}),
        "invalid_params",
    )
    .await;
    capture(&rig, &mut fetch, "bad_backup", json!({"purpose":PURPOSE,"backup":{"device":"xyz","manifest_id":BACKUP,"commit_hash":COMMIT}}), "invalid_params").await;
    capture(
        &rig,
        &mut fetch,
        "missing_key_for_list",
        list.clone(),
        "needs_recovery_key",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "missing_key_for_backup",
        pick.clone(),
        "needs_recovery_key",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "missing_key_for_run",
        run.clone(),
        "needs_recovery_key",
    )
    .await;
    let mut tries = Vec::new();
    for (state, response, entry_code) in [
        (
            "other_key",
            Some(json!({"state":"other_key","needs_key_id":"a".repeat(32)})),
            Some("recovery_other_key"),
        ),
        (
            "other_key_without_id",
            Some(json!({"state":"other_key"})),
            Some("recovery_other_key"),
        ),
        (
            "old_form",
            Some(json!({"state":"old_form"})),
            Some("recovery_uses_old_code"),
        ),
        (
            "not_set_up",
            Some(json!({"state":"not_set_up"})),
            Some("recovery_not_set_up"),
        ),
        (
            "incomplete",
            Some(json!({"state":"incomplete"})),
            Some("recovery_incomplete"),
        ),
        (
            "unreachable",
            Some(json!({"state":"unreachable"})),
            Some("recovery_unreachable"),
        ),
        (
            "unknown",
            Some(json!({"state":"future_state"})),
            Some("recovery_unavailable"),
        ),
        ("no_answer", None, Some("recovery_unavailable")),
        ("opens", Some(json!({"state":"opens"})), None),
    ] {
        // Every management answer of the service stands in a `result` member.
        let response = response.map(wrap_result);
        let entry = rig.start();
        let trying = rig.tries.recv().await.unwrap();
        if state == "opens" {
            capture(
                &rig,
                &mut fetch,
                "list_while_try_open",
                list.clone(),
                "needs_recovery_key",
            )
            .await;
            capture(
                &rig,
                &mut fetch,
                "unknown_try",
                json!({"purpose":PURPOSE,"try":"f".repeat(32)}),
                "needs_recovery_key",
            )
            .await;
            rig.audit_failure(true);
            capture(
                &rig,
                &mut fetch,
                "try_audit_failed",
                trying.params(),
                "store_error",
            )
            .await;
            rig.audit_failure(false);
            capture(&rig, &mut fetch, "matching_try", trying.params(), "served").await;
            capture(
                &rig,
                &mut fetch,
                "try_already_fetched",
                trying.params(),
                "needs_recovery_key",
            )
            .await;
        }
        let params = trying.params();
        if let Some(reply) = response.as_ref() {
            trying.reply.send(reply.clone()).unwrap();
        } else {
            tokio::time::advance(TRY_TIME).await;
        }
        let answer = entry.await.unwrap().body();
        assert_eq!(answer["code"].as_str(), entry_code, "{state}");
        tries.push(json!({"case":state,"request_utf8":trying.request.to_string(),"reply_utf8":response.map(|r| r.to_string()),"entry_reply_utf8":wrap_result(answer).to_string()}));
        if state == "opens" {
            capture(&rig, &mut fetch, "try_ended", params, "needs_recovery_key").await;
        }
    }
    rig.audit_failure(true);
    capture(
        &rig,
        &mut fetch,
        "list_audit_failed",
        list.clone(),
        "store_error",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "backup_audit_failed",
        pick.clone(),
        "store_error",
    )
    .await;
    rig.audit_failure(false);
    capture(&rig, &mut fetch, "list", list.clone(), "served").await;
    capture(&rig, &mut fetch, "pick", pick, "served").await;
    capture(
        &rig,
        &mut fetch,
        "run_no_answer",
        run.clone(),
        "restore_service_unavailable",
    )
    .await;
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Expired, Some(2))));
    capture(
        &rig,
        &mut fetch,
        "run_not_active",
        run.clone(),
        "restore_run_not_active",
    )
    .await;
    rig.set_run(Some(run_reply(
        OTHER_ACCOUNT,
        BACKUP,
        RunState::Running,
        Some(2),
    )));
    capture(
        &rig,
        &mut fetch,
        "run_other_account",
        run.clone(),
        "plan_changed",
    )
    .await;
    rig.set_run(Some(run_reply(
        ACCOUNT,
        "another-manifest",
        RunState::Running,
        Some(2),
    )));
    capture(
        &rig,
        &mut fetch,
        "run_other_backup",
        run.clone(),
        "plan_changed",
    )
    .await;
    rig.set_run(Some(run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2))));
    rig.audit_failure(true);
    capture(
        &rig,
        &mut fetch,
        "run_audit_failed",
        run.clone(),
        "store_error",
    )
    .await;
    rig.audit_failure(false);
    capture(&rig, &mut fetch, "run", run.clone(), "served").await;
    capture(&rig, &mut fetch, "list_when_bound", list, "plan_changed").await;
    rig.set_run(Some(
        json!({"op":"restore.run","run":RUN,"error":{"code":"run_unknown"}}),
    ));
    capture(
        &rig,
        &mut fetch,
        "run_dismissed",
        run.clone(),
        "restore_run_not_active",
    )
    .await;
    capture(
        &rig,
        &mut fetch,
        "run_key_forgotten",
        run,
        "needs_recovery_key",
    )
    .await;
    crate::phone_sample_pin::pin(
        "restore-key-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!({"fetch":fetch,"try":tries}),
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_stdin_v1_1_recordings() {
    let mut rig = Rig::new();
    let answer = |case, reply: EntryAnswer, exit| {
        let mut stdout = Vec::new();
        let on_wire = wrap_result(reply.body()).to_string();
        let reply = EntryAnswer::from_route(on_wire.as_bytes());
        let status = crate::restore_key_command::write_line(&reply, &mut stdout);
        assert_eq!(
            status,
            std::process::ExitCode::from(u8::try_from(exit).unwrap())
        );
        json!({"case":case,"exit":exit,"stdout":String::from_utf8(stdout).unwrap()})
    };
    let mut cases = Vec::new();
    rig.accepted().await;
    cases.push(answer("accepted", EntryAnswer::Accepted, 0));
    let wrong = rig
        .handler
        .enter(header(71), words_request("synthetic invalid words"))
        .await
        .unwrap();
    assert_eq!(wrong.body()["code"], "recovery_key_wrong");
    cases.push(answer("wrong_key", wrong, 1));
    rig.set_account(None);
    let no_account = rig.start().await.unwrap();
    assert_eq!(no_account.body()["code"], "needs_sign_in");
    cases.push(answer("no_account", no_account, 1));
    rig.set_account(Some(ACCOUNT));
    cases.push(answer("locked", EntryAnswer::refused("vault_locked"), 1));
    for (case, state, expected) in [
        (
            "not_set_up",
            json!({"state":"not_set_up"}),
            "recovery_not_set_up",
        ),
        (
            "unreachable",
            json!({"state":"unreachable"}),
            "recovery_unreachable",
        ),
        (
            "unavailable",
            json!({"state":"unknown"}),
            "recovery_unavailable",
        ),
        (
            "other_key",
            json!({"state":"other_key"}),
            "recovery_other_key",
        ),
        (
            "other_key_with_id",
            json!({"state":"other_key","needs_key_id":"a".repeat(32)}),
            "recovery_other_key",
        ),
        (
            "uses_old_code",
            json!({"state":"old_form"}),
            "recovery_uses_old_code",
        ),
        (
            "incomplete",
            json!({"state":"incomplete"}),
            "recovery_incomplete",
        ),
    ] {
        let entry = rig.start();
        let trying = rig.tries.recv().await.unwrap();
        trying.reply.send(wrap_result(state)).unwrap();
        let reply = entry.await.unwrap();
        assert_eq!(reply.body()["code"], expected);
        cases.push(answer(case, reply, 1));
    }
    cases.push(json!({"case":"wrong_call","exit":2,"stdout":""}));
    crate::phone_sample_pin::pin(
        "restore-key-stdin-v1.1",
        "CK_EMIT_SECRET_VECTORS",
        &json!(cases),
    );
}

fn earlier_entry_record(case: &str, reply: EntryAnswer, exit: u8) -> Value {
    let mut stdout = Vec::new();
    let wire = wrap_result(reply.body()).to_string();
    let reply = EntryAnswer::from_route(wire.as_bytes());
    assert_eq!(
        crate::restore_key_command::write_line(&reply, &mut stdout),
        std::process::ExitCode::from(exit)
    );
    json!({"case":case, "exit":exit, "reply_utf8":wire, "stdout":String::from_utf8(stdout).unwrap()})
}

fn earlier_step_record(
    case: &str,
    call: &cortexkit_restore::call::Call,
    answer: &Answer,
    exit: i32,
) -> Value {
    let mut stdout = Vec::new();
    assert_eq!(answer.write_to(&mut stdout).unwrap(), exit);
    assert_eq!(
        cortexkit_restore::answer::read_lines(stdout.as_slice(), call, exit)
            .unwrap()
            .answer,
        *answer
    );
    json!({"case":case, "exit":exit, "stdout":String::from_utf8(stdout).unwrap()})
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_v1_recordings() {
    let earlier_key = EarlierFixture::source_key();
    let needed = recovery_key_id(&earlier_key);
    let mut cases = Vec::new();
    for (case, listed) in [
        ("earlier_with_id", Some(&earlier_key)),
        ("earlier_without_id", None),
    ] {
        let fixture = EarlierFixture::new(listed);
        let mut rig = Rig::earlier(&fixture);
        rig.accepted().await;
        let check = fixture.reply(Phase::Check);
        let run = &check.run;
        rig.serve_run(&check);
        let state = &rig.handler.routes;
        let (call, refusal) = fixture.step(state, check.clone()).await;
        assert_eq!(refusal.code, "recovery_key_earlier");
        let (_, place) = fixture.step(state, fixture.reply(Phase::Place)).await;
        assert_eq!(place, refusal);
        cases.push(earlier_step_record(case, &call, &refusal, 1));
        if listed.is_none() {
            assert_eq!(
                refusal.sentence,
                "The sign-ins and keys in this backup open with an earlier recovery key."
            );
            continue;
        }
        assert_eq!(refusal.sentence, format!("The sign-ins and keys in this backup open with an earlier recovery key (ID {needed})."));
        let wrong = rig
            .enter_earlier(run, encode_words(&synthetic_key()).expose())
            .await;
        assert_eq!(
            wrong.body(),
            json!({"result":"refused","code":"recovery_other_key","needs_key_id":needed})
        );
        cases.push(earlier_entry_record("wrong_second_key", wrong, 1));
        let accepted = rig
            .enter_earlier(run, encode_words(&earlier_key).expose())
            .await;
        assert_eq!(accepted.body(), json!({"result":"accepted"}));
        cases.push(earlier_entry_record("accepted_second_key", accepted, 0));
        let skip = rig.skip_earlier(run).await;
        assert_eq!(skip.body(), json!({"result":"accepted"}));
        cases.push(earlier_entry_record("skip", skip, 0));
        let (call, skipped) = fixture.step(state, check).await;
        assert_eq!(
            skipped.result,
            cortexkit_restore::answer::AnswerResult::Nothing
        );
        assert_eq!(skipped.sentence, format!("The sign-ins and keys in this backup weren't brought back, because they open with an earlier recovery key (ID {needed})."));
        assert!(skipped.comes_back.is_empty());
        cases.push(earlier_step_record(
            "nothing_after_skip",
            &call,
            &skipped,
            0,
        ));
    }
    crate::phone_sample_pin::pin(
        "restore-key-earlier-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!(cases),
    );
}

fn restore_key_earlier_audits(fixture: &EarlierFixture) -> Vec<(String, Option<String>)> {
    let conn = fixture.inspect();
    let mut statement = conn.prepare(
        "SELECT credential_id, payload_hash FROM audit_log WHERE op='restore_key_served' AND actor='vault' ORDER BY seq",
    ).unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_stays_private_and_only_the_matching_second_key_works() {
    let earlier_key = EarlierFixture::source_key();
    let words = encode_words(&earlier_key);
    let fixture = EarlierFixture::new(Some(&earlier_key));
    let mut rig = Rig::earlier(&fixture);
    rig.accepted().await;
    let state = &rig.handler.routes;
    let check = fixture.reply(Phase::Check);
    let run = &check.run;
    rig.serve_run(&check);
    assert_eq!(
        rig.enter_earlier(run, words.expose()).await.body()["code"],
        "recovery_unavailable"
    );
    let fetch_run = json!({"purpose":PURPOSE,"run":run});
    let account_release = rig.fetch(fetch_run.clone()).await;
    assert_eq!(code(&account_release), "served");
    assert_eq!(
        rig.enter_earlier(run, words.expose()).await.body()["code"],
        "recovery_unavailable"
    );
    assert_eq!(
        fixture.step(state, check.clone()).await.1.code,
        "recovery_key_earlier"
    );
    assert_eq!(
        rig.enter_earlier(RUN, words.expose()).await.body()["code"],
        "recovery_unavailable"
    );
    assert_eq!(
        rig.enter_earlier(run, "broken words").await.body()["code"],
        "recovery_key_wrong"
    );
    assert_eq!(
        rig.enter_earlier(run, words.expose()).await.body()["result"],
        "accepted"
    );
    assert_eq!(
        rig.enter_earlier(run, encode_words(&synthetic_key()).expose())
            .await
            .body()["code"],
        "recovery_other_key"
    );
    assert!(matches!(
        rig.tries.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(restore_key_earlier_audits(&fixture).is_empty());

    let fetched = rig.fetch(fetch_run).await;
    assert!(fetched["result"]["key_b64url"] == account_release["result"]["key_b64url"]);
    assert_eq!(
        fetched["result"]["recovery_key_id"],
        recovery_key_id(&synthetic_key())
    );
    assert_ne!(
        fetched["result"]["recovery_key_id"],
        recovery_key_id(&earlier_key)
    );
    for (params, refused) in [
        (json!({"purpose":PURPOSE}), "plan_changed"),
        (
            json!({"purpose":PURPOSE,"backup":backup(BACKUP)}),
            "plan_changed",
        ),
        (
            json!({"purpose":PURPOSE,"try":"00000000000000000000000000000001"}),
            "needs_recovery_key",
        ),
    ] {
        assert_eq!(code(&rig.fetch(params).await), refused);
    }
    for _ in 0..2 {
        assert_eq!(
            rig.enter_earlier(run, words.expose()).await.body()["result"],
            "accepted"
        );
        assert_eq!(
            fixture.step(state, check.clone()).await.1.result,
            cortexkit_restore::answer::AnswerResult::WouldPlace
        );
    }
    assert_eq!(
        fixture
            .step(state, fixture.reply(Phase::Place))
            .await
            .1
            .result,
        cortexkit_restore::answer::AnswerResult::Placed
    );
    assert_eq!(
        rig.skip_earlier(run).await.body()["code"],
        "recovery_unavailable"
    );
    assert_eq!(
        restore_key_earlier_audits(&fixture),
        [(
            "restore-key-use:earlier".into(),
            Some(recovery_key_id(&earlier_key))
        )]
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_is_forgotten_when_the_run_ends_or_stays_stopped() {
    let earlier_key = EarlierFixture::source_key();
    let words = encode_words(&earlier_key);
    let fixture = EarlierFixture::new(Some(&earlier_key));
    for (status, wait) in [(RunState::Expired, false), (RunState::Stopped, true)] {
        let mut rig = Rig::earlier(&fixture);
        rig.accepted().await;
        let state = &rig.handler.routes;
        let check = fixture.reply(Phase::Check);
        let run = &check.run;
        rig.serve_run(&check);
        assert_eq!(
            fixture.step(state, check.clone()).await.1.code,
            "recovery_key_earlier"
        );
        assert_eq!(
            rig.enter_earlier(run, words.expose()).await.body()["result"],
            "accepted"
        );
        let mut inactive = check.clone();
        inactive.state = status;
        rig.serve_run(&inactive);
        assert_eq!(
            rig.enter_earlier(run, words.expose()).await.body()["code"],
            "recovery_unavailable"
        );
        if wait {
            tokio::time::advance(state::PREVIEW_TIME).await;
        }
        // Even if the service starts giving a running reply, the expired key isn't held.
        rig.serve_run(&check);
        assert_eq!(
            rig.enter_earlier(run, words.expose()).await.body()["code"],
            "recovery_unavailable"
        );
        assert_eq!(
            fixture.step(state, check).await.1.code,
            "needs_recovery_key"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_unknown_id_defers_verification_to_the_step_but_same_id_means_damage() {
    let fixture = EarlierFixture::new(None);
    let mut rig = Rig::earlier(&fixture);
    rig.accepted().await;
    let state = &rig.handler.routes;
    let check = fixture.reply(Phase::Check);
    let run = &check.run;
    rig.serve_run(&check);
    assert_eq!(
        fixture.step(state, check.clone()).await.1.code,
        "recovery_key_earlier"
    );
    assert_eq!(
        rig.enter_earlier(run, encode_words(&synthetic_key()).expose())
            .await
            .body()["result"],
        "accepted"
    );
    assert_eq!(
        fixture.step(state, check.clone()).await.1.code,
        "recovery_key_earlier"
    );
    assert_eq!(
        rig.enter_earlier(run, encode_words(&EarlierFixture::source_key()).expose())
            .await
            .body()["result"],
        "accepted"
    );
    assert_eq!(
        fixture.step(state, check).await.1.result,
        cortexkit_restore::answer::AnswerResult::WouldPlace
    );

    let fixture = EarlierFixture::new(Some(&synthetic_key()));
    let mut rig = Rig::earlier(&fixture);
    rig.accepted().await;
    let check = fixture.reply(Phase::Check);
    rig.serve_run(&check);
    assert_eq!(
        fixture
            .step(&rig.handler.routes, check.clone())
            .await
            .1
            .code,
        "recovery_key_wrong"
    );
    assert_eq!(
        rig.skip_earlier(&check.run).await.body()["code"],
        "recovery_unavailable"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_skip_needs_the_current_run_and_remembered_refusal() {
    let mut fixture = EarlierFixture::new(Some(&EarlierFixture::source_key()));
    let mut rig = Rig::earlier(&fixture);
    rig.accepted().await;
    let check = fixture.reply(Phase::Check);
    let run = &check.run;
    rig.serve_run(&check);
    assert_eq!(
        rig.skip_earlier(run).await.body()["code"],
        "recovery_unavailable"
    );
    assert_eq!(
        fixture
            .step(&rig.handler.routes, check.clone())
            .await
            .1
            .code,
        "recovery_key_earlier"
    );

    let mut stopped = check.clone();
    stopped.state = RunState::Stopped;
    let mut other_machine = check.clone();
    let plan = other_machine.plan.as_mut().unwrap();
    plan.here.machine_id = "other-machine".into();
    other_machine.plan_sha256 = Some(plan.canonical_digest().unwrap());
    let mut other_plan = check.clone();
    let plan = other_plan.plan.as_mut().unwrap();
    plan.secrets.clear();
    other_plan.plan_sha256 = Some(plan.canonical_digest().unwrap());
    for reply in [stopped, other_machine, other_plan] {
        rig.serve_run(&reply);
        assert_eq!(
            rig.skip_earlier(run).await.body()["code"],
            "recovery_unavailable"
        );
    }
    rig.set_run(None);
    assert_eq!(
        rig.skip_earlier(run).await.body()["code"],
        "recovery_unavailable"
    );
    rig.serve_run(&check);
    rig.set_account(Some(OTHER_ACCOUNT));
    assert_eq!(
        rig.skip_earlier(run).await.body()["code"],
        "recovery_unavailable"
    );

    fixture.reopen(false);
    let mut restarted = Rig::earlier(&fixture);
    restarted.serve_run(&check);
    assert_eq!(
        restarted.skip_earlier(run).await.body()["code"],
        "recovery_unavailable"
    );
    assert!(restore_key_earlier_audits(&fixture).is_empty());
    restarted.accepted().await;
    assert_eq!(
        fixture
            .step(&restarted.handler.routes, check.clone())
            .await
            .1
            .code,
        "recovery_key_earlier"
    );

    let mut between_steps = check.clone();
    between_steps.step = None;
    restarted.serve_run(&between_steps);
    let unexpected = json!({"method":SKIP,"params":{"run":run,"extra":true}});
    assert_eq!(
        restarted
            .handler
            .skip(header(71), unexpected.to_string().as_bytes())
            .await
            .unwrap()
            .body()["code"],
        "recovery_unavailable"
    );
    assert!(restore_key_earlier_audits(&fixture).is_empty());
    assert_eq!(
        restarted.skip_earlier(run).await.body()["result"],
        "accepted"
    );
}

#[tokio::test(start_paused = true)]
async fn restore_key_earlier_skip_replays_without_source_after_reopen_and_only_for_its_plan() {
    let needed = EarlierFixture::source_key();
    for listed in [Some(&needed), None] {
        let mut fixture = EarlierFixture::new(listed);
        let mut rig = Rig::earlier(&fixture);
        rig.accepted().await;
        let check = fixture.reply(Phase::Check);
        let (_, refusal) = fixture.step(&rig.handler.routes, check.clone()).await;
        assert_eq!(refusal.code, "recovery_key_earlier");
        rig.serve_run(&check);
        for _ in 0..2 {
            assert_eq!(
                rig.skip_earlier(&check.run).await.body()["result"],
                "accepted"
            );
        }
        let (_, before) = fixture.step(&rig.handler.routes, check.clone()).await;
        assert_eq!(
            before.result,
            cortexkit_restore::answer::AnswerResult::Nothing
        );
        assert_eq!(
            restore_key_earlier_audits(&fixture),
            [("restore-key-use:skip".into(), listed.map(recovery_key_id))]
        );

        fixture.reopen(true);
        let mut restarted = Rig::earlier(&fixture);
        let state = &restarted.handler.routes;
        for phase in [Phase::Check, Phase::Place] {
            let mut reply = fixture.reply(phase);
            reply.step.as_mut().unwrap().document_sha256 = Some("ab".repeat(32));
            let (_, after) = fixture.step(state, reply.clone()).await;
            assert_eq!(after, before);
            reply.run = RUN.into();
            let (_, other) = fixture.step(state, reply).await;
            assert_eq!(other.code, "needs_recovery_key");
        }
        let mut changed_plan = check.clone();
        let plan = changed_plan.plan.as_mut().unwrap();
        plan.secrets.clear();
        changed_plan.plan_sha256 = Some(plan.canonical_digest().unwrap());
        let (_, refused) = fixture.step(state, changed_plan).await;
        assert_eq!(refused.code, "plan_changed");
        assert_eq!(
            restore_key_earlier_audits(&fixture),
            [("restore-key-use:skip".into(), listed.map(recovery_key_id))]
        );
        restarted.accepted().await;
        assert_eq!(
            fixture.step(&restarted.handler.routes, check).await.1,
            before
        );
        assert_eq!(
            code(&restarted.fetch(json!({"purpose":PURPOSE})).await),
            "served"
        );
    }
}

#[test]
fn restore_key_entry_only_accepts_unscoped_direct_binds_and_redacts_words() {
    assert!(entry_bind(&Principal::Direct, false, "ck"));
    assert!(!entry_bind(&Principal::Direct, true, "ck"));
    assert!(!entry_bind(&Principal::Direct, false, "fed-phone:example"));
    assert!(!entry_bind(
        &Principal::Reserved {
            module_id: "engram".into()
        },
        false,
        "engram"
    ));
    assert!(!entry_bind(&Principal::Unverified, false, "ck"));
    let request = words_request("words-must-not-be-in-debug");
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        71,
        1,
        1,
        request.expose().clone(),
    )
    .unwrap();
    let decoded = crate::RouteRequest::decode(frame);
    assert!(!format!("{:?}", decoded.body.unwrap()).contains("words-must-not-be-in-debug"));
    assert_eq!(
        try_answer(
            br#"{"result":{"state":"other_key","needs_key_id":"words-must-not-be-in-error"}}"#
        )
        .body(),
        json!({"result":"refused","code":"recovery_other_key"})
    );
}

#[tokio::test]
async fn restore_key_skip_uses_the_same_closed_route_admission_as_entry() {
    let (surface, _, _, _root) = crate::tests::tmp_surface_with_store(0xed);
    let routes = Arc::new(RouteEpochs::default());
    let (writer, mut reader) = mpsc::channel(1);
    for (admitted, expected) in [
        (false, uniform_not_found()),
        (true, wrap_result(EntryAnswer::unavailable().body())),
    ] {
        serve_skip(
            header(71),
            &writer,
            &routes,
            &surface,
            None,
            admitted,
            b"not JSON",
        )
        .await
        .unwrap();
        let frame = reader.try_recv().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            expected
        );
        assert_eq!(locked_entry(b"not JSON", admitted, true), expected);
    }
    let tagged =
        br#"{"method":"recovery.restore_key_enter","params":{"run":"r","words":"synthetic"}}"#;
    assert_eq!(
        locked_entry(tagged, true, false),
        wrap_result(EntryAnswer::unavailable().body())
    );
}

#[test]
fn restore_key_rejects_duplicate_selectors_and_malformed_service_success() {
    for raw in [
        br#"{"params":{"purpose":"engram/recovery-copy/v1","run":"a","run":"b"}}"#.as_slice(),
        br#"{"params":{"purpose":"engram/recovery-copy/v1","run":null}}"#,
        br#"{"params":{"purpose":"engram/recovery-copy/v1","extra":true}}"#,
    ] {
        assert!(matches!(Fetch::parse(raw), Err(Refusal::InvalidParams)));
    }
    for malformed in [
        br#"{"result":{"state":"other_key","state":"opens"}}"#.as_slice(),
        br#"{"state":"opens"}"#,
    ] {
        assert_eq!(try_answer(malformed).body()["code"], "recovery_unavailable");
    }
    let malformed = br#"{"result":{"result":"refused","result":"accepted"}}"#;
    assert_eq!(
        EntryAnswer::from_route(malformed).body()["code"],
        "recovery_unavailable"
    );
}

#[tokio::test(start_paused = true)]
async fn the_vaults_own_step_gets_the_key_only_for_the_confirmed_run_of_the_picked_backup() {
    let mut rig = Rig::new();
    let step = |rig: &Rig, account: &str, reply: Option<&Value>| {
        let body = reply.map(|reply| serde_json::to_vec(reply).unwrap());
        material_for_step(
            rig.handler.routes.restore_keys(),
            account,
            RUN,
            body.as_deref(),
        )
        .map(|material| material.map(|held| (*held.key.expose(), held.manifest_id)))
    };
    let running = run_reply(ACCOUNT, BACKUP, RunState::Running, Some(2));
    // Nothing was entered, or only a candidate that Backup and Restore hasn't tried yet.
    assert_eq!(step(&rig, ACCOUNT, Some(&running)), Ok(None));
    let entry = rig.start();
    let trying = rig.tries.recv().await.unwrap();
    assert_eq!(step(&rig, ACCOUNT, Some(&running)), Ok(None));
    drop(trying);
    entry.await.unwrap();

    rig.accepted().await;
    assert_eq!(
        code(
            &rig.fetch(json!({"purpose":PURPOSE,"backup":backup(BACKUP)}))
                .await
        ),
        "served"
    );
    for refused in [
        None,
        Some(run_reply(ACCOUNT, BACKUP, RunState::Expired, Some(2))),
        Some(run_reply(ACCOUNT, BACKUP, RunState::Running, None)),
        Some(run_reply(OTHER_ACCOUNT, BACKUP, RunState::Running, Some(2))),
    ] {
        assert_eq!(step(&rig, ACCOUNT, refused.as_ref()), Ok(None));
    }
    let other_backup = run_reply(ACCOUNT, "not-picked", RunState::Running, Some(2));
    assert_eq!(step(&rig, ACCOUNT, Some(&other_backup)), Err(()));

    let held = Ok(Some(([0x42; 32], BACKUP.to_owned())));
    assert_eq!(step(&rig, ACCOUNT, Some(&running)), held);
    rig.set_run(Some(running.clone()));
    // From here on the key belongs to this run: it no longer opens the list of backups, and
    // it doesn't end with the half hour for choosing one.
    assert_eq!(
        code(&rig.fetch(json!({"purpose":PURPOSE})).await),
        "plan_changed"
    );
    tokio::time::advance(state::PREVIEW_TIME).await;
    assert_eq!(step(&rig, ACCOUNT, Some(&running)), held);
    // Another account on this computer drops it.
    assert_eq!(
        step(
            &rig,
            OTHER_ACCOUNT,
            Some(&run_reply(
                OTHER_ACCOUNT,
                BACKUP,
                RunState::Running,
                Some(2)
            ))
        ),
        Ok(None)
    );
    assert_eq!(step(&rig, ACCOUNT, Some(&running)), Ok(None));
}
