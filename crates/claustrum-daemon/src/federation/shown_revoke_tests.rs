use super::*;
use crate::operator_op_tests::Rig as OperatorRig;
use crate::secret_phone::{
    serve_with_lookup, serve_with_lookup_and_read, PageRead, PhoneAnswer, PHONE_OP_DEADLINE,
    REVOKE_OP,
};
use crate::{OP_ADMIN_OP, OP_OPERATOR_OP};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    agent_secret::SecretScope,
    audit::{AuditCtx, AuditOp},
    fleet_record_guard::record_shown,
    store::fleet_records::RecordKey,
    test_support::{fleet_records, open_ready_sqlite, secret_page, TestTempDir},
    MasterKey,
};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Mutex, time::Duration};
use subc_protocol::{Frame, FrameType};
use tokio::sync::{oneshot, Notify};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "00000000000000000000000000000001";
const TARGET: &str = "00000000000000000000000000000002";
const SIBLING: &str = "00000000000000000000000000000003";
const PHONE: &str = "11111111111111111111111111111111";
const FP: &str = "22222222222222222222222222222222";
const NEW_FP: &str = "33333333333333333333333333333333";
const GRANT: &str = "44444444444444444444444444444444";

struct Rig {
    _root: TestTempDir,
    store: Arc<EncryptedStore>,
    sql: rusqlite::Connection,
}

impl Rig {
    fn new() -> Self {
        let root = TestTempDir::new("phone-shown-revoke");
        let path = root.join("store.db");
        let store = open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&store).unwrap();
        let store = Arc::new(EncryptedStore::open(store, MasterKey::from_bytes([93; 32])).unwrap());
        secret_page::switched(&store, FLEET, true);
        store
            .set_federation_self_member_audited(
                &format!("fed-computer:{MACHINE}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let sql = rusqlite::Connection::open(path).unwrap();
        Self {
            _root: root,
            store,
            sql,
        }
    }

    fn offer(&self, machine: &str) -> RecordKey {
        offer(&self.store, GRANT, machine, "token", 31)
    }

    async fn register(&self, pairing: &str) {
        let sender = credentials_core::kem::generate_key().unwrap();
        let (deposit, _) = credentials_core::kem::public_half(&sender).unwrap();
        let signer = SigningKey::from_bytes((&[32; 32]).into()).unwrap();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let register = json!({"deposit_pub":hex(&deposit), "approval_pub":hex(signer.verifying_key().to_encoded_point(false).as_bytes())});
        let reply = serve_with_lookup(
            Arc::clone(&self.store),
            PHONE,
            Some("production"),
            "secret.phone_keys_register",
            &register,
            Instant::now() + PHONE_OP_DEADLINE,
            async { Some(paired(pairing)) },
        )
        .await;
        assert_eq!(body(reply), json!({"status":"stored"}));
    }

    fn count(&self) -> (i64, i64) {
        self.sql
            .query_row(
                "SELECT (SELECT count(*) FROM fleet_secret_off_target_removal_intents),
                (SELECT count(*) FROM audit_log WHERE op='secret_grant_revoke')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }
}

fn offer(store: &EncryptedStore, id: &str, machine: &str, name: &str, seed: u8) -> RecordKey {
    let signer = SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
    let scope = SecretScope::ApiKey {
        host: "api.test".into(),
        location: "authorization_bearer".into(),
        path_prefix: None,
    };
    let input = secret_page::agent_grant_input(id, machine, name, &scope, "agent_a", true, None);
    let (key, bytes) = fleet_records::device_grant(input, FLEET, 10, 11, &signer);
    record_shown(store, Some(MACHINE), &bytes, 20).unwrap();
    key
}

fn paired(pairing: &str) -> Value {
    json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":pairing}]})
}

fn request(key: &RecordKey) -> Value {
    json!({"shown":{"grant_id":key.id,"record_digest":key.digest,"computer":format!("fed-computer:{FP}")}})
}

fn row(key: &RecordKey, machine: &str, state: &str) -> Value {
    json!({"id":key.id,"digest":key.digest,"known":true,"kind":"fleet-grant/v1","targets_complete":true,
        "targets":[{"machine_id":machine,"state":state,"revision":1,"result_at_ms":20}]})
}

fn body(answer: PhoneAnswer) -> Value {
    match answer {
        PhoneAnswer::Reply(reply) => reply,
        _ => panic!("expected a phone reply"),
    }
}

type Lookup<T> = Pin<Box<dyn Future<Output = Option<T>> + Send>>;
struct Asker {
    calls: Mutex<Vec<&'static str>>,
    requests: Mutex<Vec<Value>>,
    capable: bool,
    status: Mutex<Option<Value>>,
    roster: Mutex<Option<BTreeMap<String, String>>>,
    status_entered: Notify,
    held_status: Mutex<Option<oneshot::Receiver<()>>>,
    roster_entered: Notify,
    held_roster: Mutex<Option<oneshot::Receiver<()>>>,
    roster_budget: Mutex<Option<Duration>>,
}

impl Asker {
    fn new(status: Option<Value>) -> Self {
        Self {
            calls: Mutex::default(),
            requests: Mutex::default(),
            capable: true,
            status: Mutex::new(status),
            roster: Mutex::new(Some(BTreeMap::from([(TARGET.into(), FP.into())]))),
            status_entered: Notify::new(),
            held_status: Mutex::default(),
            roster_entered: Notify::new(),
            held_roster: Mutex::default(),
            roster_budget: Mutex::default(),
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, step: &'static str) {
        self.calls.lock().unwrap().push(step);
    }

    fn hold(&self, status: bool) -> oneshot::Sender<()> {
        let (release, wait) = oneshot::channel();
        *(if status {
            &self.held_status
        } else {
            &self.held_roster
        })
        .lock()
        .unwrap() = Some(wait);
        release
    }
}

impl GrantStateAsker for Asker {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        panic!("shown revoke must use the strict roster")
    }

    fn ask(&self, _: String, _: Value) -> Lookup<Value> {
        panic!("shown revoke must not ask a vault directly")
    }

    fn relay_catalog(&self, _: Duration) -> Lookup<Value> {
        self.record("catalog");
        let capable = self.capable;
        Box::pin(async move {
            Some(if capable {
                json!({"modules":[{"module_id":"callosum","capabilities":{"provides":["fleet-record-status-guards/v1"]}}]})
            } else {
                json!({"modules":[]})
            })
        })
    }

    fn relay_status(&self, request: Value, _: Duration) -> Lookup<Value> {
        self.record("status");
        self.requests.lock().unwrap().push(request);
        let held = self.held_status.lock().unwrap().take();
        let status = self.status.lock().unwrap().clone();
        self.status_entered.notify_one();
        Box::pin(async move {
            if let Some(held) = held {
                held.await.ok()?;
            }
            status
        })
    }

    fn shown_paired(&self, budget: Duration) -> Lookup<BTreeMap<String, String>> {
        self.record("roster");
        *self.roster_budget.lock().unwrap() = Some(budget);
        let held = self.held_roster.lock().unwrap().take();
        let roster = self.roster.lock().unwrap().clone();
        self.roster_entered.notify_one();
        Box::pin(async move {
            if let Some(held) = held {
                held.await.ok()?;
            }
            roster
        })
    }
}

async fn phone(
    store: Arc<EncryptedStore>,
    key: &RecordKey,
    machine: Option<&str>,
    asker: Arc<Asker>,
    pairing: &str,
) -> Value {
    body(
        serve_with_lookup_and_read(
            store,
            PHONE,
            Some("production"),
            REVOKE_OP,
            &request(key),
            Instant::now() + PHONE_OP_DEADLINE,
            async {
                asker.record("pairing");
                Some(paired(pairing))
            },
            Some(PageRead::ShownRevoke {
                machine,
                asker: Some(asker.clone()),
            }),
        )
        .await,
    )
}

fn transient() -> Value {
    json!({"error":{"code":"pairing_unavailable","class":"transient"}})
}
fn not_found() -> Value {
    json!({"outcome":"not_found"})
}

#[tokio::test]
async fn phone_shown_revoke_asks_whole_group_before_roster_and_extends_deadline() {
    let rig = Rig::new();
    rig.register("pair-A").await;
    let key = rig.offer(TARGET);
    let sibling = rig.offer(SIBLING);
    let asker = Arc::new(Asker::new(Some(
        json!({"records":[row(&key,TARGET,"applied"),row(&sibling,SIBLING,"removed")]}),
    )));
    let release = asker.hold(true);
    tokio::time::pause();
    let run = tokio::spawn({
        let store = rig.store.clone();
        let asker = asker.clone();
        let key = key.clone();
        async move { phone(store, &key, Some(MACHINE), asker, "pair-A").await }
    });
    asker.status_entered.notified().await;
    assert_eq!(asker.calls(), ["pairing", "catalog", "status"]);
    let method = "callosum.fleet_record_status";
    let mut keys = [&key, &sibling];
    keys.sort_by(|a, b| b.digest.cmp(&a.digest));
    assert_eq!(
        *asker.requests.lock().unwrap(),
        [
            json!({"method":method,"params":{"records":keys.into_iter().map(|k| json!({"id":k.id,"digest":k.digest})).collect::<Vec<_>>()}})
        ]
    );
    tokio::time::advance(PHONE_OP_DEADLINE + Duration::from_millis(100)).await;
    release.send(()).unwrap();
    assert_eq!(run.await.unwrap(), json!({"outcome":"revoked"}));
    assert_eq!(asker.calls(), ["pairing", "catalog", "status", "roster"]);
    assert_eq!(rig.count(), (1, 1));
}

#[tokio::test]
async fn phone_shown_revoke_admission_wins_over_failed_lookup_and_preserves_observations() {
    let rig = Rig::new();
    let key = rig.offer(TARGET);
    let unregistered = Arc::new(Asker::new(None));
    let reply = phone(
        rig.store.clone(),
        &key,
        Some(MACHINE),
        unregistered.clone(),
        "pair-A",
    )
    .await;
    assert_eq!(reply["error"]["code"], "phone_not_registered");
    assert_eq!(unregistered.calls(), ["pairing", "catalog", "status"]);

    rig.register("pair-A").await;
    rig.sql
        .execute(
            "UPDATE secret_phone_observations SET pairing_id='previous', observed_at_ms=0",
            [],
        )
        .unwrap();
    let asker = Arc::new(Asker::new(None));
    assert_eq!(
        phone(
            rig.store.clone(),
            &key,
            Some(MACHINE),
            asker.clone(),
            "pair-A"
        )
        .await,
        transient()
    );
    let observed = || {
        rig.sql
            .query_row(
                "SELECT pairing_id, observed_at_ms FROM secret_phone_observations",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .unwrap()
    };
    let before = observed();
    assert_eq!(before.0, "pair-A");
    assert!(before.1 > 0);

    let home = format!("fed-computer:{TARGET}");
    rig.sql
        .execute(
            "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
            [&home],
        )
        .unwrap();
    let asker = Arc::new(Asker::new(None));
    let release = asker.hold(true);
    let run = tokio::spawn({
        let store = rig.store.clone();
        let asker = asker.clone();
        let key = key.clone();
        async move { phone(store, &key, Some(MACHINE), asker, "pair-B").await }
    });
    asker.status_entered.notified().await;
    rig.sql
        .execute("UPDATE secret_permission_state SET mode='forwarded'", [])
        .unwrap();
    release.send(()).unwrap();
    assert_eq!(
        run.await.unwrap(),
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":home}})
    );
    assert_eq!(observed(), before);
    assert_eq!(rig.count(), (0, 0));
}

#[tokio::test]
async fn phone_shown_revoke_skips_evidence_for_local_failure_and_handles_batch_and_roster_failures()
{
    let rig = Rig::new();
    rig.register("pair-A").await;
    let key = rig.offer(TARGET);
    let asker = Arc::new(Asker::new(None));
    assert_eq!(
        phone(rig.store.clone(), &key, None, asker.clone(), "pair-A").await,
        not_found()
    );
    assert_eq!(asker.calls(), ["pairing"]);
    rig.sql.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)", []).unwrap();
    let asker = Arc::new(Asker::new(None));
    assert_eq!(
        phone(
            rig.store.clone(),
            &key,
            Some(MACHINE),
            asker.clone(),
            "pair-A"
        )
        .await,
        not_found()
    );
    assert_eq!(asker.calls(), ["pairing"]);
    rig.sql
        .execute(
            "DELETE FROM settings WHERE name='fleet.computer_removed_from_account'",
            [],
        )
        .unwrap();
    assert_eq!(
        rig.store
            .fleet_shown_groups(Some(MACHINE), 20)
            .unwrap()
            .len(),
        1
    );

    let mut incapable = Asker::new(None);
    incapable.capable = false;
    let incapable = Arc::new(incapable);
    assert_eq!(
        phone(
            rig.store.clone(),
            &key,
            Some(MACHINE),
            incapable.clone(),
            "pair-A"
        )
        .await,
        transient()
    );
    assert_eq!(incapable.calls(), ["pairing", "catalog"]);

    let malformed = Arc::new(Asker::new(Some(json!({"records":[]}))));
    assert_eq!(
        phone(
            rig.store.clone(),
            &key,
            Some(MACHINE),
            malformed.clone(),
            "pair-A"
        )
        .await,
        transient()
    );
    assert_eq!(malformed.calls(), ["pairing", "catalog", "status"]);

    let ended = || {
        Arc::new(Asker::new(Some(
            json!({"records":[row(&key,TARGET,"removed")]}),
        )))
    };
    let failed_roster = ended();
    *failed_roster.roster.lock().unwrap() = None;
    assert_eq!(
        phone(
            rig.store.clone(),
            &key,
            Some(MACHINE),
            failed_roster.clone(),
            "pair-A"
        )
        .await,
        transient()
    );
    assert_eq!(
        failed_roster.calls(),
        ["pairing", "catalog", "status", "roster"]
    );
    assert_eq!(
        phone(rig.store.clone(), &key, Some(MACHINE), ended(), "pair-A").await,
        not_found()
    );
    assert_eq!(rig.count(), (0, 0));
}

#[tokio::test]
async fn phone_shown_revoke_reads_roster_after_status_and_shares_one_wait_limit() {
    use super::super::hub_binding::shown_computers_by_machine;
    let rig = Rig::new();
    rig.register("pair-A").await;
    let key = rig.offer(TARGET);
    let applied = || {
        Arc::new(Asker::new(Some(
            json!({"records":[row(&key,TARGET,"applied")]}),
        )))
    };
    for roster in [
        json!({"peers":[]}),
        json!({"peers":[{"machine_id":TARGET,"fingerprint":NEW_FP,"class":"computer"}]}),
        json!({"peers":[{"machine_id":TARGET,"fingerprint":FP,"class":"computer"},
                        {"machine_id":SIBLING,"fingerprint":FP,"class":"computer"},
                        {"machine_id":SIBLING,"fingerprint":NEW_FP,"class":"computer"}]}),
    ] {
        let asker = applied();
        let release = asker.hold(true);
        let run = tokio::spawn({
            let store = rig.store.clone();
            let asker = asker.clone();
            let key = key.clone();
            async move { phone(store, &key, Some(MACHINE), asker, "pair-A").await }
        });
        asker.status_entered.notified().await;
        assert_eq!(asker.calls(), ["pairing", "catalog", "status"]);
        *asker.roster.lock().unwrap() = shown_computers_by_machine(&roster);
        release.send(()).unwrap();
        assert_eq!(run.await.unwrap(), not_found());
        assert_eq!(asker.calls(), ["pairing", "catalog", "status", "roster"]);
    }

    let asker = applied();
    let release_status = asker.hold(true);
    let release_roster = asker.hold(false);
    tokio::time::pause();
    let run = tokio::spawn({
        let store = rig.store.clone();
        let asker = asker.clone();
        let key = key.clone();
        async move { phone(store, &key, Some(MACHINE), asker, "pair-A").await }
    });
    asker.status_entered.notified().await;
    let limit = Duration::from_millis(super::super::secret_grant_states::GRANT_STATE_WAIT_LIMIT_MS);
    tokio::time::advance(limit - Duration::from_millis(100)).await;
    release_status.send(()).unwrap();
    asker.roster_entered.notified().await;
    assert_eq!(
        *asker.roster_budget.lock().unwrap(),
        Some(Duration::from_millis(100))
    );
    tokio::time::advance(Duration::from_millis(100)).await;
    assert_eq!(run.await.unwrap(), transient());
    assert!(release_roster.send(()).is_err());
    assert_eq!(rig.count(), (0, 0));
}

fn operator_request(key: &RecordKey) -> Value {
    let mut op = request(key);
    op["op"] = json!("admin.secret_revoke_grant");
    op["v"] = json!(2);
    op
}

fn result(frame: Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

fn admin_transient() -> Value {
    json!({"error":{"code":"callosum_unavailable","class":"transient","message":"The vault refused the operation."}})
}

fn status(rows: impl IntoIterator<Item = Value>) -> Value {
    json!({"records": rows.into_iter().collect::<Vec<_>>()})
}

fn operator_rig() -> (OperatorRig, RecordKey) {
    let rig = OperatorRig::on_machine(MACHINE);
    secret_page::switched(&rig.store, FLEET, true);
    let key = offer(&rig.store, GRANT, TARGET, "token", 31);
    (rig, key)
}

fn revoke_count(rig: &OperatorRig) -> (i64, i64) {
    rig.db()
        .query_row(
            "SELECT (SELECT count(*) FROM fleet_secret_off_target_removal_intents),
        (SELECT count(*) FROM audit_log WHERE op='secret_grant_revoke')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn candidates(rig: &OperatorRig, key: &RecordKey) -> ShownGroup {
    let shown = serde_json::from_value(request(key)["shown"].clone()).unwrap();
    rig.store
        .shown_revoke_group(&shown, Some(MACHINE), 20)
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn admin_shown_revoke_decoders_reject_closed_shapes_before_evidence() {
    let (desktop, key) = operator_rig();
    let (signed, _) = operator_rig();
    desktop.bind_desktop().await;
    signed.bind_desktop().await;
    let asker = Arc::new(Asker::new(Some(status([row(&key, TARGET, "applied")]))));
    desktop.admin.attach_grant_state_test_asker(asker.clone());
    signed.admin.attach_grant_state_test_asker(asker.clone());

    let op = "admin.secret_revoke_grant";
    let grant = &key.id;
    let digest = &key.digest;
    let computer = format!("fed-computer:{FP}");
    let shown = request(&key)["shown"].to_string();
    let fields = format!(r#""op":"{op}","v":2"#);
    let mut cases = vec![
        format!(r#"{{{fields}}}"#),
        format!(r#"{{{fields},"grant_id":null}}"#),
        format!(r#"{{{fields},"grant_id":"{grant}","agent":"fixture"}}"#),
        format!(r#"{{{fields},"grant_id":"{grant}","approver":"fixture"}}"#),
        format!(r#"{{{fields},"shown":null}}"#),
        format!(r#"{{{fields},"shown":null,"grant_id":"{grant}"}}"#),
        format!(r#"{{{fields},"shown":{shown},"grant_id":"{grant}"}}"#),
        format!(r#"{{{fields},"shown":{shown},"extra":true}}"#),
        format!(r#"{{{fields},"shown":{shown},"shown":{shown}}}"#),
        format!(r#"{{{fields},"shown":{shown},"v":2}}"#),
        format!(r#"{{{fields},"shown":{shown},"op":"{op}"}}"#),
        format!(r#"{{{fields},"grant_id":"{grant}","grant_id":"{grant}"}}"#),
        format!(
            r#"{{{fields},"shown":{{"grant_id":"{grant}","grant_id":"{grant}","computer":"{computer}","record_digest":"{digest}"}}}}"#
        ),
        format!(r#"{{{fields},"shown":["{grant}","{computer}","{digest}"]}}"#),
        format!(r#"["{op}",2,"{grant}"]"#),
        format!(r#"["{op}",2,{shown}]"#),
        format!(r#"["{op}",{{"v":2,"shown":{shown}}}]"#),
        "[]".into(),
    ];
    for (field, invalid) in [
        ("grant_id", json!("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
        ("grant_id", json!("A".repeat(32))),
        ("grant_id", json!("a".repeat(31))),
        ("record_digest", json!("B".repeat(64))),
        ("record_digest", json!("b".repeat(65))),
        ("record_digest", Value::Null),
        ("computer", json!(FP)),
        (
            "computer",
            json!(format!("fed-computer:{}", "C".repeat(32))),
        ),
        ("computer", json!("fed-computer:ab")),
        ("extra", json!(true)),
    ] {
        let mut malformed = operator_request(&key);
        malformed["shown"][field] = invalid;
        cases.push(malformed.to_string());
    }
    for raw in cases {
        assert_eq!(
            result(desktop.request_raw(OP_OPERATOR_OP, &raw).await),
            json!({
                "error":{"code":"invalid_params","class":"permanent","message":"The operation parameters are invalid."}
            }),
            "{raw}"
        );
        let frame = signed
            .request(OP_ADMIN_OP, signed.signed_admin_params_raw(&raw).await)
            .await;
        assert_eq!(frame.header.ty, FrameType::Error, "{raw}");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "admin_refused", "{raw}");
        use claustrum_outbound::admin_refusal::AdminRefusal;
        let refusal = AdminRefusal::read(body["message"].as_str().unwrap());
        assert!(matches!(refusal, AdminRefusal::Undecodable(_)), "{body}");
    }
    assert!(asker.calls().is_empty());
    assert_eq!(revoke_count(&desktop), (0, 0));
    assert_eq!(revoke_count(&signed), (0, 0));
}

const LOCAL_GATES: [(&str, &str); 4] = [
    ("UPDATE secret_permission_state SET mode='forwarded'", "UPDATE secret_permission_state SET mode='fleet'"),
    ("UPDATE secret_switch_runs SET caught_up_receipt_id=NULL", "UPDATE secret_switch_runs SET caught_up_receipt_id=1"),
    ("UPDATE fleet_paused_fleets SET paused=1 WHERE fleet_id=(SELECT value FROM settings WHERE name='fleet.current')", "UPDATE fleet_paused_fleets SET paused=0 WHERE fleet_id=(SELECT value FROM settings WHERE name='fleet.current')"),
    ("INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)", "DELETE FROM settings WHERE name='fleet.computer_removed_from_account'"),
];

#[tokio::test]
async fn admin_shown_revoke_checks_local_gates_before_and_after_evidence() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let original = candidates(&rig, &key);
    let applied = status([row(&key, TARGET, "applied")]);
    let asker = Arc::new(Asker::new(Some(applied.clone())));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    let op = operator_request(&key);
    for (close, open) in LOCAL_GATES {
        rig.db().execute_batch(close).unwrap();
        let before = asker.calls();
        assert_eq!(
            result(rig.request(OP_OPERATOR_OP, op.clone()).await),
            not_found(),
            "{close}"
        );
        assert_eq!(asker.calls(), before, "{close}");
        rig.db().execute_batch(open).unwrap();

        for reply in [Some(applied.clone()), None] {
            let answered = reply.is_some();
            *asker.status.lock().unwrap() = reply;
            let release = asker.hold(true);
            let before = asker.calls().len();
            let mut replies = rig.start_request(OP_OPERATOR_OP, op.clone()).await;
            asker.status_entered.notified().await;
            rig.db().execute_batch(close).unwrap();
            release.send(()).unwrap();
            assert_eq!(
                result(replies.recv().await.unwrap()),
                not_found(),
                "{close}"
            );
            let calls = asker.calls();
            let expected = if answered {
                &(["catalog", "status", "roster"])[..]
            } else {
                &["catalog", "status"]
            };
            assert_eq!(&calls[before..], expected, "{close}");
            rig.db().execute_batch(open).unwrap();
        }
        assert!(candidates(&rig, &key).same_candidates(&original));
        assert_eq!(revoke_count(&rig), (0, 0));
    }

    // The daemon takes this computer's machine ID at startup. The paired roster
    // cannot supply it to a daemon that started without it.
    let unknown = OperatorRig::new(vec![]);
    secret_page::switched(&unknown.store, FLEET, true);
    assert_eq!(offer(&unknown.store, GRANT, TARGET, "token", 31), key);
    unknown.bind_desktop().await;
    let before = asker.calls();
    unknown.admin.attach_grant_state_test_asker(asker.clone());
    assert_eq!(
        result(unknown.request(OP_OPERATOR_OP, op).await),
        not_found()
    );
    assert_eq!(asker.calls(), before);
    assert_eq!(revoke_count(&unknown), (0, 0));
}

#[tokio::test]
async fn admin_shown_revoke_rechecks_candidate_group_roster_and_bind_after_status() {
    enum Change {
        Requested,
        AddSibling,
        ReplaceSibling,
        Roster,
        Bind,
    }
    for change in [
        Change::Requested,
        Change::AddSibling,
        Change::ReplaceSibling,
        Change::Roster,
        Change::Bind,
    ] {
        let (rig, key) = operator_rig();
        rig.bind_desktop().await;
        let sibling = matches!(change, Change::ReplaceSibling)
            .then(|| offer(&rig.store, GRANT, SIBLING, "sibling", 31));
        let rows = std::iter::once(row(&key, TARGET, "applied"))
            .chain(sibling.iter().map(|k| row(k, SIBLING, "removed")));
        let asker = Arc::new(Asker::new(Some(status(rows))));
        let release = asker.hold(true);
        rig.admin.attach_grant_state_test_asker(asker.clone());
        let mut replies = rig
            .start_request(OP_OPERATOR_OP, operator_request(&key))
            .await;
        asker.status_entered.notified().await;
        let expected = match change {
            Change::Requested => {
                assert_eq!(offer(&rig.store, GRANT, TARGET, "token", 32), key);
                Some(not_found())
            }
            Change::AddSibling => {
                offer(&rig.store, GRANT, SIBLING, "sibling", 31);
                Some(admin_transient())
            }
            Change::ReplaceSibling => {
                assert_eq!(
                    offer(&rig.store, GRANT, SIBLING, "sibling", 32),
                    sibling.unwrap()
                );
                Some(admin_transient())
            }
            Change::Roster => {
                *asker.roster.lock().unwrap() =
                    Some(BTreeMap::from([(TARGET.into(), NEW_FP.into())]));
                Some(not_found())
            }
            Change::Bind => {
                rig.rebind_desktop().await;
                None
            }
        };
        release.send(()).unwrap();
        let actual = replies.recv().await.map(result);
        assert_eq!(actual, expected);
        assert_eq!(asker.calls(), ["catalog", "status", "roster"]);
        assert_eq!(revoke_count(&rig), (0, 0));
    }
}

#[tokio::test]
async fn signed_admin_shown_revoke_requires_the_original_route_after_the_roster_read() {
    for reconnect in [false, true] {
        let (rig, key) = operator_rig();
        rig.bind_desktop().await;
        let asker = Arc::new(Asker::new(Some(status([row(&key, TARGET, "applied")]))));
        let release = asker.hold(false);
        rig.admin.attach_grant_state_test_asker(asker.clone());
        let signed = rig.signed_admin_params(&operator_request(&key)).await;
        let mut replies = rig.start_request(OP_ADMIN_OP, signed).await;
        asker.roster_entered.notified().await;
        assert_eq!(asker.calls(), ["catalog", "status", "roster"]);
        assert_eq!(revoke_count(&rig), (0, 0));
        if reconnect {
            // Same channel and principal, but the new connection did not submit this request.
            rig.rebind_desktop().await;
        }
        release.send(()).unwrap();
        let frame = replies.recv().await.unwrap();
        if reconnect {
            assert_eq!(revoke_count(&rig), (0, 0));
            assert_eq!(frame.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({
                    "code":"admin_refused",
                    "message":"approval_unavailable/transient: reason=route_closed"
                })
            );
        } else {
            assert_eq!(result(frame), json!({"outcome":"revoked"}));
            assert_eq!(revoke_count(&rig), (1, 1));
        }
    }
}

#[tokio::test]
async fn admin_shown_revoke_does_not_apply_a_list_reference_to_a_different_record() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let asker = Arc::new(Asker::new(Some(status([row(&key, TARGET, "applied")]))));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    let list = || rig.request(crate::secret_phone::LIST_OP, json!({}));
    let page = result(list().await);
    let reviewed = &page["shown_grants"][0];
    assert_eq!(reviewed["grant"]["record_digest"], key.digest);
    let op = json!({"op":"admin.secret_revoke_grant","v":2,"shown":{
        "grant_id":reviewed["grant"]["grant_id"],"record_digest":reviewed["grant"]["record_digest"],
        "computer":reviewed["computer"]
    }});
    *asker.status.lock().unwrap() = Some(status([row(&key, TARGET, "expired")]));
    assert!(result(list().await).get("shown_grants").is_none());
    // The old digest was retired. A replacement must not inherit its list reference,
    // whether it changed the ID, its row, or the target machine.
    let first = offer(
        &rig.store,
        "55555555555555555555555555555555",
        TARGET,
        "token",
        31,
    );
    let second = offer(&rig.store, GRANT, TARGET, "new_token", 31);
    let third = offer(&rig.store, GRANT, SIBLING, "token", 31);
    assert_ne!(key.digest, second.digest);
    assert_ne!(key.digest, third.digest);
    *asker.status.lock().unwrap() = Some(status([
        row(&first, TARGET, "applied"),
        row(&second, TARGET, "applied"),
        row(&third, SIBLING, "applied"),
    ]));
    let before = asker.calls();
    assert_eq!(result(rig.request(OP_OPERATOR_OP, op).await), not_found());
    assert_eq!(asker.calls(), before);
    assert_eq!(revoke_count(&rig), (0, 0));
}

#[tokio::test]
async fn admin_shown_revoke_obeys_status_table_without_retiring_any_candidate() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let sibling = offer(&rig.store, GRANT, SIBLING, "sibling", 31);
    let third = offer(&rig.store, GRANT, SIBLING, "third", 31);
    let before = candidates(&rig, &key);
    let asker = Arc::new(Asker::new(None));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    let paired = BTreeMap::from([(TARGET.into(), FP.into()), (SIBLING.into(), NEW_FP.into())]);
    let op = operator_request(&key);
    for (states, roster, expected) in [
        (None, Some(paired.clone()), admin_transient()),
        (
            Some(["applied", "removed", "expired"]),
            None,
            admin_transient(),
        ),
        (
            Some(["applied", "removed", "expired"]),
            Some(BTreeMap::new()),
            not_found(),
        ),
        (
            Some(["expired", "waiting", "waiting"]),
            Some(paired.clone()),
            not_found(),
        ),
        (
            Some(["waiting", "applied", "removed"]),
            Some(paired.clone()),
            admin_transient(),
        ),
        (
            Some(["applied", "applied", "waiting"]),
            Some(paired.clone()),
            not_found(),
        ),
        (
            Some(["applied", "waiting", "removed"]),
            Some(paired.clone()),
            admin_transient(),
        ),
    ] {
        *asker.roster.lock().unwrap() = roster;
        *asker.status.lock().unwrap() = states.map(|[a, b, c]| {
            status([
                row(&key, TARGET, a),
                row(&sibling, SIBLING, b),
                row(&third, SIBLING, c),
            ])
        });
        assert_eq!(
            result(rig.request(OP_OPERATOR_OP, op.clone()).await),
            expected,
            "{states:?}"
        );
        assert_eq!(revoke_count(&rig), (0, 0));
        assert!(candidates(&rig, &key).same_candidates(&before));
    }
    *asker.status.lock().unwrap() = Some(status([row(&key, TARGET, "applied")]));
    assert_eq!(
        result(rig.request(OP_OPERATOR_OP, op.clone()).await),
        admin_transient()
    );

    for n in 3..65 {
        offer(&rig.store, GRANT, SIBLING, &format!("extra_{n}"), 31);
    }
    let calls = asker.calls();
    assert_eq!(result(rig.request(OP_OPERATOR_OP, op).await), not_found());
    assert_eq!(asker.calls(), calls);
    assert_eq!(revoke_count(&rig), (0, 0));
}

#[tokio::test]
async fn admin_shown_revoke_rolls_back_and_repeats_safely_after_a_lost_reply() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let op = operator_request(&key);
    let signed = rig.signed_admin_params(&op).await;
    let frame = rig.request(OP_ADMIN_OP, signed).await;
    assert_eq!(frame.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap(),
        json!({
            "code":"admin_refused","message":"callosum_unavailable/transient"
        })
    );
    let original = candidates(&rig, &key);
    let asker = Arc::new(Asker::new(Some(status([row(&key, TARGET, "applied")]))));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    for table in ["fleet_secret_off_target_removal_intents", "audit_log"] {
        rig.db().execute_batch(&format!("CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;")).unwrap();
        assert_eq!(
            result(rig.request(OP_OPERATOR_OP, op.clone()).await),
            json!({
                "error":{"code":"store_error","class":"transient","message":"The vault could not complete the operation."}
            })
        );
        assert_eq!(revoke_count(&rig), (0, 0));
        rig.db().execute_batch("DROP TRIGGER fail_write").unwrap();
        assert!(candidates(&rig, &key).same_candidates(&original));
    }

    // First commit through the signed route, but drop the reply while status is held.
    // Take the notification permit left by the completed failure cases first.
    asker.status_entered.notified().await;
    let release = asker.hold(true);
    let signed = rig.signed_admin_params(&op).await;
    let mut commits = rig.store.subscribe_writes();
    let lost = rig.start_request(OP_ADMIN_OP, signed).await;
    asker.status_entered.notified().await;
    drop(lost);
    release.send(()).unwrap();
    commits.changed().await.unwrap();
    assert_eq!(revoke_count(&rig), (1, 1));
    let audit = rig.store.read_audit(None).unwrap();
    assert_eq!(audit.last().unwrap().actor, "route-admin");

    // Both requests must consult current evidence, and neither starts a second removal.
    let (a, b) = tokio::join!(
        rig.request(OP_OPERATOR_OP, op.clone()),
        rig.request(OP_OPERATOR_OP, op)
    );
    assert_eq!(result(a), json!({"outcome":"revoked"}));
    assert_eq!(result(b), json!({"outcome":"revoked"}));
    assert_eq!(revoke_count(&rig), (1, 1));
    assert!(candidates(&rig, &key).same_candidates(&original));
}

fn checked_cancel(
    rig: &OperatorRig,
    n: u8,
    targets: Value,
    row: Option<&str>,
    action: Option<&str>,
) {
    let id = format!("{n:032x}");
    let mut cancel = json!({"grant_id":GRANT});
    if let Some(row) = row {
        cancel["row_key"] = json!(row);
    }
    if let Some(action) = action {
        cancel["action_id"] = json!(action);
    }
    let record = json!({"kind":"fleet-revoke/v1","id":id,"fleet_id":FLEET,"issuer":"claustrum",
        "issued_at_ms":20,"computers":targets,"cancels":[cancel]});
    // Seed checked store state directly: this test is about the route reading that state,
    // not about verifying the incoming cancellation that originally populated it.
    let bytes = serde_json::to_vec(&record).unwrap();
    let digest = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&bytes));
    rig.db().execute(
        "INSERT INTO fleet_secret_off_target_revokes (fleet_id,record_id,record_digest,record) VALUES (?1,?2,?3,?4)",
        rusqlite::params![FLEET, id, digest, bytes],
    ).unwrap();
}

#[tokio::test]
async fn admin_shown_revoke_checks_cancel_scope_row_and_action_at_the_fence() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let sibling = offer(&rig.store, GRANT, SIBLING, "sibling", 31);
    let group = candidates(&rig, &key);
    let grant = &group
        .members()
        .iter()
        .find(|m| m.grant.key == key)
        .unwrap()
        .grant;
    let asker = Arc::new(Asker::new(Some(status([
        row(&key, TARGET, "applied"),
        row(&sibling, SIBLING, "expired"),
    ]))));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    let op = operator_request(&key);
    // A checked cancel of an ended sibling and three nonmatching selectors do not
    // suppress the applied candidate, nor do they shrink the group sent for status.
    checked_cancel(&rig, 1, json!([SIBLING]), None, None);
    checked_cancel(&rig, 2, json!([TARGET, SIBLING]), None, None);
    checked_cancel(&rig, 3, json!([TARGET]), Some(&"0".repeat(64)), None);
    checked_cancel(
        &rig,
        4,
        json!([TARGET]),
        Some(&grant.row_key),
        Some("other_action"),
    );
    assert_eq!(
        result(rig.request(OP_OPERATOR_OP, op.clone()).await),
        json!({"outcome":"revoked"})
    );
    assert_eq!(revoke_count(&rig), (1, 1));
    let queries = asker.requests.lock().unwrap().clone();
    assert_eq!(queries[0]["params"]["records"].as_array().unwrap().len(), 2);
    assert_eq!(
        rig.store.read_audit(None).unwrap().last().unwrap().actor,
        "operator_app:alfonso-desktop"
    );
    let intent = rig
        .db()
        .query_row(
            "SELECT record_id FROM fleet_secret_off_target_removal_intents",
            [],
            |r| r.get::<_, String>(0),
        )
        .unwrap();
    rig.store
        .finish_local_fleet_revoke_fixture(
            &intent,
            credentials_core::store::fleet_records::LocalRevokeSubmission::Refused,
        )
        .unwrap();

    asker.status_entered.notified().await;
    let release = asker.hold(true);
    let mut replies = rig.start_request(OP_OPERATOR_OP, op.clone()).await;
    asker.status_entered.notified().await;
    checked_cancel(
        &rig,
        5,
        json!([TARGET]),
        Some(&grant.row_key),
        Some(&grant.action_id),
    );
    release.send(()).unwrap();
    assert_eq!(result(replies.recv().await.unwrap()), not_found());
    let calls = asker.calls();
    assert_eq!(result(rig.request(OP_OPERATOR_OP, op).await), not_found());
    assert_eq!(asker.calls(), calls);
    assert_eq!(revoke_count(&rig), (1, 1));
}

#[tokio::test]
async fn admin_shown_revoke_and_plain_id_never_substitute_for_one_another() {
    let (rig, key) = operator_rig();
    rig.bind_desktop().await;
    let asker = Arc::new(Asker::new(Some(status([row(&key, TARGET, "applied")]))));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    let plain = json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":key.id});
    let original = candidates(&rig, &key);
    assert_eq!(
        result(rig.request(OP_OPERATOR_OP, plain).await),
        not_found()
    );
    let (close, open) = LOCAL_GATES[3];
    let checked = secret_page::keep_inert_copy(
        &rig.store,
        FLEET,
        secret_page::agent_grant_input(
            "66666666666666666666666666666666",
            TARGET,
            "checked_token",
            &SecretScope::ApiKey {
                host: "api.test".into(),
                location: "authorization_bearer".into(),
                path_prefix: None,
            },
            "agent_a",
            true,
            None,
        ),
        10,
    );
    rig.db().execute_batch(close).unwrap();
    assert_eq!(
        result(rig.request(OP_OPERATOR_OP, operator_request(&key)).await),
        not_found()
    );
    assert_eq!(
        result(
            rig.request(
                OP_OPERATOR_OP,
                json!({
                    "op":"admin.secret_revoke_grant","v":2,"grant_id":checked.id
                })
            )
            .await
        ),
        json!({"outcome":"revoked"})
    );
    rig.db().execute_batch(open).unwrap();
    assert!(asker.calls().is_empty());
    assert!(candidates(&rig, &key).same_candidates(&original));
    assert_eq!(revoke_count(&rig), (1, 1));
}

#[tokio::test]
async fn admin_shown_revoke_only_reads_evidence_on_an_admitted_route() {
    let (rig, key) = operator_rig();
    let asker = Arc::new(Asker::new(None));
    rig.admin.attach_grant_state_test_asker(asker.clone());
    rig.bind_basal().await;
    let op = operator_request(&key);
    let refusal = rig.request(OP_OPERATOR_OP, op.clone()).await;
    assert_eq!(refusal.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&refusal.body).unwrap()["code"],
        "operator_carrier_required"
    );

    rig.bind_desktop().await;
    let mut invalid = rig.signed_admin_params(&op).await;
    invalid["tag_hex"] = json!("0".repeat(64));
    let refusal = rig.request(OP_ADMIN_OP, invalid).await;
    assert_eq!(refusal.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&refusal.body).unwrap()["code"],
        "admin_refused"
    );
    assert!(asker.calls().is_empty());

    let release = asker.hold(true);
    let mut replies = rig.start_request(OP_OPERATOR_OP, op).await;
    asker.status_entered.notified().await;
    rig.db()
        .execute("UPDATE cortexkit_fence SET epoch = 999 WHERE id = 0", [])
        .unwrap();
    release.send(()).unwrap();
    assert_eq!(
        result(replies.recv().await.unwrap()),
        json!({
            "error":{"code":"fenced","class":"transient","message":"Another process took over the vault."}
        })
    );
    assert_eq!(revoke_count(&rig), (0, 0));
}
