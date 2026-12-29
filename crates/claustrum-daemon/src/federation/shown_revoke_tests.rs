use super::*;
use crate::secret_phone::{
    serve_with_lookup, serve_with_lookup_and_read, PageRead, PhoneAnswer, PHONE_OP_DEADLINE,
    REVOKE_OP,
};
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
        let signer = SigningKey::from_bytes((&[31; 32]).into()).unwrap();
        let scope = SecretScope::ApiKey {
            host: "api.test".into(),
            location: "authorization_bearer".into(),
            path_prefix: None,
        };
        let input =
            secret_page::agent_grant_input(GRANT, machine, "token", &scope, "agent_a", true, None);
        let (key, bytes) = fleet_records::device_grant(input, FLEET, 10, 11, &signer);
        record_shown(&self.store, Some(MACHINE), &bytes, 20).unwrap();
        key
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
    status: Option<Value>,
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
            status,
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
        let status = self.status.clone();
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
