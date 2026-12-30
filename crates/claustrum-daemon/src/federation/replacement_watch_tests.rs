use super::*;
use crate::tests::federation_fixture_support::{
    wait_for_signal, wait_until, Ledger, Reply, SharedCallosumStandIn, TARGET_MODULE,
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    key::MasterKey,
    oauth::OAuthCredential,
    record::VaultRecord,
    store::{check_provider_sign_in_start_read_only, ReplacementLoginBlock},
    test_support::{open_ready_sqlite, TestTempDir},
};
use rusqlite::Connection;
use std::{path::PathBuf, time::Duration};
use tokio::sync::mpsc;

const WATCH: &str = "callosum.replacement_watch";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LOGIN: &str = "oauth:stub:replacement-test";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Backoff {
    Feed(Instant),
    Store(Instant),
}

tokio::task_local! {
    static BACKOFF: mpsc::UnboundedSender<Backoff>;
}

pub(super) fn report_backoff(event: Backoff) {
    let _ = BACKOFF.try_with(|send| send.send(event));
}

type Running = (
    oneshot::Sender<()>,
    JoinHandle<()>,
    mpsc::UnboundedReceiver<Backoff>,
);

fn start<F>(future: impl FnOnce(oneshot::Receiver<()>) -> F) -> Running
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (stop, stopped) = oneshot::channel();
    let (timing, times) = mpsc::unbounded_channel();
    let task = tokio::spawn(BACKOFF.scope(timing, future(stopped)));
    (stop, task, times)
}

fn open_store(database: &std::path::Path) -> EncryptedStore {
    let sqlite = open_ready_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: database.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    EncryptedStore::open(sqlite, MasterKey::from_bytes([24; 32])).unwrap()
}

struct Rig {
    peer: SharedCallosumStandIn,
    client: OutboundClient,
    store: Arc<EncryptedStore>,
    database: PathBuf,
    _root: TestTempDir,
}

impl Rig {
    async fn new(name: &str) -> Self {
        let root = TestTempDir::new(format!("replacement-watch-{name}"));
        let peer = SharedCallosumStandIn::start(root.path()).await;
        let client =
            OutboundClient::for_daemon(peer.connection_file(), "claustrum", Some("fixture"));
        let database = root.join("store.db");
        let store = Arc::new(open_store(&database));
        store.set_login_sharing_audited(false, "fixture").unwrap();
        assert!(!store.login_sharing().unwrap());
        Self {
            peer,
            client,
            store,
            database,
            _root: root,
        }
    }

    fn advertise(&self) {
        self.peer.set_catalog_modules(vec![json!({
            "module_id": "callosum",
            "capabilities": {"provides": ["replacement/v1"]}
        })]);
    }

    fn answer(&self, reply: Reply) {
        self.peer.answer(TARGET_MODULE, WATCH, reply);
    }

    fn start(&self) -> Running {
        start(|stop| run(Arc::clone(&self.store), self.client.clone(), stop))
    }

    fn held(&self) -> bool {
        match check_provider_sign_in_start_read_only(&self.database) {
            Ok(()) => false,
            Err(StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)) => true,
            Err(error) => panic!("hold query: {error}"),
        }
    }

    fn audit(&self) -> Vec<String> {
        self.store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter_map(|row| row.op.starts_with("computer_").then_some(row.op))
            .collect()
    }

    fn requests(&self) -> usize {
        self.peer
            .ledger()
            .into_iter()
            .filter(|row| {
                matches!(
                    row, Ledger::Request { target, method, params }
                        if target == MODULE && method == WATCH && *params == json!({})
                )
            })
            .count()
    }

    async fn notice(&self, body: Value) {
        assert_eq!(
            wait_for_signal(self.peer.watch_snapshot(Some(body))).await,
            1
        );
    }
}

fn seed_login(store: &EncryptedStore) {
    let login = VaultRecord::new_oauth(
        "replacement-watch fixture",
        "stub",
        OAuthCredential {
            access_token: "synthetic-access".to_owned().into(),
            refresh_token: "synthetic-refresh".to_owned().into(),
            expires_at_ms: Some(i64::MAX),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"synthetic-access".to_vec(),
    );
    store.create(LOGIN, &login).unwrap();
}

async fn advance_to(at: Instant) {
    tokio::time::advance(at.saturating_duration_since(Instant::now()) + Duration::from_millis(1))
        .await;
}

async fn feed_backoff(timing: &mut mpsc::UnboundedReceiver<Backoff>, seconds: u64) -> Instant {
    let at = Instant::now() + Duration::from_secs(seconds);
    assert_eq!(
        wait_for_signal(timing.recv()).await,
        Some(Backoff::Feed(at))
    );
    at
}

fn notice(id: &str, at_ms: i64, state: &str) -> Value {
    json!({"replacement": {"id": id, "at_ms": at_ms, "state": state}})
}

#[test]
fn rejects_only_malformed_replacement_fields() {
    let expected = decode_notice(notice(A, 1, "replaced")).unwrap();
    for by in [Value::Null, json!("renamed"), json!({"ignored": true})] {
        let mut body = notice(A, 1, "replaced");
        body["replacement"]["by"] = by;
        body["replacement"]["future"] = json!("ignored");
        body["future"] = json!("ignored");
        assert_eq!(decode_notice(body), Ok(expected.clone()));
    }
    assert_eq!(decode_notice(json!({"replacement": null})), Ok(None));
    assert!(decode_notice(notice(A, i64::MAX, "kept")).is_ok());
    for at in [
        json!(-1),
        json!(0),
        json!(1.0),
        json!("1"),
        json!(i64::MAX as u64 + 1),
    ] {
        let mut bad = notice(A, 1, "kept");
        bad["replacement"]["at_ms"] = at;
        assert!(decode_notice(bad).is_err());
    }
    for bad in [
        json!({}),
        json!({"replacement": []}),
        notice("bad", 1, "kept"),
        notice(&A.to_uppercase(), 1, "kept"),
        notice(A, 1, "unknown"),
    ] {
        assert!(decode_notice(bad).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn malformed_notices_cannot_release_but_optional_fields_do_not_prevent_transitions() {
    let rig = Rig::new("malformed").await;
    rig.advertise();
    let mut replaced = notice(A, 1, "replaced");
    replaced["replacement"]["by"] = Value::Null;
    replaced["extra"] = json!("ignored");
    rig.answer(Reply::Watch(replaced));
    let (stop, task, mut timing) = rig.start();
    wait_until(|| rig.held()).await;

    let mut overflow = notice(A, 1, "kept");
    overflow["replacement"]["at_ms"] = json!(i64::MAX as u64 + 1);
    let mut float = notice(A, 1, "kept");
    float["replacement"]["at_ms"] = json!(1.0);
    rig.answer(Reply::Watch(json!({"replacement": null})));
    for (index, bad) in [
        json!({}),
        notice("bad-id", 1, "kept"),
        notice(A, 1, "unknown"),
        notice(A, 0, "kept"),
        overflow,
        float,
    ]
    .into_iter()
    .enumerate()
    {
        rig.notice(bad).await;
        let backoff = feed_backoff(&mut timing, 1).await;
        wait_until(|| rig.peer.cancelled_watches() == index + 1).await;
        assert!(rig.held());
        assert_eq!(rig.audit(), ["computer_replaced"]);
        advance_to(backoff).await;
        wait_until(|| rig.requests() == index + 2).await;
    }

    let mut kept = notice(A, 1, "kept");
    kept["replacement"]["by"] = json!("different name");
    kept["replacement"]["extra"] = json!({"ignored": true});
    rig.notice(kept).await;
    wait_until(|| !rig.held()).await;
    assert_eq!(rig.audit(), ["computer_replaced", "computer_kept"]);
    stop.send(()).unwrap();
    wait_for_signal(task).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn late_catalog_updates_and_refusal_recover_then_replay_producer_notices() {
    let rig = Rig::new("catalog-and-fixtures").await;
    let (stop, task, mut timing) = rig.start();
    let missing = feed_backoff(&mut timing, 1).await;
    assert_eq!(rig.peer.catalog_reads(), 1);
    assert_eq!(rig.requests(), 0);
    seed_login(&rig.store);
    assert!(rig.store.get(LOGIN).is_ok());
    assert!(rig.audit().is_empty());
    wait_for_signal(rig.peer.reply_fence(&rig.client)).await;
    assert_eq!(
        rig.peer.catalog_reads(),
        1,
        "a login read does not ask Callosum"
    );

    rig.peer.set_catalog_modules(vec![
        json!({"module_id": "callosum", "provides": ["replacement/v1"]}),
    ]);
    advance_to(missing).await;
    let old = feed_backoff(&mut timing, 2).await;
    assert_eq!(rig.peer.catalog_reads(), 2);
    assert_eq!(rig.requests(), 0, "only nested capabilities count");

    rig.advertise();
    rig.answer(Reply::RouteRefusal("not_ready".into()));
    advance_to(old).await;
    let refusal = feed_backoff(&mut timing, 4).await;
    assert_eq!(rig.requests(), 1);

    let corpus: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/callosum/replacement-v1/cases.json"
    ))
    .unwrap();
    assert_eq!(corpus["version"], "replacement-v1");
    let notices = corpus["watch"]["notices"].as_array().unwrap();
    let unnamed = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "read_replaced_without_name")
        .unwrap()["reply"]
        .clone();
    rig.answer(Reply::Watch(notices[0].clone()));
    advance_to(refusal).await;
    wait_until(|| rig.requests() == 2).await;
    assert_eq!(rig.peer.catalog_reads(), 4);
    rig.notice(notices[1].clone()).await;
    wait_until(|| rig.held()).await;
    assert!(matches!(
        rig.store.get(LOGIN),
        Err(StoreOpError::NeedsReauth)
    ));
    rig.notice(notices[2].clone()).await;
    wait_until(|| !rig.held()).await;
    assert!(matches!(
        rig.store.get(LOGIN),
        Err(StoreOpError::NeedsReauth)
    ));
    rig.notice(unnamed.clone()).await;
    wait_until(|| rig.held()).await;

    wait_for_signal(rig.peer.close_connections(false)).await;
    let disconnected = feed_backoff(&mut timing, 1).await;
    assert!(rig.held());
    advance_to(disconnected).await;
    wait_until(|| rig.requests() == 3).await;
    assert_eq!(rig.peer.connections(), 2);
    assert_eq!(rig.peer.catalog_reads(), 5);
    for ignored in [notices[0].clone(), notices[2].clone(), unnamed.clone()] {
        rig.notice(ignored).await;
    }
    rig.notice(json!({"not_replacement": null})).await;
    feed_backoff(&mut timing, 1).await;
    assert!(rig.held());
    assert_eq!(
        rig.audit(),
        ["computer_replaced", "computer_kept", "computer_replaced"]
    );

    stop.send(()).unwrap();
    wait_for_signal(task).await.unwrap();
    let Rig {
        store,
        database,
        _root,
        ..
    } = rig;
    drop(store);
    let reopened = open_store(&database);
    assert!(matches!(
        reopened.check_provider_sign_in_start(),
        Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held
        ))
    ));
    assert!(matches!(
        reopened.get(LOGIN),
        Err(StoreOpError::NeedsReauth)
    ));
}

#[tokio::test(start_paused = true)]
async fn silent_first_notice_evicts_the_binding_without_other_traffic() {
    let rig = Rig::new("silent-first").await;
    rig.advertise();
    rig.answer(Reply::SilentWatch);
    let (stop, task, mut timing) = rig.start();
    wait_until(|| rig.requests() == 1).await;
    let old = rig.peer.route_channels(MODULE);
    advance_to(Instant::now() + ADMIN_OP_BUDGET).await;
    let retry = feed_backoff(&mut timing, 1).await;
    assert_eq!(rig.peer.connections(), 1);
    assert_eq!(rig.peer.route_channels(MODULE), old);
    wait_until(|| rig.peer.cancelled_watches() == 1).await;
    rig.answer(Reply::Watch(notice(A, 1, "replaced")));
    advance_to(retry).await;
    wait_until(|| rig.held()).await;
    let channels = rig.peer.route_channels(MODULE);
    assert_eq!(
        channels.len(),
        2,
        "retry must open a new route on the live link"
    );
    assert_ne!(channels[0], channels[1]);
    assert_eq!(rig.peer.connections(), 1);
    stop.send(()).unwrap();
    wait_for_signal(task).await.unwrap();
}

fn fail_ledger_writes(rig: &Rig) -> Connection {
    let sql = Connection::open(&rig.database).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER reject_notice BEFORE INSERT ON replacement_ledger \
         BEGIN SELECT RAISE(FAIL, 'test write failure'); END;",
    )
    .unwrap();
    sql
}

async fn store_backoff(timing: &mut mpsc::UnboundedReceiver<Backoff>) -> Instant {
    let at = Instant::now() + Duration::from_secs(1);
    assert_eq!(
        wait_for_signal(timing.recv()).await,
        Some(Backoff::Store(at))
    );
    at
}

#[tokio::test(start_paused = true)]
async fn queued_transitions_retry_in_order_at_the_original_deadline_without_a_subscription() {
    let rig = Rig::new("queued").await;
    let sql = fail_ledger_writes(&rig);
    rig.advertise();
    rig.answer(Reply::Watch(notice(A, 1, "replaced")));
    let store = Arc::clone(&rig.store);
    let (observed, mut work) = mpsc::unbounded_channel();
    let (stop, task, mut timing) = start(|stop| {
        run_with(rig.client.clone(), stop, move |work| {
            let name = match work {
                StoreWork::Apply(_) => "apply",
                StoreWork::Queue(_) => "queue",
                StoreWork::Retry => "retry",
            };
            let result = work.run(&store);
            observed.send((name, result.is_ok())).unwrap();
            result
        })
    });
    let retry = store_backoff(&mut timing).await;
    assert_eq!(wait_for_signal(work.recv()).await, Some(("apply", false)));
    assert!(!rig.held());
    assert!(matches!(
        rig.store.check_provider_sign_in_start(),
        Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held
        ))
    ));

    tokio::time::advance(Duration::from_millis(300)).await;
    for body in [
        notice(A, 1, "kept"),
        notice(B, 2, "replaced"),
        notice(A, 1, "replaced"),
    ] {
        rig.notice(body).await;
        assert_eq!(wait_for_signal(work.recv()).await, Some(("queue", true)));
    }
    sql.execute_batch("DROP TRIGGER reject_notice;").unwrap();
    wait_for_signal(rig.peer.close_connections(false)).await;
    feed_backoff(&mut timing, 1).await;
    assert!(Instant::now() < retry);
    assert!(rig.audit().is_empty());
    assert!(work.try_recv().is_err());
    advance_to(retry).await;
    assert_eq!(wait_for_signal(work.recv()).await, Some(("retry", true)));
    assert!(rig.held());
    assert_eq!(
        rig.audit(),
        ["computer_replaced", "computer_kept", "computer_replaced"]
    );
    assert_eq!(rig.requests(), 1, "no new snapshot triggered the retry");
    stop.send(()).unwrap();
    wait_for_signal(task).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn losing_the_writer_lease_stops_the_feed_on_the_first_write_or_a_retry() {
    for on_retry in [false, true] {
        let rig = Rig::new("lease-lost").await;
        rig.advertise();
        seed_login(&rig.store);
        let sql = Connection::open(&rig.database).unwrap();
        let advance_epoch = || {
            assert_eq!(
                sql.execute(
                    "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
                    []
                )
                .unwrap(),
                1
            );
        };
        if on_retry {
            drop(fail_ledger_writes(&rig));
        } else {
            advance_epoch();
        }
        rig.answer(Reply::Watch(notice(A, 1, "replaced")));
        let (_stop, task, mut timing) = rig.start();
        if on_retry {
            let retry = store_backoff(&mut timing).await;
            assert!(!rig.store.is_fenced_out());
            sql.execute_batch("DROP TRIGGER reject_notice;").unwrap();
            advance_epoch();
            advance_to(retry).await;
        }
        // The channel closes when the watch ends. A new backoff would mean the old
        // writer is still trying to update a store that another process now owns.
        assert_eq!(wait_for_signal(timing.recv()).await, None);
        wait_for_signal(task).await.unwrap();
        wait_until(|| rig.peer.cancelled_watches() == 1).await;
        assert!(rig.store.is_fenced_out());
        assert!(rig.audit().is_empty());
        assert_eq!(rig.requests(), 1);
        assert!(matches!(
            rig.store.get(LOGIN),
            Err(StoreOpError::NeedsReauth)
        ));
    }
}

async fn stop_with_store_paused(pause_retry: bool) {
    let rig = Rig::new("stop").await;
    let sql = pause_retry.then(|| fail_ledger_writes(&rig));
    rig.advertise();
    rig.answer(Reply::Watch(notice(A, 1, "replaced")));
    let (entered, mut in_store) = mpsc::unbounded_channel();
    let (release, resume) = std::sync::mpsc::channel::<()>();
    let resume = std::sync::Mutex::new(resume);
    let store = Arc::clone(&rig.store);
    let (stop, task, mut timing) = start(|stop| {
        run_with(rig.client.clone(), stop, move |work| {
            if matches!(work, StoreWork::Retry) == pause_retry {
                entered.send(()).unwrap();
                if resume.lock().unwrap().recv().is_err() {
                    return Err(StoreOpError::Store("paused test stopped".into()));
                }
            }
            work.run(&store)
        })
    });
    if let Some(sql) = sql {
        let retry = store_backoff(&mut timing).await;
        sql.execute_batch("DROP TRIGGER reject_notice;").unwrap();
        advance_to(retry).await;
    }
    wait_for_signal(in_store.recv()).await.unwrap();
    rig.notice(notice(A, 1, "kept")).await;
    stop.send(()).unwrap();
    // The stand-in records Cancel without replying, and the same client still serves calls.
    wait_until(|| rig.peer.cancelled_watches() == 1).await;
    wait_for_signal(rig.peer.reply_fence(&rig.client)).await;
    assert!(
        !task.is_finished(),
        "shutdown must join the accepted store job"
    );
    assert!(rig.audit().is_empty());
    release.send(()).unwrap();
    wait_for_signal(task).await.unwrap();
    assert_eq!(rig.audit(), ["computer_replaced"]);
    assert!(rig.held());
    tokio::time::advance(ADMIN_OP_BUDGET).await;
    assert_eq!(rig.requests(), 1);
    assert_eq!(rig.peer.catalog_reads(), 1);
    wait_for_signal(rig.peer.reply_fence(&rig.client)).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_the_subscription_and_joins_a_paused_notice() {
    stop_with_store_paused(false).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_the_subscription_and_joins_a_paused_retry() {
    stop_with_store_paused(true).await;
}
