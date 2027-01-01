use super::*;
use crate::federation::RouteCaller;
use credentials_core::admin_auth::AdminMacKey;
use credentials_core::agent_secret::SecretScope;
use credentials_core::engine::RefreshEngine;
use credentials_core::key::MasterKey;
use credentials_core::test_support::{secret_page as seed, TestTempDir};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use subc_protocol::{Flags, Principal, Priority, PROTOCOL_VERSION};

const CHANNEL: u16 = 9;
const EPOCH: u32 = 3;
const NAME: &str = "synthetic-release-key";
const INCARNATION: &str = "00000000000000000000000000000001";
const PEER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MEMBER: &str = "fed-computer:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT: &str = "00000000000000000000000000000002";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Rig {
    surface: Arc<ReadSurface>,
    store: Arc<EncryptedStore>,
    admin: Arc<AdminSurface>,
    db: PathBuf,
    now: Arc<AtomicI64>,
    _root: TestTempDir,
}

impl Rig {
    fn new() -> Self {
        let (surface, store, db, root) = crate::tests::tmp_surface_with_store(13);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![],
            Arc::new(crate::test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([13; 32]);
        let vault = credentials_core::vault_id_for(db.parent().unwrap()).unwrap();
        let admin = Arc::new(
            AdminSurface::new(engine, AdminMacKey::derive(&key), vault, key.key_id())
                .with_fleet_machine(Some("cccccccccccccccccccccccccccccccc")),
        );
        admin.record_desktop_bind_for_test(CHANNEL, EPOCH);
        let now = Arc::new(AtomicI64::new(crate::secret_phone::wall_now_ms()));
        let clock = Arc::clone(&now);
        assert!(admin
            .secret_watch_inputs
            .clock
            .set(Arc::new(move || clock.load(Ordering::SeqCst)))
            .is_ok());
        seed::agent_secret(
            &store,
            NAME,
            INCARNATION,
            &SecretScope::ApiKey {
                host: "x.test".into(),
                path_prefix: None,
                location: "header:X-Api-Key".into(),
            },
        );
        Self {
            surface,
            store,
            admin,
            db,
            now,
            _root: root,
        }
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db).unwrap()
    }

    fn grant(&self, lifetime_ms: i64) {
        seed::local_secret_grant(
            &self.store,
            GRANT,
            NAME,
            INCARNATION,
            "session",
            Some("fixture-agent"),
            None,
            self.now.load(Ordering::SeqCst) + lifetime_ms,
            None,
        );
    }

    async fn route(&self, channel: u16, method: &str, params: Value) -> mpsc::Receiver<Frame> {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            EPOCH,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel(8);
        crate::dispatch_route_request(
            frame,
            &tx,
            &self.surface,
            &self.admin,
            self.admin.route_caller(channel),
        )
        .await
        .unwrap();
        rx
    }

    async fn open(&self) -> mpsc::Receiver<Frame> {
        self.route(CHANNEL, OP, json!({})).await
    }
}

async fn recv(stream: &mut mpsc::Receiver<Frame>) -> (FrameType, Value) {
    let frame = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .expect("route reply")
        .expect("frame");
    let body = if frame.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&frame.body).unwrap()
    };
    (frame.header.ty, body)
}

async fn notice(stream: &mut mpsc::Receiver<Frame>, seq: u64) -> Value {
    let (ty, body) = recv(stream).await;
    assert_eq!(ty, FrameType::StreamData);
    assert_eq!(body.as_object().unwrap().len(), 4);
    assert_eq!(body["kind"], "changed");
    assert_eq!(body["seq"], seq);
    for (field, len) in [("epoch", 32), ("version", 64)] {
        let text = body[field].as_str().unwrap();
        assert_eq!(text.len(), len);
        assert!(text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
    body
}

#[tokio::test(start_paused = true)]
async fn secret_watch_notices_grant_change_and_removal() {
    let rig = Rig::new();
    let mut stream = rig.open().await;
    let start = notice(&mut stream, 1).await;
    rig.grant(60_000);
    let added = notice(&mut stream, 2).await;
    let mut listed = recv(
        &mut rig
            .route(CHANNEL, crate::secret_phone::LIST_OP, json!({}))
            .await,
    )
    .await
    .1["result"]
        .clone();
    assert_eq!(listed["secrets"][0]["grants"][0]["grant_id"], GRANT);
    listed.sort_all_objects();
    assert_eq!(added["version"], version(process_key(), &listed).unwrap());
    assert_ne!(added["version"], start["version"]);

    rig.store
        .secret_use_last_use(GRANT, rig.now.load(Ordering::SeqCst));
    let changed = notice(&mut stream, 3).await;
    assert_ne!(changed["version"], added["version"]);

    assert_eq!(
        rig.store
            .secret_operator_revoke_audited(GRANT, "fixture")
            .unwrap()["outcome"],
        "revoked"
    );
    let removed = notice(&mut stream, 4).await;
    assert_eq!(removed["version"], start["version"]);
    assert_eq!(removed["epoch"], start["epoch"]);
    rig.surface.watches.finish_all().await.unwrap();
    assert_eq!(recv(&mut stream).await.0, FrameType::StreamEnd);
}

#[tokio::test(start_paused = true)]
async fn secret_watch_publishes_one_hundred_uses_in_two_notices_ten_seconds_apart() {
    let rig = Rig::new();
    rig.grant(60_000);
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    let writes = rig.store.subscribe_writes();
    let start = Instant::now();
    let now = rig.now.load(Ordering::SeqCst);
    rig.store.secret_use_last_use(GRANT, now);
    let first = notice(&mut stream, 2).await;
    assert_eq!(Instant::now(), start, "first use waited to publish");
    for offset in 1..100 {
        rig.store.secret_use_last_use(GRANT, now + offset);
        tokio::task::yield_now().await;
    }
    tokio::time::advance(LAST_USE_NOTICE_MIN_INTERVAL - Duration::from_millis(1)).await;
    assert!(matches!(
        stream.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_millis(1)).await;
    let batch = notice(&mut stream, 3).await;
    assert_eq!(Instant::now() - start, LAST_USE_NOTICE_MIN_INTERVAL);
    assert_ne!(before["version"], first["version"]);
    assert_ne!(batch["version"], first["version"]);
    assert!(
        !writes.has_changed().unwrap(),
        "repeat uses woke other store subscribers"
    );

    // A structural change bypasses the window even with another use pending.
    rig.store.secret_use_last_use(GRANT, now + 100);
    seed::agent_secret(
        &rig.store,
        "other-synthetic-key",
        PEER,
        &SecretScope::ProgramsOnly,
    );
    let structural = notice(&mut stream, 4).await;
    let mut listed = rig
        .store
        .secret_desktop_list_snapshot(Default::default(), now)
        .unwrap();
    assert_eq!(listed["secrets"][0]["grants"][0]["last_use_ms"], now + 100);
    listed.sort_all_objects();
    assert_eq!(
        structural["version"],
        version(process_key(), &listed).unwrap()
    );
}

/// A use can also be seen first by a read that something else on the vault started.
#[tokio::test(start_paused = true)]
async fn secret_watch_holds_a_use_back_when_an_unrelated_write_finds_it() {
    let rig = Rig::new();
    rig.grant(60_000);
    let mut stream = rig.open().await;
    notice(&mut stream, 1).await;
    let now = rig.now.load(Ordering::SeqCst);
    rig.store.secret_use_last_use(GRANT, now);
    let first = notice(&mut stream, 2).await;
    let window = Instant::now();
    rig.db()
        .execute(
            "UPDATE secret_grants SET last_use_ms=?1 WHERE grant_id=?2",
            rusqlite::params![now + 1, GRANT],
        )
        .unwrap();
    let mut completed = rig.surface.watches.completed.subscribe();
    let reads = *completed.borrow_and_update();
    rig.store.signal_clock_change();
    completed.wait_for(|count| *count > reads).await.unwrap();
    tokio::task::yield_now().await;
    assert!(
        matches!(stream.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "a use alone went out before its ten seconds"
    );
    let second = notice(&mut stream, 3).await;
    assert_eq!(window.elapsed(), LAST_USE_NOTICE_MIN_INTERVAL);
    assert_ne!(first["version"], second["version"]);
}

#[tokio::test(start_paused = true)]
async fn secret_watch_ignores_noop_changes_and_idle_never_writes_or_recomputes() {
    let rig = Rig::new();
    rig.grant(-1);
    let mut writes = rig.store.subscribe_writes();
    let mut completed = rig.surface.watches.completed.subscribe();
    let mut stream = rig.open().await;
    notice(&mut stream, 1).await;
    completed.changed().await.unwrap();
    assert!(
        !writes.has_changed().unwrap(),
        "initial watch read wrote to the store"
    );
    assert_eq!(
        rig.db()
            .query_row("SELECT count(*) FROM secret_grants", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1,
        "watch must not sweep an expired grant"
    );
    tokio::time::advance(STATUS_REFRESH_MIN_INTERVAL * 2).await;
    assert!(!writes.has_changed().unwrap());
    assert!(
        !completed.has_changed().unwrap(),
        "idle standalone watch scheduled another read"
    );
    assert!(matches!(
        stream.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    rig.store
        .record_computer_names(&BTreeMap::from([(MEMBER.into(), "Not on the page".into())]))
        .unwrap();
    writes.changed().await.unwrap();
    completed.changed().await.unwrap();
    assert!(
        !writes.has_changed().unwrap(),
        "watch woke itself after an external write"
    );
    assert!(
        matches!(stream.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "unrelated write changed the version"
    );
}

#[tokio::test(start_paused = true)]
async fn secret_watch_notices_a_displayed_computer_rename() {
    let rig = Rig::new();
    rig.db().execute("INSERT INTO sync_secret_replacement_waits (incarnation,held_item,held_version,former_fingerprint,former_stream,former_floor,by_owner,by_item) VALUES (?1,'held',1,?2,'stream',1,?2,'replacement')", [INCARNATION, PEER]).unwrap();
    let rename = |name: &str| {
        rig.store
            .record_computer_names(&BTreeMap::from([(MEMBER.into(), name.into())]))
            .unwrap()
    };
    rename("Old computer name");
    let field = |name| {
        let page = rig
            .store
            .secret_desktop_list_snapshot(Default::default(), rig.now.load(Ordering::SeqCst))
            .unwrap();
        assert_eq!(page["secrets"][0]["awaits"]["name"], name);
    };
    field("Old computer name");
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    rename("New computer name");
    let after = notice(&mut stream, 2).await;
    field("New computer name");
    assert_ne!(before["version"], after["version"]);
}

#[tokio::test(start_paused = true)]
async fn secret_watch_rechecks_the_desktop_bind_before_sending() {
    let rig = Rig::new();
    let mut stream = rig.open().await;
    notice(&mut stream, 1).await;
    // Drop just the bind, not the subscription. A change still reaches the held
    // request and must be refused even if route teardown did not cancel it first.
    rig.admin.drop_bind(CHANNEL);
    rig.grant(60_000);
    let (ty, reply) = recv(&mut stream).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(reply["code"], "operator_carrier_required");
    assert!(stream.recv().await.is_none());
}

#[tokio::test]
async fn secret_watch_rechecks_admission_after_waiting_for_egress() {
    let rig = Rig::new();
    let occupied = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::StreamData,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        1,
        Vec::new(),
    )
    .unwrap();
    let header = occupied.header;
    let (writer, mut reader) = mpsc::channel(1);
    writer.send(occupied).await.unwrap();
    let mut waiting = std::pin::pin!(publish(&writer, header, &rig.admin, b"{}".to_vec()));
    std::future::poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    rig.admin.drop_bind(CHANNEL);
    reader.recv().await.unwrap();
    assert!(!waiting.await.unwrap());
    let (ty, reply) = recv(&mut reader).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(reply["code"], "operator_carrier_required");
}

#[tokio::test(start_paused = true)]
async fn secret_watch_notices_catalog_port_capability_changes_without_a_write() {
    use credentials_core::audit::{AuditCtx, AuditOp};
    let rig = Rig::new();
    rig.store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    rig.store.ensure_secret_deposit_key().unwrap();
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    let writes = rig.store.subscribe_writes();
    rig.store.set_port_rules_ready(true);
    let after = notice(&mut stream, 2).await;
    assert_ne!(before["version"], after["version"]);
    assert!(!writes.has_changed().unwrap());
}

#[tokio::test]
async fn secret_watch_refuses_phones_modules_and_unstamped_direct_routes() {
    use credentials_core::audit::{AuditCtx, AuditOp};
    let rig = Rig::new();
    rig.store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    rig.store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    rig.admin.record_bind_at(
        10,
        EPOCH,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-phone:11111111111111111111111111111111",
    );
    rig.admin.record_bind_at(
        11,
        EPOCH,
        Principal::Reserved {
            module_id: "cingulate".into(),
        },
        "",
    );
    rig.admin.record_bind_at(12, EPOCH, Principal::Direct, "");
    rig.admin.record_bind_at(
        13,
        EPOCH,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        MEMBER,
    );
    assert!(matches!(rig.admin.route_caller(10), RouteCaller::Phone(_)));
    for channel in [10, 11, 12, 13] {
        // The refusal must not depend on the supplied parameters.
        let (ty, body) = recv(&mut rig.route(channel, OP, json!({"extra":true})).await).await;
        if channel == 10 {
            assert_eq!(ty, FrameType::Response);
            assert_eq!(body, crate::uniform_not_found());
        } else {
            assert_eq!(ty, FrameType::Error);
            assert_eq!(body["code"], "operator_carrier_required");
        }
        assert!(!rig.surface.watches.contains(channel));
    }
    let manifest = crate::manifest("claustrum", None);
    assert_eq!(
        manifest.operation_delivery.get(OP),
        Some(&subc_protocol::manifest::OperationDelivery::WATCH)
    );
    assert!(manifest
        .capabilities
        .unwrap()
        .provides
        .contains(&CAPABILITY.to_owned()));
}

#[test]
fn secret_watch_versions_are_keyed_and_reset_across_processes() {
    let reply = json!({"secrets":[{"name":"synthetic-release-key"}]});
    let digest = version(process_key(), &reply).unwrap();
    assert_eq!(digest, version(process_key(), &reply).unwrap());
    assert_ne!(
        digest,
        format!("{:x}", Sha256::digest(serde_json::to_vec(&reply).unwrap()))
    );
    if std::env::var_os("CK_SECRET_WATCH_VERSION_CHILD").is_some() {
        println!("sample-version: {digest}");
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_watch::tests::secret_watch_versions_are_keyed_and_reset_across_processes",
            "--nocapture",
        ])
        .env("CK_SECRET_WATCH_VERSION_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let stdout = String::from_utf8(child.stdout).unwrap();
    let restarted = stdout
        .lines()
        .find_map(|line| {
            line.split_once("sample-version: ")
                .map(|(_, version)| version)
        })
        .expect("digest from a fresh process");
    assert_eq!(restarted.len(), 64);
    assert_ne!(digest, restarted);
}

#[tokio::test(start_paused = true)]
async fn secret_watch_recording_is_producer_generated_and_pinned() {
    let rig = Rig::new();
    let mut stream = rig.open().await;
    let first = notice(&mut stream, 1).await;
    rig.grant(1_000);
    let granted = notice(&mut stream, 2).await;
    assert_ne!(first["version"], granted["version"]);
    let writes = rig.store.subscribe_writes();
    rig.now.fetch_add(1_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(1)).await;
    let expired = notice(&mut stream, 3).await;
    assert_eq!(expired["version"], first["version"]);
    assert!(
        !writes.has_changed().unwrap(),
        "expiry was not a read-only wake"
    );
    assert_eq!(
        rig.db()
            .query_row("SELECT count(*) FROM secret_grants", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );

    let (ty, refusal) = recv(&mut rig.route(12, OP, json!({})).await).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(refusal["code"], "operator_carrier_required");
    let mut samples = Vec::new();
    for (name, mut body, marker) in [
        ("initial", first, 1_u8),
        ("permission_granted", granted, 2),
        ("permission_expired", expired, 1),
    ] {
        body["epoch"] = json!("0".repeat(32));
        body["version"] = json!(format!("{marker:064x}"));
        samples.push(json!({"case":name,"frame":"StreamData","body":body}));
    }
    samples.push(json!({"case":"unstamped_direct","frame":"Error","body":refusal}));
    let value = json!({"request":{"method":OP,"params":{}},"replies":samples});
    let bytes = serde_json::to_string_pretty(&value).unwrap() + "\n";
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/secret-watch-v1");
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    let sums = format!(
        "{:x}  README.md\n{:x}  watch.json\n",
        Sha256::digest(readme),
        Sha256::digest(bytes.as_bytes())
    );
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(dir.join("watch.json"), &bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("watch.json")).unwrap(),
        bytes
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        sums
    );
}

const CHECKED_ONE: &str = "00000000000000000000000000000010";
const CHECKED_TWO: &str = "00000000000000000000000000000020";
const REVOKE: &str = "00000000000000000000000000000030";

#[derive(Default)]
struct Relay {
    attempt: AtomicUsize,
    mode: AtomicUsize,
    /// What the other computer itself answers about its permissions, and after how long.
    direct: Mutex<Option<(&'static str, Duration)>>,
}

impl GrantStateAsker for Relay {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        Box::pin(async { BTreeMap::from([(PEER.to_owned(), PEER.to_owned())]) })
    }

    fn shown_paired(
        &self,
        _: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<BTreeMap<String, String>>> + Send>> {
        Box::pin(async { Some(BTreeMap::from([(PEER.to_owned(), PEER.to_owned())])) })
    }

    fn ask(
        &self,
        _: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let direct = *self.direct.lock().unwrap();
        Box::pin(async move {
            let (state, delay) = direct?;
            tokio::time::sleep(delay).await;
            let states: Vec<_> = request["params"]["records"]
                .as_array()?
                .iter()
                .map(|record| {
                    json!({"grant_id":record["grant_id"],"record_digest":record["record_digest"],"state":state})
                })
                .collect();
            Some(json!({ "states": states }))
        })
    }

    fn relay_catalog(&self, _: Duration) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        Box::pin(async {
            Some(
                json!({"modules":[{"module_id":"callosum","capabilities":{"provides":["fleet-record-status-guards/v1"]}}]}),
            )
        })
    }

    fn relay_status(
        &self,
        request: Value,
        _: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        assert_eq!(request["method"], "callosum.fleet_record_status");
        self.attempt.fetch_add(1, Ordering::SeqCst);
        let mode = self.mode.load(Ordering::SeqCst);
        if mode == 1 {
            return Box::pin(std::future::pending());
        }
        Box::pin(async move {
            let rows: Vec<_> = request["params"]["records"].as_array().unwrap().iter().map(|record| {
                let id = record["id"].as_str().unwrap();
                if id == CHECKED_TWO && mode == 0 {
                    return json!({"id":id,"digest":record["digest"],"known":false});
                }
                let (kind, state) = if id == REVOKE { ("fleet-revoke/v1", "applied") } else { ("fleet-grant/v1", "removed") };
                json!({"id":id,"digest":record["digest"],"known":true,"kind":kind,"targets_complete":true,
                    "targets":[{"machine_id":PEER,"state":state,"revision":1,"result_at_ms":20}]})
            }).collect();
            Some(json!({"records":rows}))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn secret_watch_shares_relay_rechecks_and_keeps_status_on_timeout() {
    let rig = Rig::new();
    seed::switched(&rig.store, FLEET, true);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "header:X-Api-Key".into(),
    };
    for grant in [CHECKED_ONE, CHECKED_TWO] {
        seed::keep_inert_copy(
            &rig.store,
            FLEET,
            seed::agent_grant_input(grant, PEER, NAME, &scope, "fixture-agent", false, None),
            1,
        );
        assert_eq!(
            rig.store
                .secret_permissions_revoke(grant, "fixture", rig.now.load(Ordering::SeqCst))
                .unwrap()["outcome"],
            "revoked"
        );
    }
    let relay = Arc::new(Relay::default());
    rig.admin.attach_grant_state_test_asker(relay.clone());
    let mut completed = rig.surface.watches.completed.subscribe();
    let mut a = rig.open().await;
    rig.admin.record_desktop_bind_for_test(20, EPOCH);
    let mut b = rig.route(20, OP, json!({})).await;
    let start = notice(&mut a, 1).await;
    assert_eq!(notice(&mut b, 1).await, start);
    assert_eq!(
        relay.attempt.load(Ordering::SeqCst),
        1,
        "one initial request for both routes"
    );
    completed.wait_for(|count| *count >= 2).await.unwrap();
    relay.mode.store(1, Ordering::SeqCst);
    tokio::time::advance(STATUS_REFRESH_MIN_INTERVAL - Duration::from_millis(1)).await;
    assert_eq!(
        relay.attempt.load(Ordering::SeqCst),
        1,
        "asked before the refresh deadline"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    completed.wait_for(|count| *count >= 4).await.unwrap();
    assert_eq!(
        relay.attempt.load(Ordering::SeqCst),
        2,
        "one retry for both routes"
    );
    assert!(matches!(
        a.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        b.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    relay.mode.store(2, Ordering::SeqCst);
    tokio::time::advance(STATUS_REFRESH_MIN_INTERVAL).await;
    let changed = notice(&mut a, 2).await;
    assert_ne!(changed["version"], start["version"]);
    assert_eq!(notice(&mut b, 2).await, changed);
    assert_eq!(relay.attempt.load(Ordering::SeqCst), 3);
    completed.wait_for(|count| *count >= 6).await.unwrap();
    tokio::time::advance(STATUS_REFRESH_MIN_INTERVAL * 2).await;
    assert!(
        !completed.has_changed().unwrap(),
        "finished removals kept the timer armed"
    );
}

fn rig_with_a_permission_elsewhere(direct: (&'static str, Duration)) -> (Rig, Arc<Relay>) {
    let rig = Rig::new();
    seed::switched(&rig.store, FLEET, true);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "header:X-Api-Key".into(),
    };
    seed::keep_inert_copy(
        &rig.store,
        FLEET,
        seed::agent_grant_input(
            CHECKED_ONE,
            PEER,
            NAME,
            &scope,
            "fixture-agent",
            false,
            None,
        ),
        1,
    );
    let relay = Arc::new(Relay::default());
    *relay.direct.lock().unwrap() = Some(direct);
    rig.admin.attach_grant_state_test_asker(relay.clone());
    (rig, relay)
}

#[tokio::test(start_paused = true)]
async fn secret_watch_notices_another_computers_answer_that_came_late() {
    let late = Duration::from_secs(5);
    let (rig, _relay) = rig_with_a_permission_elsewhere(("live", late));
    let writes = rig.store.subscribe_writes();
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    let after = notice(&mut stream, 2).await;
    assert_ne!(before["version"], after["version"]);
    assert!(!writes.has_changed().unwrap(), "only the answer woke it");
}

#[tokio::test(start_paused = true)]
async fn secret_watch_asks_another_computer_again_when_its_answer_is_old() {
    let (rig, relay) = rig_with_a_permission_elsewhere(("live", Duration::ZERO));
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    *relay.direct.lock().unwrap() = Some(("held", Duration::ZERO));
    rig.now.fetch_add(GRANT_STATE_FRESH_MS, Ordering::SeqCst);
    tokio::time::advance(Duration::from_millis(GRANT_STATE_FRESH_MS as u64)).await;
    assert!(matches!(
        stream.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    rig.now.fetch_add(1, Ordering::SeqCst);
    tokio::time::advance(Duration::from_millis(1)).await;
    let after = notice(&mut stream, 2).await;
    assert_ne!(before["version"], after["version"]);
}

#[tokio::test(start_paused = true)]
async fn secret_watch_shown_removal_waits_for_the_settling_store_write() {
    use credentials_core::store::fleet_records::RecordKey;
    let rig = Rig::new();
    seed::switched(&rig.store, FLEET, true);
    let digest = "0".repeat(64);
    let display = json!({"name":NAME,"holder":{"kind":"agent","agent_id":"fixture","workers":false},
        "duration":"permanent","methods":null,"sign_in":false});
    rig.db().execute("INSERT INTO fleet_pending_shown_revokes (fleet_id,grant_id,target_computer_id,pairing_fingerprint,grant_digest,display_json,pressed_at_ms,revoke_id,revoke_digest) VALUES (?1,?2,?3,?3,?4,?5,20,?6,?4)",
        rusqlite::params![FLEET, CHECKED_ONE, PEER, digest, display.to_string(), REVOKE]).unwrap();
    let relay = Arc::new(Relay::default());
    rig.admin.attach_grant_state_test_asker(relay.clone());
    let writes = rig.store.subscribe_writes();
    let mut stream = rig.open().await;
    let before = notice(&mut stream, 1).await;
    assert_eq!(relay.attempt.load(Ordering::SeqCst), 1);
    assert!(
        !writes.has_changed().unwrap(),
        "the watch performed the settlement"
    );
    let probes = rig.store.fleet_shown_revoke_probes().unwrap();
    assert!(
        probes[0].revoke.is_some(),
        "the watch consumed a shown removal"
    );
    rig.store
        .settle_shown_revokes(
            &probes,
            Some(&BTreeMap::from([(PEER.into(), PEER.into())])),
            &BTreeSet::new(),
            &BTreeSet::from([(
                PEER.into(),
                RecordKey {
                    id: REVOKE.into(),
                    digest,
                },
            )]),
            rig.now.load(Ordering::SeqCst) as u64,
        )
        .unwrap();
    assert!(writes.has_changed().unwrap());
    let after = notice(&mut stream, 2).await;
    assert_ne!(after["version"], before["version"]);
}
