//! The requester side of federation: B's remote read, against a real home vault A
//! behind the callosum stand-in.
//!
//! B is a real `RemoteReader` over its own store, with its own fake wall and monotonic
//! clocks. A is a real `HomeVault` over its own store, reached through the stand-in: a
//! handler on the stand-in passes each `federation.remote_token` and
//! `federation.report_auth_failure` request to A as the attested member B, unless the
//! test scripted a different answer for that call (a crafted sealed reply, a refusal,
//! a frame-level error or a stall). So every fetch crosses a real route, is sealed by
//! one vault and opened by the other.
//!
//! The requester runtime starts paused, and socket and gate waits stay runnable
//! until their signal arrives. A's answers run on that same paused runtime, so the
//! home's budget and B's are both virtual time. Only deadline tests advance Tokio
//! time; ordinary success paths must not spend their reply budget waiting for a
//! loaded scheduler.
//!
//! Setup uses the store APIs directly; these tests do not exercise the admin verbs
//! that will call them (`transfer init`, `member grant` and `remote add`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use claustrum_daemon::test_access::federation::ingress::{
    OP_REMOTE_TOKEN, OP_REPORT_AUTH_FAILURE, REMOTE_TOKEN_INFO,
};
use claustrum_daemon::test_access::federation::remote_read::{
    fed_provider_module, status_body, HOME_RETRY_PAUSE,
};
use claustrum_daemon::test_access::federation::{
    HomeAnswer, HomeVault, RemoteAnswer, RemoteGet, RemoteReader, RemoteRefusal,
    CONSUMER_FACING_DEADLINE, HOME_OP_DEADLINE,
};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::federation::{
    MemberGrantOperation, MemberGrantSelector, NewRemoteRecord, RemoteHomeState, RemoteRecord,
    VAULT_TRANSFER_ID,
};
use credentials_core::oauth::OAuthCredential;
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::store::{
    GrantOperation, ScopedInventoryCaller, ScopedListRow, SelectorKind, SetCategoryMode,
    SetProvidersMode,
};
use serde_json::{json, Value};

use crate::support::{
    answer_on_test_runtime, poll_once, resolved_after_advance, resolved_before_deadline,
    wait_for_signal, wait_until, wall_ms, Held, HomeStore, Ledger, Reply, Responder, TwoVaults,
    FAKE_ADAPTERS,
};

const PAIRING: &str = "pair-1";
const TOKEN_ID: &str = "oauth:anthropic:work";
const CATEGORY: &str = "llm-provider";
const HOUR_MS: i64 = 3_600_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn oauth_record(
    adapter: &str,
    access: &str,
    refresh: &str,
    expires_in: Option<i64>,
) -> VaultRecord {
    VaultRecord::new_oauth(
        "opencode",
        adapter,
        OAuthCredential {
            access_token: access.to_string().into(),
            refresh_token: refresh.to_string().into(),
            expires_at_ms: expires_in.map(|ms| wall_ms() + ms),
            token_url: "https://token.test/oauth".into(),
            client_id: Some("client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        access.as_bytes().to_vec(),
    )
}

// ---------------------------------------------------------------------------------
// Scripted home answers
// ---------------------------------------------------------------------------------

/// What the home answers one call with, when a test does not want A's own answer.
#[derive(Clone, Debug)]
enum Step {
    /// A's real answer.
    Forward,
    /// A token reply A never produced, sealed by A's key over the request's aad.
    Token {
        version: u64,
        payload: &'static str,
        expires_in_ms: Option<i64>,
        recheck_in_ms: Option<i64>,
    },
    /// This plaintext, sealed by A's key over the request's aad: for replies that open
    /// but must fail validation.
    Plain(Value),
    /// A valid token plaintext sealed over different aad bytes: it cannot open.
    WrongAad,
    /// The home's reply body as given (a refusal such as `{"error": ...}`).
    Body(Value),
    /// An `Error` frame on the route with this code: a home frame error, or a callosum
    /// refusal class.
    Frame(&'static str),
    /// Never answered.
    Stall,
    /// Signal receipt and let the test decide whether to send a reply.
    Held(Held),
}

#[derive(Clone, Debug)]
struct Scripted {
    gate: Option<Arc<ScriptGate>>,
    step: Step,
}

#[derive(Debug, Default)]
struct ScriptGate {
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl ScriptGate {
    async fn arrived(&self) {
        wait_for_signal(self.arrived.notified()).await;
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

type Script = Arc<Mutex<VecDeque<Scripted>>>;

fn pop(script: &Script) -> Scripted {
    script.lock().unwrap().pop_front().unwrap_or(Scripted {
        gate: None,
        step: Step::Forward,
    })
}

fn token_plaintext(
    version: u64,
    payload: &str,
    expires: Option<i64>,
    recheck: Option<i64>,
) -> Value {
    let mut body = json!({
        "payload": payload,
        "record_version": version,
        "identity": {},
        "categories": [CATEGORY],
        "refresh_adapter": "anthropic",
    });
    if let Some(ms) = expires {
        body["expires_in_ms"] = json!(ms);
    }
    if let Some(ms) = recheck {
        body["recheck_in_ms"] = json!(ms);
    }
    body
}

/// Seal `plaintext` as A would, to B's announced key, over `aad`.
fn seal(home_pem: &str, b_public: &[u8], plaintext: &Value, aad: &str) -> Value {
    let (enc, ciphertext) = credentials_core::kem::seal_auth(
        home_pem,
        b_public,
        &serde_json::to_vec(plaintext).unwrap(),
        REMOTE_TOKEN_INFO,
        aad.as_bytes(),
    )
    .expect("seal");
    let b64 = base64::engine::general_purpose::STANDARD;
    json!({ "enc": b64.encode(enc), "ciphertext": b64.encode(ciphertext) })
}

/// The stand-in handler for one federation op: the next scripted step, or A's answer.
///
/// A's answer is computed on `test_runtime`, the test's own paused runtime (see
/// [`answer_on_test_runtime`]), so the home's budget is virtual time like B's.
fn responder(
    method: &'static str,
    home: Arc<HomeVault>,
    member: String,
    script: Script,
    home_pem: String,
    b_public: Vec<u8>,
    test_runtime: tokio::runtime::Handle,
) -> Responder {
    Responder(Arc::new(move |params: Value| {
        let next = pop(&script);
        let home = Arc::clone(&home);
        let member = member.clone();
        let home_pem = home_pem.clone();
        let b_public = b_public.clone();
        let test_runtime = test_runtime.clone();
        Box::pin(async move {
            if let Some(gate) = next.gate {
                gate.arrived.notify_one();
                gate.release.notified().await;
            }
            let aad = params["aad"].as_str().unwrap_or_default().to_string();
            match next.step {
                Step::Forward => {
                    answer_on_test_runtime(&test_runtime, async move {
                        match home.serve(&member, method, &params).await {
                            HomeAnswer::Reply(body) => Reply::Ok(body),
                            HomeAnswer::InvalidParams(_) => {
                                Reply::RouteRefusal("invalid_params".into())
                            }
                        }
                    })
                    .await
                }
                Step::Token {
                    version,
                    payload,
                    expires_in_ms,
                    recheck_in_ms,
                } => Reply::Ok(seal(
                    &home_pem,
                    &b_public,
                    &token_plaintext(version, payload, expires_in_ms, recheck_in_ms),
                    &aad,
                )),
                Step::Plain(plaintext) => Reply::Ok(seal(&home_pem, &b_public, &plaintext, &aad)),
                Step::WrongAad => Reply::Ok(seal(
                    &home_pem,
                    &b_public,
                    &token_plaintext(1, "sealed-for-another-request", Some(HOUR_MS), None),
                    &aad.replace("\"nonce\":\"", "\"nonce\":\"f"),
                )),
                Step::Body(body) => Reply::Ok(body),
                Step::Frame(code) => Reply::RouteRefusal(code.into()),
                Step::Stall => Reply::Stall,
                Step::Held(held) => Reply::Hold(held),
            }
        })
    }))
}

// ---------------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------------

struct Rig {
    root: credentials_core::test_support::TestTempDir,
    vaults: TwoVaults,
    a: HomeStore,
    home_pem: String,
    b: HomeStore,
    b_public: Vec<u8>,
    reader: Arc<RemoteReader>,
    /// Added to the real clock to give A's engine (and its report cooldown) its time.
    engine_offset: Arc<AtomicI64>,
    script: Script,
    report_script: Script,
}

fn install_transfer_key(store: &credentials_core::store::EncryptedStore) -> (String, Vec<u8>) {
    let pem = credentials_core::kem::generate_key().expect("transfer key");
    let (public, _) = credentials_core::kem::public_half(&pem).expect("public half");
    store
        .create_audited(
            VAULT_TRANSFER_ID,
            &VaultRecord::new_static(
                CredentialKind::KemKey,
                "operator",
                pem.clone().into_bytes(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .expect("transfer init");
    (pem, public)
}

fn reader_for(vaults: &TwoVaults, b: &HomeStore) -> Arc<RemoteReader> {
    let wall_clock = vaults.b.clock.clone();
    let mono_clock = vaults.b.clock.clone();
    let reader = RemoteReader::new(
        Arc::clone(&b.store),
        FAKE_ADAPTERS.iter().map(|name| name.to_string()),
    )
    .with_clocks(
        Arc::new(move || wall_clock.wall_ms()),
        Arc::new(move || mono_clock.mono_ms()),
    );
    assert!(reader.attach_outbound(vaults.b.outbound.clone()));
    Arc::new(reader)
}

impl Rig {
    async fn new(tag: &str) -> Self {
        let root = crate::support::temp_root(tag);
        let vaults = TwoVaults::new(&root).await;
        let engine_offset = Arc::new(AtomicI64::new(0));
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = {
            let offset = Arc::clone(&engine_offset);
            Arc::new(move || wall_ms() + offset.load(Ordering::SeqCst))
        };
        let a = HomeStore::open_with_engine_clock(&vaults.a.data_dir, Arc::clone(&clock));
        let (home_pem, home_public) = install_transfer_key(&a.store);
        a.store
            .set_federation_self_member_audited(
                vaults.home_member(),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let b = HomeStore::open(&vaults.b.data_dir);
        let (_b_pem, b_public) = install_transfer_key(&b.store);
        b.store
            .set_federation_self_member_audited(
                vaults.requester_member(),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let requester = vaults.requester_member().to_string();
        vaults.callosum.set_pairing(&requester, Some(PAIRING));
        vaults
            .callosum
            .announce_peer_key(&requester, &hex(&b_public));
        vaults
            .callosum
            .announce_peer_key(vaults.home_member(), &hex(&home_public));

        let home = HomeVault::new(Arc::clone(&a.engine)).with_cooldown_clock(clock);
        assert!(home.attach_outbound(vaults.a.outbound.clone()));
        let home = Arc::new(home);
        let test_runtime = tokio::runtime::Handle::current();
        let script: Script = Arc::default();
        let report_script: Script = Arc::default();
        for (method, script) in [
            (OP_REMOTE_TOKEN, &script),
            (OP_REPORT_AUTH_FAILURE, &report_script),
        ] {
            vaults.callosum.answer(
                crate::support::TARGET_MODULE,
                method,
                Reply::Handler(responder(
                    method,
                    Arc::clone(&home),
                    requester.clone(),
                    Arc::clone(script),
                    home_pem.clone(),
                    b_public.clone(),
                    test_runtime.clone(),
                )),
            );
        }
        let reader = reader_for(&vaults, &b);
        Self {
            root,
            vaults,
            a,
            home_pem,
            b,
            b_public,
            reader,
            engine_offset,
            script,
            report_script,
        }
    }

    /// A restarted B: the reader and store are dropped (the store holds the
    /// single-writer lease), then both are opened again over the same data. Every
    /// in-memory cache and sequence is gone; only what B stored survives.
    fn restart_b(self) -> Self {
        let Rig {
            root,
            vaults,
            a,
            home_pem,
            b,
            b_public,
            reader,
            engine_offset,
            script,
            report_script,
        } = self;
        drop(reader);
        drop(b);
        let b = HomeStore::open(&vaults.b.data_dir);
        let reader = reader_for(&vaults, &b);
        Rig {
            root,
            vaults,
            a,
            home_pem,
            b,
            b_public,
            reader,
            engine_offset,
            script,
            report_script,
        }
    }

    fn requester(&self) -> String {
        self.vaults.requester_member().to_string()
    }

    fn home_member(&self) -> String {
        self.vaults.home_member().to_string()
    }

    fn then(&self, step: Step) {
        self.script
            .lock()
            .unwrap()
            .push_back(Scripted { gate: None, step });
    }

    fn hold(&self, step: Step) -> Arc<ScriptGate> {
        let gate = Arc::new(ScriptGate::default());
        self.script.lock().unwrap().push_back(Scripted {
            gate: Some(Arc::clone(&gate)),
            step,
        });
        gate
    }

    fn report_then(&self, step: Step) {
        self.report_script
            .lock()
            .unwrap()
            .push_back(Scripted { gate: None, step });
    }

    /// A login on A in [`CATEGORY`], granted to B by exact id under B's current
    /// pairing, and registered on B as a remote record the way `remote add` would:
    /// from A's description of it.
    fn login(&self, id: &str, record: VaultRecord) {
        self.a.store.create(id, &record).expect("create login");
        self.a
            .store
            .set_categories_audited(
                id,
                SetCategoryMode::Set,
                &[CATEGORY.to_string()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .expect("set category");
        self.a
            .store
            .create_member_grant_audited(
                &self.requester(),
                MemberGrantOperation::RemoteRead,
                &MemberGrantSelector::Exact(id.to_string()),
                PAIRING,
            )
            .expect("member grant");
        self.add_remote(id, &self.home_member());
    }

    fn add_remote(&self, id: &str, home: &str) -> RemoteRecord {
        let (refresh_adapter, detected_plan, identity, home_version) = match self.a.store.get(id) {
            Ok(record) => (
                record.refresh_adapter,
                record.detected_plan,
                record.identity,
                record.record_version,
            ),
            Err(_) => (Some("anthropic".to_string()), None, Default::default(), 1),
        };
        self.b
            .store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: id.to_string(),
                home_member: home.to_string(),
                refresh_adapter,
                detected_plan,
                identity,
                home_version,
                categories: vec![CATEGORY.to_string()],
            })
            .expect("remote add")
    }

    fn record(&self, id: &str) -> RemoteRecord {
        self.b
            .store
            .remote_record(id)
            .unwrap()
            .expect("a remote record")
    }

    async fn get(&self, id: &str, min_ttl_ms: Option<i64>) -> RemoteAnswer {
        let record = self.record(id);
        wait_for_signal(self.reader.get(&record, min_ttl_ms)).await
    }

    async fn served(&self, id: &str, min_ttl_ms: Option<i64>) -> RemoteGet {
        match self.get(id, min_ttl_ms).await {
            RemoteAnswer::Served(get) => get,
            RemoteAnswer::Refused(refusal) => panic!("expected a token, got {refusal:?}"),
        }
    }

    async fn refused(&self, id: &str, min_ttl_ms: Option<i64>) -> RemoteRefusal {
        match self.get(id, min_ttl_ms).await {
            RemoteAnswer::Refused(refusal) => refusal,
            RemoteAnswer::Served(get) => panic!("expected a refusal, got {get:?}"),
        }
    }

    /// A stalled fetch spends its budget only after the stand-in receives it,
    /// never while connection setup or socket delivery is still pending.
    async fn refused_after_deadline(&self, id: &str, min_ttl_ms: Option<i64>) -> RemoteRefusal {
        let held = Held::new();
        self.then(Step::Held(held.clone()));
        let mut read = spawn_get(self, id, min_ttl_ms);
        held.arrived_before(&mut read).await;
        match resolved_after_advance(
            read,
            claustrum_daemon::test_access::federation::CONSUMER_FACING_DEADLINE
                + Duration::from_millis(1),
        )
        .await
        {
            RemoteAnswer::Refused(refusal) => refusal,
            RemoteAnswer::Served(get) => {
                panic!("expected a stalled fetch to time out, got {get:?}")
            }
        }
    }

    /// Wait until B pauses before it asks the home once more, for the `nth` time (from 1),
    /// and let that pause pass. B must use all of it.
    async fn pass_retry_pause(&self, nth: usize) {
        let pauses = || self.reader.retry_pauses_for_test();
        wait_until(|| pauses().0 == nth).await;
        let moment = Duration::from_millis(1);
        tokio::time::advance(HOME_RETRY_PAUSE - moment).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(pauses(), (nth, nth - 1), "B asked again too soon");
        tokio::time::advance(2 * moment).await;
        wait_until(|| pauses().1 == nth).await;
    }

    /// B's read when the home answers `home_unavailable` first and `second` to the
    /// question that follows.
    async fn get_after_unavailable(&self, id: &str, second: Step) -> RemoteAnswer {
        let (earlier, _) = self.reader.retry_pauses_for_test();
        self.then(Step::Body(unavailable()));
        self.then(second);
        let read = spawn_get(self, id, None);
        self.pass_retry_pause(earlier + 1).await;
        resolved_before_deadline(read).await
    }

    async fn report(&self, id: &str, version: u64, status: u16) -> Result<(), RemoteRefusal> {
        let record = self.record(id);
        wait_for_signal(
            self.reader
                .report(&record, version, status, Some("direct"), None),
        )
        .await
    }

    /// The token requests that reached the stand-in so far.
    fn fetch_params(&self) -> Vec<Value> {
        self.requests(OP_REMOTE_TOKEN)
    }

    fn fetches(&self) -> usize {
        self.fetch_params().len()
    }

    fn requests(&self, method: &str) -> Vec<Value> {
        self.vaults
            .callosum
            .ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::Request {
                    method: seen,
                    params,
                    ..
                } if seen == method => Some(params),
                _ => None,
            })
            .collect()
    }

    /// B's diagnostic rows for `id`, as `kind/detail`.
    fn b_events(&self, id: &str) -> Vec<String> {
        self.b
            .store
            .recent_auth_events(500)
            .unwrap()
            .into_iter()
            .filter(|event| event.credential_id == id)
            .map(|event| format!("{}/{}", event.kind, event.detail.unwrap_or_default()))
            .collect()
    }

    /// B's listing row for `id`, for a module holding an exact read grant on it.
    fn b_row(&self, id: &str) -> ScopedListRow {
        self.b
            .store
            .scoped_inventory_snapshot(
                ScopedInventoryCaller::Principal {
                    kind: "reserved",
                    id: "broca",
                },
                &credentials_core::store::DeclaredGrantSet::empty(),
                false,
            )
            .unwrap()
            .unwrap()
            .list
            .rows
            .into_iter()
            .find(|row| row.id == id)
            .expect("B lists the remote id")
    }

    fn grant_b_module(&self, id: &str) {
        self.b
            .store
            .create_read_grant_audited(
                "reserved",
                "broca",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("B grant");
    }

    fn b_status(&self, id: &str) -> Value {
        status_body(&self.record(id), false)
    }
}

/// The stored record with the fields a fetch outcome may change blanked, so two
/// snapshots compare equal exactly when nothing authoritative moved.
fn authoritative(record: &RemoteRecord) -> RemoteRecord {
    RemoteRecord {
        last_fetch_outcome: None,
        last_fetch_at_ms: None,
        updated_at_ms: 0,
        ..record.clone()
    }
}

fn code(refusal: &RemoteRefusal) -> (&str, &str, Option<&str>) {
    (
        refusal.code,
        refusal.class,
        refusal.remedy_member.as_deref(),
    )
}

/// Whether any record B's store API decrypts carries `needle` in its payload or its
/// OAuth material.
fn b_decrypted_holds(store: &credentials_core::store::EncryptedStore, needle: &str) -> bool {
    store.list_meta().unwrap().into_iter().any(|(id, _)| {
        let Ok(record) = store.get(&id) else {
            return false;
        };
        let payload = String::from_utf8_lossy(record.payload.expose()).into_owned();
        let oauth = record
            .oauth
            .as_ref()
            .map(|oauth| {
                format!(
                    "{}|{}",
                    oauth.access_token.expose(),
                    oauth.refresh_token.expose()
                )
            })
            .unwrap_or_default();
        payload.contains(needle) || oauth.contains(needle)
    })
}

/// Whether any file in `dir` that can carry record content (the store, its `-wal`,
/// anything else) holds `needle` in plaintext.
///
/// Two files are skipped because they carry no record content and, while the store is
/// open, are byte-range locked on Windows, so reading them fails there with
/// ERROR_LOCK_VIOLATION: the writer lease (`*.lease`, the writer epoch) and SQLite's
/// `-shm` (the WAL index: page numbers and lock slots, never page data). Every other
/// read error still fails the test, and the scan asserts it read `store.db`, so the skip
/// can never hide the file the content lives in.
fn dir_holds(dir: &std::path::Path, needle: &str) -> bool {
    let mut read_store = false;
    let mut found = false;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !path.is_file() || name.ends_with(".lease") || name.ends_with("-shm") {
            continue;
        }
        read_store |= name == "store.db";
        found |= std::fs::read(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
            .windows(needle.len())
            .any(|window| window == needle.as_bytes());
    }
    assert!(read_store, "the scan must read {}/store.db", dir.display());
    found
}

/// Control for the custody scan: it finds plaintext in the store and the WAL, and its
/// skip covers only the lease and `-shm` files.
#[test]
fn the_custody_scan_finds_plaintext_in_the_store_and_wal_but_skips_only_lease_and_shm() {
    let dir = credentials_core::test_support::TestTempDir::new(format!(
        "ck-fed-custody-scan-{}",
        std::process::id()
    ));
    let root = dir.path();
    std::fs::write(root.join("store.db"), b"page bytes").unwrap();
    std::fs::write(root.join("store.db-shm"), b"needle-in-shm").unwrap();
    std::fs::write(root.join("ab12.lease"), b"needle-in-lease").unwrap();
    assert!(!dir_holds(root, "needle-in-shm"));
    assert!(!dir_holds(root, "needle-in-lease"));
    std::fs::write(root.join("store.db-wal"), b"..needle-in-wal..").unwrap();
    assert!(dir_holds(root, "needle-in-wal"));
    std::fs::write(root.join("store.db"), b"..needle-in-store..").unwrap();
    assert!(dir_holds(root, "needle-in-store"));
}

// ---------------------------------------------------------------------------------
// The token route, parity and custody
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_consumer_on_b_reads_an_anthropic_token_homed_on_a_and_b_matches_a() {
    let rig = Rig::new("remote-route").await;
    let mut record = oauth_record(
        "anthropic",
        "access-sentinel-0",
        "refresh-sentinel-0",
        Some(HOUR_MS),
    );
    record.identity = credentials_core::record::RecordIdentity {
        account_id: Some("acct-anthropic".into()),
        email: Some("me@example.com".into()),
        org_name: Some("Team".into()),
        ..Default::default()
    };
    rig.login(TOKEN_ID, record);

    let t0_wall = rig.vaults.b.clock.wall_ms();
    let got = rig.served(TOKEN_ID, None).await;
    assert_eq!(got.payload, b"access-sentinel-0");
    assert_eq!(got.record_version, 1);
    assert_eq!(got.account_id.as_deref(), Some("acct-anthropic"));
    assert_eq!(got.email.as_deref(), Some("me@example.com"));
    assert_eq!(got.org_name.as_deref(), Some("Team"));
    assert_eq!(got.project_id, None);
    let expires_in = got.expires_at_ms.expect("an expiring token") - t0_wall;
    assert!(
        expires_in > HOUR_MS - 10_000 && expires_in <= HOUR_MS,
        "the consumer's expiry is B's wall clock at send time plus the home's duration: {expires_in}"
    );
    assert_eq!(rig.fetches(), 1);

    // B's listing row equals A's local one.
    rig.a
        .store
        .create_read_grant_audited(
            "reserved",
            "broca",
            SelectorKind::Exact,
            TOKEN_ID,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let a_row = rig
        .a
        .store
        .list_scoped_snapshot(
            "reserved",
            "broca",
            &credentials_core::store::DeclaredGrantSet::empty(),
        )
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.id == TOKEN_ID)
        .expect("A lists it");
    rig.grant_b_module(TOKEN_ID);
    assert_eq!(same_but_for_the_copy(rig.b_row(TOKEN_ID), &a_row), a_row);

    // B's status is A's local status plus the two remote fields.
    assert_eq!(
        rig.b_status(TOKEN_ID),
        json!({
            "ready": true,
            "last_error_code": null,
            "lease_held": true,
            "credential_id": TOKEN_ID,
            "record_version": 1,
            "stale_pending": false,
            "remote_home": rig.home_member(),
            "last_fetch_outcome": "ok",
        })
    );

    // Custody: nothing B stores or logs holds either token.
    for needle in ["access-sentinel-0", "refresh-sentinel-0"] {
        assert!(
            !b_decrypted_holds(&rig.b.store, needle),
            "{needle} decrypts on B"
        );
        assert!(
            !dir_holds(&rig.vaults.b.data_dir, needle),
            "{needle} in B's data dir"
        );
        assert!(
            !format!("{:?}", rig.vaults.callosum.ledger()).contains(needle),
            "{needle} in the stand-in's ledger"
        );
    }
    // Negative control: a token persisted through B's normal encrypted store is found
    // by the decrypting check, so that check can fail.
    rig.b
        .store
        .create(
            "apikey:control",
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "operator",
                b"access-sentinel-0".to_vec(),
                None,
            ),
        )
        .unwrap();
    assert!(b_decrypted_holds(&rig.b.store, "access-sentinel-0"));
}

/// A JWT whose payload carries ChatGPT's account claim.
fn chatgpt_token(account: &str) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = b64.encode(br#"{"alg":"none"}"#);
    let payload = b64.encode(
        json!({ "https://api.openai.com/auth": { "chatgpt_account_id": account } })
            .to_string()
            .as_bytes(),
    );
    format!("{header}.{payload}.sig")
}

#[tokio::test(start_paused = true)]
async fn antigravity_and_chatgpt_projections_match_the_homes_local_get_and_list() {
    let rig = Rig::new("remote-parity").await;
    rig.grant_b_module("antigravity:google");
    rig.grant_b_module("oauth:openai:claim");
    for id in ["antigravity:google", "oauth:openai:claim"] {
        rig.a
            .store
            .create_read_grant_audited(
                "reserved",
                "broca",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    rig.login(
        "antigravity:google",
        oauth_record(
            "antigravity",
            "ag-access",
            "ag-refresh|proj-123|managed-456",
            Some(HOUR_MS),
        ),
    );
    let got = rig.served("antigravity:google", None).await;
    assert_eq!(
        got.project_id,
        credentials_core::refresh_adapters::antigravity::effective_project_id(
            "ag-refresh|proj-123|managed-456"
        )
    );
    assert_eq!(got.project_id.as_deref(), Some("managed-456"));

    // A ChatGPT record whose token carries an account claim and whose stored identity
    // is absent. (A stored account id that contradicts the token's claim is refused by
    // the store at create, so that shape cannot be set up on A.)
    let claim = chatgpt_token("acct-claim");
    rig.login(
        "oauth:openai:claim",
        oauth_record("openai", &claim, "rt", Some(HOUR_MS)),
    );

    let got = rig.served("oauth:openai:claim", None).await;
    assert_eq!(got.account_id.as_deref(), Some("acct-claim"));
    assert_eq!(
        got.account_id,
        credentials_core::oauth_login::account_id_for_adapter("openai", &claim)
    );

    let a_rows = rig
        .a
        .store
        .list_scoped_snapshot(
            "reserved",
            "broca",
            &credentials_core::store::DeclaredGrantSet::empty(),
        )
        .unwrap()
        .rows;
    for id in ["antigravity:google", "oauth:openai:claim"] {
        let a_row = a_rows.iter().find(|row| row.id == id).expect("A row");
        assert_eq!(
            &same_but_for_the_copy(rig.b_row(id), a_row),
            a_row,
            "{id}: B's row equals A's"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn remote_listing_omits_the_home_vaults_github_app_identity() {
    use credentials_core::refresh_adapters::github_app::GithubAppIdentity;

    const ID: &str = "github_app:remote-listing";
    let rig = Rig::new("remote-app-listing").await;
    let record = oauth_record("github_app", "test-access", "test-refresh", Some(HOUR_MS));
    rig.login(ID, record.clone());
    rig.grant_b_module(ID);
    let before = rig.b_row(ID);
    assert!(before.github_app.is_none());

    let app = GithubAppIdentity {
        app_id: "12345".into(),
        slug: "remote-listing".into(),
    };
    let home = &rig.a.store;
    home.commit_refresh(
        ID,
        1,
        &home.credential_incarnation(ID).unwrap(),
        &record,
        Some(&app),
    )
    .unwrap();
    home.create_read_grant_audited(
        "reserved",
        "broca",
        SelectorKind::Exact,
        ID,
        GrantOperation::Read,
        AuditCtx::admin(AuditOp::GrantCreate),
    )
    .unwrap();
    let local = home
        .list_scoped_snapshot(
            "reserved",
            "broca",
            &credentials_core::store::DeclaredGrantSet::empty(),
        )
        .unwrap();
    let listed = local.rows[0].github_app.as_ref().unwrap();
    assert_eq!(listed.app_id, app.app_id);
    assert_eq!(listed.slug, app.slug);
    assert!(listed.attestation.is_none());
    assert_eq!(rig.b_row(ID), before);
    assert_eq!(
        rig.fetches(),
        0,
        "a listing must not fetch a token from the home vault"
    );
}

/// B's row with A's incarnation and without the mark of a copy, for comparing the rest field
/// by field. Each vault mints its own incarnation for the row it stores, so B's remote
/// registration and A's local record never share one; B's must still be a well-formed identity
/// of its own. Only B's row says that the login lives on another computer.
fn same_but_for_the_copy(mut b_row: ScopedListRow, a_row: &ScopedListRow) -> ScopedListRow {
    assert_eq!(b_row.incarnation.len(), 32, "{}", b_row.id);
    assert!(b_row.incarnation.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(b_row.incarnation, a_row.incarnation, "{}", b_row.id);
    b_row.incarnation = a_row.incarnation.clone();
    assert!(b_row.shared_copy && !a_row.shared_copy, "{}", b_row.id);
    b_row.shared_copy = false;
    b_row
}

// ---------------------------------------------------------------------------------
// Reply validation
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_invalid_reply_changes_only_the_fetch_outcome_and_the_cached_token_is_still_served() {
    let rig = Rig::new("remote-invalid-reply").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    let established = rig.record(TOKEN_ID);
    assert_eq!(established.last_home_state, RemoteHomeState::Active);

    let faults = [
        ("empty payload", {
            let mut body = token_plaintext(2, "", Some(HOUR_MS), None);
            body["payload"] = json!("");
            body
        }),
        ("control character in email", {
            let mut body = token_plaintext(2, "bad-email-token", Some(HOUR_MS), None);
            body["identity"] = json!({ "account_id": "acct", "email": "me\u{7}@example.com" });
            body
        }),
        ("plan tier MAX!", {
            let mut body = token_plaintext(2, "bad-tier-token", Some(HOUR_MS), None);
            body["detected_plan"] = json!({ "tier": "MAX!", "raw": null, "observed_at_ms": 1 });
            body
        }),
        ("unregistered adapter", {
            let mut body = token_plaintext(2, "bad-adapter-token", Some(HOUR_MS), None);
            body["refresh_adapter"] = json!("not-registered-here");
            body
        }),
    ];
    for (index, (why, plaintext)) in faults.into_iter().enumerate() {
        rig.then(Step::Plain(plaintext));
        // A demand the cached token cannot meet forces the fetch the fault rides on.
        let refusal = rig.refused(TOKEN_ID, Some(3_590_000)).await;
        assert_eq!(
            code(&refusal),
            ("remote_reply_invalid", "permanent", None),
            "{why}"
        );
        let after = rig.record(TOKEN_ID);
        assert_eq!(authoritative(&after), authoritative(&established), "{why}");
        assert_eq!(
            after.last_fetch_outcome.as_deref(),
            Some("remote_reply_invalid")
        );
        let observations: u64 = rig
            .b
            .store
            .recent_auth_events(500)
            .unwrap()
            .into_iter()
            .filter(|event| {
                event.credential_id == TOKEN_ID
                    && event
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.starts_with("remote_reply_invalid"))
            })
            .map(|event| event.repeat_count)
            .sum();
        assert_eq!(
            observations,
            index as u64 + 1,
            "{why}: every invalid reply is counted in auth_events"
        );
        // The cached token is still served, with no further fetch.
        let fetches = rig.fetches();
        assert_eq!(
            rig.served(TOKEN_ID, None).await.payload,
            b"access-0",
            "{why}"
        );
        assert_eq!(rig.fetches(), fetches, "{why}");
        assert_eq!(rig.b_status(TOKEN_ID)["ready"], true);
        assert_eq!(rig.b_status(TOKEN_ID)["last_error_code"], Value::Null);
    }
}

// ---------------------------------------------------------------------------------
// Cache and clocks
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn b_forwards_the_callers_demand_plus_the_margin_without_wrapping() {
    let rig = Rig::new("remote-demand").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    for min_ttl in [i64::MAX - 1, i64::MAX] {
        rig.get(TOKEN_ID, Some(min_ttl)).await;
    }
    let demands: Vec<i64> = rig
        .fetch_params()
        .iter()
        .map(|params| params["min_ttl_ms"].as_i64().expect("an i64 demand"))
        .collect();
    assert_eq!(demands, vec![62_500, i64::MAX, i64::MAX]);
}

#[tokio::test(start_paused = true)]
async fn a_cache_hit_makes_no_fetch_and_residence_and_the_skew_bound_reuse() {
    let rig = Rig::new("remote-cache").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let clock = rig.vaults.b.clock.clone();

    // An hour-lived token read with a 10-minute demand is served, and a second read
    // inside the 300 s window makes no home fetch.
    rig.served(TOKEN_ID, Some(600_000)).await;
    clock.advance(200_000);
    rig.served(TOKEN_ID, Some(600_000)).await;
    assert_eq!(rig.fetches(), 1);
    // Past 300 s of B's monotonic time the entry is no longer resident.
    clock.advance(100_000);
    rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), 2);

    // A token with 90 s left is servable for 30 s (the 60 s skew), then refetched.
    clock.advance(300_000);
    rig.then(Step::Token {
        version: 1,
        payload: "short-lived",
        expires_in_ms: Some(90_000),
        recheck_in_ms: None,
    });
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"short-lived");
    clock.advance(29_000);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"short-lived");
    assert_eq!(rig.fetches(), 3);
    clock.advance(1_000);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(
        rig.fetches(),
        4,
        "past expiry minus the skew the token is refetched"
    );
}

#[tokio::test(start_paused = true)]
async fn a_630_second_token_for_a_600_second_demand_is_refreshed_on_the_home_then_served() {
    let rig = Rig::new("remote-home-refresh").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(630_000)),
    );
    let got = rig.served(TOKEN_ID, Some(600_000)).await;
    assert_eq!(got.payload, b"access-refreshed-1");
    assert_eq!(got.record_version, 2);
    assert_eq!(rig.a.upstream_calls(), 1);
    assert_eq!(rig.fetches(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_fresh_reply_that_misses_the_demand_is_ttl_unsatisfiable_after_one_fetch() {
    let rig = Rig::new("remote-ttl").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.then(Step::Token {
        version: 1,
        payload: "seventy-seconds",
        expires_in_ms: Some(70_000),
        recheck_in_ms: None,
    });
    let refusal = rig.refused(TOKEN_ID, Some(30_000)).await;
    assert_eq!(
        code(&refusal),
        ("ttl_unsatisfiable", "context_overflow", None)
    );
    assert_eq!(rig.fetches(), 1);
    assert_eq!(
        rig.record(TOKEN_ID).last_home_state,
        RemoteHomeState::Active
    );
}

#[tokio::test(start_paused = true)]
async fn ten_concurrent_reads_make_one_fetch_and_a_larger_demand_starts_its_own() {
    let rig = Rig::new("remote-single-flight").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let shared = rig.hold(Step::Forward);
    let record = rig.record(TOKEN_ID);
    let reads: Vec<_> = (0..10)
        .map(|_| {
            let reader = Arc::clone(&rig.reader);
            let record = record.clone();
            tokio::spawn(async move { wait_for_signal(reader.get(&record, None)).await })
        })
        .collect();
    shared.arrived().await;
    wait_until(|| rig.reader.reads_waiting_for_test(TOKEN_ID) == 10).await;
    shared.release();
    for read in reads {
        assert!(matches!(read.await.unwrap(), RemoteAnswer::Served(_)));
    }
    assert_eq!(
        rig.fetches(),
        1,
        "ten concurrent reads share one home fetch"
    );

    rig.vaults.b.clock.advance(300_000);
    let held = rig.hold(Step::Forward);
    let small = {
        let reader = Arc::clone(&rig.reader);
        let record = record.clone();
        tokio::spawn(async move { wait_for_signal(reader.get(&record, None)).await })
    };
    held.arrived().await;
    let large = rig.get(TOKEN_ID, Some(600_000)).await;
    assert!(matches!(large, RemoteAnswer::Served(_)));
    assert!(!small.is_finished(), "the smaller fetch is still held");
    held.release();
    assert!(matches!(small.await.unwrap(), RemoteAnswer::Served(_)));
    assert_eq!(
        rig.fetches(),
        3,
        "a larger demand does not join a smaller fetch"
    );
}

#[tokio::test(start_paused = true)]
async fn the_consumers_expiry_runs_on_bs_clock_whatever_the_wall_offset() {
    let rig = Rig::new("remote-clocks").await;
    let clock = rig.vaults.b.clock.clone();
    for (index, (offset, home_lifetime_ms)) in [(600_000, 200_000), (-600_000, 198_000)]
        .into_iter()
        .enumerate()
    {
        let id = format!("oauth:anthropic:offset-{index}");
        rig.login(
            &id,
            oauth_record("anthropic", "access-0", "refresh-0", Some(home_lifetime_ms)),
        );
        clock.set_wall_offset(offset);
        let t0_wall = clock.wall_ms();
        let got = rig.served(&id, None).await;
        let expires_in = got.expires_at_ms.unwrap() - t0_wall;
        assert!(
            expires_in > 190_000 && expires_in <= home_lifetime_ms,
            "offset {offset}: expires_at_ms is B's wall clock at t0 plus expires_in_ms ({expires_in})"
        );
        let before = rig.fetches();
        // The home derives the remaining lifetime from its real wall clock.
        // Test the consumer's boundary against the lifetime the home returned.
        clock.advance(expires_in - 60_000 - 1);
        rig.served(&id, None).await;
        assert_eq!(
            rig.fetches(),
            before,
            "offset {offset}: still inside expiry minus skew (A returned {expires_in} ms)"
        );
        clock.advance(1);
        rig.served(&id, None).await;
        assert_eq!(
            rig.fetches(),
            before + 1,
            "offset {offset}: never served past the home's expiry minus 60 s on B's monotonic clock"
        );
    }
}

/// One program asks for more than the provider gives, and another asks for nothing special
/// at the same time. Only the first is refused, and only reads with the same demand share a
/// question to the home.
#[tokio::test(start_paused = true)]
async fn a_lifetime_that_the_home_cannot_give_is_refused_only_to_the_reads_that_asked_for_it() {
    let rig = Rig::new("remote-demand-refused").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let too_long = json!({
        "error": { "code": "ttl_unsatisfiable", "class": "context_overflow" }
    });
    let long_question = rig.hold(Step::Body(too_long));
    let plain_question = rig.hold(Step::Forward);

    let long = [
        spawn_get(&rig, TOKEN_ID, Some(HOUR_MS)),
        spawn_get(&rig, TOKEN_ID, Some(HOUR_MS)),
    ];
    long_question.arrived().await;
    wait_until(|| rig.reader.reads_waiting_for_test(TOKEN_ID) == 2).await;
    let plain = [
        spawn_get(&rig, TOKEN_ID, None),
        spawn_get(&rig, TOKEN_ID, Some(0)),
    ];
    plain_question.arrived().await;
    wait_until(|| rig.reader.reads_waiting_for_test(TOKEN_ID) == 2).await;
    let demands: Vec<_> = rig
        .fetch_params()
        .iter()
        .map(|params| params["min_ttl_ms"].clone())
        .collect();
    assert_eq!(demands, [json!(HOUR_MS + 62_500), json!(62_500)]);

    long_question.release();
    for read in long {
        let RemoteAnswer::Refused(refusal) = resolved_before_deadline(read).await else {
            panic!("expected a refusal");
        };
        assert_eq!(
            code(&refusal),
            ("ttl_unsatisfiable", "context_overflow", None)
        );
    }
    plain_question.release();
    for read in plain {
        let RemoteAnswer::Served(got) = resolved_before_deadline(read).await else {
            panic!("a read without a demand was refused for another one's");
        };
        assert_eq!(got.payload, b"access-0");
    }
    assert_eq!(rig.fetches(), 2);
}

/// B's running time stands still while its computer sleeps (Linux, macOS), and only its wall
/// clock goes on. A cached token must not outlive its end or the five minutes for that. A
/// person who sets the clock looks the same, so then B asks the home again, too.
#[tokio::test(start_paused = true)]
async fn a_cached_token_ends_when_bs_computer_slept_or_its_clock_was_set() {
    let rig = Rig::new("remote-sleep").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let clock = rig.vaults.b.clock.clone();
    let mut offset = 0;
    let mut move_only_the_wall_clock = |ms: i64| {
        offset += ms;
        clock.set_wall_offset(offset);
    };
    let answer = |payload, expires_in_ms| Step::Token {
        version: 1,
        payload,
        expires_in_ms,
        recheck_in_ms: None,
    };

    // B sleeps for an hour with a token that had twenty minutes left.
    rig.then(answer("twenty-minutes", Some(1_200_000)));
    rig.served(TOKEN_ID, None).await;
    clock.advance(30_000);
    assert_eq!(
        rig.served(TOKEN_ID, None).await.payload,
        b"twenty-minutes",
        "awake, the token is still served from the cache"
    );
    move_only_the_wall_clock(HOUR_MS);
    let got = rig.served(TOKEN_ID, None).await;
    assert_eq!(got.payload, b"access-0");
    assert!(got.expires_at_ms.unwrap() > clock.wall_ms());
    assert_eq!(rig.fetches(), 2);

    // A token without an expiry is kept for five minutes, and sleep counts, however short.
    clock.advance(300_000);
    rig.then(answer("no-expiry", None));
    rig.served(TOKEN_ID, None).await;
    clock.advance(294_000);
    move_only_the_wall_clock(4_000);
    clock.advance(1_999);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"no-expiry");
    assert_eq!(rig.fetches(), 3);
    clock.advance(1);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 4);

    // A person sets the clock back. The expiry that goes with the token must fit that clock.
    move_only_the_wall_clock(-2 * HOUR_MS);
    let got = rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), 5);
    let left = got.expires_at_ms.unwrap() - clock.wall_ms();
    assert!(left > 0 && left <= HOUR_MS, "{left}");

    // The home can't be reached after the next sleep: the old token stays out of use.
    move_only_the_wall_clock(HOUR_MS);
    rig.then(Step::Frame("fed_partition"));
    let refusal = rig.refused(TOKEN_ID, None).await;
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), 7);

    // B falls asleep while a read waits for the home.
    clock.advance(300_000);
    let held = rig.hold(answer("asked-before-the-sleep", Some(HOUR_MS / 2)));
    let read = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    move_only_the_wall_clock(HOUR_MS);
    held.release();
    let RemoteAnswer::Refused(refusal) = resolved_before_deadline(read).await else {
        panic!("a token that ended during the sleep was served");
    };
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 9);
}

/// The reader of a token that came in over a sleep is refused. B must not learn anything from
/// that token either, even if its clock is right again before the next read.
#[tokio::test(start_paused = true)]
async fn a_token_that_came_in_over_a_sleep_changes_nothing_on_b() {
    let rig = Rig::new("remote-sleep-apply").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    // A token that counts as a success would end this state.
    rig.then(Step::Body(
        json!({ "error": { "code": "needs_reauth", "class": "auth_required" } }),
    ));
    rig.refused(TOKEN_ID, None).await;
    let before = rig.record(TOKEN_ID);
    assert_eq!(before.last_home_state, RemoteHomeState::NeedsReauth);

    let clock = rig.vaults.b.clock.clone();
    let held = rig.hold(token(7, "asked-before-the-sleep"));
    let read = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    clock.set_wall_offset(HOUR_MS);
    held.release();
    let RemoteAnswer::Refused(refusal) = resolved_before_deadline(read).await else {
        panic!("a token that came in over a sleep was served");
    };
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    let after = rig.record(TOKEN_ID);
    assert_eq!(
        after.last_fetch_outcome.as_deref(),
        Some("home_unreachable")
    );
    assert_eq!(authoritative(&after), authoritative(&before));

    clock.set_wall_offset(0);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 3, "nothing was kept from the refused token");
}

/// The answer to a question from before a sleep is refused, so a read after the sleep must
/// not wait for it.
#[tokio::test(start_paused = true)]
async fn a_read_after_a_sleep_asks_its_own_question() {
    let rig = Rig::new("remote-sleep-join").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(token(1, "asked-before-the-sleep"));
    let read = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    rig.vaults.b.clock.set_wall_offset(HOUR_MS);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 2);

    held.release();
    let RemoteAnswer::Refused(refusal) = resolved_before_deadline(read).await else {
        panic!("a token that came in over a sleep was served");
    };
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    // The late answer changes nothing for the token that came after it.
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 2);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("ok")
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_after_a_report_reaches_the_home_and_an_older_report_keeps_a_newer_token() {
    let rig = Rig::new("remote-report-read").await;
    // A's record was written more than the report cooldown ago.
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 1);
    rig.report(TOKEN_ID, 1, 401)
        .await
        .expect("the home accepts the report");
    let got = rig.served(TOKEN_ID, None).await;
    assert_eq!(got.record_version, 2, "the read after the report reaches A");
    assert_eq!(got.payload, b"access-refreshed-1");
    assert_eq!(rig.a.upstream_calls(), 1);
    assert_eq!(rig.fetches(), 2);

    // A report delayed in transit, at the older version, keeps the newer token.
    rig.report(TOKEN_ID, 1, 401)
        .await
        .expect("a stale report is a no-op");
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.fetches(), 2, "the newer cached token is still served");
}

#[tokio::test(start_paused = true)]
async fn a_cached_token_is_served_through_a_partition() {
    let rig = Rig::new("remote-partition").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    rig.then(Step::Frame("fed_partition"));
    let refusal = rig.refused(TOKEN_ID, Some(3_590_000)).await;
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
}

#[tokio::test(start_paused = true)]
async fn remote_token_uses_the_live_peer_watch_and_reads_again_after_it_ends() {
    const PEER_KEYS_READ: &str = "callosum.peer_keys_read";
    const NEXT: &str = "oauth:anthropic:next";
    let rig = Rig::new("remote-peer-watch").await;
    for id in [TOKEN_ID, NEXT] {
        rig.login(
            id,
            oauth_record("anthropic", "access", "refresh", Some(HOUR_MS)),
        );
    }
    let home = rig.home_member();
    let fingerprint = home.strip_prefix("fed-computer:").unwrap();
    let (key, _) = credentials_core::kem::public_half(&rig.home_pem).unwrap();
    let paired = json!({
        "self": {"static_public_key_hex": "ab".repeat(32)},
        "devices": [{"fingerprint": fingerprint, "class": "computer", "pairing_id": PAIRING, "shares": []}]
    });
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::Ok(paired.clone()),
    );
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.paired_devices_watch",
        Reply::Watch(paired),
    );
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.peer_keys_watch",
        Reply::Watch(json!({"peers": [{
            "fingerprint": fingerprint, "class": "computer", "pairing_id": PAIRING,
            "machine_id": "00000000000000000000000000000002",
            "key_record": {"keys": {"vault_transfer_x25519": {"pub": hex(&key), "version": "1"}}}
        }]})),
    );
    let (observed_tx, mut observed) = tokio::sync::watch::channel(None);
    let feed = tokio::spawn(
        claustrum_daemon::test_access::observe_hub_bindings_for_test(
            Arc::clone(&rig.b.store),
            rig.vaults.b.outbound.clone(),
            "00000000000000000000000000000001",
            observed_tx,
        ),
    );
    wait_for_signal(observed.changed()).await.unwrap();
    assert_eq!(
        observed.borrow_and_update().as_deref(),
        Some(std::slice::from_ref(&home))
    );
    let answer = || Step::Token {
        version: 1,
        payload: "access",
        expires_in_ms: Some(HOUR_MS),
        recheck_in_ms: None,
    };
    // The scripted home token makes no lookups of its own, so this counts just B's.
    rig.then(answer());
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access");
    assert!(
        rig.requests(PEER_KEYS_READ).is_empty(),
        "a live watch replaces the point read"
    );

    feed.abort();
    assert!(wait_for_signal(feed).await.unwrap_err().is_cancelled());
    rig.then(answer());
    assert_eq!(rig.served(NEXT, None).await.payload, b"access");
    assert_eq!(
        rig.requests(PEER_KEYS_READ).len(),
        1,
        "the closed watch cannot supply keys"
    );
}

/// Connected Devices can lose sight of its keys and say in its watch that nobody has one. The
/// vault checks that by one direct question for all reads of a minute, before it tells a
/// program that the setup is incomplete.
#[tokio::test(start_paused = true)]
async fn a_watched_list_without_the_home_is_confirmed_by_one_direct_question_a_minute() {
    const PEER_KEYS_READ: &str = "callosum.peer_keys_read";
    let ids = ["one", "two", "three"].map(|name| format!("oauth:anthropic:{name}"));
    let rig = Rig::new("remote-confirmed-keys").await;
    for id in &ids {
        rig.login(
            id,
            oauth_record("anthropic", "access", "refresh", Some(HOUR_MS)),
        );
    }
    let home = rig.home_member();
    let fingerprint = home.strip_prefix("fed-computer:").unwrap();
    let paired = json!({
        "self": {"static_public_key_hex": "ab".repeat(32)},
        "devices": [{"fingerprint": fingerprint, "class": "computer", "pairing_id": PAIRING, "shares": []}]
    });
    for (method, reply) in [
        ("callosum.paired_devices_read", Reply::Ok(paired.clone())),
        ("callosum.paired_devices_watch", Reply::Watch(paired)),
        (
            "callosum.peer_keys_watch",
            Reply::Watch(json!({"peers": []})),
        ),
    ] {
        rig.vaults
            .callosum
            .answer(crate::support::TARGET_MODULE, method, reply);
    }
    let (observed_tx, mut observed) = tokio::sync::watch::channel(None);
    let feed = tokio::spawn(
        claustrum_daemon::test_access::observe_hub_bindings_for_test(
            Arc::clone(&rig.b.store),
            rig.vaults.b.outbound.clone(),
            "00000000000000000000000000000001",
            observed_tx,
        ),
    );
    wait_for_signal(observed.changed()).await.unwrap();
    let answer = || Step::Token {
        version: 1,
        payload: "access",
        expires_in_ms: Some(HOUR_MS),
        recheck_in_ms: None,
    };
    for id in &ids[..2] {
        rig.then(answer());
        assert_eq!(rig.served(id, None).await.payload, b"access");
        assert_eq!(rig.requests(PEER_KEYS_READ).len(), 1, "{id}");
    }

    // A minute later the direct answer is that the home has no key either.
    tokio::time::advance(Duration::from_secs(60)).await;
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        PEER_KEYS_READ,
        Reply::Ok(json!({"peers": []})),
    );
    for _ in 0..3 {
        assert_eq!(
            code(&rig.refused(&ids[2], None).await),
            ("remote_setup_incomplete", "permanent", Some(home.as_str()))
        );
        assert_eq!(rig.requests(PEER_KEYS_READ).len(), 2);
    }

    // Without an answer nobody knows, and the next read asks again.
    tokio::time::advance(Duration::from_secs(60)).await;
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        PEER_KEYS_READ,
        Reply::RouteRefusal("fed_internal".into()),
    );
    for asked in [3, 4] {
        assert_eq!(
            code(&rig.refused(&ids[2], None).await),
            ("home_unreachable", "transient", None)
        );
        assert_eq!(rig.requests(PEER_KEYS_READ).len(), asked);
    }
    feed.abort();
}

#[tokio::test]
async fn repeated_remote_fetch_outcome_does_not_signal_a_store_write() {
    use credentials_core::federation::RemoteRecordWrite;

    let rig = Rig::new("remote-outcome-preflight").await;
    let record = rig.add_remote(TOKEN_ID, &rig.home_member());
    let note = || {
        rig.b
            .store
            .remote_record_note_fetch_outcome(TOKEN_ID, &record.incarnation, "home_unavailable")
            .unwrap()
    };
    let mut writes = rig.b.store.subscribe_writes();
    assert_eq!(note(), RemoteRecordWrite::Changed);
    assert!(writes.has_changed().unwrap());
    writes.borrow_and_update();
    assert_eq!(note(), RemoteRecordWrite::Unchanged);
    assert!(!writes.has_changed().unwrap());
}

#[tokio::test(start_paused = true)]
async fn one_remote_ids_store_apply_does_not_hold_up_another_cached_read() {
    const WARM: &str = "oauth:anthropic:warm";
    let rig = Rig::new("remote-per-id-store-apply").await;
    for id in [WARM, TOKEN_ID] {
        rig.login(
            id,
            oauth_record("anthropic", "access", "refresh", Some(HOUR_MS)),
        );
    }
    assert_eq!(rig.served(WARM, None).await.payload, b"access");

    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, released) = std::sync::mpsc::channel();
    let released = Mutex::new(released);
    assert!(rig.reader.before_apply_for_test(Arc::new({
        let entered = Arc::clone(&entered);
        move |id| {
            if id == TOKEN_ID {
                entered.notify_one();
                let _ = released.lock().unwrap().recv();
            }
        }
    })));
    let mut writing = spawn_get(&rig, TOKEN_ID, None);
    wait_for_signal(entered.notified()).await;
    assert!(poll_once(&mut writing).await.is_none());
    assert_eq!(rig.served(WARM, None).await.payload, b"access");
    assert!(
        poll_once(&mut writing).await.is_none(),
        "the other read did not release the apply gate"
    );
    {
        let record = rig.record(TOKEN_ID);
        let mut report = Box::pin(rig.reader.report(&record, 1, 401, None, None));
        assert!(poll_once(&mut report).await.is_none());
        // Drop the caller while the admitted report is still behind the apply gate.
    }
    release.send(()).unwrap();
    assert!(matches!(
        wait_for_signal(writing).await.unwrap(),
        RemoteAnswer::Served(_)
    ));
    assert_eq!(rig.fetches(), 2, "the unblocked read was a cache hit");
    crate::support::wait_until(|| rig.record(TOKEN_ID).reported_version == Some(1)).await;
}

/// A cold read whose discovery (the home's announced-key lookup) never answers ends as a
/// structured `transient` refusal inside the 2.5 s consumer-facing budget, below the
/// consumer client's 3 s reply wait. The budget is checked on tokio's paused clock: the
/// read runs in virtual time, so the build machine's load cannot move the result.
#[tokio::test(start_paused = true)]
async fn a_cold_read_with_stalled_discovery_is_a_structured_transient_inside_the_budget() {
    let rig = Rig::new("remote-stalled-discovery").await;
    // A second login, read once so the connection and the route to
    // callosum are already open: the cold read below starts at discovery.
    const WARM_ID: &str = "oauth:anthropic:warm";
    rig.login(
        WARM_ID,
        oauth_record("anthropic", "access-warm", "refresh-warm", Some(HOUR_MS)),
    );
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(WARM_ID, None).await;
    let fetches = rig.fetches();
    let discovery = crate::support::Held::new();
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Hold(discovery.clone()),
    );

    let mut read = spawn_get(&rig, TOKEN_ID, None);
    discovery.arrived_before(&mut read).await;
    assert!(poll_once(&mut read).await.is_none());
    let answer = resolved_after_advance(
        read,
        claustrum_daemon::test_access::federation::CONSUMER_FACING_DEADLINE
            + Duration::from_millis(1),
    )
    .await;
    let RemoteAnswer::Refused(refusal) = answer else {
        panic!("expected discovery timeout");
    };
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    assert_eq!(rig.fetches(), fetches, "no token fetch was sent");
}

#[tokio::test(start_paused = true)]
async fn peer_key_module_refusals_keep_the_discovery_outcome() {
    let rig = Rig::new("remote-peer-refusal").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let home = rig.home_member();
    for (wire, expected) in [
        ("fed_not_ready", ("home_unreachable", "transient", None)),
        ("fed_internal", ("home_unreachable", "transient", None)),
        (
            "fed_bad_request",
            ("remote_setup_incomplete", "permanent", Some(home.as_str())),
        ),
    ] {
        rig.vaults.callosum.answer(
            crate::support::TARGET_MODULE,
            "callosum.peer_keys_read",
            Reply::RouteRefusal(wire.into()),
        );
        assert_eq!(code(&rig.refused(TOKEN_ID, None).await), expected);
        assert_eq!(
            rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
            Some(expected.0)
        );
    }
    assert_eq!(rig.fetches(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_no_expiry_token_stops_being_served_300_s_after_the_grant_is_revoked() {
    let rig = Rig::new("remote-no-expiry").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", None),
    );
    let got = rig.served(TOKEN_ID, None).await;
    assert_eq!(got.expires_at_ms, None);
    rig.a
        .store
        .revoke_member_grant_audited(
            &rig.requester(),
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact(TOKEN_ID.to_string()),
        )
        .unwrap();
    rig.vaults.b.clock.advance(299_999);
    rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), 1);
    rig.vaults.b.clock.advance(1);
    let refusal = rig.refused(TOKEN_ID, None).await;
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
}

#[tokio::test(start_paused = true)]
async fn a_delayed_reply_from_the_old_home_after_re_homing_changes_nothing() {
    let rig = Rig::new("remote-rehome").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(Step::Forward);
    let old = rig.record(TOKEN_ID);
    let pending = {
        let reader = Arc::clone(&rig.reader);
        let old = old.clone();
        tokio::spawn(async move { wait_for_signal(reader.get(&old, None)).await })
    };
    held.arrived().await;
    rig.b.store.remote_remove_audited(TOKEN_ID).unwrap();
    let home_c = "fed-computer:cccccccccccccccccccccccccccccccc";
    let readded = rig.add_remote(TOKEN_ID, home_c);
    held.release();
    let RemoteAnswer::Refused(refusal) = pending.await.unwrap() else {
        panic!("a reply for the removed mapping reached its waiter");
    };
    assert_eq!(code(&refusal), ("not_found", "permanent", None));

    let now = rig.record(TOKEN_ID);
    assert_eq!(
        now, readded,
        "the late reply from A changed nothing on the re-added record"
    );
    // Nothing from A was cached either: the next read goes to C, which has announced
    // no key, so this vault says whose setup is incomplete without fetching.
    let fetches = rig.fetches();
    let refusal = rig.refused(TOKEN_ID, None).await;
    assert_eq!(
        code(&refusal),
        ("remote_setup_incomplete", "permanent", Some(home_c))
    );
    assert_eq!(rig.fetches(), fetches);
    assert_eq!(
        authoritative(&rig.record(TOKEN_ID)),
        authoritative(&readded),
        "no announced key for the home is outcome only"
    );
}

#[tokio::test(start_paused = true)]
async fn a_delayed_reply_after_mapping_removal_refuses_its_waiter() {
    let rig = Rig::new("remote-remove-waiter").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(Step::Forward);
    let old = rig.record(TOKEN_ID);
    let pending = {
        let reader = Arc::clone(&rig.reader);
        tokio::spawn(async move { wait_for_signal(reader.get(&old, None)).await })
    };
    held.arrived().await;
    rig.b.store.remote_remove_audited(TOKEN_ID).unwrap();
    held.release();
    let RemoteAnswer::Refused(refusal) = pending.await.unwrap() else {
        panic!("a reply for the removed mapping reached its waiter");
    };
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
    assert!(rig.reader.remote_record(TOKEN_ID).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_removed_mappings_state_is_dropped_once_its_late_reply_is_refused() {
    let rig = Rig::new("remote-remove-prune").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(Step::Forward);
    let old = rig.record(TOKEN_ID);
    let pending = {
        let reader = Arc::clone(&rig.reader);
        tokio::spawn(async move { wait_for_signal(reader.get(&old, None)).await })
    };
    held.arrived().await;
    assert_eq!(rig.reader.tracked_ids_for_test(), 1);
    rig.b.store.remote_remove_audited(TOKEN_ID).unwrap();
    held.release();
    let RemoteAnswer::Refused(refusal) = pending.await.unwrap() else {
        panic!("a reply for the removed mapping reached its waiter");
    };
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
    // Nothing is kept for an id with no cache, flight or waiter left.
    assert_eq!(rig.reader.tracked_ids_for_test(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_cached_reply_for_a_removed_mapping_refuses_a_stale_snapshot() {
    let rig = Rig::new("remote-remove-cache").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let old = rig.record(TOKEN_ID);
    assert!(matches!(
        wait_for_signal(rig.reader.get(&old, None)).await,
        RemoteAnswer::Served(_)
    ));
    rig.b.store.remote_remove_audited(TOKEN_ID).unwrap();
    let fetches = rig.fetches();
    let RemoteAnswer::Refused(refusal) = rig.reader.get(&old, None).await else {
        panic!("a cached token for a removed mapping reached its caller");
    };
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
    assert_eq!(rig.fetches(), fetches);
}

// ---------------------------------------------------------------------------------
// The report cooldown
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_report_cooldown_holds_back_a_second_refresh_and_releases_it_without_another_report() {
    let rig = Rig::new("remote-cooldown").await;
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;

    // Report at the current version, read: exactly one upstream refresh.
    rig.report(TOKEN_ID, 1, 401).await.unwrap();
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.a.upstream_calls(), 1);

    // The new version was written just now on A's clock: a report inside the 60 s
    // cooldown does not buy a second upstream call. The home answers the same version
    // with `recheck_in_ms`, and the report stays unresolved.
    rig.engine_offset.store(0, Ordering::SeqCst);
    rig.report(TOKEN_ID, 2, 401).await.unwrap();
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], true);
    let fetches = rig.fetches();
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.fetches(), fetches + 1);
    assert_eq!(
        rig.a.upstream_calls(),
        1,
        "no second upstream call inside the cooldown"
    );
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], true);
    // The entry is resident only until `recheck_in_ms` runs out.
    rig.vaults.b.clock.advance(30_000);
    rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), fetches + 1);

    // Past the cooldown, with no further report: one refresh, and the report resolves.
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    rig.vaults.b.clock.advance(31_000);
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 3);
    assert_eq!(rig.a.upstream_calls(), 2);
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], false);
}

#[tokio::test(start_paused = true)]
async fn a_second_members_report_is_accepted_but_shares_the_credentials_refresh_cooldown() {
    let rig = Rig::new("remote-two-member-cooldown").await;
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    rig.report(TOKEN_ID, 1, 401).await.unwrap();
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.a.upstream_calls(), 1);

    let member_y = "fed-computer:cccccccccccccccccccccccccccccccc";
    let pem_y = credentials_core::kem::generate_key().unwrap();
    let (public_y, key_id_y) = credentials_core::kem::public_half(&pem_y).unwrap();
    rig.vaults.callosum.set_pairing(member_y, Some("pair-y"));
    rig.vaults
        .callosum
        .announce_peer_key(member_y, &hex(&public_y));
    rig.a
        .store
        .create_member_grant_audited(
            member_y,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact(TOKEN_ID.into()),
            "pair-y",
        )
        .unwrap();
    let offset = Arc::clone(&rig.engine_offset);
    let home = HomeVault::new(Arc::clone(&rig.a.engine))
        .with_cooldown_clock(Arc::new(move || wall_ms() + offset.load(Ordering::SeqCst)));
    assert!(home.attach_outbound(rig.vaults.a.outbound.clone()));
    rig.engine_offset.store(0, Ordering::SeqCst);
    let accepted = wait_for_signal(home.serve(
        member_y,
        OP_REPORT_AUTH_FAILURE,
        &json!({
            "credential_id": TOKEN_ID, "record_version": 2, "provider_status": 403,
        }),
    ))
    .await;
    assert!(
        matches!(accepted, HomeAnswer::Reply(ref body) if body == &json!({ "accepted": true }))
    );
    assert_eq!(
        rig.a.upstream_calls(),
        1,
        "accepting a report does not itself refresh"
    );

    let aad = json!({ "credential_id": TOKEN_ID, "requester": member_y,
        "home": rig.home_member(), "nonce": "00112233445566778899aabbccddeeff",
        "recipient_key_id": key_id_y })
    .to_string();
    let fetch_y = || async {
        let HomeAnswer::Reply(body) =
            wait_for_signal(home.serve(member_y, OP_REMOTE_TOKEN, &json!({ "aad": aad }))).await
        else {
            panic!("expected a token reply");
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let (public_a, _) = credentials_core::kem::public_half(&rig.home_pem).unwrap();
        let plaintext = credentials_core::kem::open_auth(
            &pem_y,
            &public_a,
            &b64.decode(body["enc"].as_str().expect("sealed token"))
                .unwrap(),
            &b64.decode(body["ciphertext"].as_str().unwrap()).unwrap(),
            REMOTE_TOKEN_INFO,
            aad.as_bytes(),
        )
        .unwrap();
        serde_json::from_slice::<Value>(&plaintext).unwrap()
    };
    let deferred = fetch_y().await;
    assert_eq!(deferred["record_version"], 2);
    assert!(deferred["recheck_in_ms"].as_i64().is_some_and(|ms| ms > 0));
    assert_eq!(
        rig.a.upstream_calls(),
        1,
        "Y cannot bypass X's per-credential cooldown"
    );
    let events = rig.a.store.recent_auth_events(500).unwrap();
    assert!(events.iter().any(|row| row.credential_id == TOKEN_ID
        && row.kind == "consumer_report_stale"
        && row.principal_kind.as_deref() == Some("member")
        && row.principal_id.as_deref() == Some(member_y)
        && row.record_version == Some(2)
        && row.applied));
    assert!(events.iter().any(|row| row.credential_id == TOKEN_ID
        && row.kind == "stale_refresh_deferred"
        && row.record_version == Some(2)));

    rig.engine_offset.store(61_000, Ordering::SeqCst);
    let refreshed = fetch_y().await;
    assert_eq!(refreshed["record_version"], 3);
    assert!(refreshed.get("recheck_in_ms").is_none());
    assert_eq!(
        rig.a.upstream_calls(),
        2,
        "the deferred report refreshes without another report"
    );
}

#[tokio::test(start_paused = true)]
async fn channel_zero_refusals_follow_the_consumer_table_without_waiting() {
    let rig = Rig::new("remote-open-refusal").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    for at_open in [false, true] {
        for (wire, expected) in [
            (
                "fed_not_exposed",
                ("federation_setup_invalid", "permanent", None),
            ),
            ("fed_partition", ("home_unreachable", "transient", None)),
        ] {
            let held = Held::new();
            if at_open {
                rig.vaults
                    .callosum
                    .hold_open(&fed_provider_module(&rig.home_member()), held.clone());
            } else {
                rig.vaults.callosum.answer(
                    crate::support::TARGET_MODULE,
                    OP_REMOTE_TOKEN,
                    Reply::Hold(held.clone()),
                );
            }
            let before = authoritative(&rig.record(TOKEN_ID));
            let mut read = spawn_get(&rig, TOKEN_ID, None);
            held.arrived_before(&mut read).await;
            held.release(Reply::Permanent(wire.into()));
            held.answered_before(&mut read).await;
            wait_for_signal(rig.vaults.callosum.reply_fence(&rig.vaults.b.outbound)).await;
            let answer = resolved_before_deadline(read).await;
            let RemoteAnswer::Refused(refusal) = answer else {
                panic!("expected a mapped refusal");
            };
            assert_eq!(code(&refusal), expected);
            assert_eq!(authoritative(&rig.record(TOKEN_ID)), before);
            assert_eq!(
                rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
                Some(wire)
            );
        }
    }
    assert_eq!(
        rig.fetches(),
        2,
        "only the data-plane refusals received token requests"
    );
}

// ---------------------------------------------------------------------------------
// A home that needs longer than its own budget
// ---------------------------------------------------------------------------------

/// A login whose token is about to end, so the home must renew it before it answers.
fn ending_login(rig: &Rig) {
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(30_000)),
    );
}

/// B's read up to the moment the home has given up on its slow provider and B has asked
/// a second time. Returns the read and the instant it started.
async fn asked_again_after_a_slow_renewal(
    rig: &Rig,
    provider: Duration,
) -> (tokio::task::JoinHandle<RemoteAnswer>, tokio::time::Instant) {
    rig.a.slow_upstream(provider);
    let started = tokio::time::Instant::now();
    let read = spawn_get(rig, TOKEN_ID, None);
    wait_until(|| rig.a.upstream_calls() == 1).await;
    tokio::time::advance(HOME_OP_DEADLINE + Duration::from_millis(1)).await;
    rig.pass_retry_pause(1).await;
    wait_until(|| rig.fetches() == 2).await;
    (read, started)
}

#[tokio::test(start_paused = true)]
async fn a_renewal_of_two_seconds_reaches_b_in_one_call() {
    let rig = Rig::new("remote-slow-renewal").await;
    ending_login(&rig);
    let provider = Duration::from_secs(2);
    let (read, started) = asked_again_after_a_slow_renewal(&rig, provider).await;
    tokio::time::advance(
        started + provider + Duration::from_millis(1) - tokio::time::Instant::now(),
    )
    .await;
    let RemoteAnswer::Served(got) = wait_for_signal(read).await.unwrap() else {
        panic!("expected the renewed token in the same call");
    };
    assert_eq!(got.payload, b"access-refreshed-1");
    assert_eq!(rig.a.upstream_calls(), 1);
    // Both questions carry the same bytes, and together they are one fetch.
    let questions = rig.fetch_params();
    assert_eq!(questions.len(), 2);
    assert_eq!(questions[0], questions[1]);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("ok")
    );
    assert_eq!(rig.b_events(TOKEN_ID), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn a_renewal_that_never_ends_is_home_unavailable_within_bs_budget() {
    let rig = Rig::new("remote-endless-renewal").await;
    ending_login(&rig);
    let (read, started) = asked_again_after_a_slow_renewal(&rig, Duration::from_secs(3_600)).await;
    // Just before the caller's own deadline the fetch has given up.
    let end = started + CONSUMER_FACING_DEADLINE - Duration::from_millis(10);
    tokio::time::advance(end - tokio::time::Instant::now()).await;
    let RemoteAnswer::Refused(refusal) = wait_for_signal(read).await.unwrap() else {
        panic!("expected a refusal");
    };
    assert_eq!(code(&refusal), ("home_unavailable", "transient", None));
    assert_eq!(rig.fetches(), 2);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("home_unavailable")
    );
    assert_eq!(rig.b_events(TOKEN_ID), Vec::<String>::new());
}

/// Where a test has stopped B's reader. Dropping this lets the reader go on, too, so a check
/// that fails can't hang the test.
struct Stop {
    reached: Arc<tokio::sync::Notify>,
    release: std::sync::mpsc::Sender<()>,
}

type ReaderHook = Arc<dyn Fn(&str) + Send + Sync>;

/// A hook for B's reader that stops at its `nth` call, counted from 1.
fn stop_at(nth: usize) -> (ReaderHook, Stop) {
    let reached = Arc::new(tokio::sync::Notify::new());
    let (release, released) = std::sync::mpsc::channel();
    let (calls, released) = (AtomicUsize::new(0), Mutex::new(released));
    let hook = {
        let reached = Arc::clone(&reached);
        move |_: &str| {
            if calls.fetch_add(1, Ordering::SeqCst) + 1 == nth {
                reached.notify_one();
                let _ = released.lock().unwrap().recv();
            }
        }
    };
    (Arc::new(hook), Stop { reached, release })
}

async fn advance_to(moment: tokio::time::Instant) {
    tokio::time::advance(moment - tokio::time::Instant::now()).await;
}

/// The home says that it can't finish, and its second answer never comes. Then B's store is
/// slow, so the first caller's time ends before the fetch's result is out. It must hear what
/// a caller with more time hears: the home was reached.
#[tokio::test(start_paused = true)]
async fn a_read_that_runs_out_of_time_still_hears_that_the_home_was_busy() {
    let rig = Rig::new("remote-busy-late-store").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let (hook, stop) = stop_at(1);
    assert!(rig.reader.before_apply_for_test(hook));
    rig.then(Step::Body(unavailable()));
    rig.then(Step::Held(Held::new()));

    let started = tokio::time::Instant::now();
    let first = spawn_get(&rig, TOKEN_ID, None);
    rig.pass_retry_pause(1).await;
    wait_until(|| rig.fetches() == 2).await;
    tokio::time::advance(Duration::from_millis(500)).await;
    let mut second = spawn_get(&rig, TOKEN_ID, None);
    wait_until(|| rig.reader.reads_waiting_for_test(TOKEN_ID) == 2).await;

    advance_to(started + CONSUMER_FACING_DEADLINE - Duration::from_millis(10)).await;
    wait_for_signal(stop.reached.notified()).await;
    advance_to(started + CONSUMER_FACING_DEADLINE + Duration::from_millis(1)).await;
    let busy = ("home_unavailable", "transient", None);
    let RemoteAnswer::Refused(refusal) = wait_for_signal(first).await.unwrap() else {
        panic!("expected a refusal");
    };
    assert_eq!(code(&refusal), busy);
    assert!(poll_once(&mut second).await.is_none());

    stop.release.send(()).unwrap();
    let RemoteAnswer::Refused(refusal) = resolved_before_deadline(second).await else {
        panic!("expected a refusal");
    };
    assert_eq!(code(&refusal), busy);
    assert_eq!(rig.fetches(), 2);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("home_unavailable")
    );
}

/// A read looks twice whether B still has its copy of the login: before it asks the home and
/// before it hands out the answer. Both count towards the caller's time, and without the
/// second look no token is handed out.
#[tokio::test(start_paused = true)]
async fn a_slow_look_at_bs_copy_ends_the_read_on_time_and_without_a_token() {
    for (look, busy, expected) in [
        (1, false, "home_unreachable"),
        (2, false, "home_unreachable"),
        (2, true, "home_unavailable"),
    ] {
        let rig = Rig::new(&format!("remote-slow-look-{look}-{busy}")).await;
        rig.login(
            TOKEN_ID,
            oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
        );
        let (hook, stop) = stop_at(look);
        assert!(rig.reader.before_lookup_for_test(hook));
        if busy {
            rig.then(Step::Body(unavailable()));
        }
        let read = spawn_get(&rig, TOKEN_ID, None);
        if busy {
            rig.pass_retry_pause(1).await;
        }
        wait_for_signal(stop.reached.notified()).await;
        let answer =
            resolved_after_advance(read, CONSUMER_FACING_DEADLINE + Duration::from_millis(1)).await;
        let RemoteAnswer::Refused(refusal) = answer else {
            panic!("look {look}: a token was handed out unchecked");
        };
        assert_eq!(code(&refusal), (expected, "transient", None), "look {look}");
        let asked = rig.fetches();
        assert_eq!(asked, look - 1 + usize::from(busy));

        // The token that arrived in time serves the next read, which can look again.
        stop.release.send(()).unwrap();
        assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
        assert_eq!(rig.fetches(), asked.max(1), "look {look}");
    }
}

/// A report waits until a running fetch of the login has stored its result. The program that
/// reports must get its answer in time all the same, and the report must not be lost.
#[tokio::test(start_paused = true)]
async fn a_report_that_waits_for_bs_store_ends_on_time_and_is_still_stored() {
    let rig = Rig::new("remote-report-late-store").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let (hook, stop) = stop_at(1);
    assert!(rig.reader.before_apply_for_test(hook));
    let read = spawn_get(&rig, TOKEN_ID, None);
    wait_for_signal(stop.reached.notified()).await;

    let record = rig.record(TOKEN_ID);
    let mut report = Box::pin(rig.reader.report(&record, 1, 401, None, None));
    assert!(poll_once(&mut report).await.is_none());
    tokio::time::advance(CONSUMER_FACING_DEADLINE + Duration::from_millis(1)).await;
    let refusal = poll_once(&mut report)
        .await
        .expect("the report waited longer than its time")
        .unwrap_err();
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    assert_eq!(rig.record(TOKEN_ID).reported_version, None);

    stop.release.send(()).unwrap();
    wait_until(|| rig.record(TOKEN_ID).reported_version == Some(1)).await;
    // Its event doesn't claim that the home heard of it.
    let reports = || {
        let mut events = rig.b_events(TOKEN_ID);
        events.retain(|event| event.starts_with("consumer_report_stale/"));
        events
    };
    wait_until(|| !reports().is_empty()).await;
    assert_eq!(reports(), ["consumer_report_stale/stored_not_sent"]);
    assert!(rig.requests(OP_REPORT_AUTH_FAILURE).is_empty());
    // That read ran out of time, too, but its token came into the cache before the report.
    wait_for_signal(read).await.unwrap();
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 2, "the report dropped the cached token");
}

/// A fetch whose task breaks off never gives a result. It must not stay in the list, or every
/// later read would join it and be refused, too.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_breaks_off_does_not_block_the_next_read() {
    let rig = Rig::new("remote-broken-fetch").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let calls = AtomicUsize::new(0);
    assert!(rig.reader.before_apply_for_test(Arc::new(move |_: &str| {
        assert!(
            calls.fetch_add(1, Ordering::SeqCst) > 0,
            "the fetch breaks off here"
        );
    })));

    let refusal = rig.refused(TOKEN_ID, None).await;
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
    assert_eq!(rig.fetches(), 1);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 2);
}

/// A condition call looks at B's copy of the login before it asks the home. Both share the
/// caller's time, whichever of them is slow.
#[tokio::test(start_paused = true)]
async fn a_condition_call_ends_on_time_also_after_a_slow_look_at_bs_copy() {
    use claustrum_daemon::test_access::federation::ingress::OP_CLEAR_CONDITION;

    for look_ends in [false, true] {
        let rig = Rig::new(&format!("remote-condition-slow-look-{look_ends}")).await;
        rig.login(
            TOKEN_ID,
            oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
        );
        let home = Held::new();
        rig.vaults.callosum.answer(
            crate::support::TARGET_MODULE,
            OP_CLEAR_CONDITION,
            Reply::Hold(home.clone()),
        );
        let (hook, stop) = stop_at(1);
        assert!(rig.reader.before_lookup_for_test(hook));

        let record = rig.record(TOKEN_ID);
        let end = tokio::time::Instant::now() + CONSUMER_FACING_DEADLINE;
        let mut call = Box::pin(rig.reader.forward_condition(&record, 1, None));
        assert!(poll_once(&mut call).await.is_none());
        wait_for_signal(stop.reached.notified()).await;
        if look_ends {
            advance_to(end - Duration::from_millis(500)).await;
            stop.release.send(()).unwrap();
            home.arrived_before(&mut call).await;
        }
        advance_to(end + Duration::from_millis(1)).await;
        let refusal = wait_for_signal(call).await.unwrap_err();
        assert_eq!(code(&refusal), ("home_unreachable", "transient", None));
        assert_eq!(
            rig.requests(OP_CLEAR_CONDITION).len(),
            usize::from(look_ends)
        );
    }
}

/// The answer to the second question is the fetch's one result, for its caller and for the
/// reads that joined it.
#[tokio::test(start_paused = true)]
async fn every_joined_read_gets_the_result_of_the_second_question() {
    let rig = Rig::new("remote-second-question").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.grant_b_module(TOKEN_ID);

    let first = rig.hold(Step::Body(unavailable()));
    // This token isn't kept in the cache, so a read can only get it from the shared question.
    rig.then(Step::Token {
        version: 4,
        payload: "version-4",
        expires_in_ms: Some(HOUR_MS),
        recheck_in_ms: Some(0),
    });
    let reads = [
        spawn_get(&rig, TOKEN_ID, None),
        spawn_get(&rig, TOKEN_ID, None),
    ];
    first.arrived().await;
    wait_until(|| rig.reader.reads_waiting_for_test(TOKEN_ID) == 2).await;
    first.release();
    rig.pass_retry_pause(1).await;
    for read in reads {
        let RemoteAnswer::Served(got) = resolved_before_deadline(read).await else {
            panic!("expected the second answer");
        };
        assert_eq!(got.payload, b"version-4");
    }
    assert_eq!(rig.fetches(), 2);

    // A definite second answer counts like any other, once.
    rig.vaults.b.clock.advance(300_000);
    let verdict = json!({ "error": { "code": "needs_reauth", "class": "auth_required" } });
    let RemoteAnswer::Refused(refusal) = rig
        .get_after_unavailable(TOKEN_ID, Step::Body(verdict))
        .await
    else {
        panic!("expected the home's verdict");
    };
    assert_eq!(refusal.code, "needs_reauth");
    assert_eq!(rig.fetches(), 4);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("needs_reauth")
    );
    assert_effect(
        &rig,
        TOKEN_ID,
        "needs_reauth",
        json!("needs_reauth"),
        "the second answer",
    );
}

// ---------------------------------------------------------------------------------
// The home renews early
// ---------------------------------------------------------------------------------

const SIX_MINUTES_MS: i64 = 360_000;

/// A login whose token has `left_ms` left and which A stored ten minutes ago, so a renewal
/// may come early.
async fn rig_with_an_ending_token(tag: &str, left_ms: i64) -> Rig {
    let rig = Rig::new(tag).await;
    rig.engine_offset.store(600_000, Ordering::SeqCst);
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(left_ms)),
    );
    rig
}

impl Rig {
    /// B's next question to the home, once its cached token has run out.
    async fn next_question(&self) -> RemoteGet {
        self.vaults.b.clock.advance(300_000);
        self.served(TOKEN_ID, None).await
    }

    fn home_version(&self) -> u64 {
        self.a.store.get(TOKEN_ID).unwrap().record_version
    }
}

/// None of the reads here moves the clock, so none waits for the slow provider: only the
/// explicit advance lets the renewal end.
#[tokio::test(start_paused = true)]
async fn a_token_with_six_minutes_left_is_served_and_the_next_question_finds_the_new_one() {
    let rig = rig_with_an_ending_token("remote-early-renewal", SIX_MINUTES_MS).await;
    rig.a.slow_upstream(Duration::from_secs(2));

    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    wait_until(|| rig.a.upstream_calls() == 1).await;
    // A second question while the renewal runs gets the old token and starts no other.
    assert_eq!(rig.next_question().await.payload, b"access-0");
    assert_eq!(rig.a.upstream_calls(), 1);

    tokio::time::advance(Duration::from_millis(2_001)).await;
    wait_until(|| rig.home_version() == 2).await;
    let next = rig.next_question().await;
    assert_eq!(next.payload, b"access-refreshed-1");
    assert_eq!(next.record_version, 2);
    assert_eq!(rig.a.upstream_calls(), 1);
    assert_eq!(rig.fetches(), 3, "no question was repeated");

    // B's program saw the old token refused and reports it late. The engine's clock stands
    // past the report cooldown, so a marked token would be renewed at the next question.
    rig.report(TOKEN_ID, 1, 401).await.unwrap();
    assert_eq!(rig.next_question().await.payload, b"access-refreshed-1");
    assert_eq!(rig.home_version(), 2);
    assert_eq!(rig.a.upstream_calls(), 1);
}

/// A program on B reads a login every five minutes and wants 120 seconds, or 600 if the
/// provider's tokens live 25 minutes or longer. Whatever the token's age is at its first read,
/// every read gets a token that A had stored before, so none waits for the provider.
///
/// The time goes on at both computers. A read a millisecond before the five minutes still
/// gets B's cached token, so B then asks A only every ten minutes.
#[tokio::test(start_paused = true)]
async fn a_program_that_reads_every_five_minutes_never_waits_for_the_provider() {
    let rig = Rig::new("remote-early-table").await;
    let clock = rig.vaults.b.clock.clone();
    let mut a_now = wall_ms();
    let mut case = 0;
    // What the program wants, the life of the provider's tokens, and what is left of the first
    // one at the first read.
    for (wanted_s, life_s, left_s) in [
        // Just issued, too young for an early renewal, and older.
        (120, 900, 900),
        (120, 900, 870),
        (120, 900, 788),
        (120, 900, 780),
        (120, 900, 600),
        (120, 900, 400),
        // Around the limit of 22 minutes, and close to the end.
        (120, 3_600, 1_321),
        (120, 3_600, 700),
        (120, 3_600, 600),
        (120, 3_600, 425),
        (120, 28_800, 900),
        (120, 28_800, 700),
        (120, 28_800, 600),
        // The same for a program that wants ten minutes.
        (600, 1_500, 1_500),
        (600, 1_500, 1_313),
        (600, 1_500, 1_300),
        (600, 1_500, 700),
        (600, 3_600, 1_321),
        (600, 3_600, 1_319),
        (600, 3_600, 901),
        (600, 3_600, 664),
        (600, 28_800, 1_321),
        (600, 28_800, 901),
    ] {
        for every_ms in [300_000, 299_999] {
            case += 1;
            let id = format!("oauth:anthropic:case-{case}");
            let (wanted_ms, life_ms) = (wanted_s * 1_000, life_s * 1_000);
            let mut record = oauth_record("anthropic", "access-0", "refresh-0", None);
            record.expires_at_ms = Some(a_now + left_s * 1_000);
            record.oauth.as_mut().unwrap().expires_at_ms = record.expires_at_ms;
            rig.login(&id, record);
            rig.a.token_life_ms.store(life_ms, Ordering::SeqCst);

            let mut age_ms = life_ms - left_s * 1_000;
            let (mut stored, mut cached) = (1, 1);
            for read in 1..=4 {
                let why = format!(
                    "wants {wanted_s} s, life {life_s} s, first {left_s} s left, every \
                     {every_ms} ms, read {read}"
                );
                rig.a.pinned_now.store(a_now, Ordering::SeqCst);
                // A stamps its rows with real time, so this offset is the token's age.
                rig.engine_offset.store(age_ms, Ordering::SeqCst);

                let questions = rig.fetches();
                let got = rig.served(&id, Some(wanted_ms)).await;
                let asked = rig.fetches() > questions;
                if asked {
                    cached = stored;
                }
                assert_eq!(got.record_version, cached, "it waited for a renewal: {why}");
                let left_ms = got.expires_at_ms.unwrap() - clock.wall_ms();
                assert!(left_ms >= wanted_ms, "{why}");

                // An early renewal counts as begun before B gets the answer, so none is left
                // for later once this one has ended.
                wait_until(|| !rig.a.engine.renews_ahead_for_test(&id)).await;
                let now_stored = rig.a.store.get(&id).unwrap().record_version;
                // Vaults before this rule renewed every login under these two conditions.
                if asked && left_ms < 420_000 && age_ms >= 420_000 {
                    assert_eq!(now_stored, stored + 1, "it is renewed too late: {why}");
                }
                if now_stored != stored {
                    stored = now_stored;
                    age_ms = 0;
                }
                clock.advance(every_ms);
                a_now += every_ms;
                age_ms += every_ms;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_early_renewal_leaves_b_with_the_old_token() {
    let rig = rig_with_an_ending_token("remote-early-failure", SIX_MINUTES_MS).await;
    rig.a.fail_upstream(true);
    let failures = || {
        rig.a
            .store
            .recent_auth_events(50)
            .unwrap()
            .into_iter()
            .filter(|event| event.kind == "refresh_failed")
            .count()
    };
    assert_eq!(rig.next_question().await.payload, b"access-0");
    wait_until(|| failures() == 1).await;
    assert_eq!(rig.a.upstream_calls(), 1);

    // B notices nothing. Whether this question starts another try isn't checked here: the
    // failure can be read a moment before the renewal that wrote it has ended.
    assert_eq!(rig.next_question().await.payload, b"access-0");
    assert_eq!(rig.home_version(), 1);
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("ok")
    );
}

/// The provider refuses the early renewal for good. The home ends the login at once, although
/// its token had minutes left. A person at B sees nothing of it while B's cached token lasts,
/// and then that somebody has to sign in at the home.
#[tokio::test(start_paused = true)]
async fn a_login_refused_at_its_early_renewal_ends_on_b_with_the_cached_token() {
    let rig = rig_with_an_ending_token("remote-early-refusal", SIX_MINUTES_MS).await;
    rig.grant_b_module(TOKEN_ID);
    rig.a.refuse_upstream();
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    wait_until(|| {
        rig.a.store.meta(TOKEN_ID).unwrap().state
            == credentials_core::record::RecordState::NeedsReauth
    })
    .await;

    rig.vaults.b.clock.advance(240_000);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");
    assert_eq!(rig.fetches(), 1, "B hasn't asked the home again");
    assert_effect(
        &rig,
        TOKEN_ID,
        "active",
        Value::Null,
        "while B's token lasts",
    );

    rig.vaults.b.clock.advance(60_000);
    let refusal = rig.refused(TOKEN_ID, None).await;
    let home = rig.home_member();
    assert_eq!(
        code(&refusal),
        ("needs_reauth", "auth_required", Some(home.as_str()))
    );
    assert_eq!(rig.fetches(), 2);
    assert_effect(
        &rig,
        TOKEN_ID,
        "needs_reauth",
        json!("needs_reauth"),
        "after B's token",
    );
    assert_eq!(
        rig.a.upstream_calls(),
        1,
        "nothing asked the provider again"
    );
}

// ---------------------------------------------------------------------------------
// The consumer table
// ---------------------------------------------------------------------------------

/// The home's body when it could not finish in its time.
fn unavailable() -> Value {
    json!({ "error": { "code": "home_unavailable", "class": "transient" } })
}

/// Assert one row's stored effect through list `state` and status `ready` /
/// `last_error_code`.
fn assert_effect(rig: &Rig, id: &str, state: &str, last_error: Value, why: &str) {
    let status = rig.b_status(id);
    assert_eq!(
        status["last_error_code"], last_error,
        "{why}: status last_error_code"
    );
    assert_eq!(
        status["ready"],
        json!(state == "active"),
        "{why}: status ready"
    );
    let row_state = match rig.b_row(id).state {
        credentials_core::record::RecordState::Active => "active",
        credentials_core::record::RecordState::NeedsReauth => "needs_reauth",
        credentials_core::record::RecordState::Corrupt => "corrupt",
        credentials_core::record::RecordState::Retired => "retired",
    };
    assert_eq!(row_state, state, "{why}: list state");
}

/// One consumer-table row: the home's answer, B's expected `(code, class, remedy)`,
/// and `Some((state, error))` when the row sets a state.
type TableRow = (
    Step,
    (&'static str, &'static str, Option<String>),
    Option<(&'static str, &'static str)>,
);

#[tokio::test(start_paused = true)]
async fn every_consumer_table_row_answers_and_stores_its_effect() {
    let rig = Rig::new("remote-table").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.grant_b_module(TOKEN_ID);
    let home = rig.home_member();
    let b_member = rig.requester();
    let error = |code: &str, class: &str| json!({ "error": { "code": code, "class": class } });

    // (step, (code, class, remedy), Some((state, error)) when the row sets a state)
    let rows: Vec<TableRow> = vec![
        (
            Step::Body(error("corrupt", "permanent")),
            ("corrupt", "permanent", None),
            Some(("corrupt", "corrupt")),
        ),
        (
            Step::Body(error("refresh_failed", "transient")),
            ("refresh_failed", "transient", None),
            None,
        ),
        (
            Step::Body(error("refresh_unsupported", "permanent")),
            ("refresh_unsupported", "permanent", None),
            None,
        ),
        (
            Step::Body(error("vault_locked", "transient")),
            ("vault_locked", "transient", None),
            None,
        ),
        (
            Step::Body(error("store_error", "transient")),
            ("store_error", "transient", None),
            None,
        ),
        (
            Step::Body(error("ttl_unsatisfiable", "context_overflow")),
            ("ttl_unsatisfiable", "context_overflow", None),
            None,
        ),
        (
            Step::Body(json!({ "error": {
                "code": "remote_setup_incomplete", "class": "permanent", "remedy_member": home,
            }})),
            ("remote_setup_incomplete", "permanent", Some(home.clone())),
            Some(("needs_reauth", "remote_setup_incomplete")),
        ),
        (
            Step::Body(json!({ "error": {
                "code": "remote_setup_incomplete", "class": "permanent", "remedy_member": b_member,
            }})),
            (
                "remote_setup_incomplete",
                "permanent",
                Some(b_member.clone()),
            ),
            Some(("needs_reauth", "remote_setup_incomplete")),
        ),
        (
            Step::Body(unavailable()),
            ("home_unavailable", "transient", None),
            None,
        ),
        (
            Step::Frame("unknown_method"),
            ("home_unavailable", "transient", None),
            None,
        ),
        (
            Step::Frame("fed_partition"),
            ("home_unreachable", "transient", None),
            None,
        ),
        (
            Step::Frame("fed_busy"),
            ("home_unreachable", "transient", None),
            None,
        ),
        (Step::Stall, ("home_unreachable", "transient", None), None),
        (
            Step::Frame("fed_not_exposed"),
            ("federation_setup_invalid", "permanent", None),
            None,
        ),
        (
            Step::WrongAad,
            ("remote_seal_invalid", "permanent", None),
            Some(("needs_reauth", "remote_seal_invalid")),
        ),
    ];
    for (step, (want_code, want_class, want_remedy), sets) in rows {
        let why = format!("{step:?}");
        // Re-establish an active record with a cold cache before each row.
        rig.vaults.b.clock.advance(300_000);
        rig.served(TOKEN_ID, None).await;
        rig.vaults.b.clock.advance(300_000);
        let before = rig.record(TOKEN_ID);
        let fetches = rig.fetches();
        // Only a home that says it could not finish is asked a second time.
        let asked_twice = matches!(&step, Step::Body(body) if *body == unavailable());
        let refusal = if asked_twice {
            match rig.get_after_unavailable(TOKEN_ID, step).await {
                RemoteAnswer::Refused(refusal) => refusal,
                RemoteAnswer::Served(get) => panic!("expected a refusal, got {get:?}"),
            }
        } else if matches!(step, Step::Stall) {
            let refusal = rig.refused_after_deadline(TOKEN_ID, None).await;
            // Advancing across both deadlines can end the waiter before the
            // detached flight's store job commits. Wait for the durable effect.
            crate::support::wait_until(|| {
                rig.record(TOKEN_ID).last_fetch_outcome.as_deref() == Some(want_code)
            })
            .await;
            refusal
        } else {
            rig.then(step);
            rig.refused(TOKEN_ID, None).await
        };
        assert_eq!(
            code(&refusal),
            (want_code, want_class, want_remedy.as_deref()),
            "{why}"
        );
        assert_eq!(
            rig.fetches() - fetches,
            if asked_twice { 2 } else { 1 },
            "{why}: questions to the home"
        );
        let after = rig.record(TOKEN_ID);
        assert_eq!(
            after.last_fetch_outcome.as_deref(),
            Some(want_code),
            "{why}"
        );
        match sets {
            Some((state, error)) => {
                assert_effect(&rig, TOKEN_ID, state, json!(error), &why);
                // A state other than active drops the cache: the next read fetches.
                let fetches = rig.fetches();
                rig.served(TOKEN_ID, None).await;
                assert_eq!(rig.fetches(), fetches + 1, "{why}: the cache was dropped");
            }
            None => {
                assert_eq!(
                    authoritative(&after),
                    authoritative(&before),
                    "{why}: outcome only"
                );
                assert_effect(&rig, TOKEN_ID, "active", Value::Null, &why);
            }
        }
    }
    let events = rig.b_events(TOKEN_ID);
    assert!(
        events.contains(&"scoped_read_refusal/home_error_frame:unknown_method".to_string()),
        "an Error frame is recorded naming its code: {events:?}"
    );
    assert!(
        events.contains(&"scoped_read_refusal/remote_seal_invalid".to_string()),
        "{events:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn real_home_verdicts_not_found_and_needs_reauth_set_their_states_and_never_degrade() {
    let rig = Rig::new("remote-verdicts").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.login(
        "oauth:anthropic:gone",
        oauth_record("anthropic", "a", "r", Some(HOUR_MS)),
    );
    rig.grant_b_module(TOKEN_ID);
    rig.grant_b_module("oauth:anthropic:gone");

    // A home record that needs re-auth answers `needs_reauth` on every read, naming
    // the home, never decaying to `not_found`.
    rig.a.store.invalidate(TOKEN_ID).unwrap();
    for _ in 0..3 {
        let refusal = rig.refused(TOKEN_ID, None).await;
        assert_eq!(
            code(&refusal),
            (
                "needs_reauth",
                "auth_required",
                Some(rig.home_member().as_str())
            )
        );
        assert_effect(
            &rig,
            TOKEN_ID,
            "needs_reauth",
            json!("needs_reauth"),
            "needs_reauth",
        );
    }

    // No current-pairing grant on the home: `not_found`, state needs_reauth.
    rig.a
        .store
        .revoke_member_grant_audited(
            &rig.requester(),
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact("oauth:anthropic:gone".to_string()),
        )
        .unwrap();
    let refusal = rig.refused("oauth:anthropic:gone", None).await;
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
    assert_effect(
        &rig,
        "oauth:anthropic:gone",
        "needs_reauth",
        json!("not_found"),
        "not_found",
    );
}

#[tokio::test(start_paused = true)]
async fn setup_faults_name_the_member_whose_operator_must_fix_them() {
    let rig = Rig::new("remote-setup").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );

    // B's self id is wrong: the home names B as the attested member, which is the id B
    // must set. Correcting it with the self-id admin path restores reads.
    rig.b
        .store
        .set_federation_self_member_audited(
            "fed-computer:dddddddddddddddddddddddddddddddd",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let refusal = rig.refused(TOKEN_ID, None).await;
    assert_eq!(
        code(&refusal),
        (
            "remote_setup_incomplete",
            "permanent",
            Some(rig.requester().as_str())
        )
    );
    rig.b
        .store
        .set_federation_self_member_audited(
            &rig.requester(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"access-0");

    // A vault with no self id, then with a self id but no transfer key, as requester.
    let c = HomeStore::open(&rig.root.join("vault-c"));
    c.store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: TOKEN_ID.into(),
            home_member: rig.home_member(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    let reader = reader_for(&rig.vaults, &c);
    let record = c.store.remote_record(TOKEN_ID).unwrap().unwrap();
    let RemoteAnswer::Refused(refusal) = wait_for_signal(reader.get(&record, None)).await else {
        panic!("no self id must refuse");
    };
    assert_eq!(code(&refusal), ("transfer_key_missing", "permanent", None));
    let c_member = "fed-computer:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    c.store
        .set_federation_self_member_audited(c_member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let RemoteAnswer::Refused(refusal) = wait_for_signal(reader.get(&record, None)).await else {
        panic!("no transfer key must refuse");
    };
    assert_eq!(
        code(&refusal),
        ("transfer_key_missing", "permanent", Some(c_member))
    );
    let stored = c.store.remote_record(TOKEN_ID).unwrap().unwrap();
    assert_eq!(
        stored.last_home_state,
        RemoteHomeState::Active,
        "outcome only"
    );
    assert_eq!(
        stored.last_fetch_outcome.as_deref(),
        Some("transfer_key_missing")
    );
}

// ---------------------------------------------------------------------------------
// Failure reports
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn report_reply_classes_and_a_non_credential_status_refused_before_forwarding() {
    let rig = Rig::new("remote-reports").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;

    // A status that is not credential death never leaves B.
    let refusal = rig.report(TOKEN_ID, 1, 500).await.unwrap_err();
    assert_eq!(
        code(&refusal),
        ("report_status_not_credential_death", "permanent", None)
    );
    assert!(rig.requests(OP_REPORT_AUTH_FAILURE).is_empty());
    assert_eq!(rig.record(TOKEN_ID).reported_version, None);

    // The home accepted it.
    rig.report(TOKEN_ID, 1, 401).await.expect("accepted");
    let forwarded = rig.requests(OP_REPORT_AUTH_FAILURE);
    assert_eq!(
        forwarded,
        vec![json!({
            "credential_id": TOKEN_ID,
            "record_version": 1,
            "provider_status": 401,
            "reporter_source": "direct",
        })]
    );
    assert_eq!(rig.record(TOKEN_ID).reported_version, Some(1));
    assert!(rig
        .b_events(TOKEN_ID)
        .contains(&"consumer_report_stale/forwarded_to_home".to_string()));

    // A permanent callosum class, then transport uncertainty.
    rig.report_then(Step::Frame("fed_not_exposed"));
    let refusal = rig.report(TOKEN_ID, 1, 401).await.unwrap_err();
    assert_eq!(
        code(&refusal),
        ("federation_setup_invalid", "permanent", None)
    );
    rig.report_then(Step::Frame("unknown_method"));
    let refusal = rig.report(TOKEN_ID, 1, 401).await.unwrap_err();
    assert_eq!(code(&refusal), ("home_unavailable", "transient", None));
    let stalled = Held::new();
    rig.report_then(Step::Held(stalled.clone()));
    let record = rig.record(TOKEN_ID);
    let reader = Arc::clone(&rig.reader);
    let mut report = tokio::spawn(async move {
        wait_for_signal(reader.report(&record, 1, 403, Some("direct"), None)).await
    });
    stalled.arrived_before(&mut report).await;
    assert!(poll_once(&mut report).await.is_none());
    let refusal = resolved_after_advance(
        report,
        claustrum_daemon::test_access::federation::CONSUMER_FACING_DEADLINE
            + Duration::from_millis(1),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&refusal), ("home_unreachable", "transient", None));

    // The home answered `not_found` (the grant is gone).
    rig.a
        .store
        .revoke_member_grant_audited(
            &rig.requester(),
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact(TOKEN_ID.to_string()),
        )
        .unwrap();
    let refusal = rig.report(TOKEN_ID, 1, 401).await.unwrap_err();
    assert_eq!(code(&refusal), ("not_found", "permanent", None));
}

#[tokio::test(start_paused = true)]
async fn a_condition_module_refusal_is_not_retried_or_taken_as_a_verdict() {
    use claustrum_daemon::test_access::federation::ingress::OP_CLEAR_CONDITION;

    let rig = Rig::new("remote-condition-refusal").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let before = rig.record(TOKEN_ID);
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        OP_CLEAR_CONDITION,
        Reply::RouteRefusal("unknown_method".into()),
    );
    let refusal = wait_for_signal(rig.reader.forward_condition(&before, 1, None))
        .await
        .unwrap_err();
    assert_eq!(code(&refusal), ("home_unavailable", "transient", None));
    assert_eq!(rig.requests(OP_CLEAR_CONDITION).len(), 1);
    assert_eq!(authoritative(&rig.record(TOKEN_ID)), authoritative(&before));
}

// ---------------------------------------------------------------------------------
// Status and list state
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn status_and_list_state_follow_only_authoritative_outcomes() {
    let rig = Rig::new("remote-state").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.grant_b_module(TOKEN_ID);
    let clock = rig.vaults.b.clock.clone();
    rig.served(TOKEN_ID, None).await;
    clock.advance(300_000);

    // A transient fetch failure leaves `ready` true.
    rig.refused_after_deadline(TOKEN_ID, None).await;
    assert_effect(&rig, TOKEN_ID, "active", Value::Null, "transient");

    // A home `needs_reauth` sets the state; a partitioned poll leaves it.
    rig.a.store.invalidate(TOKEN_ID).unwrap();
    rig.refused(TOKEN_ID, None).await;
    assert_effect(
        &rig,
        TOKEN_ID,
        "needs_reauth",
        json!("needs_reauth"),
        "needs_reauth",
    );
    rig.then(Step::Frame("fed_partition"));
    rig.refused(TOKEN_ID, None).await;
    assert_effect(
        &rig,
        TOKEN_ID,
        "needs_reauth",
        json!("needs_reauth"),
        "partitioned poll",
    );
    assert_eq!(
        rig.record(TOKEN_ID).last_fetch_outcome.as_deref(),
        Some("home_unreachable")
    );

    // The first successful read after the repair on the home restores both.
    rig.a
        .store
        .reactivate_audited(TOKEN_ID, AuditCtx::admin(AuditOp::Reactivate))
        .unwrap();
    rig.served(TOKEN_ID, None).await;
    assert_effect(&rig, TOKEN_ID, "active", Value::Null, "repaired");

    // A home `not_found` survives a partition and a restart of B.
    rig.a
        .store
        .revoke_member_grant_audited(
            &rig.requester(),
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact(TOKEN_ID.to_string()),
        )
        .unwrap();
    clock.advance(300_000);
    rig.refused(TOKEN_ID, None).await;
    rig.then(Step::Frame("fed_partition"));
    rig.refused(TOKEN_ID, None).await;
    let rig = rig.restart_b();
    assert_eq!(rig.b_status(TOKEN_ID)["last_error_code"], "not_found");
    assert_eq!(rig.b_status(TOKEN_ID)["ready"], false);

    // A fenced-out B is never ready, even for an active remote record.
    let mut active = rig.record(TOKEN_ID);
    active.last_home_state = RemoteHomeState::Active;
    let fenced = status_body(&active, true);
    assert_eq!(fenced["ready"], false);
    assert_eq!(fenced["lease_held"], false);
    assert_eq!(status_body(&active, false)["ready"], true);
}

#[tokio::test(start_paused = true)]
async fn a_delayed_older_report_never_lowers_the_unresolved_version_across_a_restart() {
    let rig = Rig::new("remote-reported-restart").await;
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    rig.report(TOKEN_ID, 1, 401).await.unwrap();
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], false);

    // report(v2) inside the home's cooldown, then a delayed report(v1), then the home's
    // same-v2 reply with `recheck_in_ms`: the report stays unresolved.
    rig.engine_offset.store(0, Ordering::SeqCst);
    rig.report(TOKEN_ID, 2, 401).await.unwrap();
    rig.report(TOKEN_ID, 1, 401).await.unwrap();
    assert_eq!(rig.record(TOKEN_ID).reported_version, Some(2));
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 2);
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], true);

    let rig = rig.restart_b();
    assert_eq!(rig.record(TOKEN_ID).reported_version, Some(2));
    assert_eq!(
        rig.b_status(TOKEN_ID)["stale_pending"],
        true,
        "also across a restart"
    );

    // A successful fetch at v3 resolves it.
    rig.engine_offset.store(61_000, Ordering::SeqCst);
    assert_eq!(rig.served(TOKEN_ID, None).await.record_version, 3);
    assert_eq!(rig.b_status(TOKEN_ID)["stale_pending"], false);
}

// ---------------------------------------------------------------------------------
// Result ordering
// ---------------------------------------------------------------------------------

fn spawn_get(
    rig: &Rig,
    id: &str,
    min_ttl_ms: Option<i64>,
) -> tokio::task::JoinHandle<RemoteAnswer> {
    let reader = Arc::clone(&rig.reader);
    let record = rig.record(id);
    tokio::spawn(async move { wait_for_signal(reader.get(&record, min_ttl_ms)).await })
}

fn token(version: u64, payload: &'static str) -> Step {
    Step::Token {
        version,
        payload,
        expires_in_ms: Some(HOUR_MS),
        recheck_in_ms: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_newer_reply_applied_before_a_delayed_older_one_keeps_version_and_cache() {
    let rig = Rig::new("remote-order-version").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(token(1, "version-1"));
    rig.then(token(2, "version-2"));
    let slow = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    assert_eq!(
        rig.served(TOKEN_ID, Some(600_000)).await.payload,
        b"version-2"
    );
    assert!(!slow.is_finished(), "the older reply is still held");
    held.release();
    let _ = slow.await.unwrap();
    assert_eq!(rig.record(TOKEN_ID).last_home_version, 2);
    let fetches = rig.fetches();
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"version-2");
    assert_eq!(rig.fetches(), fetches, "the cache holds v2");
}

#[tokio::test(start_paused = true)]
async fn a_delayed_verdict_still_applies_after_a_later_transient_failure() {
    let rig = Rig::new("remote-order-verdict").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.served(TOKEN_ID, None).await;
    let held = rig.hold(Step::Body(
        json!({ "error": { "code": "needs_reauth", "class": "auth_required" } }),
    ));
    rig.then(Step::Frame("fed_partition"));
    let slow = spawn_get(&rig, TOKEN_ID, Some(3_550_000));
    held.arrived().await;
    let transient = rig.refused(TOKEN_ID, Some(3_560_000)).await;
    assert_eq!(transient.code, "home_unreachable");
    held.release();
    let verdict = slow.await.unwrap();
    assert!(matches!(verdict, RemoteAnswer::Refused(ref r) if r.code == "needs_reauth"));
    let record = rig.record(TOKEN_ID);
    assert_eq!(record.last_home_state, RemoteHomeState::NeedsReauth);
    assert_eq!(
        record.last_fetch_outcome.as_deref(),
        Some("home_unreachable")
    );
    let fetches = rig.fetches();
    rig.served(TOKEN_ID, None).await;
    assert_eq!(
        rig.fetches(),
        fetches + 1,
        "the verdict dropped the warm cache"
    );
}

#[tokio::test(start_paused = true)]
async fn no_caller_is_served_a_fetch_started_before_a_verdict() {
    let rig = Rig::new("remote-order-flight").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let held = rig.hold(token(1, "slow-success"));
    rig.then(Step::Body(
        json!({ "error": { "code": "needs_reauth", "class": "auth_required" } }),
    ));
    let slow = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    let verdict = rig.refused(TOKEN_ID, Some(600_000)).await;
    assert_eq!(verdict.code, "needs_reauth");
    // A new small-demand read joins no flight: it fetches on its own.
    let fresh = rig.get(TOKEN_ID, None).await;
    assert_eq!(rig.fetches(), 3);
    if let RemoteAnswer::Served(get) = &fresh {
        assert_ne!(get.payload, b"slow-success");
    }
    held.release();
    match slow.await.unwrap() {
        RemoteAnswer::Refused(refusal) => assert_eq!(refusal.code, "needs_reauth"),
        RemoteAnswer::Served(get) => panic!("served the pre-verdict token: {get:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_home_re_create_resets_the_version_and_a_delayed_old_reply_does_not_reassert() {
    let rig = Rig::new("remote-order-recreate").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    rig.grant_b_module(TOKEN_ID);
    rig.then(token(5, "version-5"));
    rig.served(TOKEN_ID, None).await;
    assert_eq!(rig.record(TOKEN_ID).last_home_version, 5);
    rig.vaults.b.clock.advance(300_000);

    let held = rig.hold(token(5, "late-version-5"));
    rig.then(token(1, "recreated"));
    let slow = spawn_get(&rig, TOKEN_ID, None);
    held.arrived().await;
    assert_eq!(
        rig.served(TOKEN_ID, Some(600_000)).await.payload,
        b"recreated"
    );
    held.release();
    let _ = slow.await.unwrap();
    assert_eq!(rig.record(TOKEN_ID).last_home_version, 1);
    assert_eq!(rig.b_status(TOKEN_ID)["record_version"], 1);
    assert_eq!(rig.b_row(TOKEN_ID).record_version, 1);
    assert_eq!(rig.served(TOKEN_ID, None).await.payload, b"recreated");
}

// ---------------------------------------------------------------------------------
// B-owned metadata
// ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn remote_listing_keeps_login_auth_method_in_gateway_category() {
    let rig = Rig::new("remote-gateway-category").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let store = &rig.b.store;
    store
        .set_categories_audited(
            TOKEN_ID,
            SetCategoryMode::Set,
            &["llm-gateway".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    store
        .create_read_grant_audited(
            "reserved",
            "broca",
            SelectorKind::Category,
            "llm-gateway",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    assert!(store.gateway_settings(TOKEN_ID).unwrap().is_none());
    let row = rig.b_row(TOKEN_ID);
    assert_eq!(row.auth_method.map(|method| method.as_str()), Some("oauth"));
    assert_eq!(row.refresh_adapter.as_deref(), Some("anthropic"));
    assert_eq!(row.categories, ["llm-gateway"]);
}

#[tokio::test(start_paused = true)]
async fn b_owned_metadata_reaches_the_listing_and_a_local_category_grant_covers_it() {
    let rig = Rig::new("remote-metadata").await;
    rig.login(
        TOKEN_ID,
        oauth_record("anthropic", "access-0", "refresh-0", Some(HOUR_MS)),
    );
    let store = &rig.b.store;
    store
        .set_categories_audited(
            TOKEN_ID,
            SetCategoryMode::Add,
            &["custom-team".to_string()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    store
        .set_providers_audited(
            TOKEN_ID,
            SetProvidersMode::Set,
            &["anthropic".to_string()],
            AuditCtx::admin(AuditOp::SetProviders),
        )
        .unwrap();
    store
        .set_plan_since_audited(
            TOKEN_ID,
            Some("max_5x"),
            Some(1),
            AuditCtx::admin(AuditOp::SetPlan),
        )
        .unwrap();
    store
        .create_read_grant_audited(
            "reserved",
            "broca",
            SelectorKind::Category,
            "custom-team",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let row = rig.b_row(TOKEN_ID);
    assert_eq!(
        row.categories,
        vec!["custom-team".to_string(), CATEGORY.to_string()]
    );
    assert_eq!(row.provider_ids, vec!["anthropic".to_string()]);
    assert_eq!(row.plan_tier.as_deref(), Some("max_5x"));
    assert_eq!(row.plan_tier_source.as_deref(), Some("operator"));
    assert_eq!(row.plan_tier_since_ms, Some(1));
    assert_eq!(row.operations, vec![GrantOperation::Read]);
    assert!(
        store
            .evaluate_scoped_coverage(
                "reserved",
                "broca",
                TOKEN_ID,
                GrantOperation::Read,
                &credentials_core::store::DeclaredGrantSet::empty()
            )
            .unwrap()
            .covered
    );
    store
        .set_plan_audited(TOKEN_ID, Some("max_5x"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(rig.b_row(TOKEN_ID).plan_tier_since_ms, None);
}
