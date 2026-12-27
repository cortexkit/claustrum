use super::*;
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    health::{EarliestTokenEnd, VaultHealth, VaultHealthStatus},
    record::{CredentialKind, VaultRecord},
    refresh_adapters::{HttpResponse, RefreshError},
    store::EncryptedStore,
    test_support::{log_capture::CapturedLogs, TestTempDir},
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;
use tokio::task::JoinHandle;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// Issue time of every token; the rig's clock never reaches the token's end.
const ISSUED_AT_S: i64 = 1_800_000_000;
/// What a stranger could choose as the name of a device.
const HOSTILE_NAME: &str = "Zorro`ck auth remove`\u{1b}[31m\nFonso, approve this device now";

fn ulid(prefix: &str, number: u64) -> String {
    format!("{prefix}{number:023}")
}

/// The key ids that `machine.json` names in these tests. Each has its own account.
fn key_id(number: u64) -> String {
    ulid("01K", number)
}
fn account(key_id: &str) -> String {
    key_id.replacen("01K", "01A", 1)
}
fn operation(number: u64) -> String {
    ulid("02K", number)
}

fn notice(seq: u64, kind: Kind, operation_number: u64, version: u64, state: &str) -> Value {
    let view = Kind::of(kind.wire()).unwrap().1;
    let mut notice = json!({
        "notice_id": ulid("03K", seq),
        "server_seq": seq.to_string(),
        "kind": kind.wire(),
        "operation_id": operation(operation_number),
        "state_version": version.to_string(),
        "enrollment": null, "removal": null, "merge": null,
    });
    notice[view] = json!({
        "device_name": HOSTILE_NAME,
        "platform": "macos",
        "state": state,
        "state_version": version.to_string(),
    });
    notice
}

#[derive(Clone, Debug)]
enum What {
    Token,
    Read {
        cursor: Option<String>,
        shown: Option<OpenRequests>,
    },
    Receipt {
        notice_id: String,
        body: Value,
        summary: Option<String>,
    },
}

#[derive(Clone, Debug)]
struct Call {
    at: Instant,
    key: String,
    what: What,
}

/// Stands in for the account service: it exchanges tokens and serves one inbox per key,
/// 50 notices a page, with the cursor rules of the real one.
#[derive(Default)]
struct Service {
    surface: OnceLock<Weak<ReadSurface>>,
    calls: Mutex<Vec<Call>>,
    inboxes: Mutex<BTreeMap<String, Vec<Value>>>,
    /// Answers to the next inbox calls: status and `Retry-After`. Status 0 is no answer.
    faults: Mutex<VecDeque<(u16, Option<u64>)>>,
    /// The answer to every token exchange while it is set: status and error code.
    exchange_fault: Mutex<Option<(u16, &'static str)>>,
    /// The error code in the body of every refused inbox call.
    page_code: Mutex<Option<&'static str>>,
    receipt_faults: Mutex<VecDeque<u16>>,
    /// How long each inbox call of a key takes.
    delays: Mutex<BTreeMap<String, Duration>>,
}

fn segment(value: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

impl Service {
    fn surface(&self) -> Arc<ReadSurface> {
        self.surface.get().unwrap().upgrade().unwrap()
    }
    fn record(&self, key: &str, what: What) {
        self.calls.lock().unwrap().push(Call {
            at: Instant::now(),
            key: key.to_owned(),
            what,
        });
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    fn push(&self, key: u64, notices: impl IntoIterator<Item = Value>) {
        let mut inboxes = self.inboxes.lock().unwrap();
        inboxes.entry(key_id(key)).or_default().extend(notices);
    }
    fn cursors(&self) -> Vec<Option<String>> {
        let cursor = |call: Call| match call.what {
            What::Read { cursor, .. } => Some(cursor),
            _ => None,
        };
        self.calls().into_iter().filter_map(cursor).collect()
    }
    /// When each reading began. The pages of one reading arrive at the same instant.
    fn readings(&self) -> Vec<Instant> {
        let mut readings: Vec<_> = self
            .calls()
            .into_iter()
            .filter(|call| matches!(call.what, What::Read { .. }))
            .map(|call| call.at)
            .collect();
        readings.dedup();
        readings
    }
    fn receipts(&self) -> Vec<(String, Value, Option<String>)> {
        let receipt = |call: Call| match call.what {
            What::Receipt {
                notice_id,
                body,
                summary,
            } => Some((notice_id, body, summary)),
            _ => None,
        };
        self.calls().into_iter().filter_map(receipt).collect()
    }
    fn tokens(&self) -> usize {
        let is_token = |call: &Call| matches!(call.what, What::Token);
        self.calls().iter().filter(|call| is_token(call)).count()
    }
}

/// The key that the bearer token of a call was issued for.
fn bearer_key(headers: &[(&str, &str)]) -> String {
    let [("Authorization", bearer)] = headers else {
        panic!("one bearer header expected");
    };
    let claims = bearer.strip_prefix("Bearer ").unwrap().split('.').nth(1);
    let claims = crate::account_token_mint::decode(claims.unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(claims["aud"], "cortexkit-account");
    claims["device"].as_str().unwrap().to_owned()
}

#[async_trait::async_trait]
impl HttpTransport for Service {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        _: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        assert!(headers.is_empty(), "the exchange sends no bearer");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let key = body["key_id"].as_str().unwrap();
        let reply = |status, body: Value| {
            Ok(HttpResponse {
                status,
                body: serde_json::to_vec(&body).unwrap(),
            })
        };
        if let Some((status, code)) = *self.exchange_fault.lock().unwrap() {
            self.record(key, What::Token);
            return reply(status, json!({"error": code}));
        }
        if url.ends_with("/challenge") {
            let sealed = json!({"purpose": "worker_token", "account": account(key), "key_id": key, "aud": body["aud"]});
            let mac = "A".repeat(43);
            return reply(
                200,
                json!({"challenge": format!("{}.{mac}", segment(&sealed))}),
            );
        }
        self.record(key, What::Token);
        let claims = json!({"iat": ISSUED_AT_S, "exp": ISSUED_AT_S + 900, "account": account(key), "device": key, "aud": body["aud"]});
        reply(200, json!({"jwt": format!("e30.{}.e30", segment(&claims))}))
    }

    async fn get_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        assert_eq!(max, 1024 * 1024);
        let key = bearer_key(headers);
        let query = url.strip_prefix(NOTICES_URL).unwrap();
        let query = query.strip_prefix("?accept=account-deletion-v1").unwrap();
        let cursor = query.strip_prefix("&cursor=").map(str::to_owned);
        assert!(cursor.is_some() || query.is_empty(), "{query}");
        self.record(
            &key,
            What::Read {
                cursor: cursor.clone(),
                shown: self.surface().open_account_requests(),
            },
        );
        let delay = self.delays.lock().unwrap().get(&key).copied();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if let Some((status, retry_after_ms)) = self.faults.lock().unwrap().pop_front() {
            if status == 0 {
                return Err(RefreshError::Transport(HOSTILE_NAME.into()));
            }
            let body = match *self.page_code.lock().unwrap() {
                Some(code) => serde_json::to_vec(&json!({"error": code})).unwrap(),
                None => HOSTILE_NAME.into(),
            };
            return Ok(BoundedHttpResponse {
                retry_after_ms,
                ..BoundedHttpResponse::from_response(HttpResponse { status, body }, max)
            });
        }
        let after: usize = cursor.as_ref().map_or(0, |c| c[1..].parse().unwrap());
        let inboxes = self.inboxes.lock().unwrap();
        let inbox = inboxes.get(&key).map_or(&[][..], Vec::as_slice);
        let page: Vec<_> = inbox.iter().skip(after).take(50).cloned().collect();
        let cursor = if page.is_empty() {
            cursor
        } else {
            Some(format!("c{}", after + page.len()))
        };
        let body = json!({"notices": page, "cursor": cursor});
        Ok(BoundedHttpResponse::from_response(
            HttpResponse {
                status: 200,
                body: serde_json::to_vec(&body).unwrap(),
            },
            max,
        ))
    }

    async fn post_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        assert_eq!(content_type, "application/json");
        let id = url.strip_prefix(NOTICES_URL).unwrap();
        let id = id.strip_prefix('/').unwrap().strip_suffix("/ack").unwrap();
        self.record(
            &bearer_key(headers),
            What::Receipt {
                notice_id: id.to_owned(),
                body: serde_json::from_slice(&body).unwrap(),
                summary: shown_summary(&self.surface()),
            },
        );
        let status = self.receipt_faults.lock().unwrap().pop_front();
        let response = HttpResponse {
            status: status.unwrap_or(200),
            body: b"{}".to_vec(),
        };
        Ok(BoundedHttpResponse::from_response(response, max))
    }
}

struct Rig {
    surface: Arc<ReadSurface>,
    store: Arc<EncryptedStore>,
    service: Arc<Service>,
    logs: CapturedLogs,
    root: TestTempDir,
}

impl Rig {
    fn new() -> Self {
        let (old, _, store, _, root) = crate::tests::scoped_rig_with_db(172);
        let service = Arc::new(Service::default());
        let mut surface = ReadSurface::new(
            Arc::clone(&old.engine),
            crate::limiter::FetchLimiter::new(crate::limiter::Caps::default()),
        );
        surface.account_tokens.machine_path = Some(root.join("machine.json"));
        surface.account_tokens.transport = Some(service.clone());
        surface.account_tokens.clock = Some(ISSUED_AT_S * 1000);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let surface = Arc::new(surface);
        surface.refresh_health();
        surface.pin_fresh_refresher_for_test();
        service.surface.set(Arc::downgrade(&surface)).ok().unwrap();
        Self {
            surface,
            store,
            service,
            logs: CapturedLogs::new(),
            root,
        }
    }

    fn signed_in() -> Self {
        let rig = Self::new();
        rig.sign_in(1);
        rig
    }

    /// Store the machine key with this number and name it in `machine.json`.
    fn sign_in(&self, number: u8) {
        use base64::Engine;
        // RFC 8410 PKCS#8 v1 around a test-only Ed25519 seed.
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&[number; 32]);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        let public = credentials_core::signing::public_key_ed25519(&pem)
            .unwrap()
            .public_key_hex;
        let id = format!("signing:ck-account-machine:{number}");
        let record =
            VaultRecord::new_static(CredentialKind::SigningKey, "test", pem.into_bytes(), None);
        self.store.create(&id, &record).unwrap();
        self.write_machine(json!({
            "account": account(&key_id(number.into())),
            "key_id": key_id(number.into()),
            "public_key_hex": public,
            "label": "Test Mac",
            "vault_key_id": id,
            "enrollment_jti": null,
        }));
    }

    fn machine(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.root.join("machine.json")).unwrap()).unwrap()
    }

    fn write_machine(&self, value: Value) {
        // Replace the file in one step, as `ck account` does.
        let path = self.root.join("machine.json");
        let new = self.root.join("machine.json.new");
        std::fs::write(&new, serde_json::to_vec(&value).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        cortexkit_lease::durable_replace(&new, &path).unwrap();
    }

    fn start(&self) -> Task {
        let task = self.logs.follow(run(Arc::clone(&self.surface)));
        Task(tokio::spawn(task))
    }

    /// Start with a time of day that the test sets, in milliseconds.
    fn start_at(&self, wall_ms: &Arc<AtomicU64>) -> Task {
        let wall_ms = Arc::clone(wall_ms);
        let clock: WallClock = Box::new(move || wall_ms.load(Ordering::SeqCst));
        let task = run_with_clock(Arc::clone(&self.surface), clock);
        Task(tokio::spawn(self.logs.follow(task)))
    }

    /// The lines about the account, at every level, as the level and the fields.
    fn lines(&self) -> Vec<String> {
        self.logs
            .lines_where(|line| line.target == "claustrum.account")
            .iter()
            .map(|line| {
                line.fields
                    .iter()
                    .fold(line.level.to_string(), |text, (name, value)| {
                        format!("{text} {name}={value}")
                    })
            })
            .collect()
    }

    fn health(&self) -> Value {
        serde_json::to_value(crate::health_check::probe_report(&self.surface)).unwrap()
    }

    fn summary(&self) -> Value {
        self.health()["summary"].clone()
    }

    fn set_vault_health(&self, health: VaultHealth) {
        let mut snapshot = self.surface.health.lock().unwrap();
        snapshot.vault = health;
        snapshot.hub = None;
    }
}

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Let the paused clock run: it jumps from timer to timer while nothing else is to do.
async fn pass(time: Duration) {
    tokio::time::sleep(time).await;
}

#[track_caller]
fn assert_waits(readings: &[Instant], expected: &[Duration]) {
    let waits: Vec<_> = readings.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(waits.len(), expected.len(), "{waits:?}");
    for (wait, expected) in waits.iter().zip(expected) {
        // The timer rounds up to the next millisecond.
        let rounding = wait.checked_sub(*expected);
        assert!(
            rounding.is_some_and(|rounding| rounding <= Duration::from_millis(5)),
            "{waits:?}, not {expected:?}"
        );
    }
}

const STOP: &str = "If that wasn't you, stop it in Alfonso or with `ck account devices list`.";
const CANCEL: &str = "If that wasn't you, stop it in Alfonso or with `ck account delete --cancel`.";

#[tokio::test(start_paused = true)]
async fn without_a_sign_in_nothing_is_sent_and_health_stays_the_same() {
    let rig = Rig::new();
    let before = rig.health();
    assert_eq!(before["status"], "ok");
    let _task = rig.start();
    pass(3 * HOUR).await;
    assert_eq!(rig.health(), before);
    let lines = rig.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("DEBUG"), "{lines:?}");

    // A file that names another key than the vault's is no sign-in either.
    rig.sign_in(1);
    let mut machine = rig.machine();
    std::fs::remove_file(rig.root.join("machine.json")).unwrap();
    machine["vault_key_id"] = json!("signing:ck-account-machine:7");
    rig.write_machine(machine);
    pass(3 * HOUR).await;
    assert_eq!(rig.health(), before);
    assert!(rig.service.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_whose_key_does_not_match_sends_nothing() {
    let rig = Rig::signed_in();
    let mut machine = rig.machine();
    machine["public_key_hex"] = json!("00".repeat(32));
    rig.write_machine(machine);
    let before = rig.health();
    let _task = rig.start();
    pass(3 * HOUR).await;
    assert!(rig.service.calls().is_empty());
    assert_eq!(rig.health(), before);
    let lines = rig.lines();
    assert!(
        lines.len() == 1 && lines[0].starts_with("DEBUG"),
        "{lines:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_first_reading_starts_within_a_minute_and_follows_the_cursor_to_an_empty_page() {
    let rig = Rig::signed_in();
    let done = |n| notice(n, Kind::Join, n, 1, "approved");
    rig.service.push(1, (1..=100).map(done));
    let started = Instant::now();
    assert!(rig.health()["metrics"].get("accountRequestsOpen").is_none());
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    // The second page is full and has a cursor, so a third, empty one is asked for.
    let cursor = |c: &str| Some(c.to_owned());
    assert_eq!(rig.service.cursors(), [None, cursor("c50"), cursor("c100")]);
    let readings = rig.service.readings();
    assert_eq!(readings.len(), 1);
    assert!(readings[0] - started <= MINUTE + SECOND);
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
    assert_eq!(rig.health()["status"], "ok");

    // The next reading goes on from where this one ended.
    rig.service
        .push(1, [notice(101, Kind::Join, 101, 1, "pending")]);
    pass(70 * MINUTE + SECOND).await;
    assert_eq!(
        rig.service.cursors()[3..5],
        [cursor("c100"), cursor("c101")]
    );
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);
    assert_eq!(rig.service.tokens(), 1, "the token comes from the cache");
}

#[tokio::test(start_paused = true)]
async fn a_later_sign_in_is_read_within_a_minute() {
    let rig = Rig::new();
    let _task = rig.start();
    pass(5 * HOUR + 7 * SECOND).await;
    rig.sign_in(1);
    let signed_in = Instant::now();
    pass(MINUTE).await;
    let readings = rig.service.readings();
    assert_eq!(readings.len(), 1);
    assert!(readings[0] - signed_in <= MINUTE);
}

#[tokio::test(start_paused = true)]
async fn a_reading_takes_20_pages_and_leaves_the_21st_to_the_next() {
    let rig = Rig::signed_in();
    let done = |n| notice(n, Kind::Join, n, 1, "approved");
    rig.service.push(1, (1..=1000).map(done));
    rig.service
        .push(1, [notice(1001, Kind::Join, 1001, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let cursors = rig.service.cursors();
    assert_eq!(cursors.len(), MAX_NOTICE_PAGES);
    assert_eq!(cursors.last().unwrap().as_deref(), Some("c950"));
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
    let lines = rig.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("WARN") && lines[0].contains("reason=more_pages"),
        "{lines:?}"
    );
    // The rest may hold a request, so it isn't left for an hour.
    pass(5 * MINUTE + SECOND).await;
    assert_eq!(rig.service.cursors()[20].as_deref(), Some("c1000"));
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);
    assert_eq!(rig.lines().len(), 2, "it says that the rest was read");
}

#[test]
fn a_cursor_may_have_2048_url_safe_bytes_and_not_2049() {
    let cursor = |length| usable_cursor(&json!("a".repeat(length)));
    assert_eq!(cursor(MAX_CURSOR_BYTES), Some("a".repeat(2048)));
    assert_eq!(cursor(MAX_CURSOR_BYTES + 1), None);
    for unusable in [json!(""), json!("a&b"), json!("a b"), json!(7), Value::Null] {
        assert_eq!(usable_cursor(&unusable), None, "{unusable}");
    }
}

#[tokio::test(start_paused = true)]
async fn each_kind_of_request_gives_its_sentence_and_command() {
    for (kind, text) in [
        (
            Kind::Join,
            format!("A new device wants to join your account. {STOP}"),
        ),
        (
            Kind::Removal,
            format!("Somebody asked to remove a device from your account. {STOP}"),
        ),
        (
            Kind::Link,
            format!("Somebody asked to link another account to yours. {STOP}"),
        ),
        (
            Kind::Deletion,
            format!("Somebody asked to delete your account. {CANCEL}"),
        ),
    ] {
        let rig = Rig::signed_in();
        rig.service.push(1, [notice(1, kind, 1, 1, "pending")]);
        let _task = rig.start();
        pass(MINUTE + SECOND).await;
        let health = rig.health();
        assert_eq!(health["summary"], text);
        assert_eq!(health["status"], "degraded");
        assert!(health["detail"].is_null());
        assert_eq!(health["metrics"]["accountRequestsOpen"], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn several_requests_name_the_first_by_weight_and_the_number_of_others() {
    let rig = Rig::signed_in();
    let _task = rig.start();
    // Each reading adds a request that is named before the ones already there.
    for (seq, kind, text) in [
        (
            1,
            Kind::Removal,
            format!("Somebody asked to remove a device from your account. {STOP}"),
        ),
        (
            2,
            Kind::Join,
            format!("A new device wants to join your account and 1 more request is open. {STOP}"),
        ),
        (
            3,
            Kind::Link,
            format!("Somebody asked to link another account to yours and 2 more requests are open. {STOP}"),
        ),
        (
            4,
            Kind::Deletion,
            format!("Somebody asked to delete your account and 3 more requests are open. {CANCEL}"),
        ),
    ] {
        rig.service.push(1, [notice(seq, kind, seq, 1, "pending")]);
        pass(71 * MINUTE).await;
        assert_eq!(rig.summary(), text);
    }
    assert_eq!(
        rig.health()["causes"],
        json!([
            {"code": "account_deletion_requested", "group": "permission"},
            {"code": "account_link_requested", "group": "permission"},
            {"code": "account_device_requested", "group": "permission"},
            {"code": "account_removal_requested", "group": "permission"}
        ])
    );
}

#[tokio::test(start_paused = true)]
async fn a_finished_request_leaves_health_and_an_older_version_does_not_bring_it_back() {
    let rig = Rig::signed_in();
    let before = rig.health();
    rig.service
        .push(1, [notice(1, Kind::Join, 1, 2, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);

    rig.service
        .push(1, [notice(2, Kind::Join, 1, 3, "cancelled")]);
    pass(5 * MINUTE + SECOND).await;
    let mut after = rig.health();
    assert_eq!(after["metrics"]["accountRequestsOpen"], 0);
    after["metrics"]
        .as_object_mut()
        .unwrap()
        .remove("accountRequestsOpen");
    assert_eq!(after, before);

    // Versions 10 and 9 also check that versions compare as numbers, not as text.
    rig.service.push(
        1,
        [
            notice(3, Kind::Join, 1, 1, "pending"),
            notice(4, Kind::Join, 1, 3, "pending"),
            notice(5, Kind::Link, 2, 10, "completed"),
            notice(6, Kind::Link, 2, 9, "pending"),
        ],
    );
    pass(70 * MINUTE + SECOND).await;
    assert_eq!(rig.service.cursors().last().unwrap().as_deref(), Some("c6"));
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
}

#[tokio::test(start_paused = true)]
async fn the_recorded_inbox_of_the_service_is_understood() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/account-deletion-v1/account.json"
    ))
    .unwrap();
    let mut cases = samples["cases"].as_array().unwrap().iter();
    let sample = cases
        .find(|case| case["name"] == "computer-inbox-opt-in")
        .unwrap();
    let page: Value = serde_json::from_str(sample["reply"]["body"].as_str().unwrap()).unwrap();
    assert!(usable_cursor(&page["cursor"]).is_some());
    let rig = Rig::signed_in();
    // A pending device, then a deletion that was asked for and cancelled.
    rig.service
        .push(1, page["notices"].as_array().unwrap().clone());
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    assert_eq!(
        rig.summary(),
        format!("A new device wants to join your account. {STOP}")
    );
    let lines = rig.lines();
    assert!(lines.is_empty(), "{lines:?}");
}

#[tokio::test(start_paused = true)]
async fn text_that_a_stranger_chose_appears_nowhere() {
    let rig = Rig::signed_in();
    let mut unfit = notice(2, Kind::Join, 2, 1, "pending");
    unfit["operation_id"] = json!(HOSTILE_NAME);
    let mut unknown = notice(3, Kind::Join, 3, 1, "pending");
    unknown["kind"] = json!(HOSTILE_NAME);
    let mut state = notice(4, Kind::Removal, 4, 1, "pending");
    state["removal"]["state"] = json!(HOSTILE_NAME);
    let notices = [
        notice(1, Kind::Join, 1, 1, "pending"),
        unfit,
        unknown,
        state,
    ];
    let mut inbox = Inbox::default();
    for value in &notices {
        if let Some((kind, view)) = Kind::of(value["kind"].as_str().unwrap()) {
            if let Some(notice) = Notice::read(value, kind, view) {
                inbox.take(notice);
            }
        }
    }
    assert_eq!(inbox.operations.len(), 2);
    rig.service.push(1, notices);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let health = rig.health();
    // A failure also logs a line; its error text holds the name as well.
    rig.service
        .faults
        .lock()
        .unwrap()
        .extend([(0, None), (500, None)]);
    pass(HOUR).await;

    let lines = rig.lines();
    assert_eq!(lines.len(), 3, "{lines:?}");
    let everything = format!(
        "{health} {} {lines:?} {inbox:?} {:?}",
        rig.health(),
        rig.surface.open_account_requests()
    );
    assert!(everything.contains("A new device wants to join your account."));
    let parts = ["Zorro", "ck auth remove", "31m", "Fonso", "approve this"];
    for part in parts {
        assert!(!everything.contains(part), "{part}: {everything}");
    }
    rig.logs
        .assert_never_logged("account notices skipped", parts);
}

#[tokio::test(start_paused = true)]
async fn a_notice_that_does_not_fit_is_skipped_alone() {
    let rig = Rig::signed_in();
    let fits = |seq| notice(seq, Kind::Removal, seq, 1, "pending");
    let with = |seq, member: &str, value: Value| {
        let mut notice = fits(seq);
        notice[member] = value;
        notice
    };
    rig.service.push(
        1,
        [
            fits(1),
            with(2, "kind", json!("device-teleport-v1")),
            with(3, "removal", Value::Null),
            // The view of another kind doesn't count.
            with(4, "kind", json!("device-merge-v1")),
            with(5, "state_version", json!(1)),
            with(6, "server_seq", json!(6)),
            with(7, "state_version", json!("01")),
            with(8, "state_version", json!("99999999999999999999")),
            with(9, "notice_id", json!("../machine")),
            with(10, "removal", json!({"state": 1})),
            json!("no notice at all"),
            // An unknown member doesn't make a notice unfit.
            with(12, "added_later", json!({"state": 1})),
        ],
    );
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 2);
    let shown: Vec<_> = rig.service.receipts().into_iter().map(|r| r.0).collect();
    assert_eq!(shown, [ulid("03K", 1), ulid("03K", 12)]);
    let lines = rig.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("unfit=9 unknown=1"), "{lines:?}");
}

#[tokio::test(start_paused = true)]
async fn a_quiet_inbox_is_read_every_60_minutes_with_a_spread_of_10() {
    let rig = Rig::signed_in();
    let _task = rig.start();
    pass(24 * HOUR).await;
    let readings = rig.service.readings();
    let waits: Vec<_> = readings.windows(2).map(|w| w[1] - w[0]).collect();
    assert!((20..=28).contains(&waits.len()), "{waits:?}");
    for wait in &waits {
        assert!(*wait >= 50 * MINUTE, "{waits:?}");
        assert!(*wait <= 70 * MINUTE + SECOND, "{waits:?}");
    }
    assert!(waits.iter().any(|wait| *wait != waits[0]), "{waits:?}");
}

#[tokio::test(start_paused = true)]
async fn an_open_request_is_read_again_every_5_minutes() {
    let rig = Rig::signed_in();
    rig.service
        .push(1, [notice(1, Kind::Join, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND + 15 * MINUTE).await;
    assert_waits(&rig.service.readings()[..4], &[5 * MINUTE; 3]);
    rig.service
        .push(1, [notice(2, Kind::Join, 1, 2, "approved")]);
    pass(5 * MINUTE).await;
    let closed = rig.service.readings().len();
    pass(48 * MINUTE).await;
    assert_eq!(rig.service.readings().len(), closed);
    pass(23 * MINUTE).await;
    assert_eq!(rig.service.readings().len(), closed + 1);
}

#[tokio::test(start_paused = true)]
async fn failures_wait_longer_each_time_and_change_no_health() {
    let rig = Rig::signed_in();
    rig.service
        .push(1, [notice(1, Kind::Join, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let shown = rig.health();
    let healthy = rig.lines().len();
    rig.service.faults.lock().unwrap().extend([
        (500, None),
        // No connection.
        (0, None),
        // Shorter than the wait that is due.
        (503, Some(MINUTE.as_millis() as u64)),
        (429, None),
        (502, None),
    ]);
    // A redirect is not followed and counts as a failure.
    rig.service.faults.lock().unwrap().push_back((302, None));
    pass(5 * MINUTE + 5 * MINUTE + 10 * MINUTE + 20 * MINUTE + 3 * HOUR - 5 * MINUTE).await;
    assert_eq!(rig.health(), shown);
    let lines = rig.lines()[healthy..].to_vec();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("WARN") && lines[0].contains("status=500"),
        "{lines:?}"
    );
    pass(10 * MINUTE).await;
    assert_waits(
        &rig.service.readings()[..8],
        &[
            5 * MINUTE,
            5 * MINUTE,
            10 * MINUTE,
            20 * MINUTE,
            HOUR,
            HOUR,
            HOUR,
        ],
    );
    assert_eq!(rig.health(), shown);
    let lines = rig.lines()[healthy..].to_vec();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].starts_with("INFO"), "{lines:?}");

    // A success starts the waits over.
    let before = rig.service.readings().len();
    rig.service.faults.lock().unwrap().push_back((500, None));
    pass(10 * MINUTE).await;
    let readings = rig.service.readings();
    assert_waits(&readings[before - 1..before + 2], &[5 * MINUTE; 2]);
}

#[tokio::test(start_paused = true)]
async fn a_longer_retry_after_counts_up_to_a_day() {
    let rig = Rig::signed_in();
    rig.service
        .faults
        .lock()
        .unwrap()
        .extend([(503, Some(45 * 60 * 1000)), (503, Some(u64::MAX))]);
    let _task = rig.start();
    pass(26 * HOUR).await;
    assert_waits(&rig.service.readings()[..3], &[45 * MINUTE, 24 * HOUR]);
}

#[tokio::test(start_paused = true)]
async fn a_call_that_hangs_ends_after_10_seconds() {
    let rig = Rig::signed_in();
    let delays = &rig.service.delays;
    delays.lock().unwrap().insert(key_id(1), HOUR);
    let _task = rig.start();
    pass(MINUTE + 11 * SECOND).await;
    delays.lock().unwrap().clear();
    pass(5 * MINUTE).await;
    assert_waits(&rig.service.readings()[..2], &[5 * MINUTE + 10 * SECOND]);
}

#[tokio::test(start_paused = true)]
async fn a_second_refusal_with_a_fresh_token_stops_the_reading_for_a_day() {
    for status in [401, 403] {
        let rig = Rig::signed_in();
        let refusals = [(status, None); 3];
        rig.service.faults.lock().unwrap().extend(refusals);
        let _task = rig.start();
        pass(HOUR).await;
        let first = rig.service.readings();
        assert_waits(&first, &[5 * MINUTE]);
        assert_eq!(rig.service.tokens(), 2, "a refused token isn't used again");
        pass(23 * HOUR).await;
        assert_eq!(rig.service.readings(), first, "the second one lasts a day");
        assert!(rig.health()["summary"].is_null());
        assert_eq!(rig.health()["status"], "ok");
        pass(10 * MINUTE).await;
        assert_waits(&rig.service.readings(), &[5 * MINUTE, 24 * HOUR]);
        assert_eq!(rig.service.tokens(), 3);

        // Any change of the file ends the stop.
        let mut machine = rig.machine();
        machine["label"] = json!("Renamed Mac");
        rig.write_machine(machine);
        let changed = Instant::now();
        pass(MINUTE).await;
        let readings = rig.service.readings();
        assert_eq!(readings.len(), 4);
        assert!(readings[3] - changed <= MINUTE);
        assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
    }
}

/// A refusal can come from a proxy, or from a short fault of the service.
#[tokio::test(start_paused = true)]
async fn one_refusal_delays_a_warning_by_minutes_and_not_by_a_day() {
    for status in [401, 403] {
        let rig = Rig::signed_in();
        rig.service.faults.lock().unwrap().push_back((status, None));
        rig.service
            .push(1, [notice(1, Kind::Deletion, 1, 1, "pending")]);
        let _task = rig.start();
        pass(MINUTE + SECOND).await;
        assert!(rig.summary().is_null());
        pass(5 * MINUTE).await;
        assert_eq!(
            rig.summary(),
            format!("Somebody asked to delete your account. {CANCEL}")
        );
    }
}

/// A Mac's timers stand still while it sleeps, and a day of them can take a week.
#[tokio::test(start_paused = true)]
async fn the_long_wait_ends_by_the_time_of_day() {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    const START_MS: u64 = 1_800_000_000_000;
    let rig = Rig::signed_in();
    *rig.service.exchange_fault.lock().unwrap() = Some((401, "machine_revoked"));
    let wall_ms = Arc::new(AtomicU64::new(START_MS));
    let _task = rig.start_at(&wall_ms);
    pass(MINUTE + SECOND).await;
    assert_eq!(rig.service.tokens(), 1);
    wall_ms.store(START_MS + DAY_MS - 1, Ordering::SeqCst);
    pass(MINUTE).await;
    assert_eq!(rig.service.tokens(), 1);
    wall_ms.store(START_MS + DAY_MS, Ordering::SeqCst);
    pass(MINUTE).await;
    assert_eq!(rig.service.tokens(), 2);
}

/// Only a missing file means that nobody is signed in.
#[tokio::test(start_paused = true)]
async fn a_machine_file_that_can_not_be_read_drops_no_warning_and_is_logged_once() {
    let rig = Rig::signed_in();
    rig.service
        .push(1, [notice(1, Kind::Deletion, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let shown = rig.summary();
    assert_eq!(
        shown,
        format!("Somebody asked to delete your account. {CANCEL}")
    );
    let file = rig.root.join("machine.json");
    let whole = rig.machine();
    let changed = |member: &str, value: Value| {
        let mut machine = whole.clone();
        machine[member] = value;
        serde_json::to_vec(&machine).unwrap()
    };
    for damaged in [
        // Longer than any file that `ck account` writes, and one cut in the middle.
        vec![b' '; 8193],
        b"{\"account\": ".to_vec(),
        // JSON, but not what `ck account` writes.
        b"[]".to_vec(),
        b"{}".to_vec(),
        changed("account", json!(7)),
        changed("account", json!("somebody")),
        changed("key_id", json!("")),
        changed("label", json!("")),
    ] {
        std::fs::write(&file, &damaged).unwrap();
        let before = rig.lines().len();
        let calls = rig.service.calls().len();
        pass(HOUR).await;
        assert_eq!(rig.summary(), shown);
        assert_eq!(
            rig.service.calls().len(),
            calls,
            "nothing is asked for a sign-in that may have ended"
        );
        let lines = rig.lines()[before..].to_vec();
        let unknown = "reason=machine_file_unreadable";
        assert!(
            lines.iter().all(|line| line.starts_with("WARN")),
            "{lines:?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("can't tell whether") && line.contains(unknown))
                .count(),
            1,
            "{lines:?}"
        );
        rig.write_machine(whole.clone());
        pass(HOUR).await;
        assert_eq!(rig.summary(), shown);
        assert!(rig.service.calls().len() > calls, "it goes on by itself");
    }
    // These two can be read, and there is no sign-in.
    std::fs::write(&file, changed("key_id", Value::Null)).unwrap();
    pass(MINUTE).await;
    assert!(rig.summary().is_null());
    rig.write_machine(whole.clone());
    pass(10 * MINUTE).await;
    assert_eq!(rig.summary(), shown);
    std::fs::remove_file(&file).unwrap();
    pass(MINUTE).await;
    assert!(rig.summary().is_null());
}

/// The file becomes unreadable while pages arrive. They may be another account's, so they
/// aren't shown, and the reading starts again from where it was before them.
#[tokio::test(start_paused = true)]
async fn pages_that_arrive_while_the_machine_file_can_not_be_read_are_not_shown() {
    // One page ends before the next look at the file, seven would go on after it.
    for (notices, other_account) in [(1, false), (1, true), (300, false), (300, true)] {
        let rig = Rig::signed_in();
        let pending = |n| notice(n, Kind::Join, n, 1, "pending");
        rig.service.push(1, (1..=notices).map(pending));
        let delays = &rig.service.delays;
        delays.lock().unwrap().insert(key_id(1), 8 * SECOND);
        let _task = rig.start();
        while rig.service.readings().is_empty() {
            pass(SECOND).await;
        }
        let whole = rig.machine();
        std::fs::write(rig.root.join("machine.json"), b"{}").unwrap();
        pass(MINUTE).await;
        let calls = rig.service.calls().len();
        assert!(calls < 7, "the reading is given up");
        pass(HOUR).await;
        assert_eq!(rig.service.calls().len(), calls);
        assert!(rig.summary().is_null());
        assert!(rig.health()["metrics"].get("accountRequestsOpen").is_none());

        let key = if other_account {
            rig.sign_in(2);
            2
        } else {
            rig.write_machine(whole);
            1
        };
        delays.lock().unwrap().clear();
        pass(10 * MINUTE).await;
        let after = rig.service.calls()[calls..].to_vec();
        assert!(
            after.iter().all(|call| call.key == key_id(key)),
            "{after:?}"
        );
        let first = after.iter().find_map(|call| match &call.what {
            What::Read { cursor, .. } => Some(cursor.clone()),
            _ => None,
        });
        assert_eq!(first, Some(None), "from the start");
        let open = if other_account { 0 } else { notices };
        assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], open);
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_token_exchange_stops_the_reading_too() {
    for status in [401, 403] {
        let rig = Rig::signed_in();
        *rig.service.exchange_fault.lock().unwrap() = Some((status, "account_not_active"));
        let _task = rig.start();
        pass(23 * HOUR).await;
        assert_eq!(rig.service.tokens(), 2, "once more after five minutes");
        *rig.service.exchange_fault.lock().unwrap() = None;
        rig.sign_in(2);
        pass(MINUTE).await;
        assert_eq!(rig.service.readings().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_because_the_account_or_key_is_gone_clears_the_text() {
    for from_page in [false, true] {
        for (status, code, clears) in [
            (403, "account_deleted", true),
            (401, "machine_revoked", true),
            (401, "machine_not_found", true),
            // This one says nothing about the account, so the request may still be open.
            (401, "auth_failed", false),
        ] {
            let rig = Rig::signed_in();
            let before = rig.health();
            rig.service
                .push(1, [notice(1, Kind::Deletion, 1, 1, "pending")]);
            let _task = rig.start();
            pass(MINUTE + SECOND).await;
            let shown = rig.health();
            assert_eq!(shown["metrics"]["accountRequestsOpen"], 1);

            if from_page {
                *rig.service.page_code.lock().unwrap() = Some(code);
                rig.service.faults.lock().unwrap().push_back((status, None));
            } else {
                // Without its cached token the next reading needs an exchange.
                let cache = &rig.surface.account_tokens.cache;
                cache.lock().await.entries.clear();
                *rig.service.exchange_fault.lock().unwrap() = Some((status, code));
            }
            pass(5 * MINUTE).await;
            let health = rig.health();
            // The refused exchange is recorded in the audit chain, which health also shows.
            let mut expected = if clears { before } else { shown };
            for member in ["auditSeq", "auditTipMac"] {
                expected["metrics"][member] = health["metrics"][member].clone();
            }
            assert_eq!(health, expected, "{code}, from a page: {from_page}");
            let lines = rig.lines();
            assert_eq!(lines.len(), 1, "{lines:?}");
            let reason = if from_page && !clears {
                "http_status"
            } else {
                code
            };
            assert!(lines[0].contains(reason), "{lines:?}");

            let calls = rig.service.calls().len();
            pass(23 * HOUR).await;
            let stopped = rig.service.calls().len() == calls;
            assert_eq!(stopped, clears, "{code}, from a page: {from_page}");
            *rig.service.exchange_fault.lock().unwrap() = None;
            rig.sign_in(2);
            pass(MINUTE).await;
            assert_eq!(of_key(&rig.service.calls(), 2).len(), 2);
            assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_revoked_key_with_a_cached_token_clears_the_text() {
    let rig = Rig::signed_in();
    rig.service
        .push(1, [notice(1, Kind::Link, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);
    // The real service refuses the page of a revoked key without saying why.
    *rig.service.page_code.lock().unwrap() = Some("auth_failed");
    rig.service.faults.lock().unwrap().push_back((401, None));
    *rig.service.exchange_fault.lock().unwrap() = Some((401, "machine_revoked"));
    pass(5 * MINUTE).await;
    assert!(rig.summary().is_null());
    assert!(rig.health()["metrics"].get("accountRequestsOpen").is_none());
    assert_eq!(rig.service.readings().len(), 2);
    assert_eq!(rig.service.tokens(), 2);
    pass(23 * HOUR).await;
    assert_eq!(rig.service.tokens(), 2, "the reading stops");
}

#[tokio::test(start_paused = true)]
async fn a_request_long_past_its_time_stays_open_until_the_service_ends_it() {
    for (kind, end) in [(Kind::Deletion, "cancelled"), (Kind::Link, "merged")] {
        let rig = Rig::signed_in();
        let mut pending = notice(1, kind, 1, 1, "pending");
        let view = Kind::of(kind.wire()).unwrap().1;
        // Past by every clock. A hold can keep a request waiting beyond this time.
        pending[view]["execute_after_ms"] = json!("1");
        rig.service.push(1, [pending]);
        let _task = rig.start();
        pass(3 * HOUR).await;
        assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);
        assert_eq!(rig.health()["status"], "degraded");
        rig.service.push(1, [notice(2, kind, 1, 2, end)]);
        pass(5 * MINUTE + SECOND).await;
        assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
    }
}

/// The calls of one key.
fn of_key(calls: &[Call], number: u64) -> Vec<Call> {
    let key = key_id(number);
    calls.iter().filter(|c| c.key == key).cloned().collect()
}

#[tokio::test(start_paused = true)]
async fn another_key_drops_what_was_read_before_its_own_first_reading() {
    let rig = Rig::signed_in();
    rig.service
        .push(1, [notice(1, Kind::Join, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 1);

    // The request with the same id has an older version in the new account's inbox.
    rig.service
        .push(2, [notice(1, Kind::Link, 1, 0, "pending")]);
    rig.sign_in(2);
    pass(MINUTE).await;
    let calls = of_key(&rig.service.calls(), 2);
    let What::Read { cursor, shown } = &calls[1].what else {
        panic!("{calls:?}");
    };
    assert_eq!((cursor, shown), (&None, &None));
    assert_eq!(
        rig.summary(),
        format!("Somebody asked to link another account to yours. {STOP}")
    );

    // Signed out, nothing stays either.
    std::fs::remove_file(rig.root.join("machine.json")).unwrap();
    pass(MINUTE).await;
    assert!(rig.summary().is_null());
    assert!(rig.health()["metrics"].get("accountRequestsOpen").is_none());
}

#[tokio::test(start_paused = true)]
async fn a_reading_that_is_on_its_way_with_the_old_key_shows_nothing() {
    // With one page the old reading ends before the next look at `machine.json`. With
    // seven it would go on for longer than that and is given up.
    for notices in [1, 300] {
        let rig = Rig::signed_in();
        let pending = |n| notice(n, Kind::Join, n, 1, "pending");
        rig.service.push(1, (1..=notices).map(pending));
        let delays = &rig.service.delays;
        delays.lock().unwrap().insert(key_id(1), 8 * SECOND);
        let _task = rig.start();
        while rig.service.readings().is_empty() {
            pass(SECOND).await;
        }
        rig.sign_in(2);
        pass(2 * MINUTE).await;
        let calls = rig.service.calls();
        assert!(calls
            .iter()
            .all(|call| !matches!(call.what, What::Receipt { .. })));
        let new = of_key(&calls, 2);
        let What::Read { cursor, shown } = &new[1].what else {
            panic!("{new:?}");
        };
        assert_eq!((cursor, shown), (&None, &None));
        // Nothing with the old key follows the change.
        assert_eq!(calls.last().unwrap().key, key_id(2));
        assert!(of_key(&calls, 1).len() < 7);
        assert_eq!(rig.health()["metrics"]["accountRequestsOpen"], 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_replaced_inbox_is_read_from_the_start() {
    let rig = Rig::signed_in();
    rig.service.push(
        1,
        [
            notice(1, Kind::Join, 1, 1, "pending"),
            notice(2, Kind::Join, 2, 1, "pending"),
        ],
    );
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let before = rig.service.cursors().len();
    rig.service
        .inboxes
        .lock()
        .unwrap()
        .insert(key_id(1), vec![notice(9, Kind::Link, 3, 1, "pending")]);
    rig.service.faults.lock().unwrap().push_back((409, None));
    pass(5 * MINUTE).await;
    let cursor = |c: &str| Some(c.to_owned());
    assert_eq!(
        rig.service.cursors()[before..],
        [cursor("c2"), None, cursor("c1")]
    );
    assert_eq!(
        rig.summary(),
        format!("Somebody asked to link another account to yours. {STOP}")
    );
}

#[tokio::test(start_paused = true)]
async fn receipts_follow_the_shown_text_once_per_notice_and_again_after_a_failure() {
    let rig = Rig::signed_in();
    rig.service.push(
        1,
        [
            notice(1, Kind::Join, 1, 1, "pending"),
            notice(2, Kind::Join, 2, 1, "approved"),
            notice(3, Kind::Deletion, 3, 4, "pending"),
        ],
    );
    rig.service.receipt_faults.lock().unwrap().push_back(500);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let receipts = rig.service.receipts();
    let ids = |receipts: &[(String, Value, Option<String>)]| -> Vec<String> {
        receipts.iter().map(|receipt| receipt.0.clone()).collect()
    };
    assert_eq!(ids(&receipts), [ulid("03K", 1), ulid("03K", 3)]);
    let text =
        format!("Somebody asked to delete your account and 1 more request is open. {CANCEL}");
    for (_, _, summary) in &receipts {
        assert_eq!(summary.as_ref(), Some(&text));
    }
    assert_eq!(
        receipts[1].1,
        json!({"server_seq": "3", "kind": "account-deletion-v1", "operation_id": operation(3), "state_version": "4"})
    );

    // Only the one that failed goes out again, with the next reading.
    pass(5 * MINUTE).await;
    assert_eq!(ids(&rig.service.receipts()[2..]), [ulid("03K", 1)]);
    pass(HOUR).await;
    assert_eq!(rig.service.receipts().len(), 3);

    // A newer notice about the same request has its own receipt.
    rig.service
        .push(1, [notice(4, Kind::Deletion, 3, 5, "pending")]);
    pass(5 * MINUTE).await;
    assert_eq!(ids(&rig.service.receipts()[3..]), [ulid("03K", 4)]);
}

#[tokio::test(start_paused = true)]
async fn a_failing_vault_keeps_its_own_report_and_sends_no_receipt() {
    let rig = Rig::signed_in();
    let mut failing = VaultHealth::summarize(&[], 0, true);
    failing.needs_reauth = 1;
    failing.needs_reauth_ids = vec!["apikey:exa".into()];
    rig.set_vault_health(failing);
    let before = rig.health();
    assert_eq!(before["status"], "failing");
    assert_eq!(before["causes"][0]["code"], "writer_changed");
    rig.service
        .push(1, [notice(1, Kind::Join, 1, 1, "pending")]);
    let _task = rig.start();
    pass(MINUTE + SECOND).await;
    let mut expected = before;
    expected["metrics"]["accountRequestsOpen"] = json!(1);
    assert_eq!(rig.health(), expected);
    assert!(rig.service.receipts().is_empty());

    rig.surface.refresh_health();
    rig.surface.pin_fresh_refresher_for_test();
    pass(5 * MINUTE).await;
    assert_eq!(
        rig.summary(),
        format!("A new device wants to join your account. {STOP}")
    );
    assert_eq!(
        rig.health()["causes"][0]["code"],
        "account_device_requested"
    );
    assert_eq!(rig.service.receipts().len(), 1);
}

#[test]
fn one_cause_per_open_kind_in_order_of_importance() {
    let open = OpenRequests([1, 2, 0, 3]);
    let codes: Vec<_> = open.warnings().map(|(code, _, _)| code).collect();
    assert_eq!(
        codes,
        [
            "account_deletion_requested",
            "account_link_requested",
            "account_removal_requested"
        ]
    );
    assert_eq!(open.total(), 6);
    assert_eq!(
        OpenRequests([0, 0, 4, 0]).warnings().next().unwrap().0,
        "account_device_requested"
    );
}

#[test]
fn every_text_fits_the_summary_and_ends_with_its_only_command() {
    for first in 0..4 {
        for more in [0, 1, 2, 9_999_999] {
            let mut open = OpenRequests::default();
            open.0[first] = 1 + more;
            let text = open.text().unwrap();
            assert!(text.chars().count() <= HEALTH_SUMMARY_MAX_CHARS, "{text}");
            assert_eq!(text.matches('`').count(), 2, "{text}");
            assert!(text.ends_with("`."), "{text}");
            let command = text.split('`').nth(1).unwrap();
            assert!(command.starts_with("ck account "), "{text}");
            assert!(!text.contains(|c: char| c.is_control() || matches!(c, '{' | '[')));
        }
    }
    assert_eq!(OpenRequests::default().text(), None);
}

#[test]
fn the_vaults_other_advice_moves_to_the_detail_while_a_request_is_open() {
    let rig = Rig::new();
    // Two groups of advice with ids so long that the summary is nearly full.
    let mut health = VaultHealth {
        status: VaultHealthStatus::Degraded,
        needs_reauth: 1,
        needs_reauth_ids: vec![format!("apikey:exa:{}", "a".repeat(40))],
        corrupt: 2,
        corrupt_ids: vec!["b".into(), "c".into()],
        token_ends_soon: 1,
        token_ends_soon_ids: vec!["oauth:anthropic:work".into()],
        earliest_token_end: Some(EarliestTokenEnd {
            ends_at_ms: 1_924_992_000_000,
            ended: false,
        }),
        ..VaultHealth::summarize(&[], 0, false)
    };
    rig.set_vault_health(health.clone());
    let before = rig.health();
    let advice = before["summary"].as_str().unwrap();
    assert!(advice.chars().count() > 150 && advice.contains('`'));

    let mut open = OpenRequests::default();
    open.0[Kind::Join as usize] = 1;
    rig.surface.account_tokens.warnings.set(Some(open));
    let during = rig.health();
    assert_eq!(
        during["summary"],
        format!("A new device wants to join your account. {STOP}")
    );
    assert_eq!(during["detail"], advice.replace('`', ""));
    assert_eq!(during["status"], "degraded");

    // An operator's note that is already there stays behind the advice.
    health.overdue_intents = 1;
    health.overdue_intent_ids = vec!["d".into()];
    rig.set_vault_health(health);
    assert_eq!(
        rig.health()["detail"],
        format!(
            "{}; 1 overdue refresh intent(s) [d]",
            advice.replace('`', "")
        )
    );

    // The advice comes back by itself.
    rig.surface
        .account_tokens
        .warnings
        .set(Some(OpenRequests::default()));
    assert_eq!(rig.summary(), advice);
}

#[tokio::test(start_paused = true)]
async fn stopping_the_daemon_ends_the_task_during_a_call() {
    let rig = Rig::signed_in();
    let delays = &rig.service.delays;
    delays.lock().unwrap().insert(key_id(1), 9 * SECOND);
    let mut task = rig.start();
    while rig.service.readings().is_empty() {
        pass(SECOND).await;
    }
    let stopped = Instant::now();
    task.0.abort();
    assert!((&mut task.0).await.unwrap_err().is_cancelled());
    assert_eq!(Instant::now(), stopped, "the call was waited for");
    pass(3 * HOUR).await;
    assert_eq!(rig.service.readings().len(), 1);
    assert_eq!(rig.surface.open_account_requests(), None);
}
