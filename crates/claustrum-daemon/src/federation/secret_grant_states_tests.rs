//! The asking and answering sides of `federation.secret_grant_states`: the request's
//! bounds, which copies a refresh asks about, how long it waits, what it keeps, and who
//! the answering vault serves.

use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::agent_secret::SecretScope;
use credentials_core::engine::RefreshEngine;
use credentials_core::key::MasterKey;
use credentials_core::refresh_adapters::{HttpResponse, HttpTransport, RefreshError};
use credentials_core::test_support::open_ready_sqlite;
use credentials_core::test_support::{secret_page as seed, TestTempDir};

use crate::federation::{HomeAnswer, HomeVault};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "deadbeef100000000000000000000000";
const OTHER: &str = "deadbeef200000000000000000000000";
const THIRD: &str = "deadbeef300000000000000000000000";
const INCARNATION: &str = "00000000000000000000000000000001";
const NOW: i64 = 1_000_000;

struct NoHttp;

#[async_trait::async_trait]
impl HttpTransport for NoHttp {
    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("grant states never contact a provider")
    }
}

fn store() -> (TestTempDir, Arc<EncryptedStore>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = TestTempDir::new(format!(
        "grant-states-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([5; 32])).unwrap());
    (root, store)
}

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
    }
}

fn id(n: u16) -> String {
    format!("{n:032x}")
}

fn copy(store: &EncryptedStore, n: u16, target: &str) -> RecordKey {
    let input = seed::agent_grant_input(&id(n), target, "sample", &scope(), "agent_a", false, None);
    seed::keep_inert_copy(store, FLEET, input, 1)
}

fn record(key: &RecordKey) -> Value {
    json!({"grant_id": key.id, "record_digest": key.digest})
}

fn fixed_clock() -> GrantStateClock {
    Arc::new(|| NOW)
}

/// Answers every request after `delay` (by computer) with one entry per record, in
/// order, each in `state`, and records what it was asked.
struct Stub {
    state: &'static str,
    delay: BTreeMap<String, Duration>,
    asked: Mutex<Vec<(String, Value)>>,
}

impl Stub {
    fn new(state: &'static str) -> Arc<Self> {
        Arc::new(Self {
            state,
            delay: BTreeMap::new(),
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<(String, Vec<String>)> {
        let mut asked: Vec<_> = self
            .asked
            .lock()
            .unwrap()
            .iter()
            .map(|(member, request)| {
                assert_eq!(request["method"], OP_SECRET_GRANT_STATES);
                let ids = request["params"]["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|record| record["grant_id"].as_str().unwrap().to_owned())
                    .collect();
                (member.clone(), ids)
            })
            .collect();
        asked.sort();
        asked
    }
}

/// A pairing's fingerprint is never the machine id that the records name.
fn fingerprint(machine: &str) -> String {
    machine.replacen("deadbeef", "f00dcafe", 1)
}

impl GrantStateAsker for Stub {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        let paired = [OTHER, THIRD].map(|machine| (machine.to_owned(), fingerprint(machine)));
        Box::pin(async move { paired.into() })
    }

    fn ask(
        &self,
        member: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        self.asked
            .lock()
            .unwrap()
            .push((member.clone(), request.clone()));
        let delay = self
            .delay
            .get(member.trim_start_matches(MEMBER_ID_PREFIX))
            .copied()
            .unwrap_or_default();
        let state = self.state;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            let states: Vec<Value> = request["params"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|record| {
                    json!({"grant_id": record["grant_id"], "record_digest": record["record_digest"],
                           "state": state})
                })
                .collect();
            Some(json!({"states": states}))
        })
    }
}

fn asker(stub: &Arc<Stub>) -> Option<Arc<dyn GrantStateAsker>> {
    Some(Arc::clone(stub) as Arc<dyn GrantStateAsker>)
}

fn copy_key(computer: &str, key: &RecordKey) -> CopyKey {
    CopyKey {
        computer: computer.into(),
        key: key.clone(),
    }
}

type RelayReply = Box<dyn Fn(&Value) -> Option<Value> + Send + Sync>;

struct RelayStub {
    catalog: Value,
    catalog_reads: std::sync::atomic::AtomicUsize,
    asked: Mutex<Vec<Value>>,
    reply: RelayReply,
    direct_waits: bool,
    relay_waits: bool,
    relay_waits_for: Option<String>,
    shown_roster: BTreeMap<String, String>,
}

impl RelayStub {
    fn new(reply: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static) -> Self {
        Self {
            catalog: json!({"modules": [{"module_id": "callosum", "capabilities": {
                "provides": ["fleet-record-status-guards/v1"]
            }}]}),
            catalog_reads: Default::default(),
            asked: Mutex::default(),
            reply: Box::new(reply),
            direct_waits: false,
            relay_waits: false,
            relay_waits_for: None,
            shown_roster: BTreeMap::from([(OTHER.to_owned(), fingerprint(OTHER))]),
        }
    }

    fn catalog_reads(&self) -> usize {
        self.catalog_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl GrantStateAsker for RelayStub {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        Box::pin(async { BTreeMap::from([(OTHER.to_owned(), fingerprint(OTHER))]) })
    }

    fn shown_paired(&self, _: Duration) -> ShownRosterReply {
        let roster = self.shown_roster.clone();
        Box::pin(async move { Some(roster) })
    }

    fn ask(&self, _: String, _: Value) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        if self.direct_waits {
            Box::pin(std::future::pending())
        } else {
            Box::pin(async { None })
        }
    }

    fn relay_catalog(&self, _: Duration) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        self.catalog_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let catalog = self.catalog.clone();
        Box::pin(async move { Some(catalog) })
    }

    fn relay_status(
        &self,
        request: Value,
        _: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let reply = (self.reply)(&request);
        let waits = self.relay_waits
            || self
                .relay_waits_for
                .as_ref()
                .is_some_and(|id| request["params"]["records"][0]["id"] == *id);
        self.asked.lock().unwrap().push(request);
        if waits {
            Box::pin(std::future::pending())
        } else {
            Box::pin(async move { reply })
        }
    }
}

fn begin_removal(store: &EncryptedStore, key: &RecordKey) {
    assert_eq!(
        store
            .secret_permissions_revoke(&key.id, "operator", NOW)
            .unwrap(),
        json!({"outcome": "revoked"}),
    );
}

fn relay_answer(request: &Value, state: &str, revision: u64) -> Value {
    assert_eq!(request["method"], "callosum.fleet_record_status");
    let rows: Vec<_> = request["params"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            json!({
                "id": record["id"], "digest": record["digest"], "known": true,
                "kind": "fleet-grant/v1", "targets_complete": true,
                "targets": [{"machine_id": OTHER, "state": state, "revision": revision,
                    "result_at_ms": 1_700_000_000_012_u64 + revision % 100}]
            })
        })
        .collect();
    json!({"records": rows})
}

async fn list_with_relay(
    store: &Arc<EncryptedStore>,
    cache: &Arc<GrantStateCache>,
    stub: Arc<RelayStub>,
) -> Value {
    use crate::secret_phone::{
        approval_clock, serve_trusted_desktop_with_page, PageRead, PhoneAnswer,
    };

    let refresh_store = Arc::clone(store);
    let cache = Arc::clone(cache);
    let page: crate::secret_phone::SecretPageSource<'_> = Box::new(move || {
        Box::pin(async move {
            cache
                .refresh(
                    refresh_store,
                    Some(stub),
                    Arc::new(approval_clock()),
                    Some(MACHINE.into()),
                )
                .await
        })
    });
    match serve_trusted_desktop_with_page(
        Arc::clone(store),
        "secret.list",
        &json!({}),
        Some(PageRead::List(page)),
    )
    .await
    {
        PhoneAnswer::Reply(reply) => reply,
        _ => panic!("the Desktop list did not return a reply"),
    }
}

fn shown_offer(store: &EncryptedStore, n: u16, issued: u64) -> RecordKey {
    let input = seed::agent_grant_input(&id(n), OTHER, "sample", &scope(), "agent_a", false, None);
    let signer = p256::ecdsa::SigningKey::from_bytes((&[35; 32]).into()).unwrap();
    let (key, bytes) = credentials_core::test_support::fleet_records::device_grant(
        input,
        FLEET,
        issued,
        issued + 1_000,
        &signer,
    );
    credentials_core::fleet_record_guard::record_shown(store, Some(MACHINE), &bytes, issued)
        .unwrap();
    key
}

#[tokio::test]
async fn shown_desktop_list_retires_only_valid_ends_from_a_valid_batch() {
    for bad_digest in [false, true] {
        let (_root, store) = store();
        seed::switched(&store, FLEET, true);
        let (g, h, j) = (
            shown_offer(&store, 1, 10),
            shown_offer(&store, 2, 10),
            shown_offer(&store, 3, 10),
        );
        assert!(store
            .fleet_secret_inert_listing()
            .unwrap()
            .copies
            .is_empty());
        let baseline = store.secret_desktop_list(|| NOW).unwrap();
        let end = h.id.clone();
        let malformed = j.id.clone();
        let stub = Arc::new(RelayStub::new(move |request| {
            let mut reply = relay_answer(request, "applied", 1);
            for row in reply["records"].as_array_mut().unwrap() {
                if row["id"] == end {
                    row["targets"][0]["state"] = json!("expired");
                }
                if row["id"] == malformed {
                    if bad_digest {
                        row["digest"] = json!(0);
                    } else {
                        row["targets"][0]["revision"] = json!(0);
                    }
                }
            }
            Some(reply)
        }));
        let cache = Arc::new(GrantStateCache::default());
        let mut page = list_with_relay(&store, &cache, stub.clone()).await;
        let shown = page.as_object_mut().unwrap().remove("shown_grants");
        if bad_digest {
            assert!(shown.is_none());
        } else {
            assert_eq!(
                shown.unwrap(),
                json!([{
                    "computer":format!("fed-computer:{}", fingerprint(OTHER)),
                    "name":"sample", "can_revoke":true,
                    "grant":{"grant_id":g.id, "record_digest":g.digest, "state":"live",
                               "duration":"permanent", "holder":{"kind":"agent", "agent_id":"agent_a", "workers":false}}
                }])
            );
        }
        assert_eq!(page, baseline);
        assert_eq!(stub.catalog_reads(), 1);
        assert_eq!(
            stub.asked.lock().unwrap()[0]["params"]["records"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        let retained: BTreeSet<_> = store
            .fleet_shown_groups(Some(MACHINE), NOW as u64)
            .unwrap()
            .iter()
            .flat_map(|group| group.members())
            .map(|m| m.grant.key.clone())
            .collect();
        assert_eq!(
            retained,
            if bad_digest {
                BTreeSet::from([g, h, j])
            } else {
                BTreeSet::from([g, j])
            }
        );
    }
}

#[tokio::test]
async fn shown_status_checks_64_digests_together_skips_65_and_keeps_other_ids() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let mut keys = BTreeSet::new();
    for i in 0..64 {
        keys.insert(shown_offer(&store, 1, 10 + i));
    }
    for i in 0..65 {
        shown_offer(&store, 2, 100 + i);
    }
    keys.insert(shown_offer(&store, 3, 10));
    keys.insert(shown_offer(&store, 4, 90));
    let stub = Arc::new(RelayStub::new(|request| {
        Some(relay_answer(request, "waiting", 1))
    }));
    let cache = Arc::new(GrantStateCache::default());
    list_with_relay(&store, &cache, stub.clone()).await;
    let asked = stub.asked.lock().unwrap();
    let mut sizes: Vec<_> = asked
        .iter()
        .map(|request| request["params"]["records"].as_array().unwrap().len())
        .collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [1, 1, 64]);
    assert_eq!(
        asked
            .iter()
            .flat_map(|request| request["params"]["records"].as_array().unwrap())
            .map(|pair| RecordKey {
                id: pair["id"].as_str().unwrap().into(),
                digest: pair["digest"].as_str().unwrap().into()
            })
            .collect::<BTreeSet<_>>(),
        keys
    );
}

#[tokio::test]
async fn shown_status_never_reuses_previous_page_evidence_or_asks_without_candidates() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let cache = Arc::new(GrantStateCache::default());
    let stub = Arc::new(RelayStub::new(|req| {
        Some(relay_answer(req, "applied_overridden", 1))
    }));
    list_with_relay(&store, &cache, stub.clone()).await;
    assert_eq!(stub.catalog_reads(), 0);
    let key = shown_offer(&store, 1, 10);
    let page = list_with_relay(&store, &cache, stub.clone()).await;
    assert_eq!(
        page["shown_grants"][0]["grant"]["record_digest"],
        key.digest
    );
    let bad = Arc::new(RelayStub::new(|_| None));
    let next = list_with_relay(&store, &cache, bad.clone()).await;
    assert_eq!(bad.asked.lock().unwrap().len(), 1);
    assert!(next.get("shown_grants").is_none());
    assert_eq!(list_with_relay(&store, &cache, stub.clone()).await, page);
    assert_eq!(stub.asked.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn shown_desktop_conflicts_require_fresh_valid_ends_and_unique_pairing() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let (a, b) = (shown_offer(&store, 1, 10), shown_offer(&store, 1, 11));
    let cache = Arc::new(GrantStateCache::default());
    for defect in [
        "applied",
        "missing",
        "unconfirmed",
        "waiting",
        "unverifiable",
        "malformed",
        "unknown",
    ] {
        let sibling = b.digest.clone();
        let relay = RelayStub::new(move |request| {
            let mut answer = relay_answer(request, "applied", 1);
            let rows = answer["records"].as_array_mut().unwrap();
            let index = rows
                .iter()
                .position(|row| row["digest"] == sibling)
                .unwrap();
            match defect {
                "missing" => {
                    rows.remove(index);
                }
                "unknown" => rows[index]["known"] = json!(false),
                "malformed" => rows[index]["targets"][0]["revision"] = json!(0),
                state => rows[index]["targets"][0]["state"] = json!(state),
            }
            Some(answer)
        });
        assert!(
            list_with_relay(&store, &cache, Arc::new(relay))
                .await
                .get("shown_grants")
                .is_none(),
            "{defect}"
        );
    }
    let b_digest = b.digest.clone();
    let applied_and_ended = move |request: &Value| {
        let mut answer = relay_answer(request, "applied", 1);
        for row in answer["records"].as_array_mut().unwrap() {
            if row["digest"] == b_digest {
                row["targets"][0]["state"] = json!("expired");
            }
        }
        Some(answer)
    };
    let mut ambiguous = RelayStub::new(applied_and_ended.clone());
    let second = "33333333333333333333333333333333";
    ambiguous.shown_roster =
        super::super::hub_binding::shown_computers_by_machine(&json!({"peers":[
            {"machine_id":OTHER, "fingerprint":fingerprint(OTHER), "class":"computer"},
            {"machine_id":second, "fingerprint":fingerprint(OTHER), "class":"computer"},
            {"machine_id":second, "fingerprint":fingerprint(second), "class":"computer"}
        ]}))
        .unwrap();
    assert!(ambiguous.shown_roster.is_empty());
    assert!(list_with_relay(&store, &cache, Arc::new(ambiguous))
        .await
        .get("shown_grants")
        .is_none());
    // An ended sibling doesn't need a uniquely paired target and has now retired.
    let relay = Arc::new(RelayStub::new(applied_and_ended));
    let next = list_with_relay(&store, &cache, relay.clone()).await;
    assert_eq!(next["shown_grants"][0]["grant"]["record_digest"], a.digest);
    assert_eq!(list_with_relay(&store, &cache, relay).await, next);
}

#[tokio::test(start_paused = true)]
async fn shown_failure_does_not_stop_a_checked_removal_from_clearing() {
    for timeout in [false, true] {
        let (_root, store) = store();
        seed::switched(&store, FLEET, true);
        let removed = copy(&store, 1, OTHER);
        begin_removal(&store, &removed);
        let shown = shown_offer(&store, 2, 10);
        let checked_id = removed.id.clone();
        let mut stub = RelayStub::new(move |request| {
            if request["params"]["records"][0]["id"] == checked_id {
                Some(relay_answer(request, "removed", 1))
            } else {
                Some(json!({"error": null, "records": []}))
            }
        });
        stub.relay_waits_for = timeout.then(|| shown.id.clone());
        let stub = Arc::new(stub);
        let page =
            list_with_relay(&store, &Arc::new(GrantStateCache::default()), stub.clone()).await;
        let grant = &page["other_computers"][0]["secrets"][0]["fleet_grants"][0];
        assert_eq!(grant["state"], "removed");
        assert!(grant.get("removing").is_none());
        let asked = stub.asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(
            asked[0]["params"]["records"],
            json!([{"id": removed.id, "digest": removed.digest}])
        );
        assert_eq!(
            asked[1]["params"]["records"],
            json!([{"id": shown.id, "digest": shown.digest}])
        );
        assert_eq!(stub.catalog_reads(), 1);
        assert_eq!(
            store
                .fleet_shown_groups(Some(MACHINE), NOW as u64)
                .unwrap()
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn shown_status_does_not_call_out_during_catch_up() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, false);
    shown_offer(&store, 1, 10);
    let stub = Arc::new(RelayStub::new(|_| {
        panic!("a closed gate must not ask for status")
    }));
    let page = list_with_relay(&store, &Arc::new(GrantStateCache::default()), stub.clone()).await;
    assert_eq!(page["catch_up"]["complete"], false);
    assert_eq!(stub.catalog_reads(), 0);
}

#[tokio::test]
async fn relay_replays_connected_devices_replies_in_the_desktop_list_handler() {
    use sha2::{Digest, Sha256};

    let bytes = include_bytes!(
        "../../../credentials-core/tests/fixtures/callosum/fleet-status-for-guards-v1/cases.json"
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "395d75ba20037224235bc40b8565cca3443194bd4fd37c2808185897c95d0afd",
        "must match fleet-status-for-guards-vectors-v1.0"
    );
    let samples: Value = serde_json::from_slice(bytes).unwrap();
    let cases = samples["cases"].as_array().unwrap();
    let target = "0000000000000000000000000000000b";
    for (name, should_end) in [
        ("own_removed_on_other", true),
        ("own_refused_for_good", true),
        ("own_applied_on_other", false),
        ("own_refused_not_for_good", false),
        ("own_refused_guard_reason", false),
        ("other_issuer_next_to_unknown", false),
        ("results_without_containers", false),
    ] {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        assert_eq!(case["caller"], "reserved:sample-guard");
        let (_root, store) = store();
        seed::switched(&store, FLEET, true);
        let records = case["request"]["params"]["records"].as_array().unwrap();
        for record in records {
            let input = seed::agent_grant_input(
                record["id"].as_str().unwrap(),
                target,
                "sample",
                &scope(),
                "agent_a",
                false,
                None,
            );
            let key = seed::keep_inert_copy_with_replay_digest(
                &store,
                FLEET,
                input,
                1,
                record["digest"].as_str(),
            );
            begin_removal(&store, &key);
        }

        let case = case.clone();
        let stub = Arc::new(RelayStub::new(move |request| {
            assert_eq!(request, &case["request"]);
            Some(case["reply"].clone())
        }));
        let cache = Arc::new(GrantStateCache::default());
        let reply = list_with_relay(&store, &cache, stub.clone()).await;
        let listed = &reply["other_computers"][0];
        assert_eq!(
            listed["computer"],
            format!("fed-computer:{target}"),
            "{name}"
        );
        let secret = &listed["secrets"][0];
        assert!(
            secret.get("sync").is_none() && secret.get("local").is_none(),
            "{name}"
        );
        let grants = secret["fleet_grants"].as_array().unwrap();
        assert_eq!(grants.len(), records.len(), "{name}");
        for (grant, record) in grants.iter().zip(records) {
            assert_eq!(grant["grant_id"], record["id"], "{name}");
            assert_eq!(grant["record_digest"], record["digest"], "{name}");
            if should_end {
                assert_eq!(grant["state"], "removed", "{name}");
                assert!(grant.get("removing").is_none(), "{name}");
            } else {
                assert_eq!(grant["state"], "unconfirmed", "{name}");
                assert_eq!(grant["removing"], true, "{name}");
            }
        }
        assert_eq!(stub.catalog_reads(), 1, "{name}");
        assert_eq!(stub.asked.lock().unwrap().len(), 1, "{name}");
        assert!(cache.reports().is_empty(), "{name}");
    }
}

#[tokio::test]
async fn relay_uses_the_later_revision_and_preserves_direct_state_and_name_metadata() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let removed = copy(&store, 1, OTHER);
    let other_copy = copy(&store, 2, OTHER);
    begin_removal(&store, &removed);
    let removed_key = copy_key(OTHER, &removed);
    let cache = Arc::new(GrantStateCache::default());
    let now = crate::secret_phone::approval_clock()();
    cache.insert_for_test(
        copy_key(OTHER, &other_copy),
        GrantStateReport {
            state: ReportedGrantState::Live,
            sync: Some(json!({"items": []})),
            local: false,
            received_at_ms: now - 1,
        },
    );
    cache.insert_for_test(
        removed_key.clone(),
        GrantStateReport {
            state: ReportedGrantState::Held,
            sync: None,
            local: true,
            received_at_ms: now - credentials_core::store::fleet_records::GRANT_STATE_FRESH_MS - 1,
        },
    );

    for (state, revision, shown) in [("removed", 7, "removed"), ("applied", 8, "unconfirmed")] {
        let stub = Arc::new(RelayStub::new(move |request| {
            Some(relay_answer(request, state, revision))
        }));
        let page = list_with_relay(&store, &cache, stub.clone()).await;
        let secret = &page["other_computers"][0]["secrets"][0];
        assert_eq!(secret["sync"], json!({"items": []}));
        assert!(secret.get("local").is_none());
        let grants = secret["fleet_grants"].as_array().unwrap();
        assert_eq!(grants[0]["grant_id"], removed.id);
        assert_eq!(grants[0]["state"], shown);
        assert_eq!(
            grants[0].get("removing"),
            (shown != "removed").then_some(&Value::Bool(true))
        );
        assert_eq!(grants[1]["grant_id"], other_copy.id);
        assert_eq!(grants[1]["state"], "live");
        assert_eq!(
            cache.reports()[&removed_key].state,
            ReportedGrantState::Held
        );
        assert_eq!(
            stub.asked.lock().unwrap().as_slice(),
            [json!({"method": STATUS_METHOD,
                "params": {"records": [{"id": removed.id, "digest": removed.digest}]}
            })]
        );
    }

    for state in [ReportedGrantState::Live, ReportedGrantState::Held] {
        let direct = GrantStateReport {
            state,
            sync: None,
            local: true,
            received_at_ms: now,
        };
        cache.insert_for_test(removed_key.clone(), direct.clone());
        let stub = Arc::new(RelayStub::new(|request| {
            Some(relay_answer(request, "removed", 9))
        }));
        let page = list_with_relay(&store, &cache, stub).await;
        let secret = &page["other_computers"][0]["secrets"][0];
        assert_eq!(secret["local"], true);
        assert!(secret.get("sync").is_none());
        let grant = &secret["fleet_grants"][0];
        assert_eq!(grant["state"], state.as_str());
        assert_eq!(grant["removing"], true);
        assert_eq!(cache.reports()[&removed_key], direct);
    }
}

#[tokio::test]
async fn relay_does_not_read_catalog_for_ordinary_copies_or_send_to_an_old_relay() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let key = copy(&store, 1, OTHER);
    let cache = Arc::new(GrantStateCache::default());
    let stub = Arc::new(RelayStub::new(|_| {
        panic!("ordinary listing sent a relay request")
    }));
    let page = list_with_relay(&store, &cache, stub.clone()).await;
    assert_eq!(stub.catalog_reads(), 0);
    assert!(page["other_computers"][0]["secrets"][0]["fleet_grants"][0]
        .get("removing")
        .is_none());

    begin_removal(&store, &key);
    let mut old = RelayStub::new(|_| panic!("sent a status request without the capability"));
    old.catalog = json!({"modules": [
        {"module_id": "callosum", "capabilities": {"provides": ["fleet-record-status-guards/v0"]}},
        {"module_id": "another-module", "capabilities": {"provides": [STATUS_CAPABILITY]}}
    ]});
    let old = Arc::new(old);
    let page = list_with_relay(&store, &cache, old.clone()).await;
    assert_eq!(old.catalog_reads(), 1);
    let grant = &page["other_computers"][0]["secrets"][0]["fleet_grants"][0];
    assert_eq!(grant["state"], "unconfirmed");
    assert_eq!(grant["removing"], true);
}

#[tokio::test]
async fn relay_status_batches_64_and_starts_a_new_batch_for_the_65th() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let pending: BTreeSet<_> = (1..=65)
        .map(|n| {
            let key = copy(&store, n, OTHER);
            begin_removal(&store, &key);
            copy_key(OTHER, &key)
        })
        .collect();
    let stub = Arc::new(RelayStub::new(|request| {
        Some(relay_answer(request, "removed", 7))
    }));
    let cache = Arc::new(GrantStateCache::default());
    let SecretPage {
        reports: direct,
        relayed_ends: ended,
        ..
    } = cache
        .refresh(store, Some(stub.clone()), fixed_clock(), None)
        .await;
    assert_eq!(stub.catalog_reads(), 1);
    let calls = stub.asked.lock().unwrap();
    let batches: Vec<_> = calls
        .iter()
        .map(|call| call["params"]["records"].as_array().unwrap())
        .collect();
    assert_eq!(
        batches.iter().map(|batch| batch.len()).collect::<Vec<_>>(),
        [64, 1]
    );
    assert_eq!(ended, pending);
    assert!(direct.is_empty());
}

#[test]
fn relay_requires_exact_record_and_machine_identity_and_unambiguous_complete_status() {
    let key = RecordKey {
        id: id(1),
        digest: "ae".repeat(32),
    };
    let computers = BTreeSet::from([OTHER.to_owned()]);
    let records = [(&key, &computers)];
    let reply = relay_answer(
        &status_request(records.iter().map(|(key, _)| *key)),
        "removed",
        7,
    );
    let confirm = |reply: &Value| parse_status_reply(&records, reply).unwrap_or_default();
    assert_eq!(confirm(&reply), BTreeSet::from([copy_key(OTHER, &key)]));

    for (field, invalid) in [
        ("id", json!(id(2))),
        ("digest", json!("af".repeat(32))),
        ("kind", json!("fleet-revoke/v1")),
        ("known", json!(false)),
        ("known", json!("true")),
        ("targets_complete", json!(false)),
        ("targets_complete", Value::Null),
        ("targets", json!({})),
    ] {
        let mut bad = reply.clone();
        bad["records"][0][field] = invalid;
        assert!(confirm(&bad).is_empty(), "{bad}");
    }
    for (field, invalid) in [
        ("machine_id", json!(fingerprint(OTHER))),
        ("machine_id", json!(THIRD)),
        ("machine_id", json!(42)),
        ("revision", json!(0)),
        ("revision", json!(9_007_199_254_740_992_u64)),
        ("revision", json!(-1)),
        ("revision", json!(7.5)),
        ("result_at_ms", json!(-1)),
        ("result_at_ms", json!("1700000000012")),
        ("result_at_ms", Value::Null),
    ] {
        let mut bad = reply.clone();
        bad["records"][0]["targets"][0][field] = invalid;
        assert!(confirm(&bad).is_empty(), "{bad}");
    }
    let mut missing = reply.clone();
    missing["records"][0]["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("revision");
    assert!(confirm(&missing).is_empty());

    let mut duplicate_target = reply.clone();
    let targets = duplicate_target["records"][0]["targets"]
        .as_array_mut()
        .unwrap();
    let mut conflict = targets[0].clone();
    conflict["state"] = json!("applied");
    targets.push(conflict);
    assert!(confirm(&duplicate_target).is_empty());

    let other_key = RecordKey {
        id: key.id.clone(),
        digest: "af".repeat(32),
    };
    let two_records = [(&key, &computers), (&other_key, &computers)];
    let mut duplicate_record = relay_answer(
        &status_request(two_records.iter().map(|(key, _)| *key)),
        "removed",
        7,
    );
    assert_eq!(
        parse_status_reply(&two_records, &duplicate_record)
            .unwrap()
            .len(),
        2
    );
    duplicate_record["records"][1] = duplicate_record["records"][0].clone();
    assert!(parse_status_reply(&two_records, &duplicate_record).is_none());
}

#[test]
fn relay_accepts_only_ended_states_or_permanent_refusal_reasons() {
    let key = RecordKey {
        id: id(1),
        digest: "ae".repeat(32),
    };
    let computers = BTreeSet::from([OTHER.to_owned()]);
    let records = [(&key, &computers)];
    let request = status_request(records.iter().map(|(key, _)| *key));
    for state in [
        "removed",
        "expired",
        "superseded",
        "pending",
        "applied",
        "waiting",
        "unconfirmed",
        "unverifiable",
        "refused",
        "new_state",
    ] {
        let reply = relay_answer(&request, state, 9_007_199_254_740_991);
        let expected = matches!(state, "removed" | "expired" | "superseded");
        assert_eq!(
            !parse_status_reply(&records, &reply).unwrap().is_empty(),
            expected,
            "{state}"
        );
    }
    for (reason, ends) in [
        ("expired", true),
        ("signature_invalid", true),
        ("window_too_long", true),
        ("record_invalid", true),
        ("record_not_canonical", true),
        ("payload_missing", true),
        ("payload_not_canonical", true),
        ("payload_digest_mismatch", true),
        ("signer_form_refused", true),
        ("fleet_scope_refused", true),
        ("signer_removed", true),
        ("keep_existing_not_covered", true),
        ("display_mismatch", true),
        ("window_ended", true),
        ("signer_unknown", false),
        ("issuer_mismatch", false),
        ("issued_in_future", false),
        ("new_reason", false),
    ] {
        let mut reply = relay_answer(&request, "refused", 7);
        reply["records"][0]["targets"][0]["reason"] = json!(reason);
        assert_eq!(
            !parse_status_reply(&records, &reply).unwrap().is_empty(),
            ends,
            "{reason}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn relay_runs_beside_direct_refresh_and_shares_its_page_deadline() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let key = copy(&store, 1, OTHER);
    begin_removal(&store, &key);
    let cache = Arc::new(GrantStateCache::default());
    for relay_waits in [false, true] {
        let mut stub = RelayStub::new(|request| Some(relay_answer(request, "removed", 7)));
        stub.direct_waits = true;
        stub.relay_waits = relay_waits;
        let stub = Arc::new(stub);
        let started = Instant::now();
        let ended = cache
            .refresh(Arc::clone(&store), Some(stub.clone()), fixed_clock(), None)
            .await
            .relayed_ends;
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(GRANT_STATE_WAIT_LIMIT_MS)
        );
        assert_eq!(stub.asked.lock().unwrap().len(), 1);
        assert_eq!(ended.contains(&copy_key(OTHER, &key)), !relay_waits);
        assert!(cache.reports().is_empty());
    }
}

#[test]
fn a_grant_state_request_names_one_to_the_maximum_of_distinct_records() {
    let records = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| json!({"grant_id": id(i as u16), "record_digest": "ab".repeat(32)}))
            .collect()
    };
    let at_limit = parse_request(&json!({"records": records(MAX_GRANT_STATE_RECORDS)})).unwrap();
    assert_eq!(at_limit.len(), MAX_GRANT_STATE_RECORDS);
    assert_eq!(at_limit[1].id, id(1));
    assert!(parse_request(&json!({"records": records(MAX_GRANT_STATE_RECORDS + 1)})).is_err());
    assert!(parse_request(&json!({"records": []})).is_err());

    let good = json!({"grant_id": id(1), "record_digest": "ab".repeat(32)});
    assert!(parse_request(&json!({"records": [good.clone()]})).is_ok());
    let mut refused = vec![
        json!({"records": [good.clone(), good.clone()]}),
        json!({"records": [good.clone()], "extra": true}),
        json!({"record": [good.clone()]}),
        json!([good.clone()]),
        json!({"records": [{"grant_id": id(1)}]}),
        json!({"records": [{"grant_id": "AB".repeat(16), "record_digest": "ab".repeat(32)}]}),
        json!({"records": [{"grant_id": id(1), "record_digest": "ab".repeat(31)}]}),
    ];
    let mut extra = good.clone();
    extra["row_key"] = json!("x");
    refused.push(json!({ "records": [extra] }));
    for params in refused {
        assert!(parse_request(&params).is_err(), "{params}");
    }
}

#[test]
fn an_answer_that_does_not_match_its_request_is_dropped_whole() {
    let a = RecordKey {
        id: id(1),
        digest: "ab".repeat(32),
    };
    let b = RecordKey {
        id: id(2),
        digest: "cd".repeat(32),
    };
    let entry = |key: &RecordKey, state: &str| json!({"grant_id": key.id, "record_digest": key.digest, "state": state});
    let request = [a.clone(), b.clone()];
    let parsed = parse_reply(
        &request,
        &json!({"states": [entry(&a, "live"), {
            "grant_id": b.id, "record_digest": b.digest, "state": "held",
            "sync": {"items": []}}]}),
    )
    .unwrap();
    assert_eq!(
        parsed[0],
        (a.clone(), ReportedGrantState::Live, None, false)
    );
    assert_eq!(
        parsed[1],
        (
            b.clone(),
            ReportedGrantState::Held,
            Some(json!({"items": []})),
            false
        )
    );
    let mut local = entry(&b, "absent");
    local["local"] = json!(true);
    assert_eq!(
        parse_reply(
            &request,
            &json!({"states": [entry(&a, "live"), local.clone()]})
        )
        .unwrap()[1],
        (b.clone(), ReportedGrantState::Absent, None, true)
    );

    let mut both = local.clone();
    both["sync"] = json!({"items": []});
    let mut not_true = entry(&b, "live");
    not_true["local"] = json!(false);
    let mut bad_sync = entry(&b, "live");
    bad_sync["sync"] = json!("synced");
    for reply in [
        json!({"states": [entry(&b, "live"), entry(&a, "live")]}),
        json!({"states": [entry(&a, "live")]}),
        json!({"states": [entry(&a, "live"), entry(&b, "serving")]}),
        json!({"states": [entry(&a, "live"), both]}),
        json!({"states": [entry(&a, "live"), not_true]}),
        json!({"states": [entry(&a, "live"), bad_sync]}),
        json!({"error": {"code": "not_found", "class": "permanent"}}),
    ] {
        assert!(parse_reply(&request, &reply).is_none(), "{reply}");
    }
}

#[tokio::test]
async fn a_refresh_asks_only_stale_listed_copies_by_computer_and_keeps_their_answers() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let stale = copy(&store, 1, OTHER);
    let fresh = copy(&store, 2, OTHER);
    let old = copy(&store, 3, OTHER);
    let third = copy(&store, 4, THIRD);
    let removed = copy(&store, 5, THIRD);
    assert_eq!(
        store
            .secret_permissions_revoke(&removed.id, "operator", NOW)
            .unwrap(),
        json!({"outcome": "revoked"})
    );
    let cache = Arc::new(GrantStateCache::default());
    let report = |state, received_at_ms| GrantStateReport {
        state,
        sync: None,
        local: false,
        received_at_ms,
    };
    cache.insert_for_test(
        copy_key(OTHER, &fresh),
        report(ReportedGrantState::Held, NOW),
    );
    cache.insert_for_test(
        copy_key(OTHER, &old),
        report(
            ReportedGrantState::Held,
            NOW - credentials_core::store::fleet_records::GRANT_STATE_FRESH_MS - 1,
        ),
    );
    // A report for a copy this vault no longer keeps is dropped, not listed.
    let gone = RecordKey {
        id: id(9),
        digest: "ee".repeat(32),
    };
    cache.insert_for_test(
        copy_key(OTHER, &gone),
        report(ReportedGrantState::Live, NOW),
    );

    let stub = Stub::new("live");
    let reports = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None)
        .await
        .reports;
    let member = |machine: &str| format!("{MEMBER_ID_PREFIX}{}", fingerprint(machine));
    assert_eq!(
        stub.asked(),
        [
            (member(OTHER), vec![stale.id.clone(), old.id.clone()]),
            // A removed copy is asked about until its computer reports the grant gone.
            (member(THIRD), vec![third.id.clone(), removed.id.clone()]),
        ]
    );
    assert_eq!(reports.len(), 5);
    for key in [
        copy_key(OTHER, &stale),
        copy_key(OTHER, &old),
        copy_key(THIRD, &third),
    ] {
        assert_eq!(
            reports[&key],
            report(ReportedGrantState::Live, NOW),
            "{key:?}"
        );
    }
    assert_eq!(
        reports[&copy_key(OTHER, &fresh)].state,
        ReportedGrantState::Held
    );
    assert!(!cache.reports().contains_key(&copy_key(OTHER, &gone)));
    assert_eq!(cache.reports().len(), 5);

    // Every answer is fresh now, so the next listing asks only about the removed copy, and
    // not even that once its computer reports the grant gone.
    for (reported, asked) in [
        ("live", vec![(member(THIRD), vec![removed.id.clone()])]),
        ("absent", vec![(member(THIRD), vec![removed.id.clone()])]),
        ("absent", vec![]),
    ] {
        let again = Stub::new(reported);
        cache
            .refresh(Arc::clone(&store), asker(&again), fixed_clock(), None)
            .await;
        assert_eq!(again.asked(), asked);
    }
}

#[tokio::test]
async fn a_computer_that_is_not_paired_now_is_not_asked() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let left = copy(&store, 1, "deadbeef400000000000000000000000");
    copy(&store, 2, OTHER);
    let stub = Stub::new("live");
    let cache = Arc::new(GrantStateCache::default());
    let SecretPage {
        reports, paired, ..
    } = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None)
        .await;
    assert_eq!(stub.asked().len(), 1);
    assert!(!reports.contains_key(&copy_key("deadbeef400000000000000000000000", &left)));
    assert_eq!(paired[OTHER], fingerprint(OTHER));
}

#[tokio::test]
async fn the_names_come_also_when_no_report_is_stale() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    copy(&store, 1, OTHER);
    let stub = Stub::new("live");
    let cache = Arc::new(GrantStateCache::default());
    let refresh = || cache.refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None);
    let first = refresh().await.paired;
    let second = refresh().await.paired;
    assert_eq!(stub.asked().len(), 1);
    assert_eq!(second[OTHER], fingerprint(OTHER));
    assert_eq!(first, second);
}

#[tokio::test]
async fn a_refresh_splits_more_than_the_maximum_records_for_one_computer() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    for n in 0..=MAX_GRANT_STATE_RECORDS as u16 {
        copy(&store, n, OTHER);
    }
    let stub = Stub::new("held");
    let reports = Arc::new(GrantStateCache::default())
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None)
        .await
        .reports;
    let mut sizes: Vec<usize> = stub.asked().iter().map(|(_, ids)| ids.len()).collect();
    sizes.sort();
    assert_eq!(sizes, [1, MAX_GRANT_STATE_RECORDS]);
    assert_eq!(reports.len(), MAX_GRANT_STATE_RECORDS + 1);
}

#[tokio::test]
async fn nothing_is_asked_before_the_catch_up_completes() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, false);
    copy(&store, 1, OTHER);
    let stub = Stub::new("live");
    let reports = Arc::new(GrantStateCache::default())
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None)
        .await
        .reports;
    assert!(stub.asked().is_empty());
    assert!(reports.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_listing_waits_up_to_the_limit_and_keeps_a_later_answer_for_the_next_one() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    let in_time = copy(&store, 1, OTHER);
    let late = copy(&store, 2, THIRD);
    let limit = Duration::from_millis(GRANT_STATE_WAIT_LIMIT_MS);
    let stub = Arc::new(Stub {
        state: "live",
        delay: BTreeMap::from([
            (fingerprint(OTHER), limit - Duration::from_millis(1)),
            (fingerprint(THIRD), limit + Duration::from_millis(1)),
        ]),
        asked: Mutex::default(),
    });
    let cache = Arc::new(GrantStateCache::default());
    let started = tokio::time::Instant::now();
    let reports = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock(), None)
        .await
        .reports;
    assert_eq!(started.elapsed(), limit);
    assert!(reports.contains_key(&copy_key(OTHER, &in_time)));
    assert!(!reports.contains_key(&copy_key(THIRD, &late)));

    // The late answer still arrives and is stored; the next listing uses it unasked.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(cache.reports().contains_key(&copy_key(THIRD, &late)));
    let next = Stub::new("live");
    let reports = cache
        .refresh(Arc::clone(&store), asker(&next), fixed_clock(), None)
        .await
        .reports;
    assert!(next.asked().is_empty());
    assert!(reports.contains_key(&copy_key(THIRD, &late)));
}

fn home(store: &Arc<EncryptedStore>, paired: Option<&str>) -> HomeVault {
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(store),
        Vec::new(),
        Arc::new(NoHttp),
    ));
    let devices = match paired {
        Some(fingerprint) => {
            json!({"devices": [{"class": "computer", "fingerprint": fingerprint, "pairing_id": "pair-1"}]})
        }
        None => json!({"devices": []}),
    };
    HomeVault::new(engine)
        .with_secret_clock(Arc::new(|| NOW))
        .with_callosum_stub(Arc::new(move |method: &str| {
            (method == "callosum.paired_devices_read").then(|| devices.clone())
        }))
}

async fn ask(home: &HomeVault, member: &str, params: Value) -> Result<Value, String> {
    match home.serve(member, OP_SECRET_GRANT_STATES, &params).await {
        HomeAnswer::Reply(reply) => Ok(reply),
        HomeAnswer::InvalidParams(detail) => Err(detail),
    }
}

#[tokio::test]
async fn only_a_currently_paired_computer_learns_this_computers_grant_states() {
    let (_root, store) = store();
    seed::switched(&store, FLEET, true);
    seed::agent_secret(&store, "sample", INCARNATION, &scope());
    let own = seed::accept_secret_grant(
        &store,
        FLEET,
        seed::agent_grant_input(&id(7), MACHINE, "sample", &scope(), "agent_a", false, None),
        1,
        INCARNATION,
    );
    let theirs = copy(&store, 8, OTHER);
    let asker = format!("{MEMBER_ID_PREFIX}{OTHER}");
    let params = json!({"records": [record(&own), record(&theirs)]});
    let not_found = json!({"error": {"code": "not_found", "class": "permanent"}});

    // Not paired now, or not a computer member at all: the uniform refusal.
    let unpaired = home(&store, None);
    unpaired.set_fleet_machine(MACHINE);
    assert_eq!(
        ask(&unpaired, &asker, params.clone()).await.unwrap(),
        not_found
    );
    let paired = home(&store, Some(OTHER));
    paired.set_fleet_machine(MACHINE);
    for member in ["callosum-self", "fed-computer:not-hex"] {
        assert_eq!(
            ask(&paired, member, params.clone()).await.unwrap(),
            not_found,
            "{member}"
        );
    }
    // The pairing check comes before the request is read.
    assert_eq!(
        ask(&unpaired, &asker, json!({"bad": true})).await.unwrap(),
        not_found
    );
    assert!(ask(&paired, &asker, json!({"bad": true})).await.is_err());

    assert_eq!(
        ask(&paired, &asker, params.clone()).await.unwrap(),
        json!({"states": [
            {"grant_id": own.id, "record_digest": own.digest, "state": "live", "local": true},
            {"grant_id": theirs.id, "record_digest": theirs.digest, "state": "absent"},
        ]})
    );
    // Without its machine id the vault places no grant on itself.
    let unplaced = home(&store, Some(OTHER));
    assert_eq!(
        ask(&unplaced, &asker, params).await.unwrap()["states"][0]["state"],
        "absent"
    );
}
