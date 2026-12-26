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
    let (reports, _) = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock())
        .await;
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
            .refresh(Arc::clone(&store), asker(&again), fixed_clock())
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
    let (reports, paired) = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock())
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
    let refresh = || cache.refresh(Arc::clone(&store), asker(&stub), fixed_clock());
    let (_, first) = refresh().await;
    let (_, second) = refresh().await;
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
    let (reports, _) = Arc::new(GrantStateCache::default())
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock())
        .await;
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
    let (reports, _) = Arc::new(GrantStateCache::default())
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock())
        .await;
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
    let (reports, _) = cache
        .refresh(Arc::clone(&store), asker(&stub), fixed_clock())
        .await;
    assert_eq!(started.elapsed(), limit);
    assert!(reports.contains_key(&copy_key(OTHER, &in_time)));
    assert!(!reports.contains_key(&copy_key(THIRD, &late)));

    // The late answer still arrives and is stored; the next listing uses it unasked.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(cache.reports().contains_key(&copy_key(THIRD, &late)));
    let next = Stub::new("live");
    let (reports, _) = cache
        .refresh(Arc::clone(&store), asker(&next), fixed_clock())
        .await;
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
