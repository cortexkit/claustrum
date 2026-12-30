use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::{cell::Cell, future::ready};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{Action, Decision, GrantInput, ResourceKind, SubjectKind};
use cortexkit_fleet_records::{
    self as records, Cancel, Computers, DeviceKey, Record, Revoke, Signer,
};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};

use crate::{
    agent_policy::github_vocabulary::{V1, V1_1},
    contract::STORAGE_NAMESPACE,
    test_support::{fleet_records as fixtures, TestTempDir},
    CredentialKind, MasterKey, VaultRecord,
};

const MACHINE: &str = "deadbeef100000000000000000000000";
const OTHER: &str = "deadbeef200000000000000000000000";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FLEET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const AGENT: &str = "agent_example_a";

pub(super) fn rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    rig_at_schema(None)
}

fn rig_at_schema(version: Option<u32>) -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!(
        "apply-core-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let dir = TestTempDir::new(&name);
    let storage = StorageDescriptor {
        module_id: name,
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir
                .canonicalize()
                .unwrap()
                .join("store.db")
                .to_str()
                .unwrap()
                .into(),
        },
    };
    let master = MasterKey::from_bytes([61; 32]);
    let sqlite = match version {
        Some(version) => {
            let sqlite = open_sqlite(&storage).unwrap();
            crate::store::migrate_through_for_test(&sqlite, version).unwrap();
            sqlite
        }
        None => {
            let sqlite = crate::test_support::open_ready_sqlite(&storage).unwrap();
            EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
            sqlite
        }
    };
    let store = EncryptedStore::open(sqlite, master).unwrap();
    (dir, storage, store)
}

fn reopen(descriptor: &StorageDescriptor) -> EncryptedStore {
    EncryptedStore::open(
        open_sqlite(descriptor).unwrap(),
        MasterKey::from_bytes([61; 32]),
    )
    .unwrap()
}

fn fleet(store: &EncryptedStore, current: &str) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0) \
         ON CONFLICT(name) DO UPDATE SET value = excluded.value", [current],
    )
        })
        .unwrap();
}

fn ready_fleet(store: &EncryptedStore, current: &str) {
    fleet(store, current);
    store.fleet_records_caught_up(current, 0).unwrap();
}

fn submit_test_book(store: &EncryptedStore, fields: Value) {
    use crate::store::fleet_guard_state::GuardBook;

    let mut body = json!({"box_id": "test", "devices": [], "computers": []});
    body.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let book = GuardBook::decode(&body, "test").unwrap();
    store
        .prepare_fleet_guard_startup(true, || store.retry_fleet_guard_mark())
        .unwrap();
    store
        .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
        .unwrap();
}

fn app(store: &EncryptedStore, slug: &str, id: &str, agent: Option<&str>) {
    let credential_id = format!("github_app:{slug}");
    if store.meta(&credential_id).is_err() {
        let record = VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None);
        store.create(&credential_id, &record).unwrap();
    }
    // Only the non-secret attestation columns are relevant to apply.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
        "UPDATE credentials SET github_app_id = ?2, github_app_agent = ?3, github_app_slug = ?4, \
             github_app_created_at_ms = CASE WHEN ?3 IS NOT NULL THEN 0 END WHERE credential_id = ?1",
        rusqlite::params![credential_id, id, agent, slug],
    )
        })
        .map(|count| assert_eq!(count, 1))
        .unwrap();
}

fn seed_unchecked_action_label(store: &EncryptedStore, grant: &Record, action: &str) {
    // Earlier vaults could accept an action before its display label was known.
    let updated = store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_grant_rows SET actions = (SELECT json_group_array(json(
                 CASE WHEN json_extract(value, '$.id') = ?2
                      THEN json_set(value, '$.label', 'wrong label', '$.checked', json('false'))
                      ELSE value END)) FROM json_each(actions)) WHERE grant_id = ?1",
                rusqlite::params![record_key(grant).id, action],
            )
        })
        .unwrap();
    assert_eq!(updated, 1);
}

struct Book<'a> {
    keys: Vec<DeviceKey>,
    calls: &'a Cell<usize>,
}

impl KeyBook for Book<'_> {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.calls.set(self.calls.get() + 1);
        self.keys
            .iter()
            .find(|k| records::fingerprint(&k.public_key) == fingerprint)
            .cloned()
    }
    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        self.calls.set(self.calls.get() + 1);
        Vec::new()
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

fn public(key: &SigningKey, removed_after: Option<u64>) -> DeviceKey {
    DeviceKey {
        public_key: key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        registered_at_ms: 0,
        removed_after,
    }
}

fn device(key: &SigningKey) -> Signer {
    Signer::Device {
        fingerprint: records::fingerprint(&public(key, None).public_key),
    }
}

fn key_snapshot(now: u64) -> KeyBookSnapshot {
    KeyBookSnapshot {
        devices: crate::store::fleet_records::DeviceSnapshot {
            devices: vec![],
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: now,
    }
}

#[derive(Default)]
struct Reports(Mutex<Vec<FleetReport>>);

impl Reports {
    fn sent(&self) -> MutexGuard<'_, Vec<FleetReport>> {
        self.0.lock().unwrap()
    }
}

impl ReportSink for Reports {
    fn enqueue(&self, report: FleetReport) {
        self.sent().push(report);
    }
}

use fixtures::{action, signed};

#[path = "delivery_tests.rs"]
mod delivery_tests;
#[path = "group_tests.rs"]
mod group_tests;
#[path = "holder_tests.rs"]
mod holder_tests;
#[path = "inventory_tests.rs"]
mod inventory_tests;
#[path = "list_tests.rs"]
mod list_tests;
#[path = "record_sign_tests.rs"]
mod record_sign_tests;
#[path = "secret_delivery_tests.rs"]
mod secret_delivery_tests;
#[path = "suppression_tests.rs"]
mod suppression_tests;
#[path = "vectors.rs"]
mod vectors;

fn grant_input(n: u8) -> GrantInput {
    fixtures::grant_input(id(n), MACHINE)
}

fn id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

fn grant(input: GrantInput, issued: u64, until: u64) -> (Record, Vec<u8>) {
    fixtures::grant(input, FLEET, issued, until)
}

fn revoke(n: u8, issued: u64, cancels: Vec<Cancel>) -> Record {
    Record::Revoke(Revoke {
        id: id(n),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: Computers::Fleet,
        issued_at_ms: issued,
        cancels,
    })
}

fn cancel(n: u8) -> Cancel {
    Cancel::Grant {
        grant_id: id(n),
        row_key: None,
        action_id: None,
    }
}

fn record_key(record: &Record) -> RecordKey {
    RecordKey {
        id: match record {
            Record::Grant(g) => g.id.clone(),
            Record::Revoke(r) => r.id.clone(),
            Record::Deny(d) => d.id.clone(),
            _ => panic!(),
        },
        digest: records::fingerprint(&record.canonical_bytes().unwrap()),
    }
}

fn reason(code: &'static str) -> Option<String> {
    Some(code.into())
}

async fn unexpected_keybook() -> Option<Book<'static>> {
    panic!("a reply-only refusal or replay must not load a KeyBook")
}

async fn deliver(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    now: u64,
    book: &Book<'_>,
    reports: &dyn ReportSink,
) -> RecordAnswer {
    guard
        .deliver(
            store,
            bytes,
            || now,
            ready(Some(Book {
                keys: book.keys.clone(),
                calls: book.calls,
            })),
            reports,
        )
        .await
        .unwrap()
}

#[test]
fn desktop_key_recounts_after_last_seen_without_verifying_pre_removal_grants() {
    use crate::store::fleet_records::{DesktopKeyChange, DeviceSnapshot, LocalDeviceObservation};

    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let public = public(&secret, None).public_key;
    let fingerprint = records::fingerprint(&public);
    let mut snapshot = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: Vec::new(),
            own_apps: Vec::new(),
            self_app: Some(LocalDeviceObservation {
                approval_key_fingerprint: fingerprint.clone(),
                fleet_since_ms: 10,
            }),
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: Vec::new(),
        observed_at_ms: 20,
    };
    let register = |snapshot: &KeyBookSnapshot| {
        let (proved, keys) = snapshot
            .change_desktop_key(
                &store,
                Some(&guard),
                DesktopKeyChange::Register(&public),
                || 102,
            )
            .unwrap();
        assert!(proved);
        keys
    };
    assert_eq!(
        register(&snapshot)
            .device(&fingerprint)
            .unwrap()
            .registered_at_ms,
        10
    );
    snapshot.observed_at_ms = 80;
    snapshot
        .change_desktop_key(&store, Some(&guard), DesktopKeyChange::Remove, || 100)
        .unwrap();
    snapshot.observed_at_ms = 101;
    let still_removed = register(&snapshot);
    assert_eq!(
        store.fleet_desktop_key().unwrap().as_deref(),
        Some(public.as_slice())
    );

    let verify = |keys: &FleetKeyBook, n, issued| {
        let (grant, payload) = grant(grant_input(n), issued, 200);
        let bytes = signed(&grant, Some(&payload), &device(&secret), &secret);
        records::verify(
            &bytes,
            &records::Context {
                expected_kinds: &[records::Kind::Grant],
                fleet_id: FLEET,
                machine_id: MACHINE,
                now_ms: 150,
                keys,
                first_apply: true,
            },
        )
        .map(|_| ())
    };
    assert_eq!(
        verify(&still_removed, 1, 120),
        Err(records::Refusal::SignerUnknown)
    );

    snapshot.devices.self_app.as_mut().unwrap().fleet_since_ms = 50;
    let counted_again = register(&snapshot);
    assert_eq!(
        verify(&counted_again, 2, 75),
        Err(records::Refusal::SignerRemoved)
    );
    assert_eq!(verify(&counted_again, 3, 120), Ok(()));
    assert_eq!(
        store
            .with_fleet_record_transaction(|tx| tx.removed_keys())
            .unwrap()[&fingerprint]
            .fleet_since_ms,
        10
    );

    snapshot
        .change_desktop_key(&store, Some(&guard), DesktopKeyChange::Remove, || 130)
        .unwrap();
    let history = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    assert_eq!(
        (
            history[&fingerprint].fleet_since_ms,
            history[&fingerprint].removed_at_ms
        ),
        (50, 130)
    );
}

fn result(report: &FleetReport, fleet_id: &str) -> ResultRecord {
    ResultRecord {
        fleet_id: fleet_id.into(),
        record_id: report.key.id.clone(),
        record_digest: report.key.digest.clone(),
        machine_id: MACHINE.into(),
        guard: "claustrum".into(),
        state: report.answer.state,
        reason: report.answer.reason.clone(),
        superseded_by: report.answer.superseded_by.clone(),
        revision: 1,
        at_ms: 10,
    }
}

fn record_sign_input(record: &Record) -> String {
    URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap())
}

fn unreported_result() -> ResultRecord {
    ResultRecord {
        fleet_id: FLEET.into(),
        record_id: id(1),
        record_digest: "22".repeat(32),
        machine_id: MACHINE.into(),
        guard: "claustrum".into(),
        state: State::Applied,
        reason: None,
        superseded_by: None,
        revision: 1,
        at_ms: 10,
    }
}

#[test]
fn record_sign_checks_decode_kind_and_result_fleet_machine_report_in_order() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let refuse = |input: &str| sign_record(&store, Some(&guard), input, 20).unwrap_err();
    let check = |record, code| {
        assert_eq!(
            refuse(&record_sign_input(&record)),
            RecordSignRefusal {
                code,
                class: "permanent"
            }
        );
    };

    let mut noncanonical = Record::Result(unreported_result())
        .canonical_bytes()
        .unwrap();
    noncanonical.push(b' ');
    for input in [
        "!".to_owned(),
        URL_SAFE_NO_PAD.encode(b"{}"),
        URL_SAFE_NO_PAD.encode(noncanonical),
    ] {
        assert_eq!(refuse(&input).code, "record_invalid");
    }
    let (grant, _) = grant(grant_input(1), 10, 100);
    check(grant, "record_kind_not_signable");

    let mut result = unreported_result();
    result.machine_id = OTHER.into();
    check(Record::Result(result.clone()), "no_current_fleet");
    assert_eq!(
        sign_record(
            &store,
            None,
            &record_sign_input(&Record::Result(result.clone())),
            20
        )
        .unwrap_err()
        .code,
        "no_current_fleet",
    );

    fleet(&store, FLEET_B);
    check(Record::Result(result.clone()), "fleet_mismatch");

    fleet(&store, FLEET);
    check(Record::Result(result.clone()), "machine_mismatch");
    result.machine_id = MACHINE.into();
    check(Record::Result(result.clone()), "result_not_reported");
    assert_eq!(
        sign_record(
            &store,
            None,
            &record_sign_input(&Record::Result(result)),
            20
        )
        .unwrap_err(),
        RecordSignRefusal {
            code: "machine_id_unavailable",
            class: "transient"
        },
    );
}

#[tokio::test]
async fn record_sign_binds_the_last_claustrum_report_under_the_current_fleet() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let bytes = signed(
        &revoke(2, 10, vec![cancel(1)]),
        None,
        &device(&secret),
        &secret,
    );
    let calls = Cell::new(0);
    let mut book = Book {
        keys: vec![],
        calls: &calls,
    };
    deliver(&guard, &store, &bytes, 20, &book, &reports).await;
    let first = result(&reports.sent()[0], FLEET);
    assert_eq!(first.reason.as_deref(), Some("signer_unknown"));
    let sign = |result| {
        sign_record(
            &store,
            Some(&guard),
            &record_sign_input(&Record::Result(result)),
            20,
        )
    };
    assert!(sign(first.clone()).is_ok());
    let assert_unreported =
        |result| assert_eq!(sign(result).unwrap_err().code, "result_not_reported");
    assert_unreported(ResultRecord {
        reason: reason("guard_unavailable"),
        ..first.clone()
    });

    book.keys.push(public(&secret, None));
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports).await,
        applied()
    );
    let latest = result(&reports.sent()[1], FLEET);
    assert!(sign(ResultRecord {
        revision: 4,
        at_ms: 25,
        ..latest.clone()
    })
    .is_ok());
    assert_unreported(first);
    assert_unreported(ResultRecord {
        record_id: id(3),
        ..latest.clone()
    });
    assert_unreported(ResultRecord {
        record_digest: "33".repeat(32),
        ..latest.clone()
    });
    assert_unreported(ResultRecord {
        state: State::Expired,
        ..latest.clone()
    });

    app(&store, "demo", "20418", Some(AGENT));
    let (older, payload) = grant(grant_input(10), 10, 100);
    let older_key = record_key(&older);
    let signer = device(&secret);
    let bytes = signed(&older, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 22, &book, &reports).await,
        applied()
    );
    let mut replacement = grant_input(11);
    replacement.replaces = vec![id(10)];
    let (record, payload) = grant(replacement, 11, 100);
    let bytes = signed(&record, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 23, &book, &reports).await,
        applied()
    );
    let superseded = result(
        reports
            .sent()
            .iter()
            .rev()
            .find(|r| r.key == older_key)
            .unwrap(),
        FLEET,
    );
    assert_eq!(superseded.superseded_by, Some(id(11)));
    assert!(sign(superseded.clone()).is_ok());
    assert_unreported(ResultRecord {
        superseded_by: Some(id(12)),
        ..superseded
    });

    fleet(&store, FLEET_B);
    assert_eq!(sign(latest.clone()).unwrap_err().code, "fleet_mismatch");
    assert_unreported(ResultRecord {
        fleet_id: FLEET_B.into(),
        ..latest
    });
}

#[test]
fn record_sign_verifies_as_a_computer_result_and_requires_its_audit_append() {
    use crate::{fleet::RECORD_KEY_ID, signing::ed25519_public_bytes};

    struct Computer([u8; 32]);
    impl KeyBook for Computer {
        fn device(&self, _: &str) -> Option<DeviceKey> {
            None
        }
        fn computer(&self, machine: &str) -> Vec<[u8; 32]> {
            assert_eq!(machine, MACHINE);
            vec![self.0]
        }
    }

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let result = ResultRecord {
        guard: "subc".into(),
        ..unreported_result()
    };
    let record = Record::Result(result.clone());
    let canonical = record.canonical_bytes().unwrap();
    let input = record_sign_input(&record);
    let sign = || sign_record(&store, Some(&guard), &input, 20);
    let mut key = store.get(RECORD_KEY_ID).unwrap();
    let public = ed25519_public_bytes(std::str::from_utf8(key.payload.expose()).unwrap()).unwrap();
    let before = store.read_audit(None).unwrap().len();
    assert!(sign().is_ok());
    assert_eq!(store.read_audit(None).unwrap().len(), before);

    key.audit_each_signature = true;
    store.replace_envelope_for_test(RECORD_KEY_ID, key);
    let signed = sign().unwrap();
    assert_eq!(
        signed.signer,
        Signer::Computer {
            box_id: MACHINE.into()
        }
    );
    let container = serde_json::to_vec(
        &serde_json::json!({"record":record,"signature":signed.signature_b64url}),
    )
    .unwrap();
    assert_eq!(
        records::result::verify(
            &container,
            &records::result::ResultContext {
                fleet_id: FLEET,
                machine_id: MACHINE,
                expected_guard: "subc",
                now_ms: 20,
                keys: &Computer(public),
                record_id: &result.record_id,
                record_digest: &result.record_digest,
            }
        )
        .unwrap(),
        result
    );

    let audit = store.read_audit(None).unwrap();
    assert_eq!(audit.len(), before + 1);
    let row = audit.iter().find(|row| row.op == "sign").unwrap();
    assert_eq!(row.actor, "reserved:callosum");
    assert_eq!(row.credential_id.as_deref(), Some(RECORD_KEY_ID));
    assert_eq!(
        row.payload_hash.as_deref(),
        Some(records::fingerprint(&canonical).as_str())
    );

    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "CREATE TRIGGER reject_sign_audit BEFORE INSERT ON audit_log WHEN NEW.op = 'sign' \
         BEGIN SELECT RAISE(ABORT, 'signature audit unavailable'); END;",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        sign().unwrap_err(),
        RecordSignRefusal {
            code: "store_error",
            class: "transient"
        }
    );
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn wire_contract_result_states_match_the_pinned_crate() {
    let contract = include_str!("../../../../docs/wire-contract-v1.md");
    let documented = contract
        .lines()
        .find(|line| line.starts_with("Result states (from "))
        .expect("the fleet-guard result vocabulary is documented");
    let names = documented.split('`').skip(3).step_by(2).collect::<Vec<_>>();
    let states = [
        State::Applied,
        State::AppliedOverridden,
        State::Waiting,
        State::Refused,
        State::Expired,
        State::Removed,
        State::Superseded,
    ];
    assert_eq!(
        serde_json::to_value(states).unwrap(),
        serde_json::json!(names)
    );
}

#[test]
fn peer_keybook_keeps_only_previously_seen_keys_of_still_listed_computers() {
    use crate::store::fleet_records::{DeviceSnapshot, PeerKey};
    use std::collections::BTreeSet;

    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let paired = BTreeSet::from([OTHER.to_string()]);
    let observe = |boxes: &BTreeSet<String>, versions: &[PeerKey], now| {
        KeyBookSnapshot {
            devices: DeviceSnapshot {
                devices: Vec::new(),
                own_apps: Vec::new(),
                self_app: None,
                removed_from_account: false,
                left_out: Default::default(),
            },
            paired_boxes: boxes.clone(),
            peer_versions: versions.to_vec(),
            observed_at_ms: now,
        }
        .reconcile(&store, &guard)
        .unwrap()
    };
    let peer = |byte, first_seen_at_ms| PeerKey {
        box_id: OTHER.into(),
        public_key: [byte; 32],
        first_seen_at_ms,
    };
    assert_eq!(
        observe(&paired, &[peer(1, 10)], 10).computer(OTHER),
        vec![[1; 32]]
    );
    assert_eq!(
        observe(&paired, &[peer(2, 20)], 20).computer(OTHER),
        vec![[1; 32], [2; 32]]
    );
    assert!(observe(&BTreeSet::new(), &[], 25)
        .computer(OTHER)
        .is_empty());
    assert_eq!(
        observe(&paired, &[peer(2, 30)], 30).computer(OTHER),
        vec![[1; 32], [2; 32]]
    );
}

#[test]
fn result_mapping_matches_pinned_validator() {
    let key = RecordKey {
        id: id(1),
        digest: "22".repeat(32),
    };
    for (code, state, report_reason) in [
        (None, State::Applied, None),
        (
            Some("vocabulary_unknown"),
            State::Waiting,
            Some("guard_unavailable"),
        ),
        (
            Some("keybook_unavailable"),
            State::Waiting,
            Some("guard_unavailable"),
        ),
        (
            Some("answer_pending"),
            State::Waiting,
            Some("guard_unavailable"),
        ),
        (
            Some("signer_unknown"),
            State::Waiting,
            Some("signer_unknown"),
        ),
        (
            Some("signer_removed"),
            State::Refused,
            Some("signer_removed"),
        ),
        (
            Some("subject_unknown"),
            State::Refused,
            Some("subject_unknown"),
        ),
        (
            Some("holder_not_bound"),
            State::Refused,
            Some("holder_not_bound"),
        ),
        (
            Some("no_current_fleet"),
            State::Refused,
            Some("no_current_fleet"),
        ),
        (
            Some("fleet_mismatch"),
            State::Refused,
            Some("fleet_mismatch"),
        ),
        (
            Some("display_mismatch"),
            State::Refused,
            Some("display_mismatch"),
        ),
        (Some("window_ended"), State::Refused, Some("window_ended")),
        (Some("not_prepared"), State::Refused, Some("not_prepared")),
        (Some("cancelled"), State::Removed, None),
        (Some("expired"), State::Expired, None),
        (Some("replaced"), State::Superseded, None),
    ] {
        let mut local = code.map_or_else(applied, answer);
        local.superseded_by = (state == State::Superseded).then(|| id(2));
        let answer = dispatch::result_answer(&local);
        assert_eq!(
            (answer.state, answer.reason.as_deref()),
            (state, report_reason),
            "{code:?}"
        );
        let record = Record::Result(result(
            &FleetReport {
                key: key.clone(),
                answer,
                seq: 1,
            },
            FLEET,
        ));
        assert_eq!(
            Record::decode(&record.canonical_bytes().unwrap()).unwrap(),
            record
        );
    }
}

#[tokio::test]
async fn cheap_checks_precede_failed_reads_and_no_fleet() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let (valid, payload) = grant(grant_input(1), 10, 100);
    let Record::Grant(shape) = valid else {
        panic!()
    };
    let mut issuer = shape.clone();
    issuer.issuer = "other".into();
    issuer.computers = Computers::Listed(vec![OTHER.into()]);
    let mut wrong_box = shape.clone();
    wrong_box.computers = Computers::Listed(vec![OTHER.into()]);
    let mut fleet_scope = shape.clone();
    fleet_scope.computers = Computers::Fleet;
    let mut wrong_label = grant_input(2);
    wrong_label.rows[0].actions[0].label = "wrong label".into();
    let (wrong_label, bad_label_payload) = grant(wrong_label, 10, 100);
    let mut bad_subject = grant_input(3);
    bad_subject.rows[0].subject.kind = SubjectKind::Connection;
    let (bad_subject, bad_subject_payload) = grant(bad_subject, 10, 100);
    let mut bad_resource = grant_input(4);
    bad_resource.rows[0].resource.as_mut().unwrap().kind = ResourceKind::Account;
    let (bad_resource, bad_resource_payload) = grant(bad_resource, 10, 100);
    let mut migration = grant_input(5);
    migration.decision = Decision::KeepExisting;
    let (migration, migration_payload) = grant(migration, 10, 100);
    app(&store, "demo", "20418", None);
    let cases = [
        (b"not json".to_vec(), "record_undecodable"),
        (
            signed(&Record::Grant(issuer), None, &signer, &secret),
            "issuer_invalid",
        ),
        (
            signed(&Record::Grant(wrong_box), None, &signer, &secret),
            "wrong_computer",
        ),
        (
            signed(&Record::Grant(fleet_scope), None, &signer, &secret),
            "grant_fleet_scope",
        ),
        (
            signed(
                &Record::Grant(shape.clone()),
                Some(&payload),
                &Signer::Computer {
                    box_id: MACHINE.into(),
                },
                &secret,
            ),
            "signer_kind_invalid",
        ),
        (
            signed(&Record::Grant(shape), Some(b"{}"), &signer, &secret),
            "payload_mismatch",
        ),
        (
            signed(&bad_subject, Some(&bad_subject_payload), &signer, &secret),
            "subject_invalid",
        ),
        (
            signed(&bad_resource, Some(&bad_resource_payload), &signer, &secret),
            "resource_invalid",
        ),
        (
            signed(&migration, Some(&migration_payload), &signer, &secret),
            "keep_existing_not_covered",
        ),
        (
            signed(&wrong_label, Some(&bad_label_payload), &signer, &secret),
            "display_mismatch",
        ),
    ];
    for current in ["", FLEET] {
        fleet(&store, current);
        for (bytes, code) in &cases {
            let reply = guard
                .deliver(&store, bytes, || 20, unexpected_keybook(), &reports)
                .await
                .unwrap();
            assert_eq!(reply.reason.as_deref(), Some(*code));
            if current == FLEET {
                crate::switch_samples::pin(
                    &format!("guard-refused-{code}"),
                    &serde_json::json!(reply),
                );
            }
        }
    }
    assert!(reports.sent().is_empty());
    assert!(guard.records_held(&store, 20).unwrap().is_empty());
}

#[tokio::test]
async fn cancellation_and_replacement_dispatch_changed_answers_during_delivery() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    for n in [1, 2] {
        let (record, payload) = grant(grant_input(n), 10, 100);
        let bytes = signed(&record, Some(&payload), &signer, &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, 20, &book, &reports).await,
            applied()
        );
    }
    reports.sent().clear();
    let removal = revoke(3, 21, vec![cancel(1)]);
    let bytes = signed(&removal, None, &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports).await,
        applied()
    );
    assert!(reports
        .sent()
        .iter()
        .any(|r| r.key.id == id(1) && r.answer.state == State::Removed));

    reports.sent().clear();
    let mut input = grant_input(4);
    input.replaces.push(id(2));
    let (replacement, payload) = grant(input, 22, 100);
    let bytes = signed(&replacement, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 22, &book, &reports).await,
        applied()
    );
    assert!(reports.sent().iter().any(|r| {
        r.key.id == id(2)
            && r.answer.state == State::Superseded
            && r.answer.superseded_by.as_deref() == Some(id(4).as_str())
    }));
}

#[tokio::test]
async fn peer_signed_revoke_replay_uses_a_key_learned_after_delivery() {
    use crate::store::fleet_records::{DeviceSnapshot, PeerKey};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let record = revoke(1, 10, vec![cancel(2)]);
    let signer = Signer::Computer {
        box_id: OTHER.into(),
    };
    let signature = pair.sign(&records::signing_input(&record, &signer));
    let bytes = records::encode_container(&record, &signer, signature.as_ref(), None).unwrap();
    let mut snapshot = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: Vec::new(),
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: [OTHER.into()].into(),
        peer_versions: Vec::new(),
        observed_at_ms: 20,
    };
    let reconcile = |s: &KeyBookSnapshot| Some(s.reconcile(&store, &guard).unwrap());
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 20, ready(reconcile(&snapshot)), &reports)
            .await
            .unwrap(),
        answer("signer_unknown")
    );
    let key = record_key(&record);
    snapshot.observed_at_ms = 21;
    snapshot.peer_versions.push(PeerKey {
        box_id: OTHER.into(),
        public_key: pair.public_key().as_ref().try_into().unwrap(),
        first_seen_at_ms: 21,
    });
    let learned = reconcile(&snapshot);
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().phase,
        RecordPhase::Held
    );
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 22, ready(learned), &reports)
            .await
            .unwrap(),
        applied()
    );
    let sent = reports.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].answer, answer("signer_unknown"));
    assert_eq!(sent[1].key, key);
    assert_eq!(sent[1].answer, applied());
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().phase,
        RecordPhase::Accepted
    );
}

#[tokio::test]
async fn vocabulary_withdrawal_suspends_correct_labels_but_does_not_clear_final_mismatch() {
    let v1_only = Box::leak(Box::new(Vocabulary::new(&[V1])));
    for accepted_before_withdrawal in [false, true] {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let mut guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let calls = Cell::new(0);
        let empty = Book {
            keys: vec![],
            calls: &calls,
        };
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &calls,
        };
        let current_action = action("github.actions.job_log", "v1.1");
        let mut wrong = grant_input(1);
        wrong.rows[0].actions = vec![Action {
            label: "wrong label".into(),
            ..current_action.clone()
        }];
        let (wrong, wrong_payload) = grant(wrong, 10, 100);
        let wrong_bytes = signed(&wrong, Some(&wrong_payload), &signer, &secret);
        guard.vocabulary = v1_only;
        assert_eq!(
            deliver(&guard, &store, &wrong_bytes, 20, &empty, &reports).await,
            answer("signer_unknown")
        );
        guard.vocabulary = &DEFAULT_GITHUB_VOCABULARY;
        assert_eq!(
            deliver(&guard, &store, &wrong_bytes, 21, &book, &reports).await,
            answer("display_mismatch")
        );

        let mut correct = grant_input(2);
        correct.rows[0].actions = vec![current_action];
        let (record, payload) = grant(correct, 11, 100);
        let bytes = signed(&record, Some(&payload), &signer, &secret);
        let before = if accepted_before_withdrawal {
            deliver(&guard, &store, &bytes, 22, &book, &reports).await
        } else {
            deliver(&guard, &store, &bytes, 22, &empty, &reports).await
        };
        assert_eq!(
            before,
            if accepted_before_withdrawal {
                applied()
            } else {
                answer("signer_unknown")
            }
        );
        guard.vocabulary = v1_only;
        assert_eq!(
            deliver(&guard, &store, &bytes, 23, &book, &reports).await,
            answer("vocabulary_unknown")
        );
        assert_eq!(
            store
                .fleet_held_record(&record_key(&record))
                .unwrap()
                .unwrap()
                .phase,
            if accepted_before_withdrawal {
                RecordPhase::Accepted
            } else {
                RecordPhase::Held
            }
        );
        let report_count = reports.sent().len();
        let replay = if accepted_before_withdrawal {
            guard
                .deliver(&store, &bytes, || 24, unexpected_keybook(), &reports)
                .await
                .unwrap()
        } else {
            deliver(&guard, &store, &bytes, 24, &book, &reports).await
        };
        assert_eq!(replay, answer("vocabulary_unknown"));
        assert_eq!(reports.sent().len(), report_count);
        assert_eq!(
            guard
                .deliver(&store, &wrong_bytes, || 24, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            answer("display_mismatch")
        );
        assert_eq!(reports.sent().len(), report_count);
    }
}

#[tokio::test]
async fn learning_signer_and_action_activates_correct_label_and_finalizes_wrong_label() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    app(&store, "demo", "20418", Some(AGENT));
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    guard.vocabulary = Box::leak(Box::new(Vocabulary::new(&[V1])));
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let empty = Book {
        keys: vec![],
        calls: &calls,
    };
    let mut keys = Vec::new();
    for n in [1, 2] {
        let mut input = grant_input(n);
        let mut action = action("github.actions.job_log", "v1.1");
        if n == 2 {
            action.label = "wrong label".into();
        }
        input.rows[0].actions = vec![action];
        let (record, payload) = grant(input, 10, 100);
        let bytes = signed(&record, Some(&payload), &signer, &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, 20, &empty, &reports).await,
            answer("signer_unknown")
        );
        keys.push(record_key(&record));
    }

    reports.sent().clear();
    guard.vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let effective = guard
        .recheck(
            &store,
            || 21,
            Recheck::LocalChange,
            ready(Some(book)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(effective.0.len(), 1);
    assert_eq!(
        effective.0.values().next().unwrap()["github.actions.job_log"],
        [id(1)].into_iter().collect()
    );
    for (key, phase, expected) in [
        (&keys[0], RecordPhase::Accepted, applied()),
        (&keys[1], RecordPhase::Final, answer("display_mismatch")),
    ] {
        let stored = store.fleet_held_record(key).unwrap().unwrap();
        assert_eq!((stored.phase, stored.answer), (phase, expected.clone()));
        assert!(reports
            .sent()
            .iter()
            .any(|r| &r.key == key && r.answer == expected));
    }
    assert_eq!(reports.sent().len(), 2);
}

#[tokio::test]
async fn display_marked_grant_still_supersedes_its_predecessor() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    guard.vocabulary = Box::leak(Box::new(Vocabulary::new(&[V1])));
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let (original, payload) = grant(grant_input(1), 10, 100);
    let original_bytes = signed(&original, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &original_bytes, 20, &book, &reports).await,
        applied()
    );

    let mut input = grant_input(2);
    input.replaces.push(id(1));
    input.rows[0].actions = vec![action("github.actions.job_log", "v1.1")];
    let (replacement, payload) = grant(input, 21, 100);
    let replacement_bytes = signed(&replacement, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &replacement_bytes, 21, &book, &reports).await,
        answer("vocabulary_unknown")
    );

    guard.vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    assert_eq!(
        deliver(&guard, &store, &replacement_bytes, 21, &book, &reports).await,
        applied()
    );
    seed_unchecked_action_label(&store, &replacement, "github.actions.job_log");
    let effect = guard
        .recheck(
            &store,
            || 22,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(effect, EffectiveSet::default());
    assert_eq!(
        store
            .fleet_held_record(&record_key(&replacement))
            .unwrap()
            .unwrap()
            .answer,
        answer("display_mismatch")
    );
    let expected = RecordAnswer {
        superseded_by: Some(id(2)),
        ..answer("replaced")
    };
    assert_eq!(
        guard
            .deliver(
                &store,
                &original_bytes,
                || 23,
                unexpected_keybook(),
                &reports
            )
            .await
            .unwrap(),
        expected
    );
    let grants = store
        .with_fleet_record_transaction(|tx| tx.accepted_grants(FLEET))
        .unwrap();
    assert!(grants
        .iter()
        .any(|grant| grant.key == record_key(&replacement) && grant.display_mismatch));
}

#[tokio::test]
async fn accepted_grant_replays_after_desktop_key_replacement_without_reverification() {
    use crate::store::fleet_records::{DesktopKeyChange, DeviceSnapshot, LocalDeviceObservation};

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let register = |secret: &SigningKey, when| {
        let public = public(secret, None).public_key;
        let snapshot = KeyBookSnapshot {
            devices: DeviceSnapshot {
                devices: vec![],
                own_apps: Vec::new(),
                self_app: Some(LocalDeviceObservation {
                    approval_key_fingerprint: records::fingerprint(&public),
                    fleet_since_ms: when,
                }),
                removed_from_account: false,
                left_out: Default::default(),
            },
            paired_boxes: Default::default(),
            peer_versions: vec![],
            observed_at_ms: when,
        };
        let (proved, keys) = snapshot
            .change_desktop_key(
                &store,
                Some(&guard),
                DesktopKeyChange::Register(&public),
                || when,
            )
            .unwrap();
        assert!(proved);
        keys
    };
    let old = key(3);
    let signer = device(&old);
    let (record, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&record, Some(&payload), &signer, &old);
    assert_eq!(
        guard
            .deliver(
                &store,
                &bytes,
                || 20,
                ready(Some(register(&old, 5))),
                &reports
            )
            .await
            .unwrap(),
        applied()
    );

    let new = key(4);
    let current_book = register(&new, 25);
    let (fresh, payload) = grant(grant_input(2), 22, 100);
    let fresh_bytes = signed(&fresh, Some(&payload), &signer, &old);
    assert_eq!(
        guard
            .deliver(
                &store,
                &fresh_bytes,
                || 27,
                ready(Some(current_book)),
                &reports
            )
            .await
            .unwrap(),
        answer("signer_removed")
    );

    let accepted = store
        .fleet_held_record(&record_key(&record))
        .unwrap()
        .unwrap();
    let report_count = reports.sent().len();
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 101, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        applied()
    );
    assert_eq!(
        store.fleet_held_record(&record_key(&record)).unwrap(),
        Some(accepted)
    );
    let sent = reports.sent();
    assert_eq!(sent.len(), report_count + 1);
    assert_eq!(sent[report_count].key, record_key(&record));
    assert_eq!(sent[report_count].answer, applied());
}

#[tokio::test]
async fn invalid_issuer_revoke_redelivery_is_reply_only() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let Record::Revoke(mut removal) = revoke(2, 20, vec![cancel(1)]) else {
        unreachable!();
    };
    removal.issuer = "other".into();
    let record = Record::Revoke(removal);
    let bytes = signed(&record, None, &device(&secret), &secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };

    for now in [20, 21] {
        assert_eq!(
            deliver(&guard, &store, &bytes, now, &book, &reports).await,
            answer("issuer_invalid")
        );
        assert!(reports.sent().is_empty());
        assert!(store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .is_none());
    }
    assert_eq!(calls.get(), 0);
}

#[tokio::test]
async fn device_revoke_issued_before_removal_cancels_an_applied_grant() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(4);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let mut book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let (record, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&record, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );

    let removal = revoke(2, 20, vec![cancel(1)]);
    let removal_bytes = signed(&removal, None, &signer, &secret);
    book.keys = vec![public(&secret, Some(21))];
    assert_eq!(
        deliver(&guard, &store, &removal_bytes, 22, &book, &reports).await,
        applied()
    );
    let stored = store
        .fleet_held_record(&record_key(&record))
        .unwrap()
        .unwrap();
    assert_eq!(stored.phase, RecordPhase::Accepted);
    assert_eq!(stored.answer, answer("cancelled"));
    assert_eq!(
        guard
            .recheck(
                &store,
                || 22,
                Recheck::LocalChange,
                unexpected_keybook(),
                &reports
            )
            .await
            .unwrap(),
        EffectiveSet::default()
    );
}

/// The clock of the phone that took the permission away may be wrong.
#[tokio::test]
async fn a_removal_counts_at_once_when_it_is_dated_up_to_48_hours_ahead() {
    const HOURS_48: u64 = 48 * 60 * 60 * 1000;
    for (ahead, counts) in [(HOURS_48, true), (HOURS_48 + 1, false)] {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &Cell::new(0),
        };
        let (allowed, payload) = grant(grant_input(1), 10, 100);
        let bytes = signed(&allowed, Some(&payload), &signer, &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, 20, &book, &reports).await,
            applied()
        );
        let removal = revoke(2, 20 + ahead, vec![cancel(1)]);
        let removal = signed(&removal, None, &signer, &secret);
        let answered = deliver(&guard, &store, &removal, 20, &book, &reports).await;
        let held = store.fleet_held_record(&record_key(&allowed)).unwrap();
        let allowed_now = held.unwrap().answer;
        if counts {
            assert_eq!(answered, applied());
            assert_eq!(allowed_now, answer("cancelled"));
        } else {
            assert_eq!(answered.reason, reason("issued_in_future"));
            assert_eq!(allowed_now, applied());
        }
    }
}

#[tokio::test]
async fn fleet_scoped_grant_is_refused_even_for_an_uninstalled_app() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(5);
    let (Record::Grant(mut scoped), payload) = grant(grant_input(1), 10, 100) else {
        unreachable!();
    };
    scoped.computers = Computers::Fleet;
    let record = Record::Grant(scoped);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);

    assert_eq!(
        guard
            .deliver(&store, &bytes, || 20, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("grant_fleet_scope")
    );
    assert!(reports.sent().is_empty());
    assert!(store
        .fleet_held_record(&record_key(&record))
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn grant_waits_for_the_app_then_its_holder_then_known_vocabulary() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(6);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let mut input = grant_input(1);
    input.rows[0].actions[0].definition_digest = "11".repeat(32);
    let (record, payload) = grant(input, 10, 100);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);

    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports).await,
        answer("subject_unknown")
    );
    for (attested_agent, expected) in [
        (None, "holder_not_bound"),
        (Some(AGENT), "vocabulary_unknown"),
    ] {
        app(&store, "demo", "20418", attested_agent);
        assert_eq!(
            deliver(&guard, &store, &bytes, 20, &book, &reports).await,
            answer(expected)
        );
        assert_eq!(
            store
                .fleet_held_record(&record_key(&record))
                .unwrap()
                .unwrap()
                .phase,
            RecordPhase::Held
        );
    }
    let sent = reports.sent();
    let actual: Vec<_> = sent
        .iter()
        .map(|report| (report.answer.state, report.answer.reason.as_deref()))
        .collect();
    assert_eq!(
        actual,
        [
            (State::Refused, Some("subject_unknown")),
            (State::Refused, Some("holder_not_bound")),
            (State::Waiting, Some("guard_unavailable")),
        ]
    );
}

#[tokio::test]
async fn fleet_round_trip_after_restart_reports_current_fleet_and_merges_signed_histories() {
    let (_dir, storage, store) = rig();
    let (_peer_dir, _, peer_store) = rig();
    for db in [&store, &peer_store] {
        fleet(db, FLEET);
        app(db, "demo", "20418", Some(AGENT));
    }
    let guard = FleetRecordGuard::new(MACHINE.into());
    let peer = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let peer_reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let make = |n, replaces, fleet_id: &str| {
        let mut input = grant_input(n);
        input.replaces = replaces;
        let (Record::Grant(mut record), payload) = grant(input, 10 + u64::from(n), 100) else {
            unreachable!();
        };
        record.fleet_id = fleet_id.into();
        let record = Record::Grant(record);
        let bytes = signed(&record, Some(&payload), &signer, &secret);
        (record_key(&record), bytes)
    };
    let (a_key, a) = make(1, vec![], FLEET);
    let revoke = revoke(2, 20, vec![cancel(4)]);
    let revoke_key = record_key(&revoke);
    let removal = signed(&revoke, None, &signer, &secret);
    let (replacement_key, replacement) = make(3, vec![id(1)], FLEET);
    let (cancelled_key, cancelled) = make(4, vec![], FLEET);
    let (b_key, b) = make(5, vec![], FLEET_B);
    for bytes in [&a, &removal] {
        assert_eq!(
            deliver(&guard, &store, bytes, 20, &book, &reports).await,
            applied()
        );
    }
    for bytes in [&cancelled, &replacement] {
        assert_eq!(
            deliver(&peer, &peer_store, bytes, 20, &book, &peer_reports).await,
            applied()
        );
    }

    fleet(&store, FLEET_B);
    assert_eq!(
        deliver(&guard, &store, &b, 21, &book, &reports).await,
        applied()
    );
    drop(store);
    let store = reopen(&storage);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    guard
        .recheck(
            &store,
            || 22,
            Recheck::Startup,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        reports.sent().as_slice(),
        [FleetReport {
            key: b_key.clone(),
            answer: applied(),
            seq: 1
        }]
    );

    fleet(&store, FLEET);
    guard
        .recheck(
            &store,
            || 23,
            Recheck::Adopted,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    {
        let sent = reports.sent();
        assert_eq!(sent.len(), 3);
        for (report, key) in sent[1..].iter().zip([&a_key, &revoke_key]) {
            assert_eq!((&report.key, &report.answer), (key, &applied()));
        }
    }
    assert_eq!(
        store.fleet_held_record(&b_key).unwrap().unwrap().answer,
        answer("fleet_mismatch")
    );

    // The local guard sees the revoke first; the peer sees the cancelled grant first.
    assert_eq!(
        deliver(&guard, &store, &replacement, 24, &book, &reports).await,
        applied()
    );
    assert_eq!(
        deliver(&guard, &store, &cancelled, 24, &book, &reports).await,
        answer("cancelled")
    );
    assert_eq!(
        deliver(&peer, &peer_store, &removal, 24, &book, &peer_reports).await,
        applied()
    );
    let superseded = RecordAnswer {
        superseded_by: Some(id(3)),
        ..answer("replaced")
    };
    assert_eq!(
        deliver(&peer, &peer_store, &a, 24, &book, &peer_reports).await,
        superseded
    );

    store.fleet_records_caught_up(FLEET, 0).unwrap();
    peer_store.fleet_records_caught_up(FLEET, 0).unwrap();
    let local = guard
        .recheck(
            &store,
            || 25,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    let remote = peer
        .recheck(
            &peer_store,
            || 25,
            Recheck::LocalChange,
            unexpected_keybook(),
            &peer_reports,
        )
        .await
        .unwrap();
    assert_eq!(local, remote);
    assert_eq!(local.0.len(), 1);
    assert_eq!(
        local.0.values().next().unwrap()["github.actions.job_log"],
        [id(3)].into_iter().collect()
    );
    for (key, expected) in [
        (a_key, superseded),
        (revoke_key, applied()),
        (replacement_key, applied()),
        (cancelled_key, answer("cancelled")),
    ] {
        let (local, remote) = (
            store.fleet_held_record(&key).unwrap().unwrap(),
            peer_store.fleet_held_record(&key).unwrap().unwrap(),
        );
        assert_eq!(
            (local.header, local.phase, &local.answer),
            (remote.header, RecordPhase::Accepted, &expected)
        );
        assert_eq!((local.phase, local.answer), (remote.phase, remote.answer));
        assert_eq!(local.last_reported, remote.last_reported);
    }
}

#[tokio::test]
async fn signed_grant_redelivery_after_recovery_requires_fresh_verification() {
    use crate::recovery::{recover::RecoveryPreflight, RecoveryKey};

    let (dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(7);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let (record, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports).await,
        applied()
    );
    let recovery_key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &recovery_key)
        .unwrap();
    drop(store);
    let (restored, _, _) = RecoveryPreflight::open(&descriptor)
        .unwrap()
        .authenticate(recovery_key)
        .unwrap()
        .commit()
        .unwrap();

    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let record_key = record_key(&record);
    assert!(restored.fleet_held_record(&record_key).unwrap().is_none());
    let tampered = signed(&record, Some(&payload), &device(&secret), &key(8));
    assert_eq!(
        deliver(&guard, &restored, &tampered, 30, &book, &reports).await,
        answer("signature_invalid")
    );
    assert!(restored.fleet_held_record(&record_key).unwrap().is_none());
    assert!(reports.sent().is_empty());
    assert_eq!(
        deliver(&guard, &restored, &bytes, 31, &book, &reports).await,
        applied()
    );
    let pairs = restored
        .with_fleet_record_transaction(|tx| fleet_inventory(tx, 31))
        .unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].key, record_key);
    assert_eq!(pairs[0].row.actions.len(), 1);
    assert_eq!(pairs[0].row.actions[0].id, "github.actions.job_log");
    let effective = guard
        .recheck(
            &restored,
            || 31,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert!(effective.0.is_empty());
    assert_eq!(calls.get(), 3);
}

#[tokio::test]
async fn a_removed_signer_cannot_freeze_an_unverified_digest() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let (record, payload) = grant(grant_input(1), 10, 100);
    let genuine = key(7);
    let removed = key(8);
    let forged = signed(&record, Some(&payload), &device(&removed), &genuine);
    let valid = signed(&record, Some(&payload), &device(&genuine), &genuine);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&removed, Some(12)), public(&genuine, None)],
        calls: &calls,
    };
    assert_eq!(
        deliver(&guard, &store, &forged, 20, &book, &reports)
            .await
            .reason,
        reason("signer_removed")
    );
    let retryable = guard.recheck_work(&store, 20).unwrap().retry;
    app(&store, "demo", "20418", Some(AGENT));
    assert_eq!(
        deliver(&guard, &store, &valid, 20, &book, &reports).await,
        applied()
    );
    assert!(retryable);
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Accepted
    );
}

#[tokio::test]
async fn invalid_signature_is_reply_only_and_does_not_displace_a_valid_container() {
    for (bad_first, learn_after_restart) in
        [(true, false), (false, false), (true, true), (false, true)]
    {
        let (_dir, storage, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let (record, payload) = grant(grant_input(1), 10, 100);
        let valid = signed(&record, Some(&payload), &signer, &secret);
        let bad = signed(&record, Some(&payload), &signer, &key(4));
        let calls = Cell::new(0);
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &calls,
        };
        let empty = Book {
            keys: vec![],
            calls: &calls,
        };
        let order = if bad_first {
            [(&bad, true), (&valid, false)]
        } else {
            [(&valid, false), (&bad, true)]
        };
        for (bytes, is_bad) in order {
            let reply = deliver(
                &guard,
                &store,
                bytes,
                20,
                if learn_after_restart { &empty } else { &book },
                &reports,
            )
            .await;
            if learn_after_restart {
                assert_eq!(reply.reason, reason("signer_unknown"));
            } else if bad_first && is_bad {
                assert_eq!(reply.reason, reason("signature_invalid"));
                assert!(guard.records_held(&store, 20).unwrap().is_empty());
                assert!(reports.sent().is_empty());
                let forbidden = result(
                    &FleetReport {
                        key: record_key(&record),
                        seq: 1,
                        answer: reply,
                    },
                    FLEET,
                );
                assert_eq!(
                    guard
                        .with_signable_result(&store, &forbidden, || ())
                        .unwrap(),
                    Err("result_not_reported")
                );
                assert!(!guard.recheck_work(&store, 20).unwrap().retry);
            } else {
                assert_eq!(reply, applied());
            }
        }
        if learn_after_restart {
            assert_eq!(
                store
                    .with_fleet_record_transaction(|tx| tx.containers(&record_key(&record)))
                    .unwrap()
                    .len(),
                2
            );
            drop(store);
            let store = reopen(&storage);
            let restarted = FleetRecordGuard::new(MACHINE.into());
            let reports = Reports::default();
            restarted
                .recheck(&store, || 30, Recheck::Startup, ready(Some(book)), &reports)
                .await
                .unwrap();
            assert_eq!(
                reports
                    .sent()
                    .iter()
                    .map(|r| r.answer.clone())
                    .collect::<Vec<_>>(),
                [applied()]
            );
            assert_eq!(
                store
                    .with_fleet_record_transaction(|tx| tx.containers(&record_key(&record)))
                    .unwrap()[0]
                    .bytes,
                valid
            );
            assert_eq!(
                restarted
                    .deliver(&store, &bad, || 30, ready(None::<Book<'_>>), &reports)
                    .await
                    .unwrap(),
                applied()
            );
        } else {
            assert_eq!(reports.sent().len(), 1);
        }
    }
}

#[tokio::test]
async fn held_label_mismatch_replays_after_version_withdrawal_and_restart() {
    let (_dir, storage, store) = rig();
    fleet(&store, FLEET);
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    guard.vocabulary = Box::leak(Box::new(Vocabulary::new(&[V1_1])));
    let reports = Reports::default();
    let mut input = grant_input(1);
    input.rows[0].actions[0].label = "wrong label".into();
    let (record, payload) = grant(input, 10, 100);
    let secret = key(3);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);
    let calls = Cell::new(0);
    let empty = Book {
        keys: vec![],
        calls: &calls,
    };
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &empty, &reports)
            .await
            .reason,
        reason("signer_unknown")
    );
    guard.vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 21, ready(None::<Book<'_>>), &reports)
            .await
            .unwrap()
            .reason,
        reason("display_mismatch")
    );
    drop(store);
    let store = reopen(&storage);
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    guard.vocabulary = Box::leak(Box::new(Vocabulary::new(&[V1_1])));
    let reports = Reports::default();
    guard
        .recheck(
            &store,
            || 22,
            Recheck::Startup,
            ready(None::<Book<'_>>),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(reports.sent()[0].answer.reason, reason("display_mismatch"));
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 23, ready(None::<Book<'_>>), &reports)
            .await
            .unwrap()
            .reason,
        reason("display_mismatch")
    );
    assert_eq!(calls.get(), 1);
}

#[tokio::test]
async fn late_window_follows_verification_and_reserves_only_if_it_removes() {
    let (_dir, storage, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let reports = Reports::default();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let empty = Book {
        keys: vec![],
        calls: &calls,
    };
    let (x, xp) = grant(grant_input(1), 22, 100);
    let mut y = grant_input(2);
    y.replaces = vec![id(1)];
    let (y, yp) = grant(y, 10, 15);
    let x_bytes = signed(&x, Some(&xp), &signer, &secret);
    let y_bytes = signed(&y, Some(&yp), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &x_bytes, 22, &book, &reports).await,
        applied()
    );
    let invalid = signed(&y, Some(&yp), &signer, &key(4));
    assert_eq!(
        deliver(&guard, &store, &invalid, 22, &book, &reports)
            .await
            .reason,
        reason("signature_invalid")
    );
    assert_eq!(
        deliver(&guard, &store, &y_bytes, 22, &empty, &reports)
            .await
            .reason,
        reason("signer_unknown")
    );
    fleet(&store, FLEET_B);
    assert_eq!(
        guard
            .deliver(&store, &y_bytes, || 23, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("fleet_mismatch")
    );
    fleet(&store, FLEET);
    assert_eq!(
        deliver(&guard, &store, &y_bytes, 24, &book, &reports)
            .await
            .reason,
        reason("window_ended")
    );
    assert_eq!(
        store
            .fleet_held_record(&record_key(&x))
            .unwrap()
            .unwrap()
            .answer
            .reason,
        reason("cancelled")
    );
    assert!(reports
        .sent()
        .iter()
        .any(|r| r.key == record_key(&x) && r.answer.state == State::Removed));
    let (other, other_payload) = grant(grant_input(2), 25, 30);
    let other = signed(&other, Some(&other_payload), &signer, &secret);
    assert_eq!(
        guard
            .deliver(&store, &other, || 26, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("record_conflict")
    );
    drop(store);
    let store = reopen(&storage);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(
        guard
            .deliver(&store, &y_bytes, || 26, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("window_ended")
    );
    assert_eq!(
        store
            .with_fleet_record_transaction(|tx| tx.removals(FLEET))
            .unwrap()
            .len(),
        1
    );

    let mut descendant = grant_input(3);
    descendant.replaces = vec![id(1)];
    let (descendant, payload) = grant(descendant, 26, 100);
    let descendant = signed(&descendant, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &descendant, 26, &book, &reports).await,
        applied()
    );
    let (late_empty, payload) = grant(grant_input(4), 10, 15);
    let late_empty = signed(&late_empty, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &late_empty, 26, &book, &reports)
            .await
            .reason,
        reason("window_ended")
    );
    assert_eq!(
        store
            .with_fleet_record_transaction(|tx| tx.reserved_digest(&id(4)))
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn reservation_deletes_other_held_digest_and_its_signing_authority() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let unregistered = key(4);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let phantom = revoke(1, 21, vec![cancel(4)]);
    let real = revoke(1, 20, vec![cancel(2)]);
    let phantom_bytes = signed(&phantom, None, &device(&unregistered), &secret);
    let genuine = signed(&real, None, &device(&secret), &secret);
    assert_eq!(
        deliver(&guard, &store, &phantom_bytes, 21, &book, &reports)
            .await
            .reason,
        reason("signer_unknown")
    );
    let old_report = result(&reports.sent()[0], FLEET);
    assert_eq!(
        guard
            .with_signable_result(&store, &old_report, || ())
            .unwrap(),
        Ok(())
    );
    assert_eq!(
        deliver(&guard, &store, &genuine, 21, &book, &reports).await,
        applied()
    );
    assert_eq!(
        guard
            .with_signable_result(&store, &old_report, || ())
            .unwrap(),
        Err("result_not_reported")
    );
    assert_eq!(
        guard
            .deliver(
                &store,
                &phantom_bytes,
                || 21,
                unexpected_keybook(),
                &reports
            )
            .await
            .unwrap()
            .reason,
        reason("record_conflict")
    );
    assert!(store
        .fleet_held_record(&record_key(&phantom))
        .unwrap()
        .is_none());
    assert_eq!(reports.sent().len(), 2);
}

#[tokio::test]
async fn subject_cancel_only_removes_grants_issued_before_it_in_both_delivery_orders() {
    for grant_first in [false, true] {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &Cell::new(0),
        };
        let (old, payload) = grant(grant_input(1), 10, 100);
        let grant_bytes = signed(&old, Some(&payload), &signer, &secret);
        let revoke = revoke(
            2,
            20,
            vec![Cancel::Subject {
                subject: "bot:github_app:20418".into(),
                row_key: None,
                action_id: None,
            }],
        );
        let revoke = signed(&revoke, None, &signer, &secret);
        if grant_first {
            assert_eq!(
                deliver(&guard, &store, &grant_bytes, 30, &book, &reports).await,
                applied()
            );
            assert_eq!(
                deliver(&guard, &store, &revoke, 30, &book, &reports).await,
                applied()
            );
        } else {
            assert_eq!(
                deliver(&guard, &store, &revoke, 30, &book, &reports).await,
                applied()
            );
            assert_eq!(
                deliver(&guard, &store, &grant_bytes, 30, &book, &reports)
                    .await
                    .reason,
                reason("cancelled")
            );
        }
        assert_eq!(
            store
                .fleet_held_record(&record_key(&old))
                .unwrap()
                .unwrap()
                .answer
                .reason,
            reason("cancelled")
        );
        assert!(reports
            .sent()
            .iter()
            .any(|r| r.key == record_key(&old) && r.answer.state == State::Removed));
        for issued in [20, 21] {
            let (new, payload) = grant(grant_input(issued), issued.into(), 100);
            let new = signed(&new, Some(&payload), &signer, &secret);
            assert_eq!(
                deliver(&guard, &store, &new, 30, &book, &reports).await,
                applied()
            );
        }
    }
}

#[tokio::test]
async fn accepted_not_in_effect_still_replaces_and_replacement_order_is_stable() {
    for order in [[2, 3], [3, 2]] {
        let (_dir, storage, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let calls = Cell::new(0);
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &calls,
        };
        let (x, payload) = grant(grant_input(1), 10, 100);
        let x_bytes = signed(&x, Some(&payload), &signer, &secret);
        assert_eq!(
            deliver(&guard, &store, &x_bytes, 20, &book, &reports).await,
            applied()
        );
        app(&store, "demo", "20418", None);
        app(&store, "replacement", "999", Some(AGENT));
        for n in order {
            let mut input = grant_input(n);
            input.replaces = vec![id(1)];
            input.rows[0].subject.id = "github_app:999".into();
            let (r, payload) = grant(input, 15, 100);
            let bytes = signed(&r, Some(&payload), &signer, &secret);
            deliver(&guard, &store, &bytes, 20, &book, &reports).await;
            assert_eq!(
                store
                    .fleet_held_record(&record_key(&r))
                    .unwrap()
                    .unwrap()
                    .phase,
                RecordPhase::Accepted
            );
        }
        app(&store, "replacement", "999", None);
        app(&store, "demo", "20418", Some(AGENT));
        assert_eq!(
            store
                .fleet_held_record(&record_key(&x))
                .unwrap()
                .unwrap()
                .answer
                .superseded_by,
            Some(id(2))
        );
        drop(store);
        let store = reopen(&storage);
        let guard = FleetRecordGuard::new(MACHINE.into());
        let restarted_reports = Reports::default();
        let usable = guard
            .recheck(
                &store,
                || 30,
                Recheck::Startup,
                unexpected_keybook(),
                &restarted_reports,
            )
            .await
            .unwrap();
        assert!(usable.0.is_empty());
        assert_eq!(
            restarted_reports
                .sent()
                .iter()
                .find(|r| r.key == record_key(&x))
                .unwrap()
                .answer
                .superseded_by,
            Some(id(2))
        );
        assert_eq!(calls.get(), 3);
    }
}

#[tokio::test]
async fn accepted_revoke_replays_off_fleet_and_reports_unconditionally_on_startup_or_adoption() {
    let (_dir, storage, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, Some(15))],
        calls: &calls,
    };
    let reports = Reports::default();
    let record = revoke(1, 10, vec![cancel(2)]);
    let bytes = signed(&record, None, &device(&secret), &secret);
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 20, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("no_current_fleet")
    );
    assert!(reports.sent().is_empty());
    assert_eq!(guard.records_held(&store, 20).unwrap().len(), 1);
    fleet(&store, FLEET);
    guard
        .recheck(&store, || 21, Recheck::Adopted, ready(Some(book)), &reports)
        .await
        .unwrap();
    let signed_result = result(&reports.sent()[0], FLEET);
    assert_eq!(signed_result.state, State::Applied);
    assert_eq!(reports.sent()[0].seq, 1);
    fleet(&store, FLEET_B);
    guard
        .recheck(
            &store,
            || 22,
            Recheck::Adopted,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 22, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("fleet_mismatch")
    );
    assert_eq!(reports.sent().len(), 1);
    assert_eq!(
        guard
            .with_signable_result(&store, &signed_result, || ())
            .unwrap(),
        Err("fleet_mismatch")
    );
    assert_eq!(
        guard
            .with_signable_result(
                &store,
                &ResultRecord {
                    fleet_id: FLEET_B.into(),
                    ..signed_result.clone()
                },
                || ()
            )
            .unwrap(),
        Err("result_not_reported")
    );
    fleet(&store, "");
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 23, unexpected_keybook(), &reports)
            .await
            .unwrap()
            .reason,
        reason("no_current_fleet")
    );
    assert_eq!(
        guard
            .with_signable_result(&store, &signed_result, || ())
            .unwrap(),
        Err("no_current_fleet")
    );
    fleet(&store, FLEET_B);
    drop(store);
    let store = reopen(&storage);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    guard
        .recheck(
            &store,
            || 24,
            Recheck::Startup,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert!(reports.sent().is_empty());
    fleet(&store, FLEET);
    for now in [25, 26] {
        guard
            .recheck(
                &store,
                || now,
                Recheck::Adopted,
                unexpected_keybook(),
                &reports,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        reports.sent().iter().map(|r| r.seq).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        guard
            .with_signable_result(&store, &signed_result, || ())
            .unwrap(),
        Ok(())
    );
    let restarted = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    restarted
        .recheck(
            &store,
            || 27,
            Recheck::Startup,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        reports.sent().iter().map(|r| r.seq).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(calls.get(), 1);
}

#[tokio::test]
async fn report_commit_and_enqueue_share_sign_lock_and_ignore_old_completions() {
    struct InspectEnqueue<'a> {
        guard: &'a FleetRecordGuard,
        store: &'a EncryptedStore,
        reports: &'a Reports,
    }

    impl ReportSink for InspectEnqueue<'_> {
        fn enqueue(&self, report: FleetReport) {
            let held = self.store.fleet_held_record(&report.key).unwrap().unwrap();
            assert_eq!(held.last_reported.unwrap().answer, report.answer);
            assert!(matches!(
                self.guard.dispatch.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            self.reports.enqueue(report);
        }
    }

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let sink = InspectEnqueue {
        guard: &guard,
        store: &store,
        reports: &reports,
    };
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let mut input = grant_input(1);
    input.expires_at_ms = Some(30);
    let (record, payload) = grant(input, 10, 25);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &sink).await,
        applied()
    );
    let first = reports.sent()[0].clone();
    assert_eq!(
        guard.recheck_work(&store, 20).unwrap().next_deadline_ms,
        Some(30)
    );
    guard
        .recheck(
            &store,
            || 30,
            Recheck::LocalChange,
            unexpected_keybook(),
            &sink,
        )
        .await
        .unwrap();
    let second = reports.sent()[1].clone();
    assert_eq!(second.answer.state, State::Expired);
    assert_eq!(
        guard
            .with_signable_result(&store, &result(&second, FLEET), || ())
            .unwrap(),
        Ok(())
    );
    assert_eq!(
        guard
            .with_signable_result(&store, &result(&first, FLEET), || ())
            .unwrap(),
        Err("result_not_reported")
    );
    guard
        .report_completed(&first.key, first.seq, false)
        .unwrap();
    guard
        .recheck(&store, || 31, Recheck::Retry, unexpected_keybook(), &sink)
        .await
        .unwrap();
    assert_eq!(reports.sent().len(), 2);
    guard
        .report_completed(&second.key, second.seq, false)
        .unwrap();
    assert!(guard.recheck_work(&store, 31).unwrap().retry);
    guard
        .recheck(&store, || 31, Recheck::Retry, unexpected_keybook(), &sink)
        .await
        .unwrap();
    let retried = reports.sent()[2].clone();
    assert_eq!(retried.answer, second.answer);
    assert!(retried.seq > second.seq);
    guard
        .report_completed(&second.key, second.seq, true)
        .unwrap();
    assert_eq!(
        guard
            .with_signable_result(&store, &result(&second, FLEET), || ())
            .unwrap(),
        Ok(())
    );
}

#[tokio::test]
async fn supported_actions_enter_effect_per_action_and_new_mismatch_is_permanent() {
    let (_dir, _, store) = rig();
    ready_fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    let v1_only = Box::leak(Box::new(Vocabulary::new(&[V1])));
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let mut original = grant_input(1);
    original.rows[0].actions = vec![
        action("github.actions.job.get", "v1"),
        action("github.actions.job_log", "v1.1"),
    ];
    let (record, payload) = grant(original, 10, 100);
    let bytes = signed(&record, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports).await,
        applied()
    );
    guard.vocabulary = v1_only;
    seed_unchecked_action_label(&store, &record, "github.actions.job_log");
    let usable = guard
        .recheck(
            &store,
            || 21,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        usable
            .0
            .values()
            .next()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["github.actions.job.get"]
    );
    guard.vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    assert!(guard
        .recheck(
            &store,
            || 22,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports
        )
        .await
        .unwrap()
        .0
        .is_empty());
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .answer
            .reason,
        reason("display_mismatch")
    );
    guard.vocabulary = v1_only;
    assert!(guard
        .recheck(
            &store,
            || 23,
            Recheck::LocalChange,
            unexpected_keybook(),
            &reports
        )
        .await
        .unwrap()
        .0
        .is_empty());
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Accepted
    );
}

#[tokio::test]
async fn cancellation_narrows_by_row_and_action_and_prioritizes_suspended_survivor() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let mut input = grant_input(1);
    input.rows[0]
        .actions
        .push(action("github.actions.job.get", "v1"));
    app(&store, "second", "999", Some("agent_example_b"));
    let mut suspended = fixtures::bot_row("agent_example_b", "999", "example-org/secondary");
    suspended.actions.clone_from(&input.rows[0].actions);
    suspended.groups.clear();
    input.rows.push(suspended);
    let row_key = "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
    let (record, payload) = grant(input, 10, 100);
    let bytes = signed(&record, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports).await,
        applied()
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE credentials SET state='retired' WHERE credential_id='github_app:second'",
                [],
            )
        })
        .unwrap();
    let removal = |n, action_id: Option<&str>, row_key: &str| {
        signed(
            &revoke(
                n,
                21,
                vec![Cancel::Grant {
                    grant_id: id(1),
                    row_key: Some(row_key.into()),
                    action_id: action_id.map(str::to_owned),
                }],
            ),
            None,
            &signer,
            &secret,
        )
    };
    for (n, action_id, expected) in [
        (2, "github.actions.job.get", None),
        (3, "github.actions.job_log", reason("subject_unknown")),
    ] {
        assert_eq!(
            deliver(
                &guard,
                &store,
                &removal(n, Some(action_id), row_key),
                22,
                &book,
                &reports
            )
            .await,
            applied()
        );
        assert_eq!(
            store
                .fleet_held_record(&record_key(&record))
                .unwrap()
                .unwrap()
                .answer
                .reason,
            expected
        );
    }
    let last = removal(
        4,
        None,
        "agent:agent_example_b|bot:github_app:999|repository:github:example-org/secondary",
    );
    assert_eq!(
        deliver(&guard, &store, &last, 22, &book, &reports).await,
        applied()
    );
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .answer
            .reason,
        reason("cancelled")
    );
}

#[tokio::test]
async fn app_resolution_uses_active_numeric_id_not_slug_and_rechecks_attestation() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "20418", "9", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let (record, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports)
            .await
            .reason,
        reason("subject_unknown")
    );
    app(&store, "demo", "20418", None);
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports)
            .await
            .reason,
        reason("holder_not_bound")
    );
    app(&store, "20418", "9", None);
    app(&store, "demo", "20418", Some(AGENT));
    assert_eq!(
        deliver(&guard, &store, &bytes, 22, &book, &reports).await,
        applied()
    );
    let calls_at_acceptance = calls.get();
    let replay = || guard.deliver(&store, &bytes, || 23, unexpected_keybook(), &reports);
    app(&store, "duplicate", "20418", None);
    assert_eq!(replay().await.unwrap().reason, reason("subject_unknown"));
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
        "UPDATE credentials SET state = 'retired' WHERE credential_id = 'github_app:duplicate'", [],
    )
        })
        .unwrap();
    assert_eq!(replay().await.unwrap(), applied());
    app(&store, "demo", "20418", Some("agent_other"));
    assert_eq!(replay().await.unwrap().reason, reason("holder_not_bound"));
    assert_eq!(calls.get(), calls_at_acceptance);
}

#[tokio::test]
async fn deadline_is_judged_by_the_arrival_and_not_by_the_end_of_the_lazy_snapshot() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let (record, payload) = grant(grant_input(1), 10, 20);
    let bytes = signed(&record, Some(&payload), &device(&secret), &secret);
    let now = Cell::new(20);
    let calls = Cell::new(0);
    let reply = guard
        .deliver(
            &store,
            &bytes,
            || now.get(),
            async {
                assert!(guard.dispatch.try_lock().is_ok());
                now.set(21);
                Some(Book {
                    keys: vec![public(&secret, None)],
                    calls: &calls,
                })
            },
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(reply, applied());
    assert_eq!(calls.get(), 1);
}

#[test]
fn delivery_decode_accepts_a_container_at_the_byte_cap_and_refuses_one_byte_more() {
    let secret = key(5);
    let signer = device(&secret);
    let (record, payload) = grant(grant_input(1), 10, 100);
    let mut bytes = signed(&record, Some(&payload), &signer, &secret);
    // JSON allows trailing whitespace, so padding a real container isolates the
    // length check from the envelope parser, which refuses with the same code.
    // The number is written out, so that a change of the library's limit shows up here.
    assert!(bytes.len() < 109_910);
    bytes.resize(109_910, b' ');
    assert!(delivery::Delivery::decode(&bytes).is_ok());
    bytes.push(b' ');
    assert_eq!(
        delivery::Delivery::decode(&bytes).err(),
        Some("record_undecodable")
    );
}
