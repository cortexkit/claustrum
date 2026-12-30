use std::{fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::GrantInput;
use cortexkit_fleet_records::{fingerprint, DeviceKey, KeyBook};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};

use super::*;
use crate::{
    agent_secret::{FlowIdentity, SecretScope},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    test_support::{
        fleet_records::{device_grant, grant, grant_input, signed},
        open_ready_sqlite, secret_page, TestTempDir,
    },
    MasterKey,
};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FOREIGN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MACHINE: &str = "00000000000000000000000000000001";
const TARGET: &str = "00000000000000000000000000000002";
const THIRD: &str = "00000000000000000000000000000003";
const ID: &str = "00000000000000000000000000000010";
const AGENT: &str = "agent_example_a";

fn rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let root = TestTempDir::new("shown-offers");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root
                .canonicalize()
                .unwrap()
                .join("store.db")
                .to_str()
                .unwrap()
                .into(),
        },
    };
    let sqlite = open_ready_sqlite(&descriptor).unwrap();
    let key = MasterKey::from_bytes([61; 32]);
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    let store = EncryptedStore::open(sqlite, key).unwrap();
    (root, descriptor, store)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

fn signer(key: &SigningKey) -> Signer {
    Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    }
}

fn api_scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.test".into(),
        location: "header:X-Api-Key".into(),
        path_prefix: None,
    }
}

fn login_scope() -> SecretScope {
    SecretScope::SiteLogin {
        origin: "https://login.test".into(),
    }
}

fn agent(target: &str, expires: Option<i64>) -> GrantInput {
    secret_page::agent_grant_input(ID, target, "test-key", &api_scope(), AGENT, false, expires)
}

#[test]
fn committed_carrier_samples_are_exact_and_not_vault_grants() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/callosum/fleet-record-shown-v1");
    let sums = fs::read(path.join("SHA256SUMS")).unwrap();
    assert_eq!(
        fingerprint(&sums),
        "b825ceca7750c07cba8b1dc7357cdf68b0618c92a08518011e96fb1118c2f137"
    );
    let listed: Vec<_> = std::str::from_utf8(&sums)
        .unwrap()
        .lines()
        .map(|line| {
            let (digest, name) = line.split_once("  ").unwrap();
            assert_eq!(fingerprint(&fs::read(path.join(name)).unwrap()), digest);
            name
        })
        .collect();
    assert_eq!(listed, ["README.md", "cases.json"]);

    let bytes = fs::read(path.join("cases.json")).unwrap();
    let fixture: Value = serde_json::from_slice(&bytes).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let shown = cases
        .iter()
        .find(|case| case["name"] == "shown_to_guard")
        .unwrap();
    assert_eq!(shown["reply"], json!({}));
    let bytes = URL_SAFE_NO_PAD
        .decode(
            shown["request"]["params"]["container_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let (_root, _, store) = rig();
    secret_page::switched(&store, FLEET, true);
    assert_eq!(record_shown(&store, None, &bytes, 1), Ok(()));
    assert_eq!(record_shown(&store, Some(MACHINE), &bytes, 1), Ok(()));
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 1)
        .unwrap()
        .is_empty());
}

#[test]
fn shown_agent_login_and_flow_are_projected_without_creating_a_grant() {
    let (_root, descriptor, store) = rig();
    secret_page::switched(&store, FLEET, true);
    let key = key(52);
    let (api_key, api) = device_grant(agent(TARGET, None), FLEET, 10, 11, &key);
    let mut login = secret_page::agent_grant_input(
        "00000000000000000000000000000011",
        TARGET,
        "test-login",
        &login_scope(),
        AGENT,
        false,
        Some(40),
    );
    login.rows[0].actions = vec![SECRET_ACTIONS.sign_in.clone()];
    let (_, login) = device_grant(login, FLEET, 10, 11, &key);
    let mut flow = secret_page::flow_grant_input(
        "00000000000000000000000000000012",
        TARGET,
        "test-key",
        &api_scope(),
        &FlowIdentity {
            flow_id: "flow-test".into(),
            install_id: "install-test".into(),
            version: 3,
            code_hash: "d".repeat(64),
        },
        Some(vec!["GET".into()]),
    );
    flow.decision = Decision::KeepExisting;
    let (_, flow) = device_grant(flow, FLEET, 10, 11, &key);
    // A name collision is not a local inventory lookup or evidence about the other device.
    secret_page::agent_secret(
        &store,
        "test-key",
        "00000000000000000000000000000080",
        &api_scope(),
    );
    let audit_before = store.read_audit(None).unwrap().len();

    for bytes in [&api, &login, &flow] {
        record_shown(&store, Some(MACHINE), bytes, 20).unwrap();
    }
    let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(groups.len(), 3);
    let flow = &groups[0].members()[0].grant;
    assert!(matches!(flow.holder, ShownHolder::Flow { version: 3, .. }));
    assert_eq!(flow.methods, Some(vec!["GET".into()]));
    let login = &groups[1].members()[0].grant;
    assert!(login.sign_in);
    assert_eq!(login.expires_at_ms, Some(40));
    let api_grant = &groups[2].members()[0].grant;
    assert!(!api_grant.sign_in);
    assert_eq!(api_grant.key, api_key);
    assert_ne!(api_grant.key.digest, fingerprint(&api));
    assert!(groups
        .iter()
        .all(|group| group.members()[0].locally_eligible));
    assert!(!store.fleet_shown_groups(Some(MACHINE), 40).unwrap()[1].members()[0].locally_eligible);

    store
        .with_fleet_record_transaction(|tx| {
            assert!(tx.held_records()?.is_empty());
            assert!(tx.accepted_grants(FLEET)?.is_empty());
            assert!(tx.off_target_containers(FLEET)?.is_empty());
            assert!(tx.record_arrival(&fingerprint(&api))?.is_none());
            Ok(())
        })
        .unwrap();
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
    assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
    drop(store);
    let sqlite = open_ready_sqlite(&descriptor).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([61; 32])).unwrap();
    assert!(store.test_fleet_catch_up_question(FLEET).is_none());
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
    record_shown(&store, Some(MACHINE), &api, 20).unwrap();
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), 20).unwrap().len(),
        1
    );
}

fn altered_payload(input: GrantInput, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let (Record::Grant(mut record), payload) = grant(input, FLEET, 10, 11) else {
        unreachable!();
    };
    let mut value: Value = serde_json::from_slice(&payload).unwrap();
    edit(&mut value);
    let payload = serde_json::to_vec(&value).unwrap();
    record.payload_digest = fingerprint(&payload);
    let key = key(52);
    signed(&Record::Grant(record), Some(&payload), &signer(&key), &key)
}

#[test]
fn shown_container_refusals_precede_machine_and_fleet_retries() {
    let (_root, _, store) = rig();
    let key = key(52);
    let (_, valid) = device_grant(agent(TARGET, None), FLEET, 10, 11, &key);
    let (_, ended) = device_grant(agent(TARGET, Some(15)), FOREIGN, 10, 11, &key);
    let (_, bot) = device_grant(grant_input(ID.into(), TARGET), FOREIGN, 10, 11, &key);
    let mut rejected = vec![b"not a container".to_vec(), ended, bot];
    for pair in [[MACHINE, TARGET], [TARGET, THIRD]] {
        let mut multiple = agent(TARGET, None);
        multiple.computers = pair.map(str::to_owned).to_vec();
        rejected.push(device_grant(multiple, FOREIGN, 10, 11, &key).1);
    }
    let (Record::Grant(mut wrong), payload) = grant(agent(TARGET, None), FOREIGN, 10, 11) else {
        unreachable!();
    };
    wrong.issuer = "test-guard".into();
    rejected.push(signed(
        &Record::Grant(wrong),
        Some(&payload),
        &signer(&key),
        &key,
    ));
    let (record, _) = grant(agent(TARGET, None), FLEET, 10, 11);
    rejected.push(signed(&record, Some(b"{}"), &signer(&key), &key));

    for (field, value) in [
        ("/actions", json!([])),
        ("/actions/0/id", json!("future_action")),
        ("/actions/0/label", json!("Wrong label")),
        ("/holder/workers", json!(null)),
        ("/holder/agent_id", json!("agent\u{001b}[2J")),
        ("/subject/destination", json!(null)),
        ("/subject/id", json!("bad name\u{001b}")),
        (
            "/subject/destination",
            json!({"kind":"local_program", "machine_id":TARGET,
            "use":{"program":"sudo", "use":"sudo_password", "targets":[{}]}}),
        ),
    ] {
        rejected.push(altered_payload(agent(TARGET, None), |payload| {
            *payload["rows"][0].pointer_mut(field).unwrap() = value;
        }));
    }
    let login = secret_page::agent_grant_input(
        ID,
        TARGET,
        "test-login",
        &login_scope(),
        AGENT,
        false,
        None,
    );
    // The grant encoder rejects two actions here too. Alter a valid login payload to test
    // ingesting the rejected combination.
    rejected.push(altered_payload(login, |payload| {
        payload["rows"][0]["actions"] = json!([SECRET_ACTIONS.sign_in, SECRET_ACTIONS.only_use]);
    }));
    rejected.push(altered_payload(agent(TARGET, None), |payload| {
        payload["rows"][0]["groups"] = json!(
            crate::test_support::fleet_records::bot_row(AGENT, "20418", "example-org/demo").groups
        );
    }));

    for bytes in &rejected {
        assert_eq!(record_shown(&store, None, bytes, 20), Ok(()));
    }
    assert_eq!(
        record_shown(&store, None, &valid, 20),
        Err(RecordShownError::MachineIdUnavailable)
    );
    assert_eq!(
        record_shown(&store, Some(MACHINE), &valid, 20),
        Err(RecordShownError::StoreError)
    );
    secret_page::switched(&store, FLEET, true);
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
    let (_, foreign) = device_grant(agent(MACHINE, None), FOREIGN, 10, 11, &key);
    assert_eq!(
        record_shown(&store, Some(MACHINE), &foreign, 20),
        Err(RecordShownError::StoreError)
    );
    let (_, local) = device_grant(agent(MACHINE, None), FLEET, 10, 11, &key);
    assert_eq!(record_shown(&store, Some(MACHINE), &local, 20), Ok(()));
    for bytes in &rejected {
        assert_eq!(record_shown(&store, Some(MACHINE), bytes, 20), Ok(()));
    }
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());

    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DROP TABLE fleet_counted_device_keys", [])
        })
        .unwrap();
    assert_eq!(
        record_shown(&store, Some(MACHINE), &valid, 20),
        Err(RecordShownError::StoreError)
    );
}

#[test]
fn shown_offer_survives_switch_catch_up_and_account_gates_without_a_resend() {
    let (_root, _, store) = rig();
    store.fleet_name_current(FLEET).unwrap();
    let signer = key(52);
    let (_, bytes) = device_grant(agent(TARGET, None), FLEET, 10, 11, &signer);
    record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
    secret_page::switched(&store, FLEET, false);
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
    store.record_removal_from_account(true).unwrap();
    let mut second = agent(TARGET, None);
    second.grant_id = "00000000000000000000000000000011".into();
    let (_, bytes) = device_grant(second, FLEET, 10, 11, &signer);
    record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();
    assert!(!store.test_answer_fleet_catch_up(FLEET, 22).unwrap());
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 22)
        .unwrap()
        .is_empty());
    store.record_removal_from_account(false).unwrap();
    assert!(store.fleet_shown_groups(None, 22).unwrap().is_empty());
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 22)
        .unwrap()
        .is_empty());
    assert!(store.test_answer_fleet_catch_up(FLEET, 23).unwrap());
    let opened = store.fleet_shown_groups(Some(MACHINE), 22).unwrap();
    assert_eq!(opened.len(), 2);
    assert!(opened
        .iter()
        .all(|group| group.members()[0].locally_eligible));
}

struct Book(DeviceKey);

impl KeyBook for Book {
    fn device(&self, claimed: &str) -> Option<DeviceKey> {
        (claimed == fingerprint(&self.0.public_key)).then(|| self.0.clone())
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

struct NoReports;

impl crate::fleet_record_guard::ReportSink for NoReports {
    fn enqueue(&self, _: crate::fleet_record_guard::FleetReport) {
        panic!("a verified grant for another computer does not report here");
    }
}

#[tokio::test]
async fn shown_candidate_yields_to_ordinary_delivery_without_altering_its_first_evaluation() {
    let (_root, _, store) = rig();
    secret_page::switched(&store, FLEET, true);
    let signer = key(52);
    let (key, bytes) = device_grant(agent(TARGET, None), FLEET, 10, 11, &signer);
    record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();
    let before = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(before[0].members()[0].grant.key, key);

    let guard = crate::fleet_record_guard::FleetRecordGuard::new(MACHINE.into());
    let book = Book(DeviceKey {
        public_key: signer
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        registered_at_ms: 0,
        removed_after: None,
    });
    let result = guard
        .deliver(
            &store,
            &bytes,
            || 20,
            std::future::ready(Some(book)),
            &NoReports,
        )
        .await
        .unwrap();
    assert_eq!(result.reason.as_deref(), Some("wrong_computer"));
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key, key);
}
