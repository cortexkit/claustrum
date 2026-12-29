//! Replay of the containers that Approvals makes from a card answered with one signature.
//! The two recorded sets are described in
//! `crates/credentials-module/tests/fixtures/cingulate/README.md`.

use super::*;
use crate::fleet_record_guard::{
    secret_permission::BuiltSecretPermission, secret_preparation::flow_of,
};
use crate::store::fleet_records::secrets::SecretPin;
use crate::store::flow_entries::FlowProvider;
use crate::store::sha256_hex_of_bytes;

macro_rules! sample {
    ($set:literal, $file:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../credentials-module/tests/fixtures/cingulate/",
            $set,
            "/",
            $file,
            ".json"
        )))
        .unwrap()
    };
}

const BATCH_SUMS: &str = include_str!(
    "../../../credentials-module/tests/fixtures/cingulate/grant-card-batch-v2/SHA256SUMS"
);
const INSTALL_SUMS: &str = include_str!(
    "../../../credentials-module/tests/fixtures/cingulate/flow-install-grants-v2/SHA256SUMS"
);

fn text(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"))
}

fn bytes(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(value)).unwrap()
}

/// Every device in `signing-input.json`, as Connected Devices reports it.
fn devices(signing_input: &Value) -> Vec<DeviceKey> {
    let keys: BTreeSet<Vec<u8>> = signing_input
        .as_object()
        .unwrap()
        .values()
        .flat_map(|card| card.as_object().unwrap().values())
        .map(|device| bytes(&device["public_key_b64url"]))
        .collect();
    assert_eq!(keys.len(), 4, "three P-256 devices and one RSA desktop");
    keys.into_iter()
        .map(|public_key| DeviceKey {
            public_key,
            registered_at_ms: 0,
            removed_after: None,
        })
        .collect()
}

/// The records a card was filed with, as `(record, payload)` bytes.
fn filed(card: &Value) -> Vec<(Vec<u8>, Vec<u8>)> {
    let params = &card["filing"]["params"];
    let grants: Vec<&Value> = match params["grant"]["records"].as_array() {
        Some(records) => records.iter().collect(),
        None => params["flow_install"]["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.get("grant"))
            .collect(),
    };
    grants
        .into_iter()
        .map(|grant| {
            (
                bytes(&grant["record_b64url"]),
                bytes(&grant["payload_b64url"]),
            )
        })
        .collect()
}

/// A vault that asked for the permissions on `card`: it runs on the computer they name,
/// holds their secrets and has kept the records it prepared.
struct AskingVault {
    _dir: TestTempDir,
    store: EncryptedStore,
    guard: FleetRecordGuard,
    fleet: String,
    now: u64,
    keys: Vec<RecordKey>,
}

impl AskingVault {
    fn new(card: &Value) -> Self {
        let records = filed(card);
        let first: Value = serde_json::from_slice(&records[0].0).unwrap();
        let fleet_id = text(&first["fleet_id"]).to_owned();
        let (dir, _, store) = rig();
        fleet(&store, &fleet_id);
        commit_switch(&store, 1);
        assert!(store.record_fleet_caught_up(Some(&fleet_id), 0).unwrap());
        let guard = FleetRecordGuard::new(text(&first["computers"][0]).into());
        let keys = records
            .iter()
            .enumerate()
            .map(|(n, (record, payload))| hold(&guard, &store, n, record, payload))
            .collect();
        Self {
            _dir: dir,
            store,
            guard,
            fleet: fleet_id,
            now: first["issued_at_ms"].as_u64().unwrap() + 1,
            keys,
        }
    }

    async fn deliver(&self, container: &[u8], devices: &[DeviceKey]) -> RecordAnswer {
        let calls = Cell::new(0);
        let book = Book {
            keys: devices.to_vec(),
            calls: &calls,
        };
        let reports = Reports::default();
        deliver(
            &self.guard,
            &self.store,
            container,
            self.now,
            &book,
            &reports,
        )
        .await
    }

    fn granted(&self) -> BTreeSet<RecordKey> {
        self.store
            .with_fleet_record_transaction(|tx| tx.accepted_grants(&self.fleet))
            .unwrap()
            .into_iter()
            .map(|grant| grant.key)
            .collect()
    }
}

/// Store the subject of one recorded permission and the preparation its card was filed from.
fn hold(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    n: usize,
    record: &[u8],
    payload: &[u8],
) -> RecordKey {
    let decoded = Record::decode(record).unwrap();
    let key = record_key(&decoded);
    let Record::Grant(grant) = &decoded else {
        panic!("expected a grant")
    };
    let content: Value = serde_json::from_slice(payload).unwrap();
    let grant_payload = permission_row_tests::decode_payload(&decoded, payload).unwrap();
    let [row] = grant_payload.rows() else {
        panic!("expected one row")
    };
    let subject = row.subject();
    let destination = subject.destination.clone().unwrap();
    let built = BuiltSecretPermission {
        record_id: key.id.clone(),
        record_digest: key.digest.clone(),
        record_bytes: record.to_vec(),
        payload_digest: grant.payload_digest.clone(),
        payload_bytes: payload.to_vec(),
        expires_at_ms: None,
        deliver_until_ms: i64::try_from(grant.deliver_until_ms).unwrap(),
        destination: destination.clone(),
    };
    let credential = subject.id.strip_prefix("credential:");
    let (pin, name, provider) = if let Some(id) = credential {
        let provider = FlowProvider::by_key(guard.secret_catalog(), "openai").unwrap();
        // One of the recorded keys is a second OpenAI key, whose id has a name at its end.
        assert!(id.starts_with(provider.default_id), "{id}");
        let key = crate::VaultRecord::new_static(
            crate::CredentialKind::ApiKey,
            "operator",
            b"fixture".to_vec(),
            None,
        );
        store.create(id, &key).unwrap();
        let pin = store
            .with_fleet_record_transaction(|tx| {
                tx.current_credential_pin(id, provider, guard.secret_catalog(), true)
            })
            .unwrap()
            .unwrap();
        (SecretPin::Credential(pin), "openai", Some("openai"))
    } else {
        let name = subject.id.as_str();
        let target = &destination.r#use;
        store
            .with_fleet_record_transaction(|tx| {
                // Several permissions of one card can be for the same secret.
                if tx.test_execute(
                    "INSERT OR IGNORE INTO agent_secrets
                     (name, kind, incarnation, state, host, path_prefix, location, origin,
                      record_version, key_id, envelope, created_at_ms)
                     VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, 1, 'test', x'00', 1)",
                    params![
                        name,
                        serde_json::to_value(destination.kind).unwrap().as_str(),
                        format!("{:032x}", n + 1),
                        target["host"].as_str(),
                        target["path_prefix"].as_str(),
                        target["location"].as_str(),
                        target["origin"].as_str(),
                    ],
                )? == 1
                {
                    let (incarnation, scope) =
                        tx.current_secret_scope(name)?.expect("seeded secret");
                    crate::store::secret_coverage::seed_rules(
                        tx.test_connection(),
                        &incarnation,
                        &scope,
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let (incarnation, _) = store
            .with_fleet_record_transaction(|tx| tx.current_secret_scope(name))
            .unwrap()
            .unwrap();
        (SecretPin::Secret(incarnation), name, None)
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.save_secret_preparation(
                &built,
                &pin,
                name,
                provider,
                flow_of(row.holder()).as_ref(),
                None,
            )?;
            if content["decision"] == "keep_existing" {
                tx.test_execute(
                    "INSERT INTO secret_switch_run_records (run_id, record_id, record_digest)
                     VALUES ('switch', ?1, ?2)",
                    params![key.id, key.digest],
                )?;
            }
            Ok(())
        })
        .unwrap();
    key
}

#[test]
fn the_vendored_approvals_sets_are_the_reviewed_ones() {
    assert_eq!(
        sha256_hex_of_bytes(BATCH_SUMS.as_bytes()),
        "3accae6b2dc099a356a1849cac961c966ad13c1770d12db1107a66fc849a1bca"
    );
    assert_eq!(
        sha256_hex_of_bytes(INSTALL_SUMS.as_bytes()),
        "00e8985baacc6228eeef1ecdf1151d8c3fba11374117771186aaa523f4700030"
    );
    let sets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/cingulate");
    for (set, sums) in [
        ("grant-card-batch-v2", BATCH_SUMS),
        ("flow-install-grants-v2", INSTALL_SUMS),
    ] {
        for line in sums.lines() {
            let (expected, name) = line.split_once("  ").unwrap();
            let file = std::fs::read(sets.join(set).join(name)).unwrap();
            assert_eq!(sha256_hex_of_bytes(&file), expected, "{set}/{name}");
        }
    }
}

#[tokio::test]
async fn every_record_of_a_recorded_approvals_card_gets_its_own_grant() {
    let batch = devices(&sample!("grant-card-batch-v2", "signing-input"));
    let install = devices(&sample!("flow-install-grants-v2", "signing-input"));
    let two_records = sample!("grant-card-batch-v2", "two-records");
    let two_keys_and_connection = sample!("flow-install-grants-v2", "two-keys-and-connection");
    let rsa_batch = sample!("grant-card-batch-v2", "rsa-answer");
    let rsa_install = sample!("flow-install-grants-v2", "rsa-answer");
    assert_eq!(rsa_batch["card"], "two-records");
    assert_eq!(rsa_install["card"], "two-keys-and-connection");

    // The card, its answers by device, the records on it and the things one signature covers.
    let mut deliveries = 0;
    for (name, card, answers, records, signed_things, devices) in [
        (
            "two records",
            &two_records,
            &two_records["approve"],
            2,
            2,
            &batch,
        ),
        ("two records, RSA", &two_records, &rsa_batch, 2, 2, &batch),
        (
            "six records",
            &sample!("grant-card-batch-v2", "six-records"),
            &sample!("grant-card-batch-v2", "six-records")["approve"],
            6,
            6,
            &batch,
        ),
        (
            "two keys",
            &sample!("flow-install-grants-v2", "two-keys"),
            &sample!("flow-install-grants-v2", "two-keys")["approve"],
            2,
            2,
            &install,
        ),
        (
            "two keys and a connection",
            &two_keys_and_connection,
            &two_keys_and_connection["approve"],
            2,
            3,
            &install,
        ),
        (
            "two keys and a connection, RSA",
            &two_keys_and_connection,
            &rsa_install,
            2,
            3,
            &install,
        ),
        (
            "one key and a connection",
            &sample!("flow-install-grants-v2", "one-key-and-connection"),
            &sample!("flow-install-grants-v2", "one-key-and-connection")["approve"],
            1,
            2,
            &install,
        ),
        (
            "one key, signed alone",
            &sample!("flow-install-grants-v2", "one-key"),
            &sample!("flow-install-grants-v2", "one-key")["approve"],
            1,
            1,
            &install,
        ),
    ] {
        for (device, answer) in answers.as_object().unwrap() {
            if device == "card" {
                continue;
            }
            let name = format!("{name}, {device}");
            let vault = AskingVault::new(card);
            let containers: Vec<Vec<u8>> = answer["filer_get"]["reply"]["grant_containers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|container| bytes(&container["container_b64url"]))
                .collect();
            assert_eq!(containers.len(), records, "{name}");
            for (n, container) in containers.iter().enumerate() {
                let wire: Value = serde_json::from_slice(container).unwrap();
                let digests = wire["digests"].as_array().map_or(1, Vec::len);
                assert_eq!(digests, signed_things, "{name}");
                assert_eq!(
                    vault.deliver(container, devices).await,
                    applied(),
                    "{name}, record {n}"
                );
                // A container brings only its own permission, not the others on its list.
                assert_eq!(
                    vault.granted(),
                    vault.keys[..=n].iter().cloned().collect(),
                    "{name}"
                );
                deliveries += 1;
            }
            let held: BTreeSet<Vec<u8>> = vault
                .store
                .fleet_held_container_page(0, 20, 64)
                .unwrap()
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect();
            assert_eq!(held, containers.into_iter().collect(), "{name}");
        }
    }
    // Three devices answered each of the six cards; the RSA desktop answered two of them.
    assert_eq!(deliveries, 3 * (2 + 6 + 2 + 2 + 1 + 1) + 2 + 2);
}

/// What Approvals refuses as an answer, sent to the vault as the container that the answer
/// would have made.
#[tokio::test]
async fn containers_from_answers_that_approvals_refuses_bring_no_grant() {
    // These break a rule about the card: which choice was made, which other signatures came
    // with the answer, or which other things the card holds. A container doesn't say any of
    // that, so for the vault its list is valid.
    const ABOUT_THE_CARD: [&str; 9] = [
        "digest-of-no-record",
        "envelope-digest-missing",
        "on-a-card-with-one-key",
        "on-a-card-with-one-record",
        "on-a-card-with-only-a-connection",
        "on-a-decline",
        "on-alternatives",
        "two-digests-besides-the-records",
        "with-grant-signatures",
    ];
    for (card, refusals, signing_input) in [
        (
            sample!("grant-card-batch-v2", "two-records"),
            sample!("grant-card-batch-v2", "refusals"),
            sample!("grant-card-batch-v2", "signing-input"),
        ),
        (
            sample!("flow-install-grants-v2", "two-keys"),
            sample!("flow-install-grants-v2", "refusals"),
            sample!("flow-install-grants-v2", "signing-input"),
        ),
    ] {
        let devices = devices(&signing_input);
        let vault = AskingVault::new(&card);
        let mut answers = BTreeMap::new();
        for (name, refusal) in refusals.as_object().unwrap() {
            // An answer that isn't an object has no members to make a container from.
            if ABOUT_THE_CARD.contains(&name.as_str()) || name == "not-an-object" {
                continue;
            }
            for (n, (record, payload)) in filed(&card).iter().enumerate() {
                let mut container = refusal["params"]["grantListSignature"].clone();
                let members = container.as_object_mut().unwrap();
                let signer = members.remove("signer").unwrap();
                let signature = members.remove("signature_b64url").unwrap();
                members.insert(
                    "signer".into(),
                    json!({"key":"device", "fingerprint":signer}),
                );
                members.insert("signature".into(), signature);
                members.insert("record".into(), serde_json::from_slice(record).unwrap());
                members.insert("payload".into(), json!(URL_SAFE_NO_PAD.encode(payload)));
                // This list is a valid one that lacks only the second record's digest.
                if name == "digest-of-a-record-missing" && n == 0 {
                    continue;
                }
                let bytes = serde_json::to_vec(&container).unwrap();
                let answer = vault.deliver(&bytes, &devices).await;
                assert_eq!(answer.state, ResultState::Refused, "{name}, record {n}");
                let reason = serde_json::to_value(&answer.reason).unwrap();
                let previous = answers.insert(name.as_str(), reason.clone());
                assert!(previous.is_none_or(|previous| previous == reason), "{name}");
            }
        }
        let undecodable = json!("record_undecodable");
        let invalid = json!("signature_invalid");
        assert_eq!(
            answers,
            [
                // Recorded when 32 was the most. A list can have 64 now, so it is read,
                // and the signature is the one over the two real digests.
                ("33-digests", invalid.clone()),
                ("descending-digests", undecodable.clone()),
                ("digest-of-a-record-missing", invalid.clone()),
                ("digests-missing", invalid.clone()),
                ("malformed-signature", invalid),
                ("malformed-signer", undecodable.clone()),
                ("one-digest", undecodable.clone()),
                ("repeated-digest", undecodable.clone()),
                ("unknown-member", undecodable.clone()),
                ("uppercase-digest", undecodable),
            ]
            .into()
        );
        assert!(vault.granted().is_empty());

        // None of the refusals used up the preparations.
        for container in card["approve"]["paired-phone"]["filer_get"]["reply"]["grant_containers"]
            .as_array()
            .unwrap()
        {
            let container = bytes(&container["container_b64url"]);
            assert_eq!(vault.deliver(&container, &devices).await, applied());
        }
        assert_eq!(vault.granted(), vault.keys.iter().cloned().collect());
    }
}
