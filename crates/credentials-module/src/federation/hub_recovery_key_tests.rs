use std::time::Duration;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    fleet::RECORD_KEY_ID,
    record::{CredentialKind, VaultRecord},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    signing::public_key_ed25519,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use tokio::time::timeout;

use super::*;
use crate::federation::{
    hub::{stand_in::StandIn, HubIdentity},
    sharing::decode_snapshot,
};

#[path = "../../tests/support/recovery_fleet_fixture.rs"]
mod recovery_fleet_fixture;

const OWN: &str = "11111111111111111111111111111111";
const PEER_ONE: &str = "22222222222222222222222222222222";
const PEER_TWO: &str = "33333333333333333333333333333333";
const FIRST_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn signing_pem(seed: u8) -> String {
    // Wrap a deterministic test-only Ed25519 seed in a PEM private-key structure.
    let mut der = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    der.extend_from_slice(&[seed; 32]);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

fn vault(label: &str, key: Option<&RecoveryKey>) -> (TestTempDir, Arc<EncryptedStore>) {
    let dir = TestTempDir::new(format!("hub-recovery-{label}-{}", std::process::id()));
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_str().unwrap().into(),
        },
    })
    .unwrap();
    let master = MasterKey::from_bytes([0x19; 32]);
    EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
    let store = Arc::new(EncryptedStore::open(sqlite, master).unwrap());
    store
        .create(
            RECORD_KEY_ID,
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "test",
                signing_pem(19).into_bytes(),
                None,
            ),
        )
        .unwrap();
    if let Some(key) = key {
        store
            .stage_recovery_key(RecoveryChange::Created, key)
            .unwrap();
        store.publish_recovery_wrap(&dir, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }
    (dir, store)
}

async fn published(hub: &StandIn) -> HubEntry {
    let mut events = hub
        .client(PEER_ONE)
        .watch_bucket(RECOVERY_KEY)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if let HubEvent::Entry(entry) = events.next().await.unwrap().unwrap() {
                assert_eq!(entry.key, OWN);
                return entry;
            }
        }
    })
    .await
    .expect("publisher did not put its record")
}

#[tokio::test]
async fn publishes_the_confirmed_fingerprint_at_start_and_reseeds_a_new_hub() {
    let key = RecoveryKey::new([0x31; 32]);
    let expected_id = recovery_key_id(&key);
    let (_dir, store) = vault("published", Some(&key));
    let first = StandIn::new();
    let next = StandIn::new();
    let client = first.client(OWN);
    client.connect_to(
        &first,
        Some(HubIdentity {
            id: "first".into(),
            generation: 1,
        }),
    );
    let (_resets, reset_rx) = watch::channel(());
    let task = crate::hub_tasks::AbortOnDrop(tokio::spawn(publish(
        store,
        Arc::new(client.clone()),
        reset_rx,
    )));

    let entry = published(&first).await;
    let text = std::str::from_utf8(&entry.value).unwrap();
    let envelope: Value = serde_json::from_str(text).unwrap();
    let body = envelope["body"].as_str().unwrap();
    assert_eq!(
        body,
        format!(r#"{{"v":1,"box_id":"{OWN}","recovery_key_id":"{expected_id}"}}"#)
    );
    assert_eq!(envelope.as_object().unwrap().len(), 4);
    assert_eq!(envelope["v"], 1);
    let key = public_key_ed25519(&signing_pem(19)).unwrap();
    assert_eq!(envelope["key_id"], key.key_id);
    let public: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(&key.public_key_hex[i * 2..i * 2 + 2], 16).unwrap()
    });
    let sig = STANDARD
        .decode(envelope["signature_b64"].as_str().unwrap())
        .unwrap();
    UnparsedPublicKey::new(&ED25519, public)
        .verify(
            &[
                b"ck-vault-hub/recovery-key/v1\0".as_slice(),
                body.as_bytes(),
            ]
            .concat(),
            &sig,
        )
        .unwrap();
    recovery_fleet_fixture::pin(&[("record.json", &entry.value)]);

    put_if_changed(&client, &entry.value).await.unwrap();
    assert_eq!(first.entry(RECOVERY_KEY, OWN).unwrap(), Some(entry.clone()));
    client.connect_to(
        &next,
        Some(HubIdentity {
            id: "next".into(),
            generation: 2,
        }),
    );
    assert_eq!(published(&next).await.value, entry.value);
    drop(task);
}

#[tokio::test]
async fn a_vault_without_a_key_never_puts_or_deletes() {
    let (_dir, store) = vault("empty", None);
    let hub = StandIn::new();
    // A previous row would survive, too: the publisher must not delete it.
    hub.tamper(RECOVERY_KEY, OWN, b"existing row").unwrap();
    let before = hub.entry(RECOVERY_KEY, OWN).unwrap();
    let (_resets, reset_rx) = watch::channel(());
    timeout(
        Duration::from_secs(5),
        publish(store, Arc::new(hub.client(OWN)), reset_rx),
    )
    .await
    .unwrap();
    assert_eq!(hub.entry(RECOVERY_KEY, OWN).unwrap(), before);
}

fn joined(peers: &[(&str, &str, &str)]) -> Option<HubBindings> {
    let devices: Vec<_> = peers
        .iter()
        .map(|(fingerprint, _, _)| {
            json!({
                "fingerprint":fingerprint,"class":"computer","pairing_id":"pair:1","shares":[]
            })
        })
        .collect();
    let roster = decode_snapshot(
        &json!({"self":{"static_public_key_hex":"00".repeat(32)},"devices":devices}),
    )
    .unwrap();
    let peers: Vec<_> = peers.iter().map(|(fingerprint, box_id, key)| json!({
        "fingerprint":fingerprint,"class":"computer","pairing_id":"pair:1","machine_id":box_id,
        "key_record":{"keys":{"fleet_record_ed25519":{"pub":public_key_ed25519(key).unwrap().public_key_hex}}}
    })).collect();
    // Include a binding for the collector's own box to prove it ignores self
    // independently of the binding feed's own filter.
    HubBindings::join(
        "99999999999999999999999999999999",
        &roster,
        &json!({"peers":peers}),
    )
}

#[tokio::test]
async fn only_verified_peers_count_toward_agreement_and_bucket_reset_clears_them() {
    let hub = StandIn::new();
    let pem_one = signing_pem(20);
    let pem_two = signing_pem(21);
    let signed = |box_id, id: &str, key| seal(box_id, id.into(), key).unwrap();
    let own_pem = signing_pem(19);
    hub.tamper(RECOVERY_KEY, OWN, &signed(OWN, OTHER_ID, &own_pem))
        .unwrap();
    hub.tamper(
        RECOVERY_KEY,
        PEER_ONE,
        &signed(PEER_ONE, FIRST_ID, &pem_one),
    )
    .unwrap();
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &signed(PEER_TWO, FIRST_ID, &pem_two),
    )
    .unwrap();

    let (bindings, bound) = watch::channel(joined(&[
        ("11111111111111111111111111111111", OWN, &own_pem),
        ("11111111111111111111111111111112", PEER_ONE, &pem_one),
        ("11111111111111111111111111111113", PEER_TWO, &pem_two),
    ]));
    assert!(bindings.borrow().as_ref().unwrap().by_box(OWN).is_some());
    let fleet = Arc::new(FleetRecovery::default());
    let (resets, _reset_rx) = watch::channel(());
    let task = crate::hub_tasks::AbortOnDrop(tokio::spawn(collect(
        Arc::new(hub.client(OWN)),
        bound,
        Arc::clone(&fleet),
        resets,
    )));
    let wait = |id, conflict| timeout(Duration::from_secs(5), fleet.wait_for(id, conflict));
    wait(Some(FIRST_ID), false).await.unwrap();

    let different = signed(PEER_TWO, OTHER_ID, &pem_two);
    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait(None, true).await.unwrap();

    let mut forged: Envelope = serde_json::from_slice(&different).unwrap();
    forged.signature_b64 = STANDARD.encode([0; 64]);
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    wait(Some(FIRST_ID), false).await.unwrap();

    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait(None, true).await.unwrap();
    let opens = hub.watch_opens(RECOVERY_KEY);
    hub.reset_bucket(RECOVERY_KEY, &[]);
    wait(None, false).await.unwrap();
    assert_eq!(
        hub.watch_opens(RECOVERY_KEY),
        opens,
        "reset is on the existing watch"
    );
    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait(Some(OTHER_ID), false).await.unwrap();
    drop(task);
}
