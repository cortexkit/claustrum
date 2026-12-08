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
use tokio::{sync::mpsc, time::timeout};

use super::*;
use crate::{
    federation::{
        hub::{
            stand_in::{StandIn, StandInClient},
            HubIdentity, HubWatch,
        },
        sharing::decode_snapshot,
    },
    hub_tasks::AbortOnDrop,
};
use federation_support::wait_for_signal;

#[path = "../../tests/federation/support.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "the library's publisher tests cannot import the daemon's test module"
)]
mod federation_support;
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
    published_after(hub, 0).await
}

async fn published_after(hub: &StandIn, revision: u64) -> HubEntry {
    let mut events = hub
        .client(PEER_ONE)
        .watch_bucket(RECOVERY_KEY)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if let HubEvent::Entry(entry) = events.next().await.unwrap().unwrap() {
                assert_eq!(entry.key, OWN);
                if entry.revision > revision {
                    return entry;
                }
            }
        }
    })
    .await
    .expect("publisher did not put its record")
}

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Entry,
    Put,
}

struct ObservedHub {
    client: StandInClient,
    calls: mpsc::UnboundedSender<Call>,
    fail_put: bool,
}

#[async_trait::async_trait]
impl Hub for ObservedHub {
    fn box_id(&self) -> &str {
        self.client.box_id()
    }

    fn connection_changes(&self) -> watch::Receiver<u64> {
        self.client.connection_changes()
    }

    async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError> {
        self.client.watch_bucket(bucket).await
    }

    async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError> {
        let _ = self.calls.send(Call::Entry);
        self.client.entry(bucket, key).await
    }

    async fn create(&self, bucket: &str, key: &str, value: Vec<u8>) -> Result<u64, HubError> {
        let _ = self.calls.send(Call::Put);
        if self.fail_put {
            return Err(HubError::Unavailable);
        }
        self.client.create(bucket, key, value).await
    }

    async fn update(
        &self,
        bucket: &str,
        key: &str,
        value: Vec<u8>,
        rev: u64,
    ) -> Result<u64, HubError> {
        let _ = self.calls.send(Call::Put);
        if self.fail_put {
            return Err(HubError::Unavailable);
        }
        self.client.update(bucket, key, value, rev).await
    }
}

fn observe_hub(hub: &StandIn, fail_put: bool) -> (ObservedHub, mpsc::UnboundedReceiver<Call>) {
    let (calls, received) = mpsc::unbounded_channel();
    (
        ObservedHub {
            client: hub.client(OWN),
            calls,
            fail_put,
        },
        received,
    )
}

fn observed_publisher(
    store: Arc<EncryptedStore>,
    hub: ObservedHub,
) -> (AbortOnDrop, mpsc::UnboundedReceiver<()>) {
    let (ready, prepared) = mpsc::unbounded_channel();
    let task = AbortOnDrop(tokio::spawn(async move {
        let (_resets, reset_rx) = watch::channel(());
        publish_on_writes(&hub, reset_rx, store.subscribe_writes(), || async {
            let result = prepare(&store, OWN).await;
            let _ = ready.send(());
            result
        })
        .await;
    }));
    (task, prepared)
}

async fn expect_attempt(calls: &mut mpsc::UnboundedReceiver<Call>) {
    assert_eq!(wait_for_signal(calls.recv()).await, Some(Call::Entry));
    assert_eq!(wait_for_signal(calls.recv()).await, Some(Call::Put));
}

fn assert_no_hub_call(calls: &mut mpsc::UnboundedReceiver<Call>) {
    assert_eq!(calls.try_recv(), Err(mpsc::error::TryRecvError::Empty));
}

fn write_unrelated(store: &EncryptedStore, name: &str) {
    store
        .create(
            name,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"test".to_vec(), None),
        )
        .unwrap();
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
async fn a_vault_without_a_confirmed_key_preserves_the_hub_row_until_confirm() {
    let (dir, store) = vault("empty", None);
    let hub = StandIn::new();
    hub.tamper(RECOVERY_KEY, OWN, b"existing row").unwrap();
    let before = hub.entry(RECOVERY_KEY, OWN).unwrap().unwrap();
    let (client, mut calls) = observe_hub(&hub, false);
    let (_task, mut prepared) = observed_publisher(Arc::clone(&store), client);
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    assert_eq!(hub.entry(RECOVERY_KEY, OWN).unwrap(), Some(before.clone()));

    let key = RecoveryKey::new([0x33; 32]);
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store.publish_recovery_wrap(&dir, &key).unwrap();
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    assert_eq!(hub.entry(RECOVERY_KEY, OWN).unwrap(), Some(before.clone()));

    store
        .confirm_recovery_key(RecoveryChangeActor::AlfonsoDesktop)
        .unwrap();
    wait_for_signal(prepared.recv()).await.unwrap();
    expect_attempt(&mut calls).await;
    let after = published_after(&hub, before.revision).await;
    let envelope: Envelope = serde_json::from_slice(&after.value).unwrap();
    let body: Body = serde_json::from_str(&envelope.body).unwrap();
    assert_eq!(body.recovery_key_id, recovery_key_id(&key));

    write_unrelated(&store, "apikey:unrelated");
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    assert_eq!(hub.entry(RECOVERY_KEY, OWN).unwrap(), Some(after));
}

#[tokio::test(start_paused = true)]
async fn unrelated_writes_do_not_add_hub_attempts_or_reset_backoff() {
    let key = RecoveryKey::new([0x34; 32]);
    let (_dir, store) = vault("backoff", Some(&key));
    let hub = StandIn::new();
    let (client, mut calls) = observe_hub(&hub, true);
    let (_task, mut prepared) = observed_publisher(Arc::clone(&store), client);
    wait_for_signal(prepared.recv()).await.unwrap();
    expect_attempt(&mut calls).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    expect_attempt(&mut calls).await;

    write_unrelated(&store, "apikey:first");
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    tokio::time::advance(Duration::from_secs(1)).await;
    write_unrelated(&store, "apikey:second");
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);

    tokio::time::advance(Duration::from_secs(1)).await;
    expect_attempt(&mut calls).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    write_unrelated(&store, "apikey:third");
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);

    tokio::time::advance(Duration::from_secs(2)).await;
    expect_attempt(&mut calls).await;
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
