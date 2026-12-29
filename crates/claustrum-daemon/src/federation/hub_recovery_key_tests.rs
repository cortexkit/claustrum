use std::time::Duration;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::test_support::open_ready_sqlite;
use credentials_core::{
    audit::{AuditCtx, AuditOp},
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
use federation_support::{wait_for_signal, wait_until};

#[path = "../../../credentials-module/tests/federation/support.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "the library's publisher tests cannot import the daemon's test module"
)]
mod federation_support;
#[path = "../../../credentials-module/tests/support/recovery_fleet_fixture.rs"]
mod recovery_fleet_fixture;

const OWN: &str = "11111111111111111111111111111111";
const PEER_ONE: &str = "22222222222222222222222222222222";
const PEER_TWO: &str = "33333333333333333333333333333333";
const FP_ONE: &str = "11111111111111111111111111111112";
const FP_TWO: &str = "11111111111111111111111111111113";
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
    let sqlite = open_ready_sqlite(&StorageDescriptor {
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
    state: Option<watch::Receiver<ConnectionState>>,
}

#[async_trait::async_trait]
impl Hub for ObservedHub {
    fn box_id(&self) -> &str {
        self.client.box_id()
    }

    fn connection_changes(&self) -> watch::Receiver<u64> {
        self.client.connection_changes()
    }

    fn connection_state(&self) -> Option<watch::Receiver<ConnectionState>> {
        self.state.clone()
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
            state: None,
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
    assert_signed_body(&entry, &format!("\"{expected_id}\""));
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

fn assert_signed_body(entry: &HubEntry, id_json: &str) {
    let envelope: Value = serde_json::from_slice(&entry.value).unwrap();
    let body = envelope["body"].as_str().unwrap();
    assert_eq!(
        body,
        format!(r#"{{"v":1,"box_id":"{OWN}","recovery_key_id":{id_json}}}"#)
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
}

#[tokio::test]
async fn publishes_signed_none_until_the_recovery_key_is_confirmed() {
    let (dir, store) = vault("empty", None);
    let hub = StandIn::new();
    let (client, mut calls) = observe_hub(&hub, false);
    let (_task, mut prepared) = observed_publisher(Arc::clone(&store), client);
    wait_for_signal(prepared.recv()).await.unwrap();
    expect_attempt(&mut calls).await;
    let before = published(&hub).await;
    assert_signed_body(&before, "null");
    recovery_fleet_fixture::pin_v1_1(&[("record-null.json", &before.value)]);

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
    assert_signed_body(&after, &format!("\"{}\"", recovery_key_id(&key)));

    write_unrelated(&store, "apikey:unrelated");
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    assert_eq!(hub.entry(RECOVERY_KEY, OWN).unwrap(), Some(after));
}

#[tokio::test]
async fn a_vault_without_a_fleet_signing_key_does_not_publish_recovery_status() {
    let key = RecoveryKey::new([0x33; 32]);
    let (_dir, store) = vault("unsigned", Some(&key));
    store
        .remove_audited(RECORD_KEY_ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let hub = StandIn::new();
    let (client, mut calls) = observe_hub(&hub, false);
    let (_task, mut prepared) = observed_publisher(store, client);
    wait_for_signal(prepared.recv()).await.unwrap();
    assert_no_hub_call(&mut calls);
    assert!(hub.entry(RECOVERY_KEY, OWN).unwrap().is_none());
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

fn joined(peers: &[(&str, &str, &str)], unbound: &[(&str, &str)]) -> Option<HubBindings> {
    let devices: Vec<_> = peers
        .iter()
        .map(|(fingerprint, _, _)| (*fingerprint, "computer"))
        .chain(unbound.iter().copied())
        .map(|(fingerprint, class)| {
            json!({
                "fingerprint":fingerprint,"class":class,"pairing_id":"pair:1","shares":[]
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

fn signed(box_id: &str, id: Option<&str>, key: &str) -> Vec<u8> {
    seal(box_id, id.map(str::to_owned), key).unwrap()
}

async fn wait_for_fleet(fleet: &FleetRecovery, id: Option<&str>, conflict: bool, known: bool) {
    wait_for_signal(fleet.wait_for(id, conflict, known)).await;
}

#[tokio::test]
async fn only_verified_peers_count_toward_agreement_and_bucket_reset_clears_them() {
    let hub = StandIn::new();
    let pem_one = signing_pem(20);
    let pem_two = signing_pem(21);
    let own_pem = signing_pem(19);
    hub.tamper(RECOVERY_KEY, OWN, &signed(OWN, Some(OTHER_ID), &own_pem))
        .unwrap();
    hub.tamper(
        RECOVERY_KEY,
        PEER_ONE,
        &signed(PEER_ONE, Some(FIRST_ID), &pem_one),
    )
    .unwrap();
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &signed(PEER_TWO, Some(FIRST_ID), &pem_two),
    )
    .unwrap();

    let (bindings, bound) = watch::channel(joined(
        &[
            (OWN, OWN, &own_pem),
            (FP_ONE, PEER_ONE, &pem_one),
            (FP_TWO, PEER_TWO, &pem_two),
        ],
        &[],
    ));
    assert!(bindings.borrow().as_ref().unwrap().by_box(OWN).is_some());
    let fleet = Arc::new(FleetRecovery::default());
    let (resets, _reset_rx) = watch::channel(());
    let task = crate::hub_tasks::AbortOnDrop(tokio::spawn(collect(
        Arc::new(hub.client(OWN)),
        bound,
        Arc::clone(&fleet),
        resets,
    )));
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;

    let different = signed(PEER_TWO, Some(OTHER_ID), &pem_two);
    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait_for_fleet(&fleet, None, true, false).await;

    let mut forged: Envelope = serde_json::from_slice(&different).unwrap();
    forged.signature_b64 = STANDARD.encode([0; 64]);
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;

    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait_for_fleet(&fleet, None, true, false).await;
    let opens = hub.watch_opens(RECOVERY_KEY);
    hub.reset_bucket(RECOVERY_KEY, &[]);
    wait_for_fleet(&fleet, None, false, false).await;
    assert_eq!(
        hub.watch_opens(RECOVERY_KEY),
        opens,
        "reset is on the existing watch"
    );
    hub.tamper(RECOVERY_KEY, PEER_TWO, &different).unwrap();
    wait_for_fleet(&fleet, Some(OTHER_ID), false, false).await;
    drop(task);
}

#[tokio::test]
async fn fleet_recovery_requires_each_paired_computers_verified_row_but_agrees_only_on_ids() {
    let hub = StandIn::new();
    let pem_one = signing_pem(20);
    let pem_two = signing_pem(21);
    let (_bindings, bound) = watch::channel(joined(
        &[(FP_ONE, PEER_ONE, &pem_one), (FP_TWO, PEER_TWO, &pem_two)],
        &[],
    ));
    let fleet = Arc::new(FleetRecovery::default());
    let (resets, _reset_rx) = watch::channel(());
    let _task = AbortOnDrop(tokio::spawn(collect(
        Arc::new(hub.client(OWN)),
        bound,
        Arc::clone(&fleet),
        resets,
    )));

    let one_id = signed(PEER_ONE, Some(FIRST_ID), &pem_one);
    let one_none = signed(PEER_ONE, None, &pem_one);
    let two_none = signed(PEER_TWO, None, &pem_two);
    hub.tamper(RECOVERY_KEY, PEER_ONE, &one_id).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;

    hub.tamper(RECOVERY_KEY, PEER_TWO, &two_none).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;
    hub.tamper(RECOVERY_KEY, PEER_ONE, &one_none).unwrap();
    wait_for_fleet(&fleet, None, false, true).await;

    // Resetting to an empty snapshot loses the reports, not the pairings.
    hub.reset_bucket(RECOVERY_KEY, &[]);
    wait_for_fleet(&fleet, None, false, false).await;
    hub.tamper(RECOVERY_KEY, PEER_ONE, &one_id).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;
    hub.tamper(RECOVERY_KEY, PEER_TWO, &two_none).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;
    hub.delete(RECOVERY_KEY, PEER_TWO).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;
    hub.tamper(RECOVERY_KEY, PEER_TWO, &two_none).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;

    // Even correctly signed, an omitted member is not an explicit null.
    let body = format!(r#"{{"v":1,"box_id":"{PEER_TWO}"}}"#);
    let sig = sign_ed25519(&pem_two, &signing_input(&body)).unwrap();
    let missing = serde_json::to_vec(&Envelope {
        v: 1,
        body,
        signature_b64: sig.signature_b64,
        key_id: sig.key_id,
    })
    .unwrap();
    hub.tamper(RECOVERY_KEY, PEER_TWO, &missing).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;
}

#[tokio::test]
async fn fleet_recovery_becomes_unknown_on_disconnect_or_a_new_unbound_pairing() {
    let hub = StandIn::new();
    let pem_one = signing_pem(20);
    let peers = [(FP_ONE, PEER_ONE, pem_one.as_str())];
    let non_computers = [
        ("44444444444444444444444444444444", "phone"),
        ("55555555555555555555555555555555", "app"),
    ];
    let (bindings, bound) = watch::channel(joined(&peers, &non_computers));
    let (mut client, _calls) = observe_hub(&hub, false);
    let (state, state_rx) = watch::channel(ConnectionState::Connected);
    client.state = Some(state_rx);
    let fleet = Arc::new(FleetRecovery::default());
    let (resets, mut reset_rx) = watch::channel(());
    let _task = AbortOnDrop(tokio::spawn(collect(
        Arc::new(client),
        bound,
        Arc::clone(&fleet),
        resets,
    )));

    let one_id = signed(PEER_ONE, Some(FIRST_ID), &pem_one);
    hub.tamper(RECOVERY_KEY, PEER_ONE, &one_id).unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;

    // The stand-in stream itself is still open; the connection notice is enough.
    let opens = hub.watch_opens(RECOVERY_KEY);
    state.send_replace(ConnectionState::Reconnecting { since_unix_ms: 0 });
    wait_for_fleet(&fleet, None, false, false).await;
    assert_eq!(hub.watch_opens(RECOVERY_KEY), opens);
    state.send_replace(ConnectionState::Connected);
    wait_for_signal(reset_rx.changed()).await.unwrap();
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;
    assert_eq!(hub.watch_opens(RECOVERY_KEY), opens + 1);

    // No hub write occurs: a pairing snapshot alone invalidates coverage.
    bindings.send_replace(joined(&peers, &[(FP_TWO, "computer")]));
    wait_for_fleet(&fleet, Some(FIRST_ID), false, false).await;
}

#[tokio::test]
async fn passive_publications_change_even_when_the_legacy_aggregate_does_not() {
    use crate::recovery_transfer::PeerEvidence;

    let hub = StandIn::new();
    let pem_one = signing_pem(20);
    let pem_two = signing_pem(21);
    let keys = |version| {
        Arc::new(json!({"peers":[
            {"fingerprint":FP_ONE,"class":"computer","pairing_id":"pair:1","machine_id":PEER_ONE,
             "key_record":{"keys":{"fleet_record_ed25519":{"pub":public_key_ed25519(&pem_one).unwrap().public_key_hex,"version":version}}}},
            {"fingerprint":FP_TWO,"class":"computer","pairing_id":"pair:1","machine_id":PEER_TWO,
             "key_record":{"keys":{"fleet_record_ed25519":{"pub":public_key_ed25519(&pem_two).unwrap().public_key_hex,"version":"1"}}}}
        ]}))
    };
    let pairing = || {
        decode_snapshot(&json!({"self":{"static_public_key_hex":"00".repeat(32)},"devices":[
        {"class":"computer","pairing_id":"pair:1","fingerprint":FP_ONE,"shares":[{"share":"vault","enabled":true}]},
        {"class":"computer","pairing_id":"pair:1","fingerprint":FP_TWO,"shares":[]}
    ]})).unwrap()
    };
    let evidence = Arc::new(PeerEvidence::default());
    evidence.set_box(OWN);
    evidence.pairing_observed(Some(pairing()), Some(false));
    evidence.pairing_committed();
    evidence.peers_observed(Some(keys("1")));
    let joined = HubBindings::join(OWN, &pairing(), &keys("1"));
    let (_bindings, bound) = watch::channel(joined);
    let (mut client, _calls) = observe_hub(&hub, false);
    let (connection, connection_rx) = watch::channel(ConnectionState::Connected);
    client.state = Some(connection_rx);
    let fleet = Arc::new(FleetRecovery::default());
    let (resets, _reset_rx) = watch::channel(());
    let task = {
        let evidence = Arc::clone(&evidence);
        let fleet = Arc::clone(&fleet);
        tokio::spawn(async move {
            collect_observing(Arc::new(client), bound, fleet, resets, Some(&evidence)).await;
        })
    };

    hub.tamper(
        RECOVERY_KEY,
        PEER_ONE,
        &signed(PEER_ONE, Some(FIRST_ID), &pem_one),
    )
    .unwrap();
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &signed(PEER_TWO, Some(FIRST_ID), &pem_two),
    )
    .unwrap();
    let both = BTreeMap::from([
        (PEER_ONE.into(), Some(FIRST_ID.into())),
        (PEER_TWO.into(), Some(FIRST_ID.into())),
    ]);
    wait_until(|| evidence.published_keys_for_test().as_ref() == Some(&both)).await;
    wait_for_fleet(&fleet, Some(FIRST_ID), false, true).await;
    let aggregate = fleet.0.subscribe();
    hub.tamper(RECOVERY_KEY, PEER_TWO, &signed(PEER_TWO, None, &pem_two))
        .unwrap();
    let one = BTreeMap::from([
        (PEER_ONE.into(), Some(FIRST_ID.into())),
        (PEER_TWO.into(), None),
    ]);
    wait_until(|| evidence.published_keys_for_test().as_ref() == Some(&one)).await;
    assert!(!aggregate.has_changed().unwrap());

    // Sharing off for PEER_TWO must not hide a different verified ID.
    hub.tamper(
        RECOVERY_KEY,
        PEER_TWO,
        &signed(PEER_TWO, Some(OTHER_ID), &pem_two),
    )
    .unwrap();
    wait_for_fleet(&fleet, None, true, true).await;
    let opens = hub.watch_opens(RECOVERY_KEY);
    evidence.peers_observed(Some(keys("1")));
    assert!(evidence.published_keys_for_test().is_some());

    // Both notices arrive before the collector runs; the final peer keys match the bound keys.
    evidence.peers_observed(Some(keys("2")));
    evidence.peers_observed(Some(keys("1")));
    assert_eq!(evidence.published_keys_for_test(), None);
    wait_until(|| evidence.published_keys_for_test().is_some()).await;
    assert_eq!(hub.watch_opens(RECOVERY_KEY), opens + 1);

    connection.send_replace(ConnectionState::Reconnecting { since_unix_ms: 0 });
    connection.send_replace(ConnectionState::Connected);
    assert_eq!(evidence.published_keys_for_test(), None);
    wait_until(|| evidence.published_keys_for_test().is_some()).await;
    assert_eq!(hub.watch_opens(RECOVERY_KEY), opens + 2);

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(evidence.published_keys_for_test(), None);
}

#[test]
fn fleet_recovery_is_unknown_without_any_paired_computer_even_after_catch_up() {
    let bindings = joined(&[], &[(FP_ONE, "phone"), (FP_TWO, "app")]).unwrap();
    assert_eq!(Peers::default().status(Some(&bindings)), UNKNOWN);
}
