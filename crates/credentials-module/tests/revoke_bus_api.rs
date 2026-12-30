use std::sync::Arc;

use cortexkit_store::{Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use credentials_core::{
    test_support::TestTempDir, EncryptedStore, MasterKey, MODULE_ID, STORAGE_NAMESPACE,
};
use rusqlite::Connection as SqliteConnection;
use serde_json::{json, Value};

#[allow(dead_code)] // Only the daemon connects to a real bus.
#[path = "../../claustrum-daemon/src/grant_revoke_consumer.rs"]
mod grant_revoke_consumer;
#[path = "fixtures/grant_revoke_producer.rs"]
mod grant_revoke_producer;
#[path = "support/revoke_harness.rs"]
mod revoke_harness;

use claustrum_outbound::supervisor_catalog;
use cortexkit_test_support::{ckdev_binary, dev_command};
use grant_revoke_consumer::{Delivery, Invalid, InvalidCounts};
use revoke_harness::{Command, Durable, Peer, A, B, SUBJECT};

#[test]
fn production_manifest_advertises_only_the_local_revoke_capability() {
    let output = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")))
        .arg("--manifest")
        .output()
        .unwrap();
    assert!(output.status.success());
    let manifest: subc_protocol::manifest::ModuleManifest =
        serde_json::from_slice(&output.stdout).unwrap();
    let provides = manifest.capabilities.unwrap().provides;
    assert!(provides.iter().any(|entry| entry == "permissions/v1"));
    assert_eq!(
        provides
            .iter()
            .map(String::as_str)
            .filter(|entry| matches!(*entry, "grant-revoke/v1" | "grant-revoke-fleet/v1"))
            .collect::<Vec<_>>(),
        ["grant-revoke/v1", "grant-revoke-fleet/v1"]
    );
}

fn rig(label: &str) -> (TestTempDir, Arc<EncryptedStore>, Arc<InvalidCounts>) {
    let root = TestTempDir::new(label);
    let store = open(&root);
    (root, store, Arc::default())
}

fn sqlite(root: &std::path::Path) -> SqliteStore {
    credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

fn open(root: &std::path::Path) -> Arc<EncryptedStore> {
    let sqlite = sqlite(root);
    EncryptedStore::migrate(&sqlite).unwrap();
    Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([61; 32])).unwrap())
}

fn request(id: &str, module: &str, grant_id: &str) -> Value {
    json!({"revoke_id": id, "module": module, "grant_id": grant_id, "requested_at_ms": 1_500_000})
}

fn bytes(request: Value) -> Vec<u8> {
    serde_json::to_vec(&request).unwrap()
}

fn seed(db: &SqliteConnection, at: i64) {
    db.execute(
        "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,
             flow_code_hash,flow_install_id,granted_at_ms,envelope_sha256)
         VALUES ('cg_sample','sample','inc','flow',1,'hash','install',?1,'hash')",
        [at],
    )
    .unwrap();
}

fn count(db: &SqliteConnection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

async fn catalog_opened(
    changes: &mut credentials_core::store::grant_revoke_barrier::GrantRevokeChanges,
) {
    tokio::time::timeout(std::time::Duration::from_secs(120), changes.changed())
        .await
        .expect("a complete catalog did not open the barrier")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn catalog_unreadable_then_readable_opens_without_a_bus_and_reopens_after_restart() {
    let (root, store, counts) = rig("grant-revoke-catalog-restart");
    let mut peer = Peer::new();
    let running = peer.start_with_catalog(store.clone(), counts.clone());
    let mut changes = store.grant_revoke_barrier().subscribe();
    peer.catalog(Err(())).await;
    let Command::Connect(reply) = peer.next().await else {
        panic!("a catalog error still allows an ordinary bus connection attempt");
    };
    assert!(store.grant_revoke_barrier().is_closed());
    assert!(reply.send(None).is_ok());

    peer.catalog(Ok(json!({"catalog_complete":true,"modules":[]})))
        .await;
    catalog_opened(&mut changes).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    running.stop().await;
    drop(store);

    let store = open(&root);
    let mut peer = Peer::new();
    let running = peer.start_with_catalog(store.clone(), counts);
    let mut changes = store.grant_revoke_barrier().subscribe();
    assert!(
        store.grant_revoke_barrier().is_closed(),
        "readiness is not persisted"
    );
    peer.catalog(Ok(json!({"catalog_complete":true,"modules":[]})))
        .await;
    catalog_opened(&mut changes).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn catalog_completion_and_approvals_capability_must_agree_in_one_reply() {
    let (_root, store, counts) = rig("grant-revoke-catalog-completion");
    let mut peer = Peer::new();
    let running = peer.start_with_catalog(store.clone(), counts);
    let mut changes = store.grant_revoke_barrier().subscribe();
    let compatible = json!({
        "module_id":"cingulate", "capabilities":{"provides":["grant-revoke-without-bus/v1"]}
    });
    peer.catalog(Ok(json!({"catalog_complete":false,"modules":[compatible]})))
        .await;
    let Command::Connect(reply) = peer.next().await else {
        panic!("an incomplete catalog is not proof of bus absence");
    };
    assert!(store.grant_revoke_barrier().is_closed());
    assert!(reply.send(None).is_ok());

    peer.catalog(Ok(
        json!({"catalog_complete":true,"modules":[{"module_id":"cingulate"}]}),
    ))
    .await;
    let Command::Catalog(reply) = peer.next().await else {
        panic!("an absent bus with incompatible Approvals requires another catalog read");
    };
    assert!(
        store.grant_revoke_barrier().is_closed(),
        "do not combine two replies"
    );
    reply
        .send(Ok(json!({"catalog_complete":true,"modules":[compatible]})))
        .unwrap();
    catalog_opened(&mut changes).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn catalog_later_bus_installation_applies_waiting_revoke_without_closing_first_binding() {
    let (root, store, counts) = rig("grant-revoke-catalog-later-bus");
    let db = SqliteConnection::open(root.join("store.db")).unwrap();
    seed(&db, 1_000_000);
    let mut peer = Peer::new();
    let running = peer.start_with_catalog(store.clone(), counts);
    let barrier = store.grant_revoke_barrier();
    let mut changes = barrier.subscribe();
    peer.catalog(Ok(json!({"catalog_complete":true,"modules":[]})))
        .await;
    catalog_opened(&mut changes).await;
    assert!(!barrier.is_closed());

    peer.catalog(Ok(json!({"catalog_complete":false,"modules":[
        {"module_id":"ckbus", "state":"starting"}
    ]})))
    .await;
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    let pull = peer.pull(A).await;
    assert!(
        !barrier.is_closed(),
        "the first real account is not a switch"
    );

    let mut durable = Durable::default();
    durable.enqueue(1);
    durable.admit(1);
    assert!(pull
        .send(session.event(
            SUBJECT,
            bytes(request("waiting", MODULE_ID, "cg_sample")),
            1
        ))
        .is_ok());
    let (confirmation, receipt) = peer.publish(A).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&confirmation.bytes).unwrap()["outcome"],
        "revoked"
    );
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 0);
    receipt.send(confirmation.publish_id).unwrap();
    durable.ack(&mut peer, A, 1).await;
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn empty_durable_requires_a_canonical_account_a_successful_bind_and_pending() {
    let (_root, store, counts) = rig("grant-revoke-missing-durable");
    let barrier = store.grant_revoke_barrier();
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts);
    assert!(barrier.is_closed());

    let _no_account = peer.connect(None).await;
    let _missing_durable = peer.connect(Some(A)).await;
    peer.attach(A, false).await;
    assert!(barrier.is_closed());

    let _cannot_query = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    let Command::Pending(A, reply) = peer.next().await else {
        panic!("expected pending")
    };
    reply.send(Err(())).unwrap();
    assert!(barrier.is_closed());

    let _connected = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    Durable::default().pending(&mut peer, A).await;
    let _pull = peer.pull(A).await;
    assert!(!barrier.is_closed());
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn immediate_bus_failures_retry_with_a_capped_backoff() {
    let (_root, store, counts) = rig("grant-revoke-retry");
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts);
    let start = tokio::time::Instant::now();
    let mut sessions = Vec::new();
    // Exactly fifteen connects over five minutes of virtual time, even when each call
    // fails immediately. After the fifth failure the delay is capped at thirty seconds.
    for (index, seconds) in [
        0, 1, 3, 7, 15, 31, 61, 91, 121, 151, 181, 211, 241, 271, 301,
    ]
    .into_iter()
    .enumerate()
    {
        sessions.push(peer.connect(Some(A)).await);
        assert_eq!(start.elapsed().as_secs(), seconds, "attempt {index}");
        if index % 3 == 0 {
            peer.attach(A, false).await;
        } else {
            peer.attach(A, true).await;
            let Command::Pending(A, reply) = peer.next().await else {
                panic!("expected pending")
            };
            if index % 3 == 1 {
                reply.send(Err(())).unwrap();
            } else {
                reply.send(Ok(false)).unwrap();
                drop(peer.pull(A).await);
            }
        }
        assert!(store.grant_revoke_barrier().is_closed());
    }
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn ready_replacement_keeps_readiness_but_a_b_a_must_drain_each_binding() {
    let (_root, store, counts) = rig("grant-revoke-binding-generation");
    let barrier = store.grant_revoke_barrier();
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts);
    let mut publish_ids = Vec::new();
    let mut a_durable = Durable::default();
    let mut b_durable = Durable::default();
    for (index, account) in [A, B, A].into_iter().enumerate() {
        let session = peer.connect(Some(account)).await;
        peer.attach(account, true).await;
        assert!(barrier.is_closed());
        let durable = if account == A {
            &mut a_durable
        } else {
            &mut b_durable
        };
        durable.enqueue(1);
        durable.pending(&mut peer, account).await;
        let pull = peer.pull(account).await;
        assert!(barrier.is_closed());
        let sequence = index as u64 + 1;
        durable.admit(sequence);
        assert!(pull
            .send(session.event(
                SUBJECT,
                bytes(request("same-id", "plexus", "cg_sample")),
                sequence
            ))
            .is_ok());
        let (confirmation, receipt) = peer.publish(account).await;
        assert!(barrier.is_closed());
        publish_ids.push(confirmation.publish_id.clone());
        receipt.send(confirmation.publish_id).unwrap();
        durable.ack(&mut peer, account, sequence).await;
        durable.pending(&mut peer, account).await;
        let _pull = peer.pull(account).await;
        assert!(!barrier.is_closed());

        session.changes.send_replace(1);
        // No new durable bind or drain: EventReader handles same-account reissue.
        let _pull = peer.pull(account).await;
        assert!(!barrier.is_closed());
        drop(session);
    }
    assert_ne!(publish_ids[0], publish_ids[1]);
    assert_eq!(publish_ids[0], publish_ids[2]);
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn fleet_delivery_awaiting_machine_reserves_without_blocking_a_later_revoke() {
    let (root, store, counts) = rig("grant-revoke-mixed-scope");
    let db = SqliteConnection::open(root.join("store.db")).unwrap();
    seed(&db, 1_000_000);
    let barrier = store.grant_revoke_barrier();
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts.clone());
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;

    let mut fleet = request("reviewed", MODULE_ID, "fleet:row");
    fleet["fleet"] = json!({"scope": "all_computers", "grant_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "row_key": "row"});
    fleet["check"] = json!("device");
    let mut durable = Durable::default();
    durable.enqueue(2);
    durable.pending(&mut peer, A).await;
    for _ in 0..3 {
        durable.admit(1);
        assert!(peer
            .pull(A)
            .await
            .send(session.event(SUBJECT, bytes(fleet.clone()), 1))
            .is_ok());
        durable.pending(&mut peer, A).await;
        assert!(barrier.is_closed());
    }
    assert_eq!(counts.count(Invalid::FleetUnsupported), 0);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM grant_revoke_applications WHERE outcome IS NULL"
        ),
        1
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );

    durable.admit(2);
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, bytes(request("later", MODULE_ID, "cg_sample")), 2))
        .is_ok());
    let (confirmation, receipt) = peer.publish(A).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&confirmation.bytes).unwrap()["outcome"],
        "revoked"
    );
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 0);
    receipt.send(confirmation.publish_id).unwrap();
    durable.ack(&mut peer, A, 2).await;
    // Unread is now zero, but the outstanding fleet delivery is not drained.
    durable.pending(&mut peer, A).await;
    let _pull = peer.pull(A).await;
    assert!(barrier.is_closed());
    running.stop().await;
}

const MACHINE: &str = "11111111111111111111111111111111";
const OTHER_MACHINE: &str = "22222222222222222222222222222222";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn reviewed_pair(db: &SqliteConnection, id: &str, row: &str) -> Value {
    use rusqlite::params;
    db.execute(
        "INSERT INTO fleet_accepted_grants (grant_id,record_digest,issuer,fleet_id,computers,
             issued_at_ms,deliver_until_ms,replaces,accepted_at_ms,display_mismatch)
         VALUES (?1,'digest','claustrum',?2,?3,1,100,'[]',1000000,1)",
        params![id, FLEET, json!([MACHINE]).to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions,groups)
         VALUES (?1,?2,'{}','{\"kind\":\"bot\",\"id\":\"github_app:20418\"}','{}',
            '[{\"id\":\"fixture-action\",\"definition_digest\":\"digest\",\"label\":\"Fixture\",\"effect\":\"allow\",\"checked\":false}]','[]')",
        params![id, row],
    ).unwrap();
    let mut event = request(row, MODULE_ID, &format!("fleet:{row}"));
    event["fleet"] = json!({"scope":"all_computers","grant_id":id,"row_key":row});
    event
}

#[tokio::test(start_paused = true)]
async fn reviewed_proof_and_terminal_confirmation_drain_a_full_window_after_restart() {
    use credentials_core::store::fleet_records::LocalRevokeSubmission;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (root, store, counts) = rig("grant-revoke-proof-full-window");
    store.fleet_name_current(FLEET).unwrap();
    let db = SqliteConnection::open(root.join("store.db")).unwrap();
    let first = reviewed_pair(&db, "00000000000000000000000000000001", "first");
    let second = reviewed_pair(&db, "00000000000000000000000000000002", "second");
    let mut durable = Durable::default();
    durable.enqueue(3);
    let mut peer = Peer::new();
    let available = Arc::new(AtomicBool::new(false));
    let running = peer.start_with_machine(store.clone(), counts.clone(), {
        let available = available.clone();
        move || {
            available
                .load(Ordering::Acquire)
                .then(|| MACHINE.to_owned())
        }
    });
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;

    for (sequence, body, expected_narrowed) in [
        (1, &first, 0), // awaiting machine
        (1, &first, 1), // redelivery awaiting proof
        (2, &second, 2),
    ] {
        durable.admit(sequence);
        assert!(peer
            .pull(A)
            .await
            .send(session.event(SUBJECT, bytes(body.clone()), sequence))
            .is_ok());
        // Pending must follow immediately: neither publish nor ACK is allowed.
        durable.pending(&mut peer, A).await;
        assert!(store.grant_revoke_barrier().is_closed());
        assert_eq!(
            count(&db, "SELECT count(*) FROM grant_revoke_confirmations"),
            0
        );
        assert_eq!(
            count(&db, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
            expected_narrowed
        );
        available.store(true, Ordering::Release);
    }
    let (id, digest, applied): (String, String, i64) = db.query_row(
        "SELECT a.intent_record_id, i.record_digest, a.applied_at_ms FROM grant_revoke_applications a
         JOIN fleet_local_revoke_intents i ON i.record_id = a.intent_record_id WHERE a.revoke_id = 'first'",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap();
    running.stop().await;
    store
        .finish_local_fleet_revoke_fixture(&id, LocalRevokeSubmission::Accepted)
        .unwrap();
    drop(store);

    let store = open(&root);
    let mut writes = store.subscribe_writes();
    let running = peer.start_with_machine(store.clone(), counts, || Some(OTHER_MACHINE.into()));
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while count(&db, "SELECT count(*) FROM grant_revoke_confirmations") < 1 {
            writes.changed().await.unwrap();
        }
    })
    .await
    .expect("startup finalization did not commit saved proof");
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while count(&db, "SELECT count(*) FROM grant_revoke_confirmations") < 2 {
            writes.changed().await.unwrap();
        }
    })
    .await
    .expect("machine invalidation did not wake finalization");

    for (sequence, body) in [(1, first), (2, second)] {
        // Both admitted messages can redeliver even though there initially is no free slot.
        durable.admit(sequence);
        assert!(peer
            .pull(A)
            .await
            .send(session.event(SUBJECT, bytes(body), sequence))
            .is_ok());
        let (confirmation, receipt) = peer.publish(A).await;
        let reply: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(reply["outcome"], "revoked");
        if sequence == 1 {
            assert_eq!(reply["fleet_revoke"], json!({"id":id,"digest":digest}));
            assert_eq!(reply["applied_at_ms"], applied);
            assert!(reply.get("fleet_error").is_none());
        } else {
            assert_eq!(reply["fleet_error"], json!({"code":"machine_changed"}));
            assert!(reply.get("fleet_revoke").is_none());
        }
        assert!(store.grant_revoke_barrier().is_closed());
        receipt.send(confirmation.publish_id).unwrap();
        durable.ack(&mut peer, A, sequence).await;
        durable.pending(&mut peer, A).await;
    }
    durable.admit(3);
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, bytes(request("last", MODULE_ID, "cg_absent")), 3))
        .is_ok());
    let (confirmation, receipt) = peer.publish(A).await;
    receipt.send(confirmation.publish_id).unwrap();
    durable.ack(&mut peer, A, 3).await;
    durable.pending(&mut peer, A).await;
    let _pull = peer.pull(A).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn invalid_attempts_are_counted_separately_and_do_not_erase_readiness() {
    let (root, store, counts) = rig("grant-revoke-invalid-attempts");
    let db = SqliteConnection::open(root.join("store.db")).unwrap();
    seed(&db, 1_000_000);
    let barrier = store.grant_revoke_barrier();
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts.clone());
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    let mut durable = Durable::default();
    durable.pending(&mut peer, A).await;

    // Establish a saved confirmation without touching the grant, then redeliver bad bindings.
    let good = request("bound-id", "plexus", "cg_sample");
    durable.enqueue(1);
    durable.admit(1);
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, bytes(good.clone()), 1))
        .is_ok());
    let (confirmation, receipt) = peer.publish(A).await;
    let reply: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(
        reply,
        json!({"revoke_id": "bound-id", "grant_id": "cg_sample", "outcome": "not_found", "applied_at_ms": reply["applied_at_ms"]})
    );
    receipt.send(confirmation.publish_id).unwrap();
    durable.ack(&mut peer, A, 1).await;
    assert!(!barrier.is_closed());
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 1);

    // Exercise the named refusals; publisher-side remediation separates the different messages.
    let mut null_scope = request("null-scope", MODULE_ID, "cg_sample");
    null_scope["fleet"] = Value::Null;
    let mut mismatch = request("pair-mismatch", MODULE_ID, "cg_sample");
    mismatch["fleet"] = json!({"scope":"all_computers", "grant_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "row_key":"row"});
    let mut pull = peer.pull(A).await;
    for (index, (subject, body, category, seen)) in [
        (SUBJECT, null_scope, Invalid::Malformed, 1),
        (
            "event.plexus.grant_revoke.v1.claustrum",
            request("not-cingulate", MODULE_ID, "cg_sample"),
            Invalid::WrongAuthority,
            1,
        ),
        // Approvals sent these, but not as a revocation for this vault.
        (
            "event.cingulate.grant_change.v1.claustrum",
            request("another-event", MODULE_ID, "cg_sample"),
            Invalid::WrongAuthority,
            2,
        ),
        (
            "event.cingulate.grant_revoke.v2.claustrum",
            request("another-version", MODULE_ID, "cg_sample"),
            Invalid::WrongAuthority,
            3,
        ),
        (
            "event.cingulate.grant_revoke.v1.plexus",
            request("another-reader", MODULE_ID, "cg_sample"),
            Invalid::WrongAuthority,
            4,
        ),
        (SUBJECT, mismatch, Invalid::MismatchedPair, 1),
        (
            SUBJECT,
            request("bound-id", MODULE_ID, "cg_sample"),
            Invalid::ReusedId,
            1,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = index as u64 + 2;
        durable.enqueue(1);
        durable.admit(sequence);
        assert!(pull
            .send(session.event(subject, bytes(body), sequence))
            .is_ok());
        // The next pull, not a publish or ack, proves the refusal was returned to the reader.
        pull = peer.pull(A).await;
        assert_eq!(counts.count(category), seen, "{subject}");
        assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 1);
        assert!(!barrier.is_closed());
        durable.remediate(sequence);
    }

    durable.enqueue(1);
    durable.admit(9);
    assert!(pull.send(Delivery::Malformed).is_ok());
    let pull = peer.pull(A).await;
    assert_eq!(counts.count(Invalid::Malformed), 2);
    durable.remediate(9);

    db.execute("DELETE FROM grant_revoke_confirmations", [])
        .unwrap();
    durable.enqueue(1);
    durable.admit(10);
    assert!(pull
        .send(session.event(SUBJECT, bytes(good.clone()), 10))
        .is_ok());
    let _pull = peer.pull(A).await;
    assert_eq!(counts.count(Invalid::StoreIntegrity), 1);
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 1);
    assert!(!barrier.is_closed());
    running.stop().await;
    drop(store);

    let store = open(&root);
    let running = peer.start(store.clone(), counts.clone());
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, bytes(good), 10))
        .is_ok());
    durable.pending(&mut peer, A).await;
    let _pull = peer.pull(A).await;
    assert!(store.grant_revoke_barrier().is_closed());
    assert_eq!(counts.count(Invalid::StoreIntegrity), 2);
    running.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_the_current_receipt_allows_ack_and_restart_replays_the_committed_bytes() {
    let (root, store, counts) = rig("grant-revoke-confirmation-replay");
    let db = SqliteConnection::open(root.join("store.db")).unwrap();
    seed(&db, 1_000_000);
    let body = bytes(request("receipt-id", MODULE_ID, "cg_sample"));
    let mut durable = Durable::default();
    durable.enqueue(1);
    let mut peer = Peer::new();
    let running = peer.start(store.clone(), counts.clone());
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    durable.admit(1);
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, body.clone(), 1))
        .is_ok());
    let (committed, receipt) = peer.publish(A).await;
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 0);
    assert!(store.grant_revoke_barrier().is_closed());
    receipt.send("receipt-for-another-publish".into()).unwrap();
    // The consumer must reconnect rather than ack on the wrong receipt. A lost publish
    // answer also leaves the original sequence outstanding and its mutation committed.
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, body.clone(), 1))
        .is_ok());
    let (retried, _hold_receipt) = peer.publish(A).await;
    assert_eq!(retried, committed);
    running.stop().await;
    drop(store);

    // A replacement row with the same grant id must survive replay, even if it is old.
    seed(&db, 1_100_000);
    let store = open(&root);
    let running = peer.start(store.clone(), counts);
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, body.clone(), 1))
        .is_ok());
    let (retried, duplicate_receipt) = peer.publish(A).await;
    assert_eq!(retried, committed);
    duplicate_receipt
        .send(committed.publish_id.clone())
        .unwrap();
    let Command::Ack(A, 1, ack) = peer.next().await else {
        panic!("expected ack after duplicate receipt")
    };
    assert!(store.grant_revoke_barrier().is_closed());
    // Simulate lost ack (the broker has not discharged the delivery).
    drop(ack);
    let session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, body, 1))
        .is_ok());
    let (replayed, receipt) = peer.publish(A).await;
    assert_eq!(replayed, committed);
    receipt.send(replayed.publish_id).unwrap();
    durable.ack(&mut peer, A, 1).await;
    durable.pending(&mut peer, A).await;
    let _pull = peer.pull(A).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    assert_eq!(count(&db, "SELECT count(*) FROM secret_flow_grants"), 1);
    assert_eq!(
        count(&db, "SELECT count(*) FROM grant_revoke_confirmations"),
        1
    );
    running.stop().await;
}
