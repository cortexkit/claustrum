use std::{collections::BTreeMap, path::Path};

use credentials_core::{
    recovery::{recover::RecoveryPreflight, RecoveryKey},
    store::fleet_records::LocalRevokeSubmission,
};
use sha2::{Digest, Sha256};

use super::*;

const SAMPLE_TIME: i64 = 1_500_200;
const GRANT: &str = "00000000000000000000000000000001";
const OTHER_FLEET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Clone, Copy)]
enum Case {
    Local,
    KeptRegranted,
    NoMatch,
    QueueProof,
    UnsupportedTargets,
    SignerRefused,
    MachineChanged,
    FleetChanged,
    RecoveryReset,
}

impl Case {
    fn pending(self) -> bool {
        matches!(
            self,
            Self::QueueProof
                | Self::SignerRefused
                | Self::MachineChanged
                | Self::FleetChanged
                | Self::RecoveryReset
        )
    }

    fn outcome(self) -> &'static str {
        match self {
            Self::KeptRegranted => "kept_regranted",
            Self::NoMatch => "not_found",
            _ => "revoked",
        }
    }

    fn error(self) -> Option<&'static str> {
        match self {
            Self::UnsupportedTargets => Some("unsupported_targets"),
            Self::SignerRefused => Some("signer_refused"),
            Self::MachineChanged => Some("machine_changed"),
            Self::FleetChanged => Some("fleet_changed"),
            Self::RecoveryReset => Some("recovery_reset"),
            _ => None,
        }
    }
}

#[tokio::test]
async fn durable_grant_revoke_producer_samples_are_pinned() {
    let mut cases = BTreeMap::new();
    for (name, case) in [
        ("local", Case::Local),
        ("kept_regranted", Case::KeptRegranted),
        ("reviewed_no_match", Case::NoMatch),
        ("reviewed_queue_proof", Case::QueueProof),
        ("unsupported_targets", Case::UnsupportedTargets),
        ("signer_refused", Case::SignerRefused),
        ("machine_changed", Case::MachineChanged),
        ("fleet_changed", Case::FleetChanged),
        ("recovery_reset", Case::RecoveryReset),
    ] {
        cases.insert(name, capture(name, case).await);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/grant-revoke-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    let sums = format!("{:x}  cases.json\n", Sha256::digest(bytes.as_bytes()));
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var("CK_EMIT_GRANT_REVOKE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path).unwrap();
            assert_eq!(actual, expected.as_bytes(), "{} differs", path.display());
        }
    }
}

async fn capture(name: &str, case: Case) -> Value {
    let (root, mut store, counts) = rig(&format!("grant-revoke-sample-{name}"));
    let mut db = SqliteConnection::open(root.join("store.db")).unwrap();
    let mut event = match case {
        Case::Local | Case::KeptRegranted => {
            seed(
                &db,
                if matches!(case, Case::Local) {
                    1_000_000
                } else {
                    1_500_001
                },
            );
            let mut event = request(name, MODULE_ID, "cg_sample");
            event["granted_at_ms"] = json!(1_000_000);
            event
        }
        _ => {
            store.fleet_name_current(FLEET).unwrap();
            let mut event = reviewed_pair(&db, GRANT, "sample-row");
            if matches!(case, Case::NoMatch) {
                event["fleet"]["grant_id"] = json!("00000000000000000000000000000002");
                event["fleet"]["row_key"] = json!("other-row");
                event["grant_id"] = json!("fleet:other-row");
            }
            if matches!(case, Case::UnsupportedTargets) {
                db.execute(
                    "UPDATE fleet_accepted_grants SET computers=?1",
                    [json!([MACHINE, OTHER_MACHINE]).to_string()],
                )
                .unwrap();
            }
            event["check"] = json!("device");
            event
        }
    };
    event["revoke_id"] = json!(name);

    let mut durable = Durable::default();
    durable.enqueue(1);
    let mut peer = Peer::new();
    let mut running =
        peer.start_with_machine(store.clone(), counts.clone(), || Some(MACHINE.into()));
    let mut session = peer.connect(Some(A)).await;
    peer.attach(A, true).await;
    durable.pending(&mut peer, A).await;
    durable.admit(1);
    assert!(peer
        .pull(A)
        .await
        .send(session.event(SUBJECT, bytes(event.clone()), 1))
        .is_ok());

    let mut proof = None;
    if case.pending() {
        durable.pending(&mut peer, A).await;
        let _pull = peer.pull(A).await;
        let applied = applied_at(&db);
        let (id, digest): (String, String) = db
            .query_row(
                "SELECT record_id, record_digest FROM fleet_local_revoke_intents",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        running.stop().await;
        match case {
            Case::QueueProof => {
                store
                    .finish_local_fleet_revoke_fixture(&id, LocalRevokeSubmission::Accepted)
                    .unwrap();
                proof = Some(json!({"id": id, "digest": digest}));
            }
            Case::SignerRefused => {
                store
                    .finish_local_fleet_revoke_fixture(&id, LocalRevokeSubmission::Refused)
                    .unwrap();
            }
            Case::MachineChanged => {
                store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
            }
            Case::FleetChanged => {
                let member = format!("fed-computer:{MACHINE}");
                db.execute(
                    "INSERT INTO settings (name, value, updated_at_ms)
                     VALUES ('federation.self_member', ?1, 0)",
                    [&member],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                     VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)",
                    rusqlite::params![OTHER_FLEET, member],
                )
                .unwrap();
                assert!(store.fleet_adopt(OTHER_FLEET).unwrap().adopted);
            }
            Case::RecoveryReset => {
                // Recovery swaps the database file; don't retain a handle to the old WAL.
                drop(db);
                store = recover(&root, store);
                db = SqliteConnection::open(root.join("store.db")).unwrap();
            }
            _ => unreachable!(),
        }
        let mut writes = store.subscribe_writes();
        running = peer.start_with_machine(store.clone(), counts.clone(), move || {
            Some(
                if matches!(case, Case::MachineChanged) {
                    OTHER_MACHINE
                } else {
                    MACHINE
                }
                .into(),
            )
        });
        session = peer.connect(Some(A)).await;
        peer.attach(A, true).await;
        durable.pending(&mut peer, A).await;
        tokio::time::timeout(std::time::Duration::from_secs(120), async {
            while count(&db, "SELECT count(*) FROM grant_revoke_confirmations") == 0 {
                writes.changed().await.unwrap();
            }
        })
        .await
        .expect("finalization did not commit");
        assert_eq!(applied_at(&db), applied);
        assert!(peer
            .pull(A)
            .await
            .send(session.event(SUBJECT, bytes(event.clone()), 1))
            .is_ok());
    }

    let Command::Publish(account, confirmation, receipt) = peer.next().await else {
        panic!(
            "expected a confirmation in {name}, store_integrity count: {}",
            counts.count(Invalid::StoreIntegrity)
        );
    };
    assert_eq!(account, A);
    let mut body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    let mut expected = json!({
        "revoke_id": name, "grant_id": event["grant_id"],
        "outcome": case.outcome(), "applied_at_ms": applied_at(&db)
    });
    if let Some(code) = case.error() {
        expected["fleet_error"] = json!({"code": code});
    }
    if let Some(proof) = proof {
        expected["fleet_revoke"] = proof;
    }
    assert_eq!(body, expected);
    receipt.send(confirmation.publish_id).unwrap();
    durable.ack(&mut peer, A, 1).await;
    durable.pending(&mut peer, A).await;
    let _next = peer.pull(A).await;
    assert!(!store.grant_revoke_barrier().is_closed());
    running.stop().await;

    // The sample stabilizes only the live clock and the random intent reference,
    // after asserting that the actual published values match the persisted ones.
    body["applied_at_ms"] = json!(SAMPLE_TIME);
    if matches!(case, Case::QueueProof) {
        body["fleet_revoke"] = json!({"id": "0".repeat(32), "digest": "1".repeat(64)});
    }
    json!({
        "request": {"subject": SUBJECT, "body": event},
        "confirmation": {"subject": "event.claustrum.grant_revoke_applied.v1.cingulate", "body": body},
    })
}

fn applied_at(db: &SqliteConnection) -> i64 {
    db.query_row(
        "SELECT applied_at_ms FROM grant_revoke_applications",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn recover(root: &TestTempDir, store: Arc<EncryptedStore>) -> Arc<EncryptedStore> {
    let key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&root.canonicalize().unwrap(), &key)
        .unwrap();
    drop(store);
    let (store, _, _) = RecoveryPreflight::open(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap()
    .authenticate(key)
    .unwrap()
    .commit()
    .unwrap();
    Arc::new(store)
}
