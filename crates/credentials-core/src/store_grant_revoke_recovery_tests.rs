use super::*;
use crate::{
    recovery::{
        recover::{PreflightError, RecoveryPreflight},
        RecoveryKey,
    },
    store::fleet_records::LocalRevokeSubmission,
};
use std::sync::{Arc, Mutex};

fn recover(root: &Path, store: EncryptedStore) -> Result<EncryptedStore, PreflightError> {
    let root = root.canonicalize().unwrap();
    let key = RecoveryKey::new([67; 32]);
    store.publish_recovery_wrap(&root, &key).unwrap();
    drop(store);
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: crate::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    RecoveryPreflight::open(&descriptor)?
        .authenticate(key)?
        .commit()
        .map(|(store, _, _)| store)
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Logs {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "credentials_core::recovery::recover"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::Id {
        tracing::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::Id, _: &tracing::Id) {}
    fn enter(&self, _: &tracing::Id) {}
    fn exit(&self, _: &tracing::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {event:?}", event.metadata().level()));
    }
}

fn capture_recovery(
    root: &Path,
    store: EncryptedStore,
) -> (Result<EncryptedStore, PreflightError>, Vec<String>) {
    let logs = Logs::default();
    let result = tracing::subscriber::with_default(logs.clone(), || recover(root, store));
    let events = logs.0.lock().unwrap().clone();
    (result, events)
}

fn start(store: &EncryptedStore, revoke_id: &str, grant: &str) -> (String, String, Vec<u8>) {
    seed_fleet_pair(store, grant, MACHINE, REQUESTED, ROW_KEY);
    assert_eq!(
        run(
            store,
            &reviewed_request(revoke_id, grant),
            Some(MACHINE),
            NOW
        ),
        GrantRevokeApplication::AwaitingProof
    );
    store
        .with_raw_conn(|db| {
            db.query_row(
                "SELECT record_id, record_digest, record FROM fleet_local_revoke_intents
             WHERE kind = 'reviewed' AND grant_id = ?1",
                [grant],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
        })
        .unwrap()
}

fn state(store: &EncryptedStore, id: &str) -> (String, Option<String>, Option<String>) {
    store.with_raw_conn(|db| db.query_row(
        "SELECT state, accepted_record_digest, refusal_cause FROM fleet_local_revoke_intents WHERE record_id = ?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )).unwrap()
}

fn keep_off_target(store: &EncryptedStore, id: &str, digest: &str, bytes: &[u8]) {
    use crate::store::fleet_records::{RecordHeader, RecordKey};
    store
        .with_fleet_record_transaction(|tx| {
            tx.keep_off_target_revoke(
                &RecordHeader {
                    key: RecordKey {
                        id: id.into(),
                        digest: digest.into(),
                    },
                    kind: cortexkit_fleet_records::Kind::Revoke,
                    fleet_id: FLEET.into(),
                    deliver_until_ms: None,
                },
                bytes,
                NOW as u64,
            )
        })
        .unwrap();
}

#[test]
fn recovery_resolves_each_intent_state_and_replays_immutable_confirmations() {
    let (root, store) = rig("grant-revoke-proof-recovery", 83);
    name_fleet(&store);
    let cases = [
        "unsent",
        "accepted",
        "refused",
        "verified-after-refusal",
        "off-target",
        "different-off-target-bytes",
        // Last, because completing it lifts its narrowing, and this fixture stores no
        // cancellation: a later request for the same row would end its grant once more.
        "signed",
    ];
    let mut expectations = Vec::new();
    for (i, label) in cases.into_iter().enumerate() {
        let grant = format!("{:032x}", i + 1);
        let (id, digest, bytes) = start(&store, label, &grant);
        if label == "accepted" {
            store
                .finish_local_fleet_revoke(&id, LocalRevokeSubmission::Accepted)
                .unwrap();
            assert_eq!(
                state(&store, &id),
                ("accepted".into(), Some(digest.clone()), None)
            );
        } else if matches!(label, "refused" | "verified-after-refusal") {
            store
                .finish_local_fleet_revoke(&id, LocalRevokeSubmission::Refused)
                .unwrap();
            assert_eq!(
                state(&store, &id),
                ("refused".into(), None, Some("signer_refused".into()))
            );
        }
        if matches!(label, "signed" | "verified-after-refusal") {
            store
                .with_fleet_record_transaction(|tx| {
                    tx.complete_local_revoke(&id, b"different bytes")
                })
                .unwrap();
            assert_eq!(state(&store, &id).1, None);
            // This is the store entry point reached after verified, accepted delivery.
            store
                .with_fleet_record_transaction(|tx| tx.complete_local_revoke(&id, &bytes))
                .unwrap();
            store
                .finish_local_fleet_revoke(&id, LocalRevokeSubmission::Refused)
                .unwrap();
            let (expected_state, expected_cause) = if label == "signed" {
                ("signed", None)
            } else {
                ("refused", Some("signer_refused".into()))
            };
            assert_eq!(
                state(&store, &id),
                (expected_state.into(), Some(digest.clone()), expected_cause)
            );
        }
        if label == "off-target" {
            keep_off_target(&store, &id, &digest, &bytes);
        } else if label == "different-off-target-bytes" {
            keep_off_target(&store, &id, &digest, b"different bytes");
        }
        let mut body = json!({"revoke_id": label, "grant_id": ROW_ID, "outcome": "revoked", "applied_at_ms": NOW});
        match label {
            "unsent" | "different-off-target-bytes" => {
                body["fleet_error"] = json!({"code": "recovery_reset"})
            }
            "refused" => body["fleet_error"] = json!({"code": "signer_refused"}),
            _ => body["fleet_revoke"] = json!({"id": id, "digest": digest}),
        }
        expectations.push((label, grant, body));
    }

    let (recovered, logs) = capture_recovery(&root, store);
    assert!(logs.is_empty());
    let store = recovered.unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_accepted_grants"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
        7
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM grant_revoke_applications WHERE recovery_finalized"
        ),
        7
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM grant_revoke_applications WHERE fleet_error='recovery_reset'"
        ),
        2
    );
    let before: Vec<_> = expectations
        .iter()
        .map(|(label, grant, body)| {
            let confirmation = confirmed(run(
                &store,
                &reviewed_request(label, grant),
                None,
                NOW + 100,
            ));
            assert_eq!(
                &serde_json::from_slice::<Value>(&confirmation.bytes).unwrap(),
                body
            );
            confirmation
        })
        .collect();

    let store = recover(&root, store).unwrap();
    for ((label, grant, _), original) in expectations.iter().zip(before) {
        let request = reviewed_request(label, grant);
        assert_eq!(
            confirmed(run(&store, &request, Some(OTHER_MACHINE), NOW + 200)),
            original
        );
        assert_eq!(
            run(
                &store,
                &GrantRevokeRequest {
                    account: OTHER_ACCOUNT,
                    ..request
                },
                None,
                NOW + 200
            ),
            GrantRevokeApplication::AwaitingMachine
        );
    }
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        7
    );
}

#[test]
fn recovery_rejects_a_valid_sibling_intent_substituted_for_its_reference() {
    let (root, store) = rig("grant-revoke-proof-recovery-corruption", 84);
    name_fleet(&store);
    let (first, _, _) = start(&store, "first", GRANT);
    let (sibling, _, _) = start(&store, "second", SIBLING);
    store
        .finish_local_fleet_revoke(&sibling, LocalRevokeSubmission::Accepted)
        .unwrap();
    sql(
        &store,
        "UPDATE grant_revoke_applications SET intent_record_id=(SELECT intent_record_id
         FROM grant_revoke_applications WHERE revoke_id='second') WHERE revoke_id='first'",
    );
    let audit = store.audit_tip().unwrap();
    let (result, logs) = capture_recovery(&root, store);
    assert!(matches!(result, Err(PreflightError::StoreUnreadable)));
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with("WARN "));
    assert!(logs[0].contains("store_integrity"));
    for private in [ROW_KEY, FLEET, GRANT, &first, &sibling] {
        assert!(!logs[0].contains(private));
    }
    let store = reopen(&root, 84);
    assert_eq!(store.audit_tip().unwrap(), audit);
    for table in [
        "fleet_accepted_grants",
        "fleet_local_revoke_intents",
        "fleet_local_removals",
        "grant_revoke_narrowed_pairs",
    ] {
        assert_eq!(count(&store, &format!("SELECT count(*) FROM {table}")), 2);
    }
    assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE recovery_finalized OR fleet_error IS NOT NULL"), 0);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
    assert_eq!(
        run(&store, &reviewed_request("first", GRANT), None, NOW + 100),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::StoreIntegrity)
    );
}

#[test]
fn recovery_rolls_back_confirmation_and_fleet_state_if_cleanup_fails() {
    let (root, store) = rig("grant-revoke-proof-recovery-rollback", 85);
    name_fleet(&store);
    let intent = start(&store, "rollback", GRANT);
    let audit = store.audit_tip().unwrap();
    // Fail after recovery has prepared the confirmation and started clearing fleet state.
    sql(
        &store,
        "CREATE TRIGGER stop_recovery BEFORE DELETE ON fleet_local_revoke_intents
         BEGIN SELECT RAISE(ABORT, 'fixture cleanup failure'); END",
    );
    let (result, logs) = capture_recovery(&root, store);
    assert!(matches!(result, Err(PreflightError::StoreUnreadable)));
    assert!(logs.is_empty());
    let store = reopen(&root, 85);
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert_eq!(read_intent(&store, "reviewed"), intent);
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_accepted_grants"),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
    assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE recovery_finalized OR fleet_error IS NOT NULL"), 0);
    assert_eq!(
        run(
            &store,
            &reviewed_request("rollback", GRANT),
            Some(MACHINE),
            NOW + 100
        ),
        GrantRevokeApplication::AwaitingProof
    );
}

#[test]
fn fleet_adoption_and_machine_change_keep_first_cause_and_digest_bound_proof() {
    let (root, store) = rig("grant-revoke-proof-recovery-changes", 86);
    name_fleet(&store);
    let (unsent, _, _) = start(&store, "unsent", GRANT);
    let (accepted, digest, _) = start(&store, "accepted", SIBLING);
    let third = "00000000000000000000000000000003";
    let (off_target, off_target_digest, bytes) = start(&store, "off-target", third);
    keep_off_target(&store, &off_target, &off_target_digest, &bytes);

    let delivery_grant = "00000000000000000000000000000006";
    let (delivery, delivery_digest, delivery_bytes) = start(&store, "delivery", delivery_grant);

    let local = "00000000000000000000000000000004";
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(
                FLEET,
                local,
                &[ROW_KEY.into()],
                local.into(),
                Some(MACHINE),
                NOW as u64,
            )
        })
        .unwrap();
    for id in [accepted.as_str(), local] {
        store
            .finish_local_fleet_revoke(id, LocalRevokeSubmission::Accepted)
            .unwrap();
    }
    store.with_raw_conn(|db| {
        let member = format!("fed-computer:{MACHINE}");
        db.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)", [&member])?;
        for fleet in [FLEET, OTHER_FLEET] {
            db.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                        VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)", params![fleet, member])?;
        }
        Ok(())
    }).unwrap();

    assert!(store.fleet_adopt(OTHER_FLEET).unwrap().adopted);
    assert_eq!(
        state(&store, &unsent),
        ("refused".into(), None, Some("fleet_changed".into()))
    );
    assert_eq!(
        state(&store, &accepted),
        ("accepted".into(), Some(digest.clone()), None)
    );
    assert_eq!(state(&store, local), ("refused".into(), None, None));
    assert_eq!(state(&store, &off_target), ("unsent".into(), None, None));
    let all_columns = || {
        store
            .with_raw_conn(|db| {
                db.query_row(
                    "SELECT rowid, * FROM fleet_local_revoke_intents WHERE record_id = ?1",
                    [&unsent],
                    |row| {
                        (0..row.as_ref().column_count())
                            .map(|index| row.get::<_, rusqlite::types::Value>(index))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    },
                )
            })
            .unwrap()
    };
    let refused = all_columns();
    store
        .finish_local_fleet_revoke(&unsent, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert_eq!(all_columns(), refused);

    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    assert_eq!(
        state(&store, &accepted),
        (
            "refused".into(),
            Some(digest.clone()),
            Some("fleet_changed".into())
        )
    );
    assert!(store.fleet_adopt(FLEET).unwrap().adopted);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    store
        .with_fleet_record_transaction(|tx| tx.complete_local_revoke(&delivery, &delivery_bytes))
        .unwrap();
    assert_eq!(
        state(&store, &delivery),
        (
            "refused".into(),
            Some(delivery_digest.clone()),
            Some("fleet_changed".into())
        )
    );
    assert_eq!(
        state(&store, &unsent),
        ("refused".into(), None, Some("fleet_changed".into()))
    );
    assert_eq!(
        state(&store, &accepted),
        (
            "refused".into(),
            Some(digest.clone()),
            Some("fleet_changed".into())
        )
    );

    let fourth = "00000000000000000000000000000005";
    let (machine, _, _) = start(&store, "machine", fourth);
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    assert_eq!(
        state(&store, &machine),
        ("refused".into(), None, Some("machine_changed".into()))
    );
    assert!(store.fleet_adopt(OTHER_FLEET).unwrap().adopted);
    assert_eq!(
        state(&store, &machine),
        ("refused".into(), None, Some("machine_changed".into()))
    );

    let store = recover(&root, store).unwrap();
    for (label, grant, field, expected) in [
        (
            "unsent",
            GRANT,
            "fleet_error",
            json!({"code":"fleet_changed"}),
        ),
        (
            "accepted",
            SIBLING,
            "fleet_revoke",
            json!({"id":accepted,"digest":digest}),
        ),
        (
            "machine",
            fourth,
            "fleet_error",
            json!({"code":"machine_changed"}),
        ),
        (
            "delivery",
            delivery_grant,
            "fleet_revoke",
            json!({"id":delivery,"digest":delivery_digest}),
        ),
    ] {
        let confirmation = confirmed(run(&store, &reviewed_request(label, grant), None, NOW + 10));
        let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(body[field], expected);
    }
}
