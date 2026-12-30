use super::*;
use crate::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    fleet::RECORD_KEY_ID,
    recovery::{recover::RecoveryPreflight, RecoveryKey},
    test_support::TestTempDir,
    CredentialKind, MasterKey, VaultRecord,
};
use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Revoke, Signer};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::json;
use std::collections::BTreeMap;

fn rig(name: &str) -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let dir = TestTempDir::new(name);
    let path = dir.canonicalize().unwrap().join("store.db");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    let master = MasterKey::from_bytes([61; 32]);
    let sqlite = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
    let store = EncryptedStore::open(sqlite, master).unwrap();
    (dir, descriptor, store)
}

fn header(id: &str, digest: &str, kind: Kind) -> RecordHeader {
    RecordHeader {
        key: RecordKey {
            id: id.into(),
            digest: digest.into(),
        },
        kind,
        fleet_id: "fleet".into(),
        deliver_until_ms: (kind == Kind::Grant).then_some(100),
    }
}

fn answer(state: State, reason: Option<&str>) -> RecordAnswer {
    RecordAnswer {
        state,
        reason: reason.map(str::to_owned),
        superseded_by: None,
    }
}

fn wait() -> RecordAnswer {
    answer(State::Waiting, Some("signer_unknown"))
}

fn report(answer: RecordAnswer) -> ReportedAnswer {
    ReportedAnswer {
        fleet_id: Some("fleet".into()),
        answer,
    }
}

fn hold(tx: &FleetRecordTransaction<'_, '_>, header: &RecordHeader, bytes: &[u8]) -> String {
    let HoldOutcome::Held { container_hash } = tx.hold(header, bytes, &wait()).unwrap() else {
        panic!("expected a held container")
    };
    container_hash
}

fn grant(header: &RecordHeader, replaces: &[&str]) -> AcceptedGrant {
    AcceptedGrant {
        key: header.key.clone(),
        issuer: "claustrum".into(),
        fleet_id: header.fleet_id.clone(),
        computers: Computers::Listed(vec!["computer".into()]),
        issued_at_ms: 10,
        deliver_until_ms: header.deliver_until_ms.unwrap(),
        expires_at_ms: Some(200),
        replaces: replaces.iter().map(|id| (*id).into()).collect(),
        accepted_at_ms: 25,
        display_mismatch: false,
        rows: vec![GrantRow {
            row_key: "row".into(),
            holder: json!({"kind":"computer"}),
            subject: json!({"kind":"bot","id":"github_app:5"}),
            resource: json!({"kind":"repository","key":"org/repo","label":"org/repo"}),
            actions: vec![StoredAction {
                id: "read".into(),
                definition_digest: "action".into(),
                label: "Read".into(),
                effect: "read".into(),
                checked: false,
            }],
            groups: Vec::new(),
        }],
    }
}

#[test]
fn held_container_page_resumes_after_reopening_and_filters_only_ended_windows() {
    let (_dir, descriptor, store) = rig("fleet-held-page");
    let first = header("first", "a", Kind::Grant);
    let expired = RecordHeader {
        deliver_until_ms: Some(99),
        ..header("expired", "b", Kind::Grant)
    };
    let final_grant = header("final", "c", Kind::Grant);
    let revoke = header("revoke", "d", Kind::Revoke);
    store
        .with_fleet_record_transaction(|tx| {
            hold(tx, &first, b"first-container");
            hold(tx, &expired, b"omitted-container");
            let hash = hold(tx, &final_grant, b"final-container");
            tx.finalize(
                &final_grant.key,
                &hash,
                &answer(State::Refused, Some("display_mismatch")),
            )?;
            hold(tx, &revoke, b"revoke-container");
            Ok(())
        })
        .unwrap();
    let page = store.fleet_held_container_page(0, 100, 1).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].1, b"first-container");
    drop(store);
    let store = EncryptedStore::open(
        open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([61; 32]),
    )
    .unwrap();
    let rest = store.fleet_held_container_page(page[0].0, 100, 10).unwrap();
    let contents: Vec<_> = rest
        .iter()
        .map(|(_, container)| container.as_slice())
        .collect();
    assert_eq!(
        contents,
        [
            b"final-container".as_slice(),
            b"revoke-container".as_slice()
        ]
    );
}

fn signer() -> Signer {
    Signer::Device {
        fingerprint: "fingerprint".into(),
    }
}

#[test]
fn held_containers_are_distinct_ordered_and_final_answer_freezes() {
    let (_dir, _, store) = rig("fleet-containers");
    let header = header("one", "digest", Kind::Grant);
    let final_answer = answer(State::Refused, Some("signer_removed"));
    let reported = report(wait());
    let retained = store
        .with_fleet_record_transaction(|tx| {
            let first = hold(tx, &header, b"first");
            let second = hold(tx, &header, b"second");
            assert_eq!(hold(tx, &header, b"first"), first);
            assert_eq!(first, sha256_hex_of_bytes(b"first"));
            assert_ne!(first, second);
            assert!(tx.note_reported(&header.key, &reported)?);
            assert_eq!(
                tx.containers(&header.key)?
                    .iter()
                    .map(|c| c.bytes.as_slice())
                    .collect::<Vec<_>>(),
                [b"first".as_slice(), b"second".as_slice()]
            );
            assert!(tx.finalize(&header.key, &second, &final_answer)?);
            Ok(second)
        })
        .unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.hold(&header, b"new", &wait())?,
                HoldOutcome::Replay(final_answer.clone())
            );
            assert!(!tx.update_answer(&header.key, &wait())?);
            assert!(!tx.finalize(&header.key, &retained, &wait())?);
            tx.drop_invalid_signature(&header.key, &retained)?;
            assert_eq!(
                tx.containers(&header.key)?,
                [HeldContainer {
                    hash: retained,
                    bytes: b"second".to_vec()
                }]
            );
            let record = tx.held(&header.key)?.unwrap();
            assert_eq!(record.phase, RecordPhase::Final);
            assert_eq!(record.answer, final_answer);
            assert_eq!(record.last_reported, Some(reported));
            Ok(())
        })
        .unwrap();
}

#[test]
fn dropping_invalid_containers_never_reports_and_deletes_an_empty_record() {
    let (_dir, _, store) = rig("fleet-signature-invalid");
    let header = header("one", "digest", Kind::Grant);
    store
        .with_fleet_record_transaction(|tx| {
            let first = hold(tx, &header, b"first");
            let second = hold(tx, &header, b"second");
            assert!(tx.note_reported(&header.key, &report(wait()))?);
            let invalid = answer(State::Refused, Some("signature_invalid"));
            assert!(tx.update_answer(&header.key, &invalid).is_err());
            assert!(tx.note_reported(&header.key, &report(invalid)).is_err());
            tx.drop_invalid_signature(&header.key, &first)?;
            assert_eq!(tx.containers(&header.key)?[0].hash, second);
            assert!(tx.held(&header.key)?.unwrap().last_reported.is_some());
            tx.drop_invalid_signature(&header.key, &second)?;
            assert!(tx.held(&header.key)?.is_none());
            assert!(!tx.note_reported(&header.key, &report(wait()))?);
            Ok(())
        })
        .unwrap();
    assert!(store.fleet_held_record(&header.key).unwrap().is_none());
}

#[test]
fn acceptance_and_late_replacement_reserve_and_delete_sibling_answers() {
    let (_dir, _, store) = rig("fleet-reservation");
    for (id, kind, late) in [
        ("grant", Kind::Grant, false),
        ("revoke", Kind::Revoke, false),
        ("late", Kind::Grant, true),
    ] {
        let winner = header(id, "first", kind);
        let other = header(id, "second", kind);
        let (winning_hash, removed_hash) = store
            .with_fleet_record_transaction(|tx| {
                let first = hold(tx, &winner, b"winner");
                let second = hold(tx, &other, b"other");
                assert!(tx.note_reported(&other.key, &report(wait()))?);
                assert!(tx.reserved_digest(id)?.is_none());
                Ok((first, second))
            })
            .unwrap();
        let facts = || grant(&winner, &["replaced"]);
        store
            .with_fleet_record_transaction(|tx| {
                let applied = answer(State::Applied, None);
                if late {
                    assert!(tx.end_grant_window(&facts(), &winning_hash, &signer())?);
                    assert!(!tx.end_grant_window(&facts(), &winning_hash, &signer())?);
                } else if kind == Kind::Grant {
                    assert!(tx.accept_grant(&facts(), &winning_hash, &applied)?);
                    assert!(!tx.accept_grant(&grant(&other, &[]), &removed_hash, &applied)?);
                } else {
                    let revoke = Revoke {
                        id: id.into(),
                        fleet_id: winner.fleet_id.clone(),
                        issuer: "claustrum".into(),
                        computers: Computers::Fleet,
                        cancels: vec![],
                        issued_at_ms: 70,
                    };
                    assert!(tx.accept_revoke(
                        &revoke,
                        &winner.key.digest,
                        &winning_hash,
                        &signer(),
                        &applied
                    )?);
                }
                Ok(())
            })
            .unwrap();
        assert!(store.fleet_held_record(&other.key).unwrap().is_none());
        store
            .with_fleet_record_transaction(|tx| {
                assert!(tx.containers(&other.key)?.is_empty());
                assert!(!tx.note_reported(&other.key, &report(wait()))?);
                assert_eq!(tx.reserved_digest(id)?.as_deref(), Some("first"));
                assert_eq!(tx.hold(&other, b"new", &wait())?, HoldOutcome::Conflict);
                let stored = tx.held(&winner.key)?.unwrap();
                assert_eq!(
                    tx.hold(&winner, b"new", &wait())?,
                    HoldOutcome::Replay(stored.answer)
                );
                if late {
                    let removals = tx.removals("fleet")?;
                    let matching = removals
                        .iter()
                        .filter(|row| row.key == winner.key)
                        .collect::<Vec<_>>();
                    assert_eq!(matching.len(), 1);
                    assert_eq!(
                        matching[0].cancels,
                        [Cancel::Grant {
                            grant_id: "replaced".into(),
                            row_key: None,
                            action_id: None
                        }]
                    );
                }
                Ok(())
            })
            .unwrap();
    }
    let first = header("empty", "one", Kind::Grant);
    let second = header("empty", "two", Kind::Grant);
    store
        .with_fleet_record_transaction(|tx| {
            let hash = hold(tx, &first, b"first");
            hold(tx, &second, b"second");
            assert!(tx.end_grant_window(&grant(&first, &[]), &hash, &signer())?);
            assert!(tx.reserved_digest("empty")?.is_none());
            assert!(tx.held(&second.key)?.is_some());
            assert_eq!(tx.removals("fleet")?.len(), 2);
            Ok(())
        })
        .unwrap();
}

fn local(key: &[u8], since: u64) -> DeviceSnapshot {
    DeviceSnapshot {
        devices: vec![],
        own_apps: Vec::new(),
        self_app: Some(LocalDeviceObservation {
            approval_key_fingerprint: fingerprint(key),
            fleet_since_ms: since,
        }),
        removed_from_account: false,
        left_out: Default::default(),
    }
}

fn absent() -> DeviceSnapshot {
    DeviceSnapshot {
        devices: vec![],
        own_apps: Vec::new(),
        self_app: None,
        removed_from_account: false,
        left_out: Default::default(),
    }
}

fn own_app(key: &[u8], since: u64) -> OwnAppObservation {
    OwnAppObservation {
        approval_key_fingerprint: fingerprint(key),
        approval_public_key: key.to_vec(),
        fleet_since_ms: since,
    }
}

fn put_counted(store: &EncryptedStore, key: &[u8], since: u64, is_local: bool) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint, public_key, fleet_since_ms, is_local, state, answer_since_ms)
                 VALUES (?1, ?2, ?3, ?4, 'counting', ?3)",
                params![fingerprint(key), key, sql_i64(since)?, is_local],
            )?;
            Ok(())
        })
        .unwrap();
}

fn put_removal(store: &EncryptedStore, key: &[u8], since: u64, removed_at: u64) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.tx.execute(
                "INSERT INTO fleet_approver_key_removals VALUES (?1, ?2, ?3, ?4)",
                params![fingerprint(key), key, sql_i64(since)?, sql_i64(removed_at)?],
            )?;
            Ok(())
        })
        .unwrap();
}

fn registered(store: &EncryptedStore, key: &[u8], device: &DeviceObservation) {
    store.with_raw_conn(|conn| conn.execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms) \
         VALUES (?1, ?2, zeroblob(32), ?3, 1)",
        params![device.device_fingerprint, device.pairing_id, key],
    )).unwrap();
}

fn observed(
    store: &EncryptedStore,
    snapshot: &DeviceSnapshot,
    at: u64,
) -> BTreeMap<String, cortexkit_fleet_records::DeviceKey> {
    store
        .reconcile_fleet_devices(Some(snapshot), at)
        .unwrap()
        .unwrap()
}

fn removals(store: &EncryptedStore) -> BTreeMap<String, RemovedKey> {
    store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap()
}

fn count_state(store: &EncryptedStore, key: &[u8]) -> (String, Option<u64>) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
        "SELECT state, restored_at_ms FROM fleet_counted_device_keys WHERE fingerprint = ?1",
        [fingerprint(key)], |row| Ok((row.get(0)?, get_sql_optional_uint(row, 1)?)),
    )
        })
        .unwrap()
}

#[test]
fn real_recovery_discards_every_fleet_record_and_peer_version_but_keeps_signing_keys() {
    let (dir, descriptor, store) = rig("fleet-recovery");
    let signing_ids = [RECORD_KEY_ID, "signing:fleet-record:2"];
    let signing = VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![17; 32], None);
    for id in signing_ids {
        store.create(id, &signing).unwrap();
    }
    let signing_meta = signing_ids.map(|id| store.meta(id).unwrap().record_version);
    let public = [9; 65];
    let remote = [8; 65];
    let mut snapshot = local(&public, 10);
    snapshot.own_apps.push(own_app(&remote, 11));
    store
        .with_fleet_record_transaction(|tx| {
            tx.set_desktop_key(Some(&public), 5)?;
            tx.reconcile_devices(&snapshot, 12)?;
            let header = header("accepted", "one", Kind::Grant);
            let hash = hold(tx, &header, b"accepted");
            let grant = grant(&header, &[]);
            assert!(tx.accept_grant(&grant, &hash, &answer(State::Applied, None))?);
            tx.mark_action_checked(&grant.key, "row", "read")?;
            tx.mark_display_mismatch(&grant.key)?;
            let accepted = &tx.accepted_grants("fleet")?[0];
            assert!(accepted.display_mismatch && accepted.rows[0].actions[0].checked);
            assert!(tx.note_reported(&header.key, &report(answer(State::Applied, None)))?);
            Ok(())
        })
        .unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            let header = header("late", "two", Kind::Grant);
            let hash = hold(tx, &header, b"late");
            assert!(tx.end_grant_window(&grant(&header, &["accepted"]), &hash, &signer())?);
            tx.reconcile_peer_keys(&[PeerKey {
                box_id: "peer".into(),
                public_key: [17; 32],
                first_seen_at_ms: 20,
            }])?;
            Ok(())
        })
        .unwrap();
    put_removal(&store, &[7; 65], 30, 40);
    let discarded = [
        "fleet_held_records",
        "fleet_record_containers",
        "fleet_accepted_grants",
        "fleet_grant_rows",
        "fleet_record_removals",
        "fleet_peer_key_versions",
        "fleet_desktop_key",
    ];
    let counts = |store: &EncryptedStore| {
        discarded.map(|table| {
            store
                .with_raw_conn(|conn| {
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get::<_, i64>(0)
                    })
                })
                .unwrap()
        })
    };
    assert_eq!(counts(&store), [2, 2, 1, 1, 1, 1, 1]);

    let recovery_key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &recovery_key)
        .unwrap();
    drop(store);
    let (store, _, _) = RecoveryPreflight::open(&descriptor)
        .unwrap()
        .authenticate(recovery_key)
        .unwrap()
        .commit()
        .unwrap();

    assert_eq!(counts(&store), [0; 7], "recovery retained fleet state");
    assert_eq!(
        signing_ids.map(|id| store.meta(id).unwrap().record_version),
        signing_meta
    );
    for id in signing_ids {
        assert_eq!(
            store.get(id).unwrap().payload.expose(),
            signing.payload.expose()
        );
    }
    assert_eq!(
        removals(&store)
            .get(&fingerprint(&[7; 65]))
            .unwrap()
            .fleet_since_ms,
        30
    );
    assert_eq!(count_state(&store, &public).0, "unreconciled");
    assert_eq!(count_state(&store, &remote).0, "unreconciled");
    assert_eq!(store.fleet_desktop_key().unwrap(), None);
    let book = observed(&store, &snapshot, 90);
    assert_eq!(store.fleet_desktop_key().unwrap(), Some(public.to_vec()));
    assert_eq!(book[&fingerprint(&public)].registered_at_ms, 10);
    assert_eq!(book[&fingerprint(&public)].removed_after, None);
    assert_eq!(book[&fingerprint(&remote)].registered_at_ms, 11);
    assert_eq!(count_state(&store, &remote).0, "counting");
    assert!(store
        .with_fleet_record_transaction(|tx| tx.records_only_answer_key(&fingerprint(&remote)))
        .unwrap());
}

#[test]
fn own_apps_periods_are_ranked_within_each_list_and_filtered_before_merging() {
    let (_dir, _, store) = rig("fleet-own-apps-periods");
    let key = [6; 65];
    let id = fingerprint(&key);
    let paired = |since| DeviceObservation {
        device_fingerprint: "paired".into(),
        pairing_id: "pair".into(),
        approval_key_fingerprint: id.clone(),
        approval_public_key: Some(key.to_vec()),
        fleet_records: true,
        fleet_since_ms: since,
    };
    let mut snapshot = absent();
    snapshot.own_apps = vec![own_app(&key, 110), own_app(&key, 120)];
    assert_eq!(observed(&store, &snapshot, 125)[&id].registered_at_ms, 120);
    snapshot.devices = vec![paired(100), paired(130)];
    assert_eq!(observed(&store, &snapshot, 135)[&id].registered_at_ms, 120);
    snapshot.own_apps.clear();
    assert_eq!(observed(&store, &snapshot, 140)[&id].registered_at_ms, 130);
    assert!(removals(&store).is_empty());

    snapshot.devices.clear();
    snapshot.own_apps = vec![own_app(&key, 120)];
    assert_eq!(observed(&store, &snapshot, 145)[&id].registered_at_ms, 120);
    let removed = observed(&store, &absent(), 150);
    assert_eq!(
        (removed[&id].registered_at_ms, removed[&id].removed_after),
        (120, Some(150))
    );
    assert_eq!(removals(&store)[&id].removed_at_ms, 150);

    snapshot.devices = vec![paired(300)];
    let repaired = observed(&store, &snapshot, 310);
    assert_eq!(
        (repaired[&id].registered_at_ms, repaired[&id].removed_after),
        (300, Some(150))
    );
    assert_eq!(count_state(&store, &key).0, "counting");
}

#[test]
fn own_apps_cannot_override_self_app_and_unknown_forms_do_not_retire_a_key() {
    let (_dir, _, store) = rig("fleet-own-apps-self");
    let key = [6; 65];
    let id = fingerprint(&key);
    let other = [7; 65];
    let other_id = fingerprint(&other);
    let mut snapshot = local(&key, 100);
    snapshot.own_apps = vec![own_app(&key, 10), own_app(&other, 20)];
    store
        .with_fleet_record_transaction(|tx| tx.set_desktop_key(Some(&key), 1))
        .unwrap();
    let book = observed(&store, &snapshot, 120);
    assert_eq!(book[&id].registered_at_ms, 100);
    assert!(!store
        .with_fleet_record_transaction(|tx| tx.records_only_answer_key(&id))
        .unwrap());
    assert_eq!(book[&other_id].registered_at_ms, 20);

    snapshot.own_apps.clear();
    snapshot
        .left_out
        .approval_keys
        .insert(Some(other_id.clone()));
    assert!(!observed(&store, &snapshot, 150).contains_key(&other_id));
    assert!(removals(&store).is_empty());
    snapshot.left_out.approval_keys.clear();
    snapshot.own_apps.push(own_app(&other, 20));
    assert_eq!(
        observed(&store, &snapshot, 160)[&other_id].registered_at_ms,
        20
    );
}

#[test]
fn restore_merges_coverage_by_fingerprint_and_last_seen_period_not_removal_time() {
    let (_dir, _, store) = rig("fleet-restore-merge");
    let covered = [1; 65];
    let newer = [2; 65];
    let unrelated = [3; 65];
    put_counted(&store, &covered, 10, false);
    put_counted(&store, &newer, 50, false);
    put_counted(&store, &unrelated, 15, false);
    put_removal(&store, &covered, 10, 90);
    put_removal(&store, &newer, 30, 80);
    let before = removals(&store);
    store
        .with_fleet_record_transaction(|tx| discard_for_recovery(tx.tx, 100))
        .unwrap();

    assert_eq!(removals(&store), before);
    assert_eq!(count_state(&store, &covered), ("not_counting".into(), None));
    assert_eq!(
        count_state(&store, &newer),
        ("unreconciled".into(), Some(100)),
        "removal time is not coverage of a later counting period"
    );
    assert_eq!(
        count_state(&store, &unrelated),
        ("unreconciled".into(), Some(100)),
        "another fingerprint's removal cannot cover this key"
    );
    observed(&store, &absent(), 150);
    let after = removals(&store);
    assert_eq!(
        after[&fingerprint(&covered)],
        before[&fingerprint(&covered)]
    );
    assert_eq!(
        after[&fingerprint(&newer)],
        RemovedKey {
            public_key: newer.to_vec(),
            fleet_since_ms: 50,
            removed_at_ms: 100
        }
    );
}

#[test]
fn failed_first_read_writes_nothing_then_absent_unreconciled_key_is_removed_at_restore_time_once() {
    let (_dir, _, store) = rig("fleet-restore-first-read");
    let key = [5; 65];
    put_counted(&store, &key, 15, true);
    store
        .with_fleet_record_transaction(|tx| discard_for_recovery(tx.tx, 70))
        .unwrap();
    let total_changes = || {
        store
            .with_raw_conn(|conn| Ok(conn.total_changes()))
            .unwrap()
    };
    let before = total_changes();
    assert_eq!(store.reconcile_fleet_devices(None, 80).unwrap(), None);
    assert_eq!(total_changes(), before, "failed read wrote to the store");
    assert_eq!(count_state(&store, &key), ("unreconciled".into(), Some(70)));
    assert_eq!(store.fleet_desktop_key().unwrap(), None);
    assert!(removals(&store).is_empty());

    let book = observed(&store, &absent(), 100);
    let lookup = &book[&fingerprint(&key)];
    assert_eq!(
        (
            lookup.public_key.as_slice(),
            lookup.registered_at_ms,
            lookup.removed_after
        ),
        (key.as_slice(), 15, Some(70))
    );
    assert_eq!(count_state(&store, &key), ("not_counting".into(), None));
    assert_eq!(store.fleet_desktop_key().unwrap(), None);
    let expected = removals(&store);
    observed(&store, &absent(), 110);
    assert_eq!(removals(&store), expected);
}

#[test]
fn restored_phone_and_fed_app_rows_wait_for_vault_registration_without_a_removal() {
    let (_dir, _, store) = rig("fleet-restore-devices");
    let devices = [[1; 65], [2; 65]];
    for key in devices {
        put_counted(&store, &key, 15, false);
    }
    store
        .with_fleet_record_transaction(|tx| discard_for_recovery(tx.tx, 70))
        .unwrap();
    let snapshot = DeviceSnapshot {
        devices: devices
            .iter()
            .zip(["phone", "paired-app"])
            .map(|(key, pairing)| DeviceObservation {
                device_fingerprint: format!("device-{pairing}"),
                pairing_id: pairing.into(),
                approval_key_fingerprint: fingerprint(key),
                approval_public_key: None,
                fleet_records: true,
                fleet_since_ms: 15,
            })
            .collect(),
        own_apps: Vec::new(),
        self_app: None,
        removed_from_account: false,
        left_out: Default::default(),
    };
    assert!(observed(&store, &snapshot, 81).is_empty());
    for (key, device) in devices.iter().zip(&snapshot.devices) {
        assert_eq!(count_state(&store, key), ("unreconciled".into(), Some(70)));
        registered(&store, key, device);
    }
    let book = observed(&store, &snapshot, 82);
    assert_eq!(book.len(), 2);
    assert!(removals(&store).is_empty());
    for key in devices {
        assert_eq!(count_state(&store, &key), ("counting".into(), None));
        assert_eq!(book[&fingerprint(&key)].registered_at_ms, 15);
    }
}

#[test]
fn local_replacement_then_restore_recovers_only_the_new_registered_key() {
    let (_dir, _, store) = rig("fleet-restore-local-replace");
    let first = [1; 65];
    let second = [2; 65];
    store
        .with_fleet_record_transaction(|tx| tx.set_desktop_key(Some(&first), 5))
        .unwrap();
    observed(&store, &local(&first, 10), 12);
    store
        .with_fleet_record_transaction(|tx| tx.set_desktop_key(Some(&second), 30))
        .unwrap();
    observed(&store, &local(&second, 28), 32);
    store
        .with_fleet_record_transaction(|tx| discard_for_recovery(tx.tx, 40))
        .unwrap();
    assert!(store.fleet_desktop_key().unwrap().is_none());
    let book = observed(&store, &local(&second, 28), 50);
    assert_eq!(store.fleet_desktop_key().unwrap(), Some(second.to_vec()));
    assert_eq!(book[&fingerprint(&second)].registered_at_ms, 28);
    assert_eq!(book[&fingerprint(&second)].removed_after, None);
    assert_eq!(count_state(&store, &second), ("counting".into(), None));
    assert_eq!(
        removals(&store)[&fingerprint(&first)],
        RemovedKey {
            public_key: first.to_vec(),
            fleet_since_ms: 10,
            removed_at_ms: 30
        }
    );
}

#[test]
fn unproven_desktop_registration_restores_the_saved_key_not_the_submitted_key() {
    use crate::fleet_record_guard::KeyBookSnapshot;

    let (_dir, _, store) = rig("fleet-restore-desktop-proof");
    let saved = [1; 65];
    let submitted = [2; 65];
    store
        .with_fleet_record_transaction(|tx| tx.set_desktop_key(Some(&saved), 5))
        .unwrap();
    observed(&store, &local(&saved, 10), 12);
    store
        .with_fleet_record_transaction(|tx| discard_for_recovery(tx.tx, 20))
        .unwrap();
    assert_eq!(store.fleet_desktop_key().unwrap(), None);

    let snapshot = KeyBookSnapshot {
        devices: local(&saved, 10),
        paired_boxes: Default::default(),
        peer_versions: Vec::new(),
        observed_at_ms: 30,
    };
    let before = store.read_audit(None).unwrap();
    let (proved, keys) = snapshot
        .change_desktop_key(&store, None, DesktopKeyChange::Register(&submitted), || 31)
        .unwrap();
    assert!(!proved);
    assert_eq!(
        store.fleet_desktop_key().unwrap(),
        Some(saved.to_vec()),
        "status is registered with the recovered key only"
    );
    assert_eq!(count_state(&store, &saved).0, "counting");
    assert!(cortexkit_fleet_records::KeyBook::device(&keys, &fingerprint(&submitted)).is_none());
    assert_eq!(store.read_audit(None).unwrap(), before);
}

#[test]
fn unflagged_registered_device_never_counts_and_retires_a_previously_counted_key() {
    let (_dir, _, store) = rig("fleet-unflagged-device");
    let key = [7; 65];
    let id = fingerprint(&key);
    let mut snapshot = DeviceSnapshot {
        devices: vec![DeviceObservation {
            device_fingerprint: "phone".into(),
            pairing_id: "pair".into(),
            approval_key_fingerprint: id.clone(),
            approval_public_key: None,
            fleet_records: false,
            fleet_since_ms: 10,
        }],
        own_apps: Vec::new(),
        self_app: None,
        removed_from_account: false,
        left_out: Default::default(),
    };
    registered(&store, &key, &snapshot.devices[0]);
    assert!(
        observed(&store, &snapshot, 15).is_empty(),
        "a registered device without the fleet flag must not enter the KeyBook"
    );
    assert!(removals(&store).is_empty());

    snapshot.devices[0].fleet_records = true;
    snapshot.devices[0].fleet_since_ms = 20;
    let live = &observed(&store, &snapshot, 30)[&id];
    assert_eq!(live.registered_at_ms, 20);
    assert_eq!(live.removed_after, None);
    assert_eq!(count_state(&store, &key).0, "counting");

    snapshot.devices[0].fleet_records = false;
    snapshot.devices[0].fleet_since_ms = 40;
    let retired = &observed(&store, &snapshot, 50)[&id];
    assert_eq!(retired.public_key, key);
    assert_eq!(retired.registered_at_ms, 20);
    assert_eq!(retired.removed_after, Some(50));
    assert_eq!(count_state(&store, &key).0, "not_counting");
    assert_eq!(
        removals(&store),
        BTreeMap::from([(
            id,
            RemovedKey {
                public_key: key.to_vec(),
                fleet_since_ms: 20,
                removed_at_ms: 50,
            },
        )])
    );
}

#[test]
fn a_listed_removed_key_only_counts_after_the_latest_removal_time() {
    let (_dir, _, store) = rig("fleet-requalify-device");
    let key = [6; 65];
    let id = fingerprint(&key);
    let mut snapshot = DeviceSnapshot {
        devices: vec![DeviceObservation {
            device_fingerprint: "phone".into(),
            pairing_id: "pair".into(),
            approval_key_fingerprint: id.clone(),
            approval_public_key: None,
            fleet_records: true,
            fleet_since_ms: 10,
        }],
        own_apps: Vec::new(),
        self_app: None,
        removed_from_account: false,
        left_out: Default::default(),
    };
    registered(&store, &key, &snapshot.devices[0]);
    assert_eq!(observed(&store, &snapshot, 20)[&id].registered_at_ms, 10);
    observed(&store, &absent(), 30);

    snapshot.devices[0].fleet_since_ms = 25;
    let still_removed = &observed(&store, &snapshot, 40)[&id];
    assert_eq!(still_removed.registered_at_ms, 10);
    assert_eq!(still_removed.removed_after, Some(30));
    assert_eq!(count_state(&store, &key).0, "not_counting");

    snapshot.devices[0].fleet_since_ms = 31;
    let counted_again = &observed(&store, &snapshot, 40)[&id];
    assert_eq!(counted_again.registered_at_ms, 31);
    assert_eq!(counted_again.removed_after, Some(30));
    assert_eq!(count_state(&store, &key).0, "counting");
    observed(&store, &absent(), 41);
    assert_eq!(
        removals(&store)[&id],
        RemovedKey {
            public_key: key.to_vec(),
            fleet_since_ms: 31,
            removed_at_ms: 41
        }
    );
}

#[test]
fn migration_66_adds_only_fleet_record_tables_to_schema_65() {
    let dir = TestTempDir::new("fleet-record-schema");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    crate::store::migrate_through_for_test(&sqlite, 66).unwrap();
    let schema = || {
        sqlite.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        rows.collect::<rusqlite::Result<BTreeMap<_, _>>>()
    }).unwrap()
    };
    let before = schema();
    crate::store::migrate_through_for_test(&sqlite, 67).unwrap();
    let after = schema();
    for (name, sql) in &before {
        assert_eq!(after.get(name), Some(sql));
    }
    let mut tables = BTreeMap::new();
    for (name, sql) in after
        .iter()
        .filter(|(name, sql)| !before.contains_key(*name) && sql.starts_with("CREATE TABLE"))
    {
        let columns = sqlite
            .with_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
                let rows = stmt.query_map([name], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        tables.insert(name.as_str(), columns.join(" "));
        assert!(sql.starts_with("CREATE TABLE fleet_"));
    }
    assert_eq!(tables, BTreeMap::from([
        ("fleet_held_records", "record_id record_digest kind fleet_id deliver_until_ms phase answer reported_answer reported_fleet_id".into()),
        ("fleet_record_containers", "delivery_order record_id record_digest container_hash container".into()),
        ("fleet_accepted_grants", "grant_id record_digest issuer fleet_id computers issued_at_ms deliver_until_ms expires_at_ms replaces accepted_at_ms display_mismatch".into()),
        ("fleet_grant_rows", "grant_id row_key holder subject resource actions".into()),
        ("fleet_record_removals", "revoke_id record_digest fleet_id computers cancels issued_at_ms signer".into()),
        ("fleet_counted_device_keys", "fingerprint public_key fleet_since_ms is_local state restored_at_ms".into()),
        ("fleet_approver_key_removals", "fingerprint public_key fleet_since_ms removed_at_ms".into()),
        ("fleet_peer_key_versions", "box_id public_key first_seen_at_ms listed".into()),
        ("fleet_desktop_key", "singleton public_key".into()),
    ]));
}

#[test]
fn migration_69_adds_local_revoke_state_without_pausing_existing_fleets() {
    let dir = TestTempDir::new("fleet-local-revoke-schema");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    crate::store::migrate_through_for_test(&sqlite, 68).unwrap();
    sqlite
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) \
                 VALUES ('fleet.current', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1)",
                [],
            )
        })
        .unwrap();
    let schema = || {
        sqlite
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT name, sql FROM sqlite_schema \
                     WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<BTreeMap<_, _>>>()
            })
            .unwrap()
    };
    let before = schema();
    crate::store::migrate_through_for_test(&sqlite, 69).unwrap();
    let after = schema();
    for (name, sql) in &before {
        assert_eq!(after.get(name), Some(sql));
    }

    let mut tables = BTreeMap::new();
    for (name, _) in after
        .iter()
        .filter(|(name, sql)| !before.contains_key(*name) && sql.starts_with("CREATE TABLE"))
    {
        let columns = sqlite
            .with_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
                let rows = stmt.query_map([name], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        tables.insert(name.as_str(), columns.join(" "));
    }
    assert_eq!(
        tables,
        BTreeMap::from([
            (
                "fleet_local_revoke_intents",
                "record_id grant_id row_key fleet_id machine_id issued_at_ms state record record_digest".into(),
            ),
            ("fleet_local_removals", "grant_id row_key".into()),
            (
                "fleet_paused_fleets",
                "fleet_id paused last_through".into(),
            ),
            (
                "fleet_own_key_history",
                "machine_id public_key".into(),
            ),
        ])
    );
    let paused = sqlite
        .with_conn(|conn| {
            conn.query_row("SELECT count(*) FROM fleet_paused_fleets", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .unwrap();
    assert_eq!(
        paused, 0,
        "upgrading a named current fleet must not pause it"
    );

    sqlite
        .with_conn(|conn| {
            let checkpoint = "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through) \
                              VALUES ('invalid-cut', 0, ?1)";
            for invalid in ["01", "-1", "1.0", "", "1\0junk"] {
                assert!(matches!(
                    conn.execute(checkpoint, [invalid]),
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
                ), "non-canonical cut {invalid:?} was not rejected by the CHECK");
            }
            let unbuilt = "INSERT INTO fleet_local_revoke_intents \
                 (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest) \
                 VALUES (?1, 'grant', 'row', 'fleet', NULL, 1, ?2, NULL, NULL)";
            conn.execute(unbuilt, ["first", "unbuilt"])?;
            assert!(
                conn.execute(unbuilt, ["second", "unbuilt"]).is_err(),
                "two open intents may not cover the same grant row"
            );
            conn.execute(unbuilt, ["refused", "refused"])?;
            assert!(
                conn.execute(unbuilt, ["refused", "refused"]).is_err(),
                "record id remains the primary key for refused intents"
            );
            conn.execute("UPDATE fleet_local_revoke_intents SET state = 'refused' WHERE record_id = 'first'", [])?;
            conn.execute(
                "INSERT INTO fleet_local_revoke_intents \
                 (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest) \
                 VALUES ('built', 'grant', 'row', 'fleet', 'machine', 2, 'unsent', X'01', 'digest')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn migration_70_preserves_v1_grant_rows_and_defaults_groups_to_empty() {
    let dir = TestTempDir::new("fleet-grant-groups-schema");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    crate::store::migrate_through_for_test(&sqlite, 69).unwrap();
    sqlite.with_conn(|conn| {
        conn.execute_batch(
            "INSERT INTO fleet_accepted_grants \
             (grant_id, record_digest, issuer, fleet_id, computers, issued_at_ms, deliver_until_ms, replaces, accepted_at_ms) \
             VALUES ('grant', 'digest', 'claustrum', 'fleet', '[]', 1, 3, '[]', 2); \
             INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions) \
             VALUES ('grant', 'row', '{}', '{}', '{}', '[{\"id\":\"read\"}]');",
        )
    }).unwrap();

    crate::store::migrate_through_for_test(&sqlite, 70).unwrap();
    sqlite.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('fleet_grant_rows') ORDER BY cid")?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(columns, ["grant_id", "row_key", "holder", "subject", "resource", "actions", "groups"]);
        let (actions, groups): (String, String) = conn.query_row(
            "SELECT actions, groups FROM fleet_grant_rows WHERE grant_id = 'grant' AND row_key = 'row'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(actions, r#"[{"id":"read"}]"#);
        assert_eq!(groups, "[]");
        assert!(conn.execute("UPDATE fleet_grant_rows SET groups = NULL", []).is_err());
        Ok(())
    }).unwrap();
}

#[test]
fn caught_up_records_every_cut_but_unpauses_only_the_current_fleet() {
    let (_dir, _, store) = rig("fleet-caught-up-cut");
    let current = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let previous = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    store.fleet_records_caught_up(current, 1).unwrap();
    assert_eq!(store.fleet_last_caught_up(current).unwrap(), None);

    store.fleet_name_current(current).unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            pause_fleet(tx.tx, current)?;
            pause_fleet(tx.tx, previous)
        })
        .unwrap();
    let paused = |fleet: &str| {
        store
            .with_fleet_record_transaction(|tx| tx.fleet_is_paused(fleet))
            .unwrap()
    };
    let writes = store.subscribe_writes();
    assert!(!store.record_fleet_caught_up(None, 41, None).unwrap());
    store.fleet_records_caught_up(previous, 42).unwrap();
    assert!(
        !writes.has_changed().unwrap(),
        "unnamed or wrong-fleet cut woke the guard"
    );
    assert!(paused(current));
    assert!(paused(previous));
    assert_eq!(store.fleet_last_caught_up(current).unwrap(), None);
    assert_eq!(store.fleet_last_caught_up(previous).unwrap(), None);

    for through in [0, i64::MAX as u64 + 1, u64::MAX] {
        store.fenced_write(|tx| pause_fleet(tx, current)).unwrap();
        store.fleet_records_caught_up(current, through).unwrap();
        assert_eq!(store.fleet_last_caught_up(current).unwrap(), Some(through));
        assert!(!paused(current));
        assert!(paused(previous));
        assert_eq!(store.fleet_last_caught_up(previous).unwrap(), None);
    }

    let receipts = store.with_raw_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT fleet_id, through_revision FROM fleet_records_caught_up_receipts ORDER BY receipt_id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    }).unwrap();
    assert_eq!(
        receipts,
        [
            (current, "1"),
            ("", "41"),
            (previous, "42"),
            (current, "0"),
            (current, "9223372036854775808"),
            (current, "18446744073709551615"),
        ]
        .map(|(fleet, cut)| (fleet.to_owned(), cut.to_owned()))
    );

    store
        .with_fleet_record_transaction(|tx| {
            tx.tx.execute(
                "UPDATE fleet_paused_fleets SET last_through = '18446744073709551616' WHERE fleet_id = ?1",
                [current],
            )
        })
        .unwrap();
    assert!(store.fleet_last_caught_up(current).is_err());
}

#[test]
fn recovery_discards_local_revoke_state_keeps_own_keys_and_pauses_only_named_current() {
    for (label, current) in [
        ("fleet-recovery-local-unnamed", None),
        (
            "fleet-recovery-local-named",
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ),
    ] {
        let (dir, descriptor, store) = rig(label);
        if let Some(current) = current {
            store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "INSERT INTO settings (name, value, updated_at_ms) \
                         VALUES ('fleet.current', ?1, 1)",
                        [current],
                    )
                })
                .unwrap();
        }
        store
            .with_fleet_record_transaction(|tx| {
                tx.tx.execute(
                    "INSERT INTO fleet_local_revoke_intents \
                     (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest) \
                     VALUES ('intent', 'grant', 'row', 'fleet', NULL, 1, 'unbuilt', NULL, NULL)",
                    [],
                )?;
                tx.tx.execute(
                    "INSERT INTO fleet_local_removals (grant_id, row_key) VALUES ('grant', 'row')",
                    [],
                )?;
                tx.tx.execute(
                    "INSERT INTO fleet_own_key_history (machine_id, public_key) VALUES ('machine', ?1)",
                    [[9_u8; 32]],
                )?;
                Ok(())
            })
            .unwrap();

        let recovery_key = RecoveryKey::new([67; 32]);
        store
            .publish_recovery_wrap(&dir.canonicalize().unwrap(), &recovery_key)
            .unwrap();
        drop(store);
        let (store, _, _) = RecoveryPreflight::open(&descriptor)
            .unwrap()
            .authenticate(recovery_key)
            .unwrap()
            .commit()
            .unwrap();

        let (intents, removals, keys, paused) = store
            .with_raw_conn(|conn| {
                let intents = conn.query_row(
                    "SELECT count(*) FROM fleet_local_revoke_intents",
                    [],
                    |row| row.get::<_, i64>(0),
                )?;
                let removals = conn.query_row(
                    "SELECT count(*) FROM fleet_local_removals",
                    [],
                    |row| row.get::<_, i64>(0),
                )?;
                let keys = conn.query_row(
                    "SELECT machine_id, public_key FROM fleet_own_key_history",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )?;
                let mut stmt = conn.prepare(
                    "SELECT fleet_id, paused, last_through FROM fleet_paused_fleets ORDER BY fleet_id",
                )?;
                let paused = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok((intents, removals, keys, paused))
            })
            .unwrap();
        assert_eq!((intents, removals), (0, 0));
        assert_eq!(keys, ("machine".into(), vec![9; 32]));
        let expected = current
            .map(|fleet| vec![(fleet.into(), 1, None)])
            .unwrap_or_default();
        assert_eq!(paused, expected);
    }
}

#[test]
fn a_removal_from_the_account_is_stored_and_audited_once_and_ends_with_a_recovery() {
    let (dir, descriptor, store) = rig("fleet-removed-computer");
    let read = |removed| DeviceSnapshot {
        removed_from_account: removed,
        left_out: Default::default(),
        ..absent()
    };
    let removed = |store: &EncryptedStore| {
        store
            .with_fleet_record_read(|tx| tx.computer_was_removed())
            .unwrap()
    };
    let audited = |store: &EncryptedStore| -> Vec<String> {
        store
            .with_raw_conn(|conn| {
                conn.prepare(
                    "SELECT op || ' ' || actor FROM audit_log WHERE op LIKE 'fleet_computer_%' ORDER BY seq",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
            })
            .unwrap()
    };
    let gone = "fleet_computer_removed reserved:callosum";
    let back = "fleet_computer_returned reserved:callosum";

    observed(&store, &read(false), 1);
    assert!(!removed(&store));
    assert!(audited(&store).is_empty());
    observed(&store, &read(true), 2);
    observed(&store, &read(true), 3);
    assert!(removed(&store));
    assert_eq!(audited(&store), [gone]);
    assert!(store.reconcile_fleet_devices(None, 4).unwrap().is_none());
    assert!(removed(&store), "a failed read says nothing");

    drop(store);
    let reopen = || {
        EncryptedStore::open(
            open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([61; 32]),
        )
        .unwrap()
    };
    let store = reopen();
    assert!(removed(&store), "a restart keeps the state");
    observed(&store, &read(false), 5);
    observed(&store, &read(false), 6);
    assert!(!removed(&store));
    assert_eq!(audited(&store), [gone, back]);

    // `callosum.paired_devices_watch` reports the same state through this function. It
    // writes only when the state changes.
    let mut writes = store.subscribe_writes();
    writes.borrow_and_update();
    store.record_removal_from_account(true).unwrap();
    assert!(writes.has_changed().unwrap());
    writes.borrow_and_update();
    store.record_removal_from_account(true).unwrap();
    assert!(!writes.has_changed().unwrap());
    assert!(removed(&store));
    assert_eq!(audited(&store), [gone, back, gone]);

    let recovery_key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &recovery_key)
        .unwrap();
    drop(store);
    let (store, _, _) = RecoveryPreflight::open(&descriptor)
        .unwrap()
        .authenticate(recovery_key)
        .unwrap()
        .commit()
        .unwrap();
    assert!(!removed(&store), "the backup may be of another computer");
}
