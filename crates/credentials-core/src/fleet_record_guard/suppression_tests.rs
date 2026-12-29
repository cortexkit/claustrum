use super::*;
use crate::store::grant_revoke::{GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke};
use cingulate_grant::{GrantPayload, RecordFacts};
use rusqlite::{params, OptionalExtension};
use std::sync::LazyLock;

pub(super) fn row_keys(record: &Record, payload: &[u8]) -> Vec<String> {
    let Record::Grant(grant) = record else {
        panic!("expected a grant")
    };
    let Computers::Listed(computers) = &grant.computers else {
        panic!("expected listed computers")
    };
    GrantPayload::decode(
        payload,
        RecordFacts {
            id: &grant.id,
            computers,
            payload_digest: &grant.payload_digest,
            issued_at_ms: grant.issued_at_ms.try_into().unwrap(),
        },
    )
    .unwrap()
    .rows()
    .iter()
    .map(|row| row.row_key().to_owned())
    .collect()
}

pub(super) fn unseen(
    store: &EncryptedStore,
    account: &str,
    grant: &str,
    row: &str,
    fleet: Option<&str>,
) -> GrantRevokeApplication {
    let request = GrantRevokeRequest {
        account,
        revoke_id: "review",
        module: "claustrum",
        grant_id: &fleet_permission_id(row),
        granted_at_ms: None,
        requested_at_ms: 12,
        device_checked: false,
        fleet: Some(ReviewedGrantRevoke {
            grant_id: grant,
            row_key: row,
            fleet_id: fleet,
        }),
    };
    let result = store.apply_grant_revoke(&request, Some(MACHINE)).unwrap();
    let GrantRevokeApplication::Confirmed(confirmation) = &result else {
        panic!("expected confirmation")
    };
    let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(body["outcome"], "not_found");
    assert_eq!(body.as_object().unwrap().len(), 4);
    result
}

pub(super) fn bound(store: &EncryptedStore, account: &str) -> Option<String> {
    store.with_raw_conn(|conn| conn.query_row(
        "SELECT suppression_fleet_id FROM grant_revoke_applications WHERE account = ?1 AND suppression = 1",
        [account], |row| row.get(0),
    )).unwrap()
}

pub(super) fn first_fleet(store: &EncryptedStore, grant: &str, row: &str) -> Option<String> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT fleet_id FROM first_verified_fleet WHERE grant_id = ?1 AND row_key = ?2",
                params![grant, row],
                |row| row.get(0),
            )
            .optional()
        })
        .unwrap()
}

pub(super) fn count(store: &EncryptedStore, table: &str) -> i64 {
    store
        .with_raw_conn(|conn| {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
        })
        .unwrap()
}

pub(super) fn narrowed(store: &EncryptedStore, fleet: &str, key: &RecordKey, row: &str) {
    store
        .with_fleet_record_read(|tx| {
            assert!(tx
                .accepted_grants(fleet)?
                .iter()
                .any(|grant| &grant.key == key));
            assert_eq!(tx.local_removals(fleet)?, [(key.id.clone(), row.into())]);
            Ok(())
        })
        .unwrap();
    let recorded: i64 = store.with_raw_conn(|conn| conn.query_row(
        "SELECT count(*) FROM grant_revoke_narrowed_pairs WHERE fleet_id = ?1 AND grant_id = ?2 AND row_key = ?3",
        params![fleet, key.id, row], |r| r.get(0),
    )).unwrap();
    assert!(recorded > 0);
    assert_eq!(count(store, "fleet_local_revoke_intents"), 0);
    assert_eq!(count(store, "fleet_record_removals"), 0);
}

async fn settle(
    store: &EncryptedStore,
    guard: &FleetRecordGuard,
    key: &SigningKey,
    now: u64,
) -> EffectiveSet {
    guard
        .recheck(
            store,
            || now,
            Recheck::Startup,
            ready(Some(Book {
                keys: vec![public(key, None)],
                calls: &Cell::new(0),
            })),
            &Reports::default(),
        )
        .await
        .unwrap()
}

pub(super) fn recover(
    dir: &TestTempDir,
    descriptor: &StorageDescriptor,
    store: EncryptedStore,
) -> EncryptedStore {
    use crate::recovery::{recover::RecoveryPreflight, RecoveryKey};

    let key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &key)
        .unwrap();
    drop(store);
    RecoveryPreflight::open(descriptor)
        .unwrap()
        .authenticate(key)
        .unwrap()
        .commit()
        .unwrap()
        .0
}

#[tokio::test]
async fn suppression_on_each_bot_hold_exit() {
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let missing_signer = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    static UNCHECKED: LazyLock<Vocabulary> = LazyLock::new(|| Vocabulary::new(&[]));
    for (case, waiting, already_verified) in [
        ("keys", "keybook_unavailable", false),
        ("signer", "signer_unknown", false),
        ("unnamed", "no_current_fleet", false),
        ("other-fleet", "fleet_mismatch", false),
        ("groups", "vocabulary_unknown", true),
        ("action", "vocabulary_unknown", true),
        ("subject", "subject_unknown", true),
        ("holder", "holder_not_bound", true),
    ] {
        let (_dir, storage, store) = rig();
        match case {
            "unnamed" => (),
            "other-fleet" => fleet(&store, FLEET_B),
            _ => fleet(&store, FLEET),
        }
        store.set_authorization_mode_for_test("grants").unwrap();
        if case != "subject" {
            app(&store, "demo", "20418", (case != "holder").then_some(AGENT));
        }
        let mut input = grant_input(1);
        let guard = match case {
            "groups" => {
                input.rows[0]
                    .groups
                    .push(group_tests::group("github.group.read"));
                group_tests::guard_without_groups()
            }
            "action" => FleetRecordGuard {
                vocabulary: &UNCHECKED,
                ..FleetRecordGuard::new(MACHINE.into())
            },
            _ => FleetRecordGuard::new(MACHINE.into()),
        };
        let (record, payload) = grant(input, 10, 100);
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        let key = record_key(&record);
        let row = &row_keys(&record, &payload)[0];
        let received = match case {
            "keys" => guard
                .deliver(&store, &bytes, || 11, ready(None::<Book<'_>>), &reports)
                .await
                .unwrap(),
            "signer" => deliver(&guard, &store, &bytes, 11, &missing_signer, &reports).await,
            _ => deliver(&guard, &store, &bytes, 11, &book, &reports).await,
        };
        assert_eq!(received, answer(waiting), "{case}");
        let known = matches!(case, "unnamed" | "other-fleet").then_some(FLEET);
        let confirmation = unseen(&store, "box_a", &key.id, row, known);
        assert_eq!(
            first_fleet(&store, &key.id, row).as_deref(),
            already_verified.then_some(FLEET)
        );
        assert_eq!(
            bound(&store, "box_a").as_deref(),
            known.or(already_verified.then_some(FLEET))
        );
        assert_eq!(count(&store, "fleet_local_removals"), 0);
        drop(store);
        let store = reopen(&storage);
        match case {
            "unnamed" => {
                assert!(store.fleet_name_current(FLEET).unwrap().named);
            }
            "other-fleet" => {
                store.with_raw_conn(|conn| {
                    let member = format!("fed-computer:{MACHINE}");
                    conn.execute(
                        "INSERT INTO settings (name, value, updated_at_ms)
                         VALUES ('federation.self_member', ?1, 0)", [&member],
                    )?;
                    conn.execute(
                        "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                         VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)", params![FLEET, member],
                    )
                }).unwrap();
                assert!(store.fleet_adopt(FLEET).unwrap().adopted);
                store.fleet_records_caught_up(FLEET, 0).unwrap();
            }
            "subject" | "holder" => app(&store, "demo", "20418", Some(AGENT)),
            _ => (),
        }
        let guard = FleetRecordGuard::new(MACHINE.into());
        assert!(
            settle(&store, &guard, &signer, 13).await.0.is_empty(),
            "{case}"
        );
        narrowed(&store, FLEET, &key, row);
        assert_eq!(first_fleet(&store, &key.id, row).as_deref(), Some(FLEET));
        assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
        assert_eq!(unseen(&store, "box_a", &key.id, row, known), confirmation);
        assert_eq!(count(&store, "grant_revoke_confirmations"), 1);
        assert_eq!(count(&store, "first_verified_fleet"), 1);
    }
}

#[tokio::test]
async fn suppression_survives_box_changes_without_hiding_siblings_or_crossing_stores() {
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let input = grant_input(1);
    let (main, payload) = grant(input.clone(), 10, 100);
    let row = &row_keys(&main, &payload)[0];
    let mut multi = input;
    let mut sibling = multi.rows[0].clone();
    let resource = sibling.resource.as_mut().unwrap();
    resource.key = "github:example-org/sibling".into();
    resource.label = resource.key.clone();
    multi.rows.push(sibling);
    let (main, bytes) = fixtures::device_grant(multi, FLEET, 10, 100, &signer);
    let (fresh, replacement) = fixtures::device_grant(grant_input(2), FLEET, 10, 100, &signer);

    for (first, next) in [("box_a", "box_b"), ("box_b", "box_a")] {
        let (_dir, storage, store) = rig();
        let (_other_dir, _, independent) = rig();
        for db in [&store, &independent] {
            fleet(db, FLEET);
            app(db, "demo", "20418", Some(AGENT));
        }
        let original = unseen(&store, first, &main.id, row, Some(FLEET));
        let second = unseen(&store, next, &id(99), row, Some(FLEET));
        assert_ne!(original, second);
        for db in [&store, &independent] {
            assert_eq!(
                deliver(&guard, db, &bytes, 20, &book, &reports).await,
                applied()
            );
        }
        assert_eq!(
            deliver(&guard, &store, &replacement, 21, &book, &reports).await,
            applied()
        );
        drop(store);
        let store = reopen(&storage);
        narrowed(&store, FLEET, &main, row);
        let visible = |db: &EncryptedStore| {
            db.with_fleet_record_read(|tx| {
                Ok(fleet_inventory(tx, 22)?
                    .into_iter()
                    .map(|p| (p.key.id, p.row.row_key))
                    .collect::<Vec<_>>())
            })
            .unwrap()
        };
        let ours = visible(&store);
        assert_eq!(ours.len(), 2);
        assert!(ours.iter().any(|(id, key)| id == &main.id && key != row));
        assert!(ours.contains(&(fresh.id.clone(), row.clone())));
        assert!(visible(&independent).contains(&(main.id.clone(), row.clone())));
        assert_eq!(unseen(&store, first, &main.id, row, Some(FLEET)), original);
        assert_eq!(count(&store, "grant_revoke_confirmations"), 2);
    }
}

#[tokio::test]
async fn suppression_verification_rolls_back_binding_and_acceptance_together() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let (record, payload) = grant(grant_input(1), 10, 100);
    let row = &row_keys(&record, &payload)[0];
    let key = record_key(&record);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    unseen(&store, "box_a", &key.id, row, None);
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse_narrowing BEFORE INSERT ON grant_revoke_narrowed_pairs
         BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;",
            )
        })
        .unwrap();
    assert!(guard
        .deliver(
            &store,
            &bytes,
            || 20,
            ready(Some(Book {
                keys: book.keys.clone(),
                calls: book.calls,
            })),
            &reports
        )
        .await
        .is_err());
    assert!(reports.sent().is_empty());
    assert_eq!(bound(&store, "box_a"), None);
    assert_eq!(count(&store, "first_verified_fleet"), 0);
    assert_eq!(count(&store, "fleet_accepted_grants"), 0);
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_narrowing"))
        .unwrap();
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports).await,
        applied()
    );
    narrowed(&store, FLEET, &key, row);
}

#[tokio::test]
async fn suppression_first_verified_hold_and_late_refusal_win_over_competing_fleet() {
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    for (marker_first, accept_in_a, late) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let (dir, descriptor, store) = rig();
        fleet(&store, FLEET);
        store.fleet_records_caught_up(FLEET, 0).unwrap();
        store.set_authorization_mode_for_test("grants").unwrap();
        if late {
            app(&store, "demo", "20418", Some(AGENT));
        }
        let (record, payload) = grant(grant_input(1), 10, if late { 19 } else { 100 });
        let key = record_key(&record);
        let row = &row_keys(&record, &payload)[0];
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        if marker_first {
            unseen(&store, "box_a", &key.id, row, None);
            assert_eq!(bound(&store, "box_a"), None);
        }
        assert_eq!(
            deliver(&guard, &store, &bytes, 20, &book, &reports).await,
            answer(if late {
                "window_ended"
            } else {
                "subject_unknown"
            })
        );
        if !marker_first {
            unseen(&store, "box_a", &key.id, row, None);
        }
        assert_eq!(first_fleet(&store, &key.id, row).as_deref(), Some(FLEET));
        assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
        if accept_in_a {
            app(&store, "demo", "20418", Some(AGENT));
            assert!(settle(&store, &guard, &signer, 21).await.0.is_empty());
            narrowed(&store, FLEET, &key, row);
        } else {
            drop(store);
            let store = reopen(&descriptor);
            fleet(&store, FLEET_B);
            store.fleet_records_caught_up(FLEET_B, 0).unwrap();
            app(&store, "demo", "20418", Some(AGENT));
            let (_, competing) = fixtures::device_grant(grant_input(1), FLEET_B, 10, 100, &signer);
            assert_eq!(
                deliver(&guard, &store, &competing, 21, &book, &reports).await,
                applied()
            );
            assert_eq!(count(&store, "fleet_local_removals"), 0);
            assert_eq!(settle(&store, &guard, &signer, 21).await.0.len(), 1);
            let store = recover(&dir, &descriptor, store);
            assert_eq!(first_fleet(&store, &key.id, row).as_deref(), Some(FLEET));
            assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
            assert_eq!(count(&store, "first_verified_fleet"), 1);
            if !late {
                fleet(&store, FLEET);
                assert_eq!(
                    deliver(&guard, &store, &bytes, 22, &book, &reports).await,
                    applied()
                );
                narrowed(&store, FLEET, &key, row);
            }
        }
    }
}

#[tokio::test]
async fn suppression_seeded_legacy_acceptance_binds_a_marker_after_recovery() {
    let (dir, descriptor, store) = rig_at_schema(Some(79));
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let (record, payload) = grant(grant_input(1), 10, 100);
    let key = record_key(&record);
    let row = &row_keys(&record, &payload)[0];
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    // Populate the old storage shape before running the migration, without re-verifying it.
    let payload_json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    let row_payload = &payload_json["rows"][0];
    store.with_raw_conn(|conn| {
        conn.execute(
            "INSERT INTO fleet_accepted_grants (grant_id,record_digest,issuer,fleet_id,computers,
                 issued_at_ms,deliver_until_ms,replaces,accepted_at_ms)
             VALUES (?1,?2,'claustrum',?3,?4,10,100,'[]',11)",
            params![key.id, key.digest, FLEET, serde_json::to_string(&Computers::Listed(vec![MACHINE.into()])).unwrap()],
        )?;
        conn.execute(
            "INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions,groups)
             VALUES (?1,?2,?3,?4,?5,'[]','[]')",
            params![key.id, row, row_payload["holder"].to_string(), row_payload["subject"].to_string(), row_payload["resource"].to_string()],
        )
    }).unwrap();
    drop(store);
    EncryptedStore::migrate(&open_sqlite(&descriptor).unwrap()).unwrap();
    let store = recover(&dir, &descriptor, reopen(&descriptor));
    unseen(&store, "box_a", &key.id, row, None);
    assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
    fleet(&store, FLEET_B);
    store.fleet_records_caught_up(FLEET_B, 0).unwrap();
    let (_, competing) = fixtures::device_grant(grant_input(1), FLEET_B, 10, 100, &signer);
    assert_eq!(
        deliver(&guard, &store, &competing, 20, &book, &reports).await,
        applied()
    );
    assert_eq!(settle(&store, &guard, &signer, 20).await.0.len(), 1);
    assert_eq!(count(&store, "fleet_local_removals"), 0);

    let store = recover(&dir, &descriptor, store);
    fleet(&store, FLEET);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports).await,
        applied()
    );
    narrowed(&store, FLEET, &key, row);
    assert_eq!(count(&store, "first_verified_fleet"), 1);
}

#[tokio::test]
async fn suppression_restores_case_two_narrowing_without_a_marker_after_recovery() {
    let (dir, descriptor, store) = rig();
    let signer = key(3);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let (record, payload) = grant(grant_input(1), 10, 100);
    let key = record_key(&record);
    let row = &row_keys(&record, &payload)[0];
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 11, &book, &reports).await,
        applied()
    );
    let cancellation = signed(
        &revoke(2, 11, vec![cancel(1)]),
        None,
        &device(&signer),
        &signer,
    );
    assert_eq!(
        deliver(&guard, &store, &cancellation, 12, &book, &reports).await,
        applied()
    );
    unseen(&store, "box_a", &key.id, row, Some(FLEET));
    let markers: i64 = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT sum(suppression) FROM grant_revoke_applications",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(markers, 0);
    let store = recover(&dir, &descriptor, store);
    assert_eq!(
        deliver(&guard, &store, &bytes, 21, &book, &reports).await,
        applied()
    );
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    narrowed(&store, FLEET, &key, row);
    assert!(settle(&store, &guard, &signer, 21).await.0.is_empty());
}
