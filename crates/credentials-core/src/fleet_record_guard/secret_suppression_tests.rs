use super::{super::suppression_tests::*, *};

#[tokio::test]
async fn suppression_on_each_secret_hold_exit() {
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    for waiting in [
        "awaiting_switch",
        "vocabulary_unknown",
        "subject_unknown",
        "answer_pending",
    ] {
        let (_dir, descriptor, store) = if waiting == "awaiting_switch" {
            rig()
        } else {
            secret_rig()
        };
        fleet(&store, FLEET);
        let input = secret_input(7);
        let mut guard = FleetRecordGuard::new(MACHINE.into());
        if waiting == "vocabulary_unknown" {
            let mut action = input.rows[0].actions[0].clone();
            action.id = "another-secret-action".into();
            guard.secret_action = Some(Box::leak(Box::new(action)));
        }
        let destination =
            serde_json::to_string(input.rows[0].subject.destination.as_ref().unwrap()).unwrap();
        let (record, payload) = grant(input, 1, UNTIL);
        let request = id(7);
        prepare(
            &store,
            &record,
            &payload,
            (waiting == "answer_pending").then_some(request.as_str()),
            &destination,
        );
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        if waiting == "subject_unknown" {
            store
                .with_raw_conn(|conn| {
                    conn.execute("DELETE FROM agent_secrets WHERE name = 'sample'", [])
                })
                .unwrap();
        }
        assert_eq!(
            deliver(&guard, &store, &bytes, 3, &book, &reports).await,
            answer(waiting)
        );
        let row = &row_keys(&record, &payload)[0];
        let key = record_key(&record);
        assert_eq!(first_fleet(&store, &key.id, row).as_deref(), Some(FLEET));
        unseen(&store, "box_a", &key.id, row, None);
        assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
        assert_eq!(count(&store, "fleet_local_removals"), 0);

        let store = restart(store, &descriptor);
        match waiting {
            "awaiting_switch" => {
                commit_switch(&store, 4);
                assert!(store.record_fleet_caught_up(Some(FLEET), 0).unwrap());
            }
            "subject_unknown" => seed_secret(&store),
            "answer_pending" => pending_answer(&store, &request, &bytes),
            _ => (),
        }
        let guard = FleetRecordGuard::new(MACHINE.into());
        recheck(&guard, &store, 13, book.keys.clone()).await;
        narrowed(&store, FLEET, &key, row);
        assert_eq!(
            store.fleet_held_record(&key).unwrap().unwrap().answer,
            applied()
        );
        assert!(store
            .with_fleet_record_read(|tx| effective_revoke_pairs(tx, FLEET, row, None, 13))
            .unwrap()
            .is_empty());
        assert_eq!(count(&store, "first_verified_fleet"), 1);
    }
}

#[tokio::test]
async fn suppression_off_target_verification_only_binds_until_acceptance() {
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (destination, own, payload) = known_secret(7);
    let key = record_key(&own);
    let row = &row_keys(&own, &payload)[0];
    let mut remote = secret_input(7);
    remote.computers = vec![OTHER.into()];
    let (_, bytes) = fixtures::device_grant(remote.clone(), FLEET, 1, UNTIL, &signer);
    for (marker_first, via_recheck, accept_other_fleet) in [
        (false, false, true),
        (true, false, true),
        (true, true, false),
    ] {
        let (_dir, _, store) = secret_rig();
        let guard = FleetRecordGuard::new(MACHINE.into());
        if marker_first {
            unseen(&store, "box_a", &key.id, row, None);
        }
        if via_recheck {
            assert_eq!(
                guard
                    .deliver(&store, &bytes, || 2, ready(None::<Book<'_>>), &reports)
                    .await
                    .unwrap(),
                answer("wrong_computer")
            );
            assert_eq!(bound(&store, "box_a"), None);
            assert_eq!(count(&store, "first_verified_fleet"), 0);
            assert_eq!(count(&store, "fleet_secret_inert_copies"), 0);
            recheck(&guard, &store, 3, book.keys.clone()).await;
        } else {
            for now in [2, 3] {
                assert_eq!(
                    deliver(&guard, &store, &bytes, now, &book, &reports).await,
                    answer("wrong_computer")
                );
            }
        }
        if !marker_first {
            unseen(&store, "box_a", &key.id, row, None);
        }
        assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET));
        assert_eq!(first_fleet(&store, &key.id, row).as_deref(), Some(FLEET));
        assert_eq!(count(&store, "first_verified_fleet"), 1);
        assert_eq!(count(&store, "fleet_local_removals"), 0);
        assert_eq!(count(&store, "grant_revoke_narrowed_pairs"), 0);
        assert_eq!(count(&store, "fleet_local_revoke_intents"), 0);
        let inert = store.fleet_secret_inert_listing().unwrap().copies;
        assert_eq!(inert.len(), 1);
        assert!(!inert[0].removed);

        let (fleet_id, own, payload) = if accept_other_fleet {
            fleet(&store, FLEET_B);
            let (own, payload) = fixtures::grant(secret_input(7), FLEET_B, 1, UNTIL);
            (FLEET_B, own, payload)
        } else {
            (FLEET, own.clone(), payload.clone())
        };
        prepare(&store, &own, &payload, None, &destination);
        let own_bytes = signed(&own, Some(&payload), &device(&signer), &signer);
        assert_eq!(
            deliver(&guard, &store, &own_bytes, 13, &book, &reports).await,
            applied()
        );
        if accept_other_fleet {
            assert_eq!(count(&store, "fleet_local_removals"), 0);
            assert_eq!(
                store
                    .with_fleet_record_read(|tx| effective_revoke_pairs(
                        tx, fleet_id, row, None, 13
                    ))
                    .unwrap()
                    .len(),
                1
            );
        } else {
            narrowed(&store, fleet_id, &record_key(&own), row);
            assert_eq!(store.fleet_secret_inert_listing().unwrap().copies, inert);
        }
        assert_eq!(count(&store, "fleet_secret_inert_copies"), 1);
        assert_eq!(count(&store, "first_verified_fleet"), 1);
    }
}

#[tokio::test]
async fn suppression_off_target_copy_missing_the_exact_row_cannot_bind() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (_, own, payload) = known_secret(7);
    let row = &row_keys(&own, &payload)[0];
    let key = record_key(&own);
    unseen(&store, "box_a", &key.id, row, None);
    let mut remote = secret_input(7);
    remote.computers = vec![OTHER.into()];
    let mut unverified = remote.clone();
    unverified.computers.push(id(3));
    unverified.computers.sort_unstable();
    let (_, bytes) = fixtures::device_grant(unverified, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        answer("wrong_computer")
    );
    assert_eq!(bound(&store, "box_a"), None);
    assert_eq!(count(&store, "first_verified_fleet"), 0);
    assert_eq!(count(&store, "fleet_secret_inert_copies"), 0);
    let mut different = remote.clone();
    different.rows[0].subject.id = "another-secret".into();
    let (_, bytes) = fixtures::device_grant(different, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        answer("wrong_computer")
    );
    assert_eq!(bound(&store, "box_a"), None);
    fleet(&store, FLEET_B);
    let (_, bytes) = fixtures::device_grant(remote, FLEET_B, 1, UNTIL, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 3, &book, &reports).await,
        answer("wrong_computer")
    );
    assert_eq!(bound(&store, "box_a").as_deref(), Some(FLEET_B));
    assert_eq!(count(&store, "first_verified_fleet"), 2);
    assert_eq!(count(&store, "fleet_secret_inert_copies"), 2);
    assert_eq!(count(&store, "fleet_local_removals"), 0);
    assert_eq!(count(&store, "fleet_local_revoke_intents"), 0);
}
