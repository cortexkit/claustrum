use super::*;

const AGENT_B: &str = "agent_example_b";
const CONFLICT: &str = "bound_to_other_agent";

fn other_holder(n: u8) -> GrantInput {
    let mut input = grant_input(n);
    input.rows[0].holder = cingulate_grant::Holder::Agent {
        agent_id: AGENT_B.into(),
        workers: None,
    };
    input.rows[0].subject.id = "github_app:20419".into();
    input
}

fn group_only(input: &mut GrantInput, ids: &[&str]) {
    input.rows[0].actions.clear();
    input.rows[0].groups = ids.iter().map(|id| group_tests::group(id)).collect();
}

fn pause(store: &EncryptedStore) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_paused_fleets(fleet_id, paused) VALUES (?1, 1)",
                [FLEET],
            )
        })
        .unwrap();
}

fn grant_ids(store: &EncryptedStore, now: u64) -> Vec<String> {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(fleet_inventory(tx, now)?
                .into_iter()
                .map(|pair| pair.key.id)
                .collect())
        })
        .unwrap()
}

#[tokio::test]
async fn accepted_row_reserves_repository_while_its_holder_is_unbound() {
    let (_dir, _, store) = rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    app(&store, "other", "20419", Some(AGENT_B));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (a, first) = fixtures::device_grant(grant_input(9), FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &first, 10, &book, &reports).await,
        applied()
    );

    app(&store, "demo", "20418", None);
    assert!(grant_ids(&store, 11).is_empty());
    let (b, second) = fixtures::device_grant(other_holder(1), FLEET, 11, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &second, 11, &book, &reports).await,
        answer(CONFLICT)
    );
    assert_eq!(
        store.fleet_held_record(&b).unwrap().unwrap().phase,
        RecordPhase::Final
    );
    assert!(grant_ids(&store, 11).is_empty());

    app(&store, "demo", "20418", Some(AGENT));
    assert_eq!(
        guard
            .deliver(&store, &first, || 12, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        applied()
    );
    assert_eq!(grant_ids(&store, 12), [a.id]);
}

#[tokio::test]
async fn accepted_group_reserves_repository_under_vocabulary_withdrawal() {
    let (_dir, descriptor, store) = rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    app(&store, "other", "20419", Some(AGENT_B));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut group = grant_input(9);
    group_only(&mut group, &["github.group.read"]);
    let (a, first) = fixtures::device_grant(group, FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &first, 10, &book, &reports).await,
        applied()
    );
    drop(store);

    let store = reopen(&descriptor);
    let withdrawn = group_tests::guard_without_groups();
    assert_eq!(
        withdrawn
            .deliver(&store, &first, || 11, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("vocabulary_unknown")
    );
    assert!(store
        .with_fleet_record_transaction(|tx| inventory::inventory_with_vocabulary(
            tx,
            FLEET,
            11,
            withdrawn.vocabulary
        ))
        .unwrap()
        .is_empty());
    let (b, second) = fixtures::device_grant(other_holder(1), FLEET, 11, 100, &secret);
    assert_eq!(
        deliver(&withdrawn, &store, &second, 11, &book, &reports).await,
        answer(CONFLICT)
    );
    assert_eq!(
        store.fleet_held_record(&b).unwrap().unwrap().phase,
        RecordPhase::Final
    );

    assert_eq!(
        guard
            .deliver(&store, &first, || 12, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        applied()
    );
    assert_eq!(grant_ids(&store, 12), [a.id]);
}

#[tokio::test]
async fn holder_conflict_is_final_for_v1_and_mixed_records_even_while_paused() {
    for mode in ["policy", "grants"] {
        for paused in [false, true] {
            let (_dir, descriptor, store) = rig();
            store.set_authorization_mode_for_test(mode).unwrap();
            fleet(&store, FLEET);
            if paused {
                pause(&store);
            }
            app(&store, "demo", "20418", Some(AGENT));
            app(&store, "other", "20419", Some(AGENT_B));
            let guard = FleetRecordGuard::new(MACHINE.into());
            let secret = key(3);
            let book = Book {
                keys: vec![public(&secret, None)],
                calls: &Cell::new(0),
            };
            let reports = Reports::default();
            let mut first = grant_input(9);
            group_only(&mut first, &["github.group.read"]);
            let (_, a1) = fixtures::device_grant(first, FLEET, 10, 100, &secret);
            assert_eq!(
                deliver(&guard, &store, &a1, 10, &book, &reports).await,
                applied()
            );

            let (_, b_v1) = fixtures::device_grant(other_holder(1), FLEET, 10, 100, &secret);
            let mut mixed = other_holder(2);
            let mut independent = mixed.rows[0].clone();
            independent.resource.as_mut().unwrap().key = "github:example-org/independent".into();
            independent.resource.as_mut().unwrap().label = "example-org/independent".into();
            group_only(
                &mut mixed,
                &[
                    "github.group.read",
                    "github.group.change",
                    "github.group.send",
                ],
            );
            mixed.rows.push(independent);
            let (mixed_key, b_mixed) = fixtures::device_grant(mixed, FLEET, 10, 100, &secret);
            let expected = if mode == "grants" {
                answer(CONFLICT)
            } else {
                applied()
            };
            for bytes in [&b_v1, &b_mixed] {
                assert_eq!(
                    deliver(&guard, &store, bytes, 10, &book, &reports).await,
                    expected
                );
            }
            let mut second = grant_input(3);
            group_only(&mut second, &["github.group.change", "github.group.send"]);
            let (_, a2) = fixtures::device_grant(second, FLEET, 10, 100, &secret);
            assert_eq!(
                deliver(&guard, &store, &a2, 10, &book, &reports).await,
                applied()
            );

            if mode == "policy" {
                assert_eq!(grant_ids(&store, 10), [id(1), id(2), id(2), id(3), id(9)]);
                continue;
            }
            assert_eq!(grant_ids(&store, 10), [id(3), id(9)]);
            let refused = store.fleet_held_record(&mixed_key).unwrap().unwrap();
            assert_eq!(refused.phase, RecordPhase::Final);
            let report = reports
                .sent()
                .iter()
                .find(|r| r.key == mixed_key)
                .cloned()
                .unwrap();
            assert_eq!(report.answer, answer(CONFLICT));
            if !paused {
                crate::switch_samples::pin(
                    "guard-refused-bound_to_other_agent",
                    &serde_json::json!(report.answer),
                );
            }
            // The new refusal must be encodable and signable as a fleet result.
            store.ensure_fleet_keys(10).unwrap();
            sign_record(
                &store,
                Some(&guard),
                &record_sign_input(&Record::Result(result(&report, FLEET))),
                10,
            )
            .unwrap();

            for (n, target, remaining) in [(4, 9, vec![id(3)]), (5, 3, vec![])] {
                let removal = revoke(n, u64::from(n) + 10, vec![cancel(target)]);
                let bytes = signed(&removal, None, &device(&secret), &secret);
                assert_eq!(
                    deliver(&guard, &store, &bytes, u64::from(n) + 10, &book, &reports).await,
                    applied()
                );
                assert_eq!(grant_ids(&store, u64::from(n) + 10), remaining);
            }
            drop(store);
            let store = reopen(&descriptor);
            let guard = FleetRecordGuard::new(MACHINE.into());
            let restarted = Reports::default();
            guard
                .recheck(
                    &store,
                    || 20,
                    Recheck::Startup,
                    unexpected_keybook(),
                    &restarted,
                )
                .await
                .unwrap();
            assert_eq!(
                guard
                    .deliver(&store, &b_mixed, || 20, unexpected_keybook(), &restarted)
                    .await
                    .unwrap(),
                answer(CONFLICT)
            );
            assert!(!restarted.sent().iter().any(|r| r.key == mixed_key));
            assert!(grant_ids(&store, 20).is_empty());
            let (_, fresh) = fixtures::device_grant(other_holder(6), FLEET, 20, 100, &secret);
            assert_eq!(
                deliver(&guard, &store, &fresh, 20, &book, &restarted).await,
                applied()
            );
            assert_eq!(grant_ids(&store, 20), [id(6)]);
        }
    }
}

#[tokio::test]
async fn holder_conflict_in_one_recheck_uses_receipt_order_across_restart() {
    let (_dir, descriptor, store) = rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    app(&store, "other", "20419", Some(AGENT_B));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let keys = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (a, first) = fixtures::device_grant(grant_input(9), FLEET, 10, 100, &secret);
    let (b, second) = fixtures::device_grant(other_holder(1), FLEET, 10, 100, &secret);
    assert!(a.id > b.id, "receipt order must differ from grant id order");
    for bytes in [&first, &second] {
        assert_eq!(
            guard
                .deliver(&store, bytes, || 10, ready(None::<Book<'_>>), &reports)
                .await
                .unwrap(),
            answer("keybook_unavailable")
        );
    }
    drop(store);
    let store = reopen(&descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let restarted = Reports::default();
    guard
        .recheck(
            &store,
            || 11,
            Recheck::Startup,
            ready(Some(keys)),
            &restarted,
        )
        .await
        .unwrap();
    assert_eq!(grant_ids(&store, 11), std::slice::from_ref(&a.id));
    assert_eq!(
        store.fleet_held_record(&a).unwrap().unwrap().answer,
        applied()
    );
    let refused = store.fleet_held_record(&b).unwrap().unwrap();
    assert_eq!(refused.phase, RecordPhase::Final);
    assert_eq!(refused.answer, answer(CONFLICT));
    assert_eq!(
        restarted
            .sent()
            .iter()
            .filter(|r| r.key == b && r.answer == answer(CONFLICT))
            .count(),
        1
    );
}

#[tokio::test]
async fn unbound_holder_stays_unaccepted_until_checked_against_inventory() {
    let (_dir, descriptor, store) = rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", None);
    app(&store, "other", "20419", Some(AGENT_B));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut input = grant_input(1);
    let mut independent = other_holder(1).rows.remove(0);
    independent.resource.as_mut().unwrap().key = "github:example-org/independent".into();
    independent.resource.as_mut().unwrap().label = "example-org/independent".into();
    input.rows.push(independent);
    let (a, first) = fixtures::device_grant(input, FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &first, 10, &book, &reports).await,
        answer("holder_not_bound")
    );
    assert_eq!(
        store.fleet_held_record(&a).unwrap().unwrap().phase,
        RecordPhase::Held
    );
    assert!(grant_ids(&store, 10).is_empty());
    let (b, second) = fixtures::device_grant(other_holder(2), FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &second, 11, &book, &reports).await,
        applied()
    );
    drop(store);

    let store = reopen(&descriptor);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    guard
        .recheck(&store, || 12, Recheck::Startup, ready(Some(book)), &reports)
        .await
        .unwrap();
    let refused = store.fleet_held_record(&a).unwrap().unwrap();
    assert_eq!(refused.phase, RecordPhase::Final);
    assert_eq!(refused.answer, answer(CONFLICT));
    assert_eq!(grant_ids(&store, 12), [b.id]);
}

#[tokio::test]
async fn unresolved_subject_or_explicit_action_holds_the_whole_record_before_replacement() {
    let (_dir, _, store) = rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (active, bytes) = fixtures::device_grant(grant_input(9), FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );

    for (n, reason) in [(1, "subject_unknown"), (2, "vocabulary_unknown")] {
        let mut input = grant_input(n);
        input.replaces.push(active.id.clone());
        let mut other = other_holder(n).rows.remove(0);
        other.resource.as_mut().unwrap().key = "github:example-org/independent".into();
        other.resource.as_mut().unwrap().label = "example-org/independent".into();
        if reason == "vocabulary_unknown" {
            app(&store, "other", "20419", Some(AGENT_B));
            other.actions[0].definition_digest = "00".repeat(32);
        }
        input.rows.push(other);
        let (held, bytes) = fixtures::device_grant(input, FLEET, 11, 100, &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, 11, &book, &reports).await,
            answer(reason)
        );
        assert_eq!(
            store.fleet_held_record(&held).unwrap().unwrap().phase,
            RecordPhase::Held
        );
        assert_eq!(grant_ids(&store, 11), std::slice::from_ref(&active.id));
    }
}
