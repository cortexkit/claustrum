use super::*;

fn held_answer(store: &EncryptedStore, record: &Record) -> RecordAnswer {
    store
        .fleet_held_record(&record_key(record))
        .unwrap()
        .unwrap()
        .answer
}

#[tokio::test]
async fn forwarded_secret_holds_settle_after_first_current_fleet_receipt_even_across_restart() {
    let (_dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (bot_key, bot) = fixtures::device_grant(grant_input(6), FLEET, 1, UNTIL + 10, &signer);
    assert_eq!(
        deliver(&guard, &store, &bot, 2, &book, &reports).await,
        applied()
    );

    let (destination, prepared, payload) = known_secret(7);
    let late = secret_input(8);
    let (late, late_payload) = grant(late, 1, 10);
    let (unprepared, credential_payload) = grant(credential_input(9), 1, UNTIL);
    prepare(&store, &prepared, &payload, None, &destination);
    prepare(&store, &late, &late_payload, None, &destination);
    for (record, payload) in [
        (&prepared, &payload),
        (&late, &late_payload),
        (&unprepared, &credential_payload),
    ] {
        let bytes = signed(record, Some(payload), &device(&signer), &signer);
        assert_answer(
            deliver(&guard, &store, &bytes, 3, &book, &reports).await,
            ResultState::Waiting,
            "awaiting_switch",
        );
        assert_no_effect(&store, record);
    }

    assert!(!store
        .record_fleet_caught_up(Some(FLEET), u64::MAX, None)
        .unwrap());
    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(
        store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Forwarded
    );
    recheck(&guard, &store, 4, book.keys.clone()).await;
    assert_eq!(held_answer(&store, &prepared), answer("awaiting_switch"));

    commit_switch(&store, 5);
    assert!(!store
        .record_fleet_caught_up(Some(FLEET_B), u64::MAX, None)
        .unwrap());
    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(
        store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Pending
    );
    assert_eq!(
        store.fleet_secret_inert_listing().unwrap().catch_up,
        SecretCatchUpStatus::Pending
    );
    recheck(&guard, &store, 6, book.keys.clone()).await;
    for record in [&prepared, &late, &unprepared] {
        assert_eq!(held_answer(&store, record), answer("awaiting_switch"));
        assert_no_effect(&store, record);
    }
    assert!(!guard.recheck_work(&store, 6).unwrap().retry);

    // The carrier can stop after recording the receipt and before handing it to the guard.
    assert!(store.test_answer_fleet_catch_up(FLEET, 1).unwrap());
    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert!(!store.record_fleet_caught_up(Some(FLEET), 2, None).unwrap());
    let (watermark, accepted_receipt) = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT catch_up_after_receipt_id, caught_up_receipt_id FROM secret_switch_runs",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
        })
        .unwrap();
    assert_eq!((watermark, accepted_receipt), (1, 3));
    assert_eq!(
        store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Complete
    );
    assert!(guard.recheck_work(&store, 11).unwrap().retry);
    recheck(&guard, &store, 11, book.keys.clone()).await;

    assert_eq!(held_answer(&store, &prepared), applied());
    assert_answer(
        held_answer(&store, &unprepared),
        ResultState::Refused,
        "not_prepared",
    );
    // Its window ended while the vault waited for the switch, but it had come in time.
    assert_eq!(held_answer(&store, &late), applied());
    assert_no_effect(&store, &unprepared);
    assert_eq!(
        store.fleet_held_record(&bot_key).unwrap().unwrap().answer,
        applied()
    );
    assert!(!guard.recheck_work(&store, 11).unwrap().retry);

    let (destination, later, payload) = known_secret(10);
    prepare(&store, &later, &payload, None, &destination);
    let bytes = signed(&later, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 12, &book, &reports).await,
        applied()
    );
}
