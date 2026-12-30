use super::*;

const THIRD: &str = "deadbeef300000000000000000000000";

fn remote_input(n: u8, target: &str) -> GrantInput {
    let mut input = secret_input(n);
    input.computers = vec![target.into()];
    input
}

fn remote_revoke(n: u8, fleet: &str, computers: &[&str], cancels: Vec<Cancel>) -> Record {
    Record::Revoke(Revoke {
        id: id(n),
        fleet_id: fleet.into(),
        issuer: "claustrum".into(),
        computers: Computers::Listed(computers.iter().copied().map(str::to_owned).collect()),
        issued_at_ms: 2,
        cancels,
    })
}

fn listed(store: &EncryptedStore) -> Vec<InertSecretCopy> {
    store.fleet_secret_inert_listing().unwrap().copies
}

fn pending(store: &EncryptedStore, fleet: &str) -> std::collections::BTreeSet<String> {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(tx
                .off_target_containers(fleet)?
                .into_iter()
                .map(|container| container.hash)
                .collect())
        })
        .unwrap()
}

async fn off_target(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    now: u64,
    book: &Book<'_>,
) {
    let reports = Reports::default();
    assert_eq!(
        deliver(guard, store, bytes, now, book, &reports).await,
        answer("wrong_computer")
    );
    assert!(reports.sent().is_empty());
}

fn copied_own_removal(store: &EncryptedStore, n: u8, off_target: bool) -> Record {
    let removed = id(n - 1);
    let record = remote_revoke(n, FLEET, &[OTHER], vec![cancel(n - 1)]);
    let key = record_key(&record);
    let raw = record.canonical_bytes().unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            if off_target {
                tx.test_execute(
                    "INSERT INTO fleet_secret_off_target_removal_intents
                         (fleet_id, target_computer_id, record_id, record_digest, record, grant_id,
                          refused, latest_offer_result, open_request)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'accepted', ?3)",
                    params![FLEET, OTHER, key.id, key.digest, raw, removed],
                )
            } else {
                tx.test_execute(
                    "INSERT INTO fleet_local_revoke_intents
                         (fleet_id, machine_id, record_id, record_digest, record, grant_id,
                          issued_at_ms, state, computers, refused, latest_offer_result)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 2, 'refused', json_array(?2), 1, 'refused')",
                    params![FLEET, OTHER, key.id, key.digest, raw, removed],
                )
            }
        })
        .unwrap();
    record
}

fn unresolved(store: &EncryptedStore) -> usize {
    store
        .with_fleet_record_read(|tx| tx.unresolved_own_removal_count(FLEET))
        .unwrap()
}

fn signed_returns(store: &EncryptedStore) -> Vec<Vec<u8>> {
    store
        .with_raw_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT container FROM fleet_retained_signed_returns ORDER BY retention_order",
            )?;
            let rows = query.query_map([], |row| row.get(0))?;
            rows.collect()
        })
        .unwrap()
}

fn set_return_hold(store: &EncryptedStore, hold: Option<&str>) {
    submit_test_book(
        store,
        json!({"fleet_id": FLEET, "hold": hold, "membership": "members"}),
    );
}

#[tokio::test]
async fn a_second_signature_on_a_settled_removal_is_not_retained() {
    for off_target_intent in [false, true] {
        let (_dir, _, store) = secret_rig();
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let record = copied_own_removal(&store, 9, off_target_intent);
        set_return_hold(&store, Some("hold"));

        let first = key(52);
        let second = key(53);
        let book = Book {
            keys: vec![public(&first, None), public(&second, None)],
            calls: &Cell::new(0),
        };
        let returned = signed(&record, None, &device(&first), &first);
        assert_eq!(
            deliver(&guard, &store, &returned, 3, &book, &reports).await,
            applied()
        );
        assert_eq!(unresolved(&store), 0);

        let later = signed(&record, None, &device(&second), &second);
        assert_eq!(
            deliver(&guard, &store, &later, 4, &book, &reports).await,
            answer("wrong_computer")
        );
        assert_eq!(signed_returns(&store), [returned]);
    }
}

#[tokio::test]
async fn signed_returns_during_hold_resolve_both_intent_tables_and_survive_release_and_restart() {
    let (dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let local = copied_own_removal(&store, 13, false);
    let other = copied_own_removal(&store, 9, true);
    seed_secret(&store);
    crate::test_support::secret_page::local_secret_grant(
        &store,
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "sample",
        SECRET_INC,
        "session",
        Some(AGENT),
        None,
        100,
        None,
    );
    set_return_hold(&store, Some("hold"));
    let local_before = store.secret_permissions_list(None, 3).unwrap();
    assert_eq!(local_before["grants"].as_array().unwrap().len(), 1);
    let mark_path = dir.join("fleet-guard.mark");
    let mark_before = std::fs::read(&mark_path).unwrap();

    let mut containers = Vec::new();
    for (record, count) in [(&local, 2), (&other, 1)] {
        assert_eq!(unresolved(&store), count);
        let bytes = signed(record, None, &device(&signer), &signer);
        assert_eq!(
            deliver(&guard, &store, &bytes, 3, &book, &reports).await,
            applied()
        );
        assert_no_effect(&store, record);
        assert_eq!(unresolved(&store), count - 1);
        containers.push(bytes);
        assert_eq!(signed_returns(&store), containers);
    }
    assert_eq!(
        store.secret_permissions_list(None, 3).unwrap(),
        local_before
    );
    assert_ne!(std::fs::read(&mark_path).unwrap(), mark_before);
    assert!(store
        .fleet_held_container_page(0, 3, 64)
        .unwrap()
        .is_empty());
    store
        .with_fleet_record_read(|tx| {
            assert!(tx.test_query(
                "SELECT state = 'refused' AND refused = 1 AND signed_container_hash IS NOT NULL
                 FROM fleet_local_revoke_intents",
                [],
                |row| row.get::<_, bool>(0),
            )?);
            assert!(tx.test_query(
                "SELECT refused = 1 AND open_request IS NULL AND completed_at_ms = 3
                        AND signed_container_hash IS NOT NULL AND latest_offer_result = 'accepted'
                 FROM fleet_secret_off_target_removal_intents",
                [],
                |row| row.get::<_, bool>(0),
            )?);
            Ok(())
        })
        .unwrap();

    let store = restart(store, &descriptor);
    set_return_hold(&store, None);
    let mark_after = std::fs::read(&mark_path).unwrap();
    for bytes in &containers {
        assert_eq!(
            guard
                .deliver(&store, bytes, || 4, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            applied(),
        );
    }
    assert_eq!(unresolved(&store), 0);
    assert_eq!(signed_returns(&store), containers);
    assert_eq!(std::fs::read(&mark_path).unwrap(), mark_after);
}

#[tokio::test]
async fn signed_returns_wait_for_a_readable_book_and_discard_only_a_bad_container() {
    use crate::store::fleet_records::PeerKey;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let (_dir, _, store) = secret_rig();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[52; 32]).unwrap();
    let stale = Ed25519KeyPair::from_seed_unchecked(&[53; 32]).unwrap();
    let impostor = Ed25519KeyPair::from_seed_unchecked(&[54; 32]).unwrap();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let own = copied_own_removal(&store, 9, false);
    // Same ID but a different digest cannot resolve the own removal.
    let unrelated = remote_revoke(9, FLEET, &[OTHER], vec![cancel(10)]);
    let sign = |record, pair: &Ed25519KeyPair| {
        let signer = Signer::Computer {
            box_id: OTHER.into(),
        };
        let signature = pair.sign(&records::signing_input(record, &signer));
        records::encode_container(record, &signer, signature.as_ref(), None).unwrap()
    };
    let unrelated_bytes = sign(&unrelated, &signer);
    let genuine = sign(&own, &signer);
    let invalid = sign(&own, &impostor);
    let watch = |pair: &Ed25519KeyPair| {
        let fields = json!({"fleet_id": FLEET, "hold": "hold", "membership": "members", "devices": [],
            "computers": [{"box_id": OTHER, "paired": true,
                "public_keys_b64url": [URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())]}]});
        submit_test_book(&store, fields.clone());
        WatchedKeyRows::decode(&fields, MACHINE).unwrap()
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.reconcile_peer_keys(&[PeerKey {
                box_id: OTHER.into(),
                public_key: signer.public_key().as_ref().try_into().unwrap(),
                first_seen_at_ms: 1,
            }])
        })
        .unwrap();
    set_return_hold(&store, Some("hold"));
    for (bytes, watched, outcome) in [
        (&genuine, None, answer("record_unsettled")),
        (&invalid, None, answer("record_unsettled")),
        (&unrelated_bytes, None, answer("wrong_computer")),
    ] {
        assert_eq!(
            guard
                .deliver_watched(&store, bytes, || 3, watched, &reports)
                .await
                .unwrap(),
            outcome
        );
    }
    assert_eq!(pending(&store, FLEET).len(), 3);
    assert_eq!(unresolved(&store), 1);
    assert!(signed_returns(&store).is_empty());
    assert!(store
        .with_fleet_record_read(|tx| tx.off_target_revokes(FLEET))
        .unwrap()
        .is_empty());

    let book = watch(&stale);
    let watched = Some((store.fleet_guard_book_epoch().unwrap(), &book));
    assert_eq!(
        guard
            .deliver_watched(&store, &invalid, || 4, watched, &reports)
            .await
            .unwrap(),
        answer("wrong_computer")
    );
    assert_eq!(
        guard
            .deliver_watched(&store, &genuine, || 4, watched, &reports)
            .await
            .unwrap(),
        answer("record_unsettled")
    );
    guard
        .recheck_watched(&store, || 4, Recheck::Startup, watched, &reports)
        .await
        .unwrap();
    assert_eq!(pending(&store, FLEET).len(), 2);
    assert_eq!(unresolved(&store), 1);
    assert!(signed_returns(&store).is_empty());
    let book = watch(&signer);
    let watched = Some((store.fleet_guard_book_epoch().unwrap(), &book));
    guard
        .recheck_watched(&store, || 5, Recheck::Startup, watched, &reports)
        .await
        .unwrap();
    assert!(pending(&store, FLEET).is_empty());
    assert_eq!(unresolved(&store), 0);
    assert_eq!(signed_returns(&store), [genuine]);
    assert!(store
        .with_fleet_record_read(|tx| tx.off_target_revokes(FLEET))
        .unwrap()
        .contains(&unrelated.canonical_bytes().unwrap()));
    assert!(reports.sent().is_empty());
}

#[tokio::test]
async fn signed_returns_settled_after_release_keep_only_the_display_record() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let calls = Cell::new(0);
    let book = || Book {
        keys: vec![public(&signer, None)],
        calls: &calls,
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let waiting = copied_own_removal(&store, 9, true);
    let waiting_bytes = signed(&waiting, None, &device(&signer), &signer);
    let fresh = copied_own_removal(&store, 13, false);
    let fresh_bytes = signed(&fresh, None, &device(&signer), &signer);
    set_return_hold(&store, Some("hold"));
    assert_eq!(
        guard
            .deliver_watched(&store, &waiting_bytes, || 3, None, &reports)
            .await
            .unwrap(),
        answer("record_unsettled")
    );
    assert_eq!(pending(&store, FLEET).len(), 1);

    // The release commits before the writer that verifies and settles the waiting return.
    set_return_hold(&store, None);
    recheck(&guard, &store, 4, vec![public(&signer, None)]).await;
    off_target(&guard, &store, &fresh_bytes, 4, &book()).await;
    assert!(pending(&store, FLEET).is_empty());
    assert!(signed_returns(&store).is_empty());
    assert_eq!(unresolved(&store), 2);
    store
        .with_fleet_record_read(|tx| {
            assert_eq!(tx.off_target_revokes(FLEET)?.len(), 2);
            assert_eq!(
                tx.test_query(
                    "SELECT completed_at_ms FROM fleet_secret_off_target_removal_intents",
                    [],
                    |row| row.get::<_, i64>(0),
                )?,
                4
            );
            Ok(())
        })
        .unwrap();

    set_return_hold(&store, Some("next-hold"));
    assert_eq!(unresolved(&store), 2);
    assert_eq!(
        deliver(&guard, &store, &waiting_bytes, 5, &book(), &reports).await,
        applied()
    );
    assert_eq!(signed_returns(&store), [waiting_bytes]);
    assert_eq!(unresolved(&store), 1);
}

#[tokio::test]
async fn signed_returns_roll_back_the_container_and_completion_on_write_failure() {
    let (_dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let record = copied_own_removal(&store, 9, true);
    let bytes = signed(&record, None, &device(&signer), &signer);
    set_return_hold(&store, Some("hold"));
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "CREATE TRIGGER reject_return_completion
         BEFORE UPDATE OF completed_at_ms ON fleet_secret_off_target_removal_intents
         BEGIN SELECT RAISE(ABORT, 'return completion failed'); END",
                [],
            )
        })
        .unwrap();
    let keys = ready(Some(Book {
        keys: book.keys.clone(),
        calls: book.calls,
    }));
    assert!(
        matches!(guard.deliver(&store, &bytes, || 3, keys, &reports).await,
        Err(StoreOpError::Store(message)) if message.contains("return completion failed"))
    );

    let store = restart(store, &descriptor);
    assert_eq!(unresolved(&store), 1);
    assert!(signed_returns(&store).is_empty());
    assert!(store
        .with_fleet_record_read(|tx| tx.off_target_revokes(FLEET))
        .unwrap()
        .is_empty());
    store.with_fleet_record_transaction(|tx| {
        assert!(tx.test_query(
            "SELECT completed_at_ms IS NULL AND open_request IS NOT NULL AND signed_container_hash IS NULL
             FROM fleet_secret_off_target_removal_intents", [], |row| row.get::<_, bool>(0),
        )?);
        tx.test_execute("DROP TRIGGER reject_return_completion", [])
    }).unwrap();
    assert_eq!(
        deliver(&guard, &store, &bytes, 4, &book, &reports).await,
        applied()
    );
    assert_eq!(signed_returns(&store), [bytes]);
    assert_eq!(unresolved(&store), 0);
}

#[tokio::test]
async fn signed_returns_addressed_to_this_computer_or_the_fleet_use_ordinary_delivery() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    set_return_hold(&store, Some("hold"));
    let mut containers = Vec::new();
    for (n, computers) in [
        (9, Computers::Fleet),
        (13, Computers::Listed(vec![MACHINE.into()])),
    ] {
        // The record's scope selects ordinary delivery even though both intents
        // are stored as removals of another computer's grants.
        let Record::Revoke(revoke) = copied_own_removal(&store, n, true) else {
            unreachable!()
        };
        let record = Record::Revoke(Revoke {
            computers,
            ..revoke
        });
        let key = record_key(&record);
        store.with_fleet_record_transaction(|tx| tx.test_execute(
            "UPDATE fleet_secret_off_target_removal_intents SET record_digest = ?2, record = ?3 WHERE record_id = ?1",
            params![key.id, key.digest, record.canonical_bytes().unwrap()],
        )).unwrap();
        assert_eq!(unresolved(&store), 1);
        let bytes = signed(&record, None, &device(&signer), &signer);
        assert_eq!(
            deliver(&guard, &store, &bytes, 3, &book, &reports).await,
            applied()
        );
        assert_eq!(unresolved(&store), 0);
        containers.push(bytes);
    }
    assert!(signed_returns(&store).is_empty());
    assert_eq!(
        store
            .fleet_held_container_page(0, 3, 64)
            .unwrap()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect::<Vec<_>>(),
        containers
    );
}

#[tokio::test]
async fn late_off_target_copies_bypass_local_replay_and_list_both_digests_in_either_order() {
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let (bot_key, bot) = fixtures::device_grant(grant_input(8), FLEET, 1, UNTIL, &signer);
    let (first_key, first) =
        fixtures::device_grant(remote_input(8, OTHER), FLEET, 1, UNTIL, &signer);
    let mut credential = credential_input(8);
    credential.computers = vec![OTHER.into()];
    if let Holder::Flow { machine_id, .. } = &mut credential.rows[0].holder {
        *machine_id = OTHER.into();
    }
    let (second_key, second) = fixtures::device_grant(credential, FLEET, 1, UNTIL, &signer);
    let mut expected = vec![first_key, second_key];
    expected.sort();

    for copies in [[&first, &second], [&second, &first]] {
        let (_dir, _, store) = secret_rig();
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        assert_eq!(
            deliver(&guard, &store, &bot, 2, &book, &reports).await,
            applied()
        );
        let before = store.secret_permissions_list(None, 2).unwrap();

        for bytes in copies.into_iter().chain([copies[0]]) {
            off_target(&guard, &store, bytes, UNTIL + 1, &book).await;
        }
        assert!(pending(&store, FLEET).is_empty());
        let listed = listed(&store);
        assert_eq!(
            listed
                .iter()
                .map(|copy| copy.key.clone())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(listed.iter().all(|copy| copy.fleet_id == FLEET
            && copy.target_computer_id == OTHER
            && !copy.removed));
        assert_eq!(
            store
                .secret_permissions_list(None, (UNTIL + 1) as i64)
                .unwrap(),
            before
        );
        store
            .with_fleet_record_transaction(|tx| {
                assert_eq!(
                    tx.accepted_grants(FLEET)?
                        .into_iter()
                        .map(|grant| grant.key)
                        .collect::<Vec<_>>(),
                    vec![bot_key.clone()]
                );
                assert_eq!(
                    tx.reserved_digest(&bot_key.id)?.as_deref(),
                    Some(bot_key.digest.as_str())
                );
                assert!(tx.removals(FLEET)?.is_empty());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            guard
                .deliver(&store, &bot, || UNTIL + 1, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            applied()
        );
    }
}

#[tokio::test]
async fn multi_target_secret_and_fleet_scoped_grants_are_never_staged() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut multi = remote_input(8, OTHER);
    multi.computers.push(THIRD.into());
    let (mut record, payload) = grant(multi, 1, UNTIL);
    let reports = Reports::default();
    for (scope, code) in [
        (
            Computers::Listed(vec![OTHER.into(), THIRD.into()]),
            "wrong_computer",
        ),
        (Computers::Fleet, "grant_fleet_scope"),
    ] {
        let Record::Grant(ref mut grant) = record else {
            unreachable!()
        };
        grant.computers = scope;
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        assert_eq!(
            guard
                .deliver(&store, &bytes, || 2, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            answer(code)
        );
        assert!(store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .is_none());
        assert_no_effect(&store, &record);
    }
    assert!(reports.sent().is_empty());
    assert!(pending(&store, FLEET).is_empty());
    assert!(listed(&store).is_empty());
}

#[test]
fn a_store_without_secret_permission_tables_keeps_timed_bot_grant_grace_and_removal() {
    use crate::store::fleet_records::{RecordHeader, StoredAction};
    use cortexkit_fleet_records::Kind;

    // Schema 76 is the last one before the secret permission tables. Seed the row an
    // older vault already accepted rather than applying a new record on its old schema.
    let (_dir, _, store) = rig_at_schema(Some(76));
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let grace = crate::store::fleet_records::TIMED_START_GRACE_MS as u64;
    let start = grace + 10;
    let mut input = grant_input(8);
    input.expires_at_ms = Some((start + 3_600_000) as i64);
    let (record, payload) = grant(input, start, start + 3_600_000);
    let key = record_key(&record);
    let rows = super::super::suppression_tests::row_keys(&record, &payload);
    let payload: Value = serde_json::from_slice(&payload).unwrap();
    let row = &payload["rows"][0];
    let action = &row["actions"][0];
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let actions = serde_json::to_string(&[StoredAction {
        id: text(&action["id"]),
        definition_digest: text(&action["definition_digest"]),
        label: text(&action["label"]),
        effect: text(&action["effect"]),
        checked: true,
    }])
    .unwrap();
    store.with_fleet_record_transaction(|tx| {
        assert!(!tx.test_query("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='secret_agent_cards')", [], |r| r.get::<_, bool>(0))?);
        tx.test_execute(
            "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id, computers,
                  issued_at_ms, deliver_until_ms, expires_at_ms, replaces, accepted_at_ms)
             VALUES (?1, ?2, 'claustrum', ?3, json_array(?4), ?5, ?6, ?6, '[]', ?5)",
            params![key.id, key.digest, FLEET, MACHINE, start as i64, (start + 3_600_000) as i64],
        )?;
        tx.test_execute(
            "INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions, groups)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '[]')",
            params![key.id, rows[0], row["holder"].to_string(), row["subject"].to_string(), row["resource"].to_string(), actions],
        )?;
        assert_eq!(tx.accepted_grants(FLEET)?[0].key, key);
        assert!(fleet_inventory(tx, start - grace - 1)?.is_empty());
        assert_eq!(fleet_inventory(tx, start - grace)?[0].key, key);
        assert_eq!(fleet_inventory(tx, start - 1)?[0].key, key);

        let removal = remote_revoke(9, FLEET, &[MACHINE], vec![cancel(8)]);
        let revoke_key = record_key(&removal);
        let signer = super::key(52);
        let signer_id = device(&signer);
        let container = signed(&removal, None, &signer_id, &signer);
        let header = RecordHeader {key: revoke_key.clone(), kind: Kind::Revoke, fleet_id: FLEET.into(), deliver_until_ms: None};
        let crate::store::fleet_records::HoldOutcome::Held {container_hash} = tx.hold(&header, &container, &answer("signer_unknown"))? else {
            panic!("expected a held revoke");
        };
        let Record::Revoke(removal) = removal else { unreachable!() };
        assert!(tx.accept_revoke(&removal, &revoke_key.digest, &container_hash, &signer_id, &applied())?);
        assert!(fleet_inventory(tx, start)?.is_empty());
        Ok(())
    }).unwrap();
}

#[tokio::test]
async fn unknown_removed_and_bad_signatures_settle_each_off_target_container_on_its_own() {
    let (_dir, descriptor, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let calls = Cell::new(0);
    let unknown = Book {
        keys: vec![],
        calls: &calls,
    };
    let (record, payload) = grant(remote_input(8, OTHER), 2, UNTIL);
    let (valid, removed, forgery_key) = (key(52), key(53), key(54));
    let good = signed(&record, Some(&payload), &device(&valid), &valid);
    let bad = signed(&record, Some(&payload), &device(&forgery_key), &removed);
    let obsolete = signed(&record, Some(&payload), &device(&removed), &removed);

    for bytes in [&good, &bad, &obsolete, &good] {
        off_target(&guard, &store, bytes, 2, &unknown).await;
    }
    let hash = crate::store::sha256_hex_of_bytes;
    assert_eq!(
        pending(&store, FLEET),
        [hash(&good), hash(&bad), hash(&obsolete)].into()
    );
    assert!(guard.recheck_work(&store, 2).unwrap().retry);
    assert_eq!(
        guard.recheck_work(&store, 2).unwrap().next_deadline_ms,
        None
    );
    assert!(listed(&store).is_empty());

    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    recheck(
        &guard,
        &store,
        UNTIL + 1,
        vec![public(&removed, Some(3)), public(&forgery_key, None)],
    )
    .await;
    assert_eq!(pending(&store, FLEET), [hash(&good)].into());
    assert!(listed(&store).is_empty());
    recheck(&guard, &store, UNTIL + 2, vec![public(&valid, None)]).await;
    assert!(pending(&store, FLEET).is_empty());
    assert!(!guard.recheck_work(&store, UNTIL + 2).unwrap().retry);
    assert_eq!(listed(&store)[0].key, record_key(&record));
    assert_no_effect(&store, &record);
    assert!(store
        .fleet_held_record(&record_key(&record))
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn off_target_holds_wait_for_their_fleet_and_forwarded_copies_are_hidden() {
    let (_dir, descriptor, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let (a_key, a) = fixtures::device_grant(remote_input(8, OTHER), FLEET, 1, UNTIL, &signer);
    let (b_key, b) = fixtures::device_grant(remote_input(8, OTHER), FLEET_B, 1, UNTIL, &signer);
    let b_revoke = remote_revoke(9, FLEET_B, &[OTHER], vec![cancel(8)]);
    let b_revoke = signed(&b_revoke, None, &device(&signer), &signer);
    let reports = Reports::default();
    assert_eq!(
        guard
            .deliver(&store, &a, || 2, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("wrong_computer")
    );
    fleet(&store, FLEET);
    for bytes in [&b, &b_revoke] {
        assert_eq!(
            guard
                .deliver(&store, bytes, || 2, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            answer("wrong_computer")
        );
    }
    assert!(reports.sent().is_empty());
    assert_eq!(pending(&store, FLEET).len(), 1);
    assert_eq!(pending(&store, FLEET_B).len(), 2);

    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    recheck(&guard, &store, UNTIL + 1, vec![public(&signer, None)]).await;
    assert!(listed(&store).is_empty());
    assert!(pending(&store, FLEET).is_empty());
    assert_eq!(pending(&store, FLEET_B).len(), 2);
    assert!(!guard.recheck_work(&store, UNTIL + 1).unwrap().retry);
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(tx.inert_copies(FLEET)?[0].key, a_key);
            Ok(())
        })
        .unwrap();

    fleet(&store, FLEET_B);
    recheck(&guard, &store, UNTIL + 2, vec![public(&signer, None)]).await;
    assert!(pending(&store, FLEET_B).is_empty());
    assert!(listed(&store).is_empty());
    commit_switch(&store, UNTIL + 3);
    assert!(listed(&store).is_empty());
    assert!(store.test_answer_fleet_catch_up(FLEET_B, 1).unwrap());
    let copies = listed(&store);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key, b_key);
    assert!(copies[0].removed);
    fleet(&store, FLEET);
    let copies = listed(&store);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key, a_key);
    assert!(!copies[0].removed);
}

#[tokio::test]
async fn forwarded_copy_and_revoke_delivered_once_in_either_order_list_removed_after_catch_up() {
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let (key, grant) = fixtures::device_grant(remote_input(8, OTHER), FLEET, 1, UNTIL, &signer);
    let revoke = remote_revoke(9, FLEET, &[OTHER], vec![cancel(8)]);
    let revoke_bytes = signed(&revoke, None, &device(&signer), &signer);

    for (first, second) in [(&grant, &revoke_bytes), (&revoke_bytes, &grant)] {
        let (_dir, descriptor, store) = rig();
        fleet(&store, FLEET);
        let guard = FleetRecordGuard::new(MACHINE.into());
        off_target(&guard, &store, first, 3, &book).await;
        assert!(listed(&store).is_empty());
        let store = restart(store, &descriptor);
        let guard = FleetRecordGuard::new(MACHINE.into());
        off_target(&guard, &store, second, 4, &book).await;
        assert!(listed(&store).is_empty());

        let store = restart(store, &descriptor);
        commit_switch(&store, 5);
        let listing = store.fleet_secret_inert_listing().unwrap();
        assert_eq!(listing.catch_up, SecretCatchUpStatus::Pending);
        assert!(listing.copies.is_empty());

        assert!(store.test_answer_fleet_catch_up(FLEET, 1).unwrap());
        let listing = store.fleet_secret_inert_listing().unwrap();
        assert_eq!(listing.catch_up, SecretCatchUpStatus::Complete);
        assert_eq!(listing.copies.len(), 1);
        assert_eq!(listing.copies[0].key, key);
        assert_eq!(listing.copies[0].target_computer_id, OTHER);
        assert!(listing.copies[0].removed);
        assert_no_effect(&store, &revoke);
        assert!(store.fleet_held_record(&key).unwrap().is_none());
    }
}

#[tokio::test]
async fn revoke_held_during_keybook_outage_survives_restart_and_matches_future_copies_only() {
    let (_dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    app(&store, "demo", "20418", Some(AGENT));
    let (bot_key, bot) = fixtures::device_grant(grant_input(8), FLEET, 1, UNTIL, &signer);
    let reports = Reports::default();
    assert_eq!(
        deliver(&guard, &store, &bot, 2, &book, &reports).await,
        applied()
    );

    let revoke = remote_revoke(9, FLEET, &[OTHER], vec![cancel(8)]);
    let bytes = signed(&revoke, None, &device(&signer), &signer);
    assert_eq!(
        guard
            .deliver(
                &store,
                &bytes,
                || 3,
                ready(None::<Book<'_>>),
                &Reports::default()
            )
            .await
            .unwrap(),
        answer("wrong_computer")
    );
    assert_eq!(pending(&store, FLEET).len(), 1);
    assert!(guard.recheck_work(&store, UNTIL + 1).unwrap().retry);

    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let much_later = UNTIL + 2 * 86_400_000;
    recheck(&guard, &store, much_later, vec![public(&signer, None)]).await;
    assert!(pending(&store, FLEET).is_empty());
    assert!(store
        .fleet_held_record(&record_key(&revoke))
        .unwrap()
        .is_none());
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.off_target_revokes(FLEET)?,
                vec![revoke.canonical_bytes().unwrap()]
            );
            assert!(tx.reserved_digest(&id(9))?.is_none());
            Ok(())
        })
        .unwrap();

    let store = restart(store, &descriptor);
    for (target, name) in [
        (OTHER, "sample"),
        (OTHER, "other-sample"),
        (THIRD, "sample"),
    ] {
        let mut input = remote_input(8, target);
        input.rows[0].subject.id = name.into();
        let (key, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
        off_target(&guard, &store, &bytes, much_later, &book).await;
        let copy = listed(&store)
            .into_iter()
            .find(|copy| copy.key == key)
            .unwrap();
        assert_eq!(copy.removed, target == OTHER);
    }
    assert_eq!(listed(&store).len(), 3);
    assert_eq!(
        store.fleet_held_record(&bot_key).unwrap().unwrap().answer,
        applied()
    );
}

#[tokio::test]
async fn copy_revocation_checks_computers_grant_id_row_and_action() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut input = remote_input(8, OTHER);
    let mut second_row = input.rows[0].clone();
    second_row.subject.id = "another-secret".into();
    input.rows.push(second_row);
    let (_, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
    off_target(&guard, &store, &bytes, 3, &book).await;
    let copy = listed(&store).remove(0);
    let row_key = &copy.rows[0].row_key;
    let other_row_key = &copy.rows[1].row_key;
    let row_cancel = |grant_id, row_key: Option<&str>, action: Option<&str>| Cancel::Grant {
        grant_id: id(grant_id),
        row_key: row_key.map(str::to_owned),
        action_id: action.map(str::to_owned),
    };
    for (n, targets, cancel) in [
        (9, vec![OTHER, THIRD], cancel(8)),
        (10, vec![OTHER], row_cancel(11, Some(row_key), Some("use"))),
        (
            11,
            vec![OTHER],
            row_cancel(8, Some(&"0".repeat(64)), Some("use")),
        ),
        (
            12,
            vec![OTHER],
            row_cancel(8, Some(row_key), Some("github.actions.job_log")),
        ),
    ] {
        let revoke = remote_revoke(n, FLEET, &targets, vec![cancel]);
        let bytes = signed(&revoke, None, &device(&signer), &signer);
        off_target(&guard, &store, &bytes, 3, &book).await;
        store
            .with_fleet_record_transaction(|tx| {
                assert!(tx
                    .off_target_revokes(FLEET)?
                    .contains(&revoke.canonical_bytes().unwrap()));
                Ok(())
            })
            .unwrap();
        assert_eq!(listed(&store).as_slice(), std::slice::from_ref(&copy));
    }
    let revoke = remote_revoke(
        13,
        FLEET,
        &[OTHER],
        vec![row_cancel(8, Some(row_key), Some("use"))],
    );
    let bytes = signed(&revoke, None, &device(&signer), &signer);
    off_target(&guard, &store, &bytes, 3, &book).await;
    let after = listed(&store);
    assert_eq!(after.len(), 1);
    assert!(!after[0].removed);
    assert_eq!(
        after[0]
            .rows
            .iter()
            .map(|row| (row.row_key.as_str(), row.removed))
            .collect::<Vec<_>>(),
        vec![(row_key.as_str(), true), (other_row_key.as_str(), false)]
    );
}

#[tokio::test]
async fn a_fleet_wide_revoke_from_another_computer_marks_every_targets_copy() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    for (n, target) in [(8, OTHER), (9, THIRD)] {
        let (_, bytes) = fixtures::device_grant(remote_input(n, target), FLEET, 1, UNTIL, &signer);
        off_target(&guard, &store, &bytes, 3, &book).await;
    }
    let Record::Revoke(revoke) = remote_revoke(12, FLEET, &[OTHER], vec![cancel(8)]) else {
        unreachable!()
    };
    let wide = Record::Revoke(Revoke {
        computers: Computers::Fleet,
        ..revoke
    });
    let bytes = signed(&wide, None, &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 3, &book, &Reports::default()).await,
        applied()
    );
    let removed: Vec<_> = listed(&store)
        .iter()
        .map(|copy| (copy.key.id.clone(), copy.removed))
        .collect();
    assert_eq!(removed, [(id(8), true), (id(9), false)]);
}

#[tokio::test]
async fn off_target_staging_failure_propagates_as_store_error() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (_, bytes) = fixtures::device_grant(remote_input(8, OTHER), FLEET, 1, UNTIL, &signer);
    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "CREATE TRIGGER reject_off_target_staging BEFORE INSERT ON fleet_secret_off_target_containers
         BEGIN SELECT RAISE(ABORT, 'off-target staging failed'); END", [],
    )).unwrap();
    let reports = Reports::default();
    assert!(
        matches!(guard.deliver(&store, &bytes, || 2, ready(None::<Book<'_>>), &reports).await,
        Err(StoreOpError::Store(message)) if message.contains("off-target staging failed"))
    );
    assert!(reports.sent().is_empty());
    assert!(pending(&store, FLEET).is_empty());
    assert!(listed(&store).is_empty());
}

#[tokio::test]
async fn verified_exact_off_target_revoke_keeps_removal_and_completes_intent_atomically() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (_, bytes) = fixtures::device_grant(remote_input(8, OTHER), FLEET, 1, UNTIL, &signer);
    off_target(&guard, &store, &bytes, 3, &book).await;

    let exact = remote_revoke(9, FLEET, &[OTHER], vec![cancel(8)]);
    let key = record_key(&exact);
    let raw = exact.canonical_bytes().unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_secret_off_target_removal_intents
             (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, open_request)
          VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?3), (?7, ?2, ?3, ?4, ?5, ?6, ?3)",
                params![FLEET, OTHER, key.id, key.digest, raw, id(8), FLEET_B],
            )
        })
        .unwrap();
    let completed = |fleet| {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
        "SELECT completed_at_ms FROM fleet_secret_off_target_removal_intents WHERE fleet_id = ?1",
        [fleet], |row| row.get::<_, Option<i64>>(0),
    )
            })
            .unwrap()
    };
    let other = remote_revoke(9, FLEET, &[OTHER], vec![cancel(10)]);
    let other = signed(&other, None, &device(&signer), &signer);
    off_target(&guard, &store, &other, 3, &book).await;
    assert_eq!(completed(FLEET), None);

    let bytes = signed(&exact, None, &device(&signer), &signer);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
        "CREATE TRIGGER reject_completion BEFORE UPDATE ON fleet_secret_off_target_removal_intents
         BEGIN SELECT RAISE(ABORT, 'intent completion failed'); END", [],
    )
        })
        .unwrap();
    let reports = Reports::default();
    assert!(guard
        .deliver(&store, &bytes, || 4, ready(Some(book)), &reports)
        .await
        .is_err());
    // This vault's own removal intent already narrows the copy; the failed delivery kept
    // no revoke beyond the unrelated one and completed nothing.
    assert!(listed(&store)[0].removed);
    assert_eq!(
        store
            .with_fleet_record_transaction(|tx| tx.off_target_revokes(FLEET))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(completed(FLEET), None);

    store
        .with_fleet_record_transaction(|tx| tx.test_execute("DROP TRIGGER reject_completion", []))
        .unwrap();
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    off_target(&guard, &store, &bytes, 5, &book).await;
    assert_eq!(completed(FLEET), Some(5));
    assert_eq!(completed(FLEET_B), None);
    assert!(listed(&store)[0].removed);
}

/// A copy for another computer waits here for the signer's key, across a restart, with the
/// list that its signature needs.
#[tokio::test]
async fn an_off_target_copy_signed_in_a_list_keeps_its_bytes_until_it_verifies() {
    let (_dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let calls = Cell::new(0);
    let made =
        [8, 9].map(|n| fixtures::device_grant(remote_input(n, OTHER), FLEET, 1, UNTIL, &signer));
    let copies = fixtures::sign_as_list(&[&made[0].1, &made[1].1], &[], &signer);
    let unknown = Book {
        keys: vec![],
        calls: &calls,
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    for bytes in &copies {
        off_target(&guard, &store, bytes, 2, &unknown).await;
    }
    let store = restart(store, &descriptor);
    let mut waiting: Vec<_> = store
        .with_fleet_record_transaction(|tx| tx.off_target_containers(FLEET))
        .unwrap()
        .into_iter()
        .map(|container| container.bytes)
        .collect();
    waiting.sort();
    let mut expected = copies.clone();
    expected.sort();
    assert_eq!(waiting, expected);

    let guard = FleetRecordGuard::new(MACHINE.into());
    let known = Book {
        keys: vec![public(&signer, None)],
        calls: &calls,
    };
    guard
        .recheck(
            &store,
            || 3,
            Recheck::Startup,
            ready(Some(known)),
            &Reports::default(),
        )
        .await
        .unwrap();
    let mut keys: Vec<_> = listed(&store).into_iter().map(|copy| copy.key).collect();
    keys.sort();
    assert_eq!(keys, made.map(|(key, _)| key));
}

/// A copy whose permission also covers signing in is listed as such, and a removal of its
/// action takes it away as a removal of `use` does for any other one.
#[tokio::test]
async fn a_copy_that_covers_signing_in_is_listed_and_removed_like_any_other() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut input = remote_input(8, OTHER);
    input.rows[0].subject.destination = Some(cingulate_grant::SecretDestination {
        kind: cingulate_grant::SecretKind::SiteLogin,
        r#use: json!({"origin":"https://x.test"}),
        machine_id: None,
    });
    input.rows[0].actions = vec![
        crate::agent_policy::secret_vocabulary::load()
            .unwrap()
            .sign_in,
    ];
    let (_, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
    off_target(&guard, &store, &bytes, 3, &book).await;
    assert!(listed(&store)[0].rows[0].sign_in);
    for (n, action, removed) in [(9, "use", false), (10, "sign_in", true)] {
        let cancel = Cancel::Grant {
            grant_id: id(8),
            row_key: None,
            action_id: Some(action.into()),
        };
        let revoke = remote_revoke(n, FLEET, &[OTHER], vec![cancel]);
        let bytes = signed(&revoke, None, &device(&signer), &signer);
        off_target(&guard, &store, &bytes, 3, &book).await;
        assert_eq!(listed(&store)[0].removed, removed, "{action}");
    }
}
