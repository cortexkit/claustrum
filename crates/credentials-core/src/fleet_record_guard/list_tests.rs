//! Grants whose container carries `digests`: the device signed one list for a whole card.

use super::*;

/// Two grants of one card, each in its own container, under one signature by `secret`.
fn card(secret: &SigningKey, computers: &[&str]) -> [(RecordKey, Vec<u8>); 2] {
    let made = [1, 2].map(|n| {
        let mut input = grant_input(n);
        input.computers = computers.iter().copied().map(str::to_owned).collect();
        fixtures::device_grant(input, FLEET, 10, 100, secret)
    });
    let listed = fixtures::sign_as_list(&[&made[0].1, &made[1].1], &[], secret);
    let [first, second]: [Vec<u8>; 2] = listed.try_into().unwrap();
    let [(first_key, _), (second_key, _)] = made;
    [(first_key, first), (second_key, second)]
}

fn digests(container: &[u8]) -> Value {
    serde_json::from_slice::<Value>(container).unwrap()["digests"].clone()
}

fn held_bytes(store: &EncryptedStore) -> Vec<Vec<u8>> {
    let page = store.fleet_held_container_page(0, 20, 64).unwrap();
    page.into_iter().map(|(_, bytes)| bytes).collect()
}

/// The grants that still allow something, without the rows and actions.
async fn effective_ids(guard: &FleetRecordGuard, store: &EncryptedStore) -> BTreeSet<String> {
    let EffectiveSet(rows) = guard
        .recheck(
            store,
            || 30,
            Recheck::LocalChange,
            unexpected_keybook(),
            &Reports::default(),
        )
        .await
        .unwrap();
    rows.into_values()
        .flat_map(|actions| actions.into_values().flatten())
        .collect()
}

#[tokio::test]
async fn list_containers_are_stored_and_sent_on_byte_for_byte() {
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let reports = Reports::default();
    let grants = card(&secret, &[MACHINE, OTHER]);
    assert_eq!(digests(&grants[0].1).as_array().unwrap().len(), 2);

    let (_dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let delivered = grants.each_ref().map(|(_, bytes)| bytes.clone());
    for bytes in &delivered {
        assert_eq!(
            deliver(&guard, &store, bytes, 20, &book, &reports).await,
            applied()
        );
    }
    assert_eq!(held_bytes(&store), delivered);

    // After a restart the same bytes get the same answer without a new check.
    drop(store);
    let store = reopen(&descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(held_bytes(&store), delivered);
    for bytes in &delivered {
        let again = guard.deliver(&store, bytes, || 21, unexpected_keybook(), &reports);
        assert_eq!(again.await.unwrap(), applied());
    }

    // What this vault hands out is enough for the other computer to verify each grant.
    let (_other_dir, _, other) = rig();
    fleet(&other, FLEET);
    app(&other, "demo", "20418", Some(AGENT));
    let other_guard = FleetRecordGuard::new(OTHER.into());
    for bytes in held_bytes(&store) {
        assert_eq!(
            deliver(&other_guard, &other, &bytes, 22, &book, &reports).await,
            applied()
        );
    }
    assert_eq!(held_bytes(&other), delivered);

    // Removing one grant leaves the other one of the same signature as it was.
    let removal = signed(
        &revoke(9, 23, vec![cancel(1)]),
        None,
        &device(&secret),
        &secret,
    );
    assert_eq!(
        deliver(&guard, &store, &removal, 24, &book, &reports).await,
        applied()
    );
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    other.fleet_records_caught_up(FLEET, 0).unwrap();
    assert_eq!(effective_ids(&guard, &store).await, [id(2)].into());
    assert_eq!(
        effective_ids(&other_guard, &other).await,
        [id(1), id(2)].into()
    );
}

#[tokio::test]
async fn a_list_container_that_waits_for_the_keys_applies_after_a_restart() {
    let secret = key(3);
    let calls = Cell::new(0);
    let grants = card(&secret, &[MACHINE]);
    let (_dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    for (_, bytes) in &grants {
        let answer = guard
            .deliver(&store, bytes, || 20, ready(None::<Book>), &reports)
            .await
            .unwrap();
        assert_eq!(answer.reason, reason("keybook_unavailable"));
    }

    drop(store);
    let store = reopen(&descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    guard
        .recheck(&store, || 21, Recheck::Startup, ready(Some(book)), &reports)
        .await
        .unwrap();
    for (key, _) in &grants {
        let held = store.fleet_held_record(key).unwrap().unwrap();
        assert_eq!(
            (held.phase, held.answer),
            (RecordPhase::Accepted, applied())
        );
    }
}

#[tokio::test]
async fn a_late_list_container_ends_like_a_late_single_one() {
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let [(_, first), _] = card(&secret, &[MACHINE]);
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    for now in [101, 102] {
        assert_eq!(
            deliver(&guard, &store, &first, now, &book, &reports).await,
            answer("window_ended")
        );
    }
    assert_eq!(calls.get(), 1, "the second answer is the kept one");
}

fn list_with_strangers_record(secret: &SigningKey) -> (RecordKey, Vec<u8>, Vec<u8>) {
    let [(_, first), (_, second)] = card(secret, &[MACHINE]);
    let (stranger_key, stranger) = fixtures::device_grant(grant_input(3), FLEET, 10, 100, secret);
    let genuine = fixtures::sign_as_list(&[&stranger, &second], &[], secret).remove(0);
    // The third grant's record and payload beside the list and signature of the other two.
    let text = String::from_utf8(first.clone()).unwrap();
    let (first, second): (Value, Value) = (
        serde_json::from_slice(&first).unwrap(),
        serde_json::from_slice(&second).unwrap(),
    );
    let parsed_stranger: Value = serde_json::from_slice(&stranger).unwrap();
    assert_eq!(first["signature"], second["signature"]);
    let forged = text
        .replace(
            &first["record"].to_string(),
            &parsed_stranger["record"].to_string(),
        )
        .replace(
            &first["payload"].to_string(),
            &parsed_stranger["payload"].to_string(),
        )
        .into_bytes();
    assert!(!digests(&forged)
        .as_array()
        .unwrap()
        .contains(&stranger_key.digest.clone().into()));
    (stranger_key, genuine, forged)
}

#[tokio::test]
async fn a_valid_list_without_this_records_digest_is_refused() {
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let (stranger_key, _, forged) = list_with_strangers_record(&secret);
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    assert_eq!(
        deliver(&guard, &store, &forged, 20, &book, &reports).await,
        answer("signature_invalid")
    );
    assert!(store.fleet_held_record(&stranger_key).unwrap().is_none());
    assert!(held_bytes(&store).is_empty());
    assert!(effective_ids(&guard, &store).await.is_empty());
}

#[tokio::test]
async fn watched_delivery_refuses_a_bad_list_digest_before_waiting_for_keys() {
    let secret = key(3);
    let (key, genuine, wrong_list) = list_with_strangers_record(&secret);
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    assert_eq!(
        guard
            .deliver_watched(&store, &wrong_list, || 20, None, &reports)
            .await
            .unwrap(),
        answer("signature_invalid")
    );
    assert!(store.fleet_held_record(&key).unwrap().is_none());
    assert_eq!(
        guard
            .deliver_watched(&store, &genuine, || 20, None, &reports)
            .await
            .unwrap(),
        answer("keybook_unavailable")
    );
    assert_eq!(held_bytes(&store), [genuine]);
}

#[tokio::test]
async fn watched_recheck_discards_a_staged_container_missing_its_list_digest() {
    let signer = key(3);
    let (_, _, wrong_list) = list_with_strangers_record(&signer);
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    // The earlier delivery path can stage a container before a key book is available.
    assert_eq!(
        guard
            .deliver(
                &store,
                &wrong_list,
                || 20,
                ready(None::<FleetKeyBook>),
                &reports
            )
            .await
            .unwrap(),
        answer("keybook_unavailable")
    );
    assert_eq!(held_bytes(&store), [wrong_list]);

    let book = json!({"fleet_id": FLEET, "devices": [], "computers": [], "membership": "M"});
    submit_test_book(&store, book.clone());
    let watched = WatchedKeyRows::decode(&book, MACHINE).unwrap();
    guard
        .recheck_watched(
            &store,
            || 21,
            Recheck::Startup,
            Some((store.fleet_guard_book_epoch().unwrap(), &watched)),
            &reports,
        )
        .await
        .unwrap();
    assert!(held_bytes(&store).is_empty());
}

#[tokio::test]
async fn the_largest_list_container_passes_the_guard_and_one_byte_more_does_not() {
    let secret = key(3);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let [(_, mut largest), _] = card(&secret, &[MACHINE]);
    largest.resize(109_910, b' ');
    let mut too_large = largest.clone();
    too_large.push(b' ');
    assert_eq!(MAX_CONTAINER_B64URL, 146_547);
    assert_eq!(URL_SAFE_NO_PAD.encode(&largest).len(), MAX_CONTAINER_B64URL);
    assert!(URL_SAFE_NO_PAD.encode(&too_large).len() > MAX_CONTAINER_B64URL);

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    assert_eq!(
        deliver(&guard, &store, &too_large, 20, &book, &reports).await,
        answer("record_undecodable")
    );
    assert_eq!(
        deliver(&guard, &store, &largest, 20, &book, &reports).await,
        applied()
    );
    assert_eq!(held_bytes(&store), [largest]);
}

/// The library's own cases, through the decoder that every delivery passes first and then
/// the verifier that the guard calls with the same bytes.
#[test]
fn published_list_vectors_replay_through_the_delivery_reader() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/fleet-records-v1/list-vectors.json"
    ))
    .unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let calls = Cell::new(0);
    let book = |context: &Value| Book {
        keys: vectors["keys"]["devices"]
            .as_object()
            .unwrap()
            .values()
            .filter(|_| context["hide_device_keys"] != true)
            .map(|key| DeviceKey {
                public_key: URL_SAFE_NO_PAD.decode(text(key)).unwrap(),
                registered_at_ms: vectors["registered_at_ms"].as_u64().unwrap(),
                removed_after: context["removed_after"].as_u64(),
            })
            .collect(),
        calls: &calls,
    };
    let read = |name: &str, bytes: &[u8], context: &Value| {
        let decoded = match delivery::Delivery::decode(bytes) {
            Ok(decoded) => decoded,
            Err(code) => {
                assert_eq!(code, "record_undecodable", "{name}");
                return Err("record_invalid");
            }
        };
        records::verify(
            bytes,
            &records::Context {
                expected_kinds: &[decoded.header.kind],
                fleet_id: vectors["fleet_id"].as_str().unwrap(),
                machine_id: vectors["machine_id"].as_str().unwrap(),
                now_ms: context["now_ms"]
                    .as_u64()
                    .or(vectors["now_ms"].as_u64())
                    .unwrap(),
                keys: &book(context),
                first_apply: true,
            },
        )
        .inspect(|verified| {
            assert_eq!(verified.record, decoded.record, "{name}");
            assert_eq!(verified.payload, decoded.payload, "{name}");
        })
        .map_err(|refusal| refusal.code())
    };

    let mut seen = BTreeMap::<String, usize>::new();
    for case in vectors["wire"].as_array().unwrap() {
        let name = text(&case["name"]);
        let mut bytes = text(&case["container"]).into_bytes();
        if let Some(length) = case["pad_to_bytes"].as_u64() {
            bytes.resize(length as usize, b' ');
        }
        let verdict = read(&name, &bytes, &case["context"]).err();
        let expected = text(&case["expected"]);
        assert_eq!(verdict.unwrap_or("verified"), expected, "{name}");
        *seen.entry(expected).or_default() += 1;
    }
    assert_eq!(
        seen,
        [
            ("record_invalid", 30),
            ("signature_invalid", 10),
            ("signer_removed", 2),
            ("signer_unknown", 2),
            ("verified", 2),
        ]
        .map(|(code, count)| (code.to_owned(), count))
        .into()
    );

    let mut grants = 0;
    for list in vectors["lists"].as_array().unwrap() {
        for grant in list["grants"].as_array().unwrap() {
            let bytes = text(&grant["container"]).into_bytes();
            let verified = read(&text(&list["name"]), &bytes, &Value::Null).unwrap();
            assert_eq!(
                verified.record.canonical_digest().unwrap(),
                text(&grant["digest"])
            );
            assert_eq!(serde_json::json!(verified.digests), list["digests"]);
            grants += 1;
        }
    }
    assert_eq!(grants, 198);
}
