use super::*;
use crate::{fleet::RECORD_KEY_ID, signing::ed25519_public_bytes, store::fleet_records::PeerKey};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

#[tokio::test]
async fn fleet_guard_mark_failure_defers_delivery_reply_and_report_until_retry() {
    let (dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let revoke = revoke(2, 21, vec![cancel(1)]);
    let removal = signed(&revoke, None, &signer, &secret);
    let mark_path = dir.join("fleet-guard.mark");
    store.test_fail_fleet_guard_mark_after_rename();

    let reply = guard
        .deliver(&store, &removal, || 22, ready(Some(book)), &reports)
        .await;
    assert!(
        reply
            .as_ref()
            .is_err_and(StoreOpError::is_fleet_guard_mark_unpublished),
        "unexpected delivery outcome: {reply:?}",
    );
    assert!(reports.sent().is_empty());
    assert_eq!(
        store
            .fleet_held_record(&record_key(&revoke))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Accepted
    );
    assert!(store.fleet_guard_mark_pending());
    assert_eq!(
        guard
            .deliver(&store, &removal, || 23, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        applied()
    );
    assert_eq!(reports.sent().len(), 1);
    assert!(mark_path.is_file());
    assert!(!store.fleet_guard_mark_pending());
}

#[tokio::test]
async fn fleet_guard_mark_tracks_recheck_verification_without_a_delivery() {
    let (dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let revoke = revoke(2, 21, vec![cancel(1)]);
    let removal = signed(&revoke, None, &signer, &secret);
    let mark_path = dir.join("fleet-guard.mark");

    assert_eq!(
        guard
            .deliver(&store, &removal, || 22, ready(None::<Book<'_>>), &reports)
            .await
            .unwrap(),
        answer("keybook_unavailable")
    );
    let unverified = std::fs::read(&mark_path).unwrap();
    let before_reports = reports.sent().len();
    store.test_fail_fleet_guard_mark_after_rename();
    let reply = guard
        .recheck(
            &store,
            || 23,
            Recheck::LocalChange,
            ready(Some(book)),
            &reports,
        )
        .await;
    assert_eq!(reports.sent().len(), before_reports);
    guard
        .recheck(
            &store,
            || 24,
            Recheck::Retry,
            ready(None::<Book<'_>>),
            &reports,
        )
        .await
        .unwrap();
    assert!(!store.fleet_guard_mark_pending());
    assert!(
        reply
            .as_ref()
            .is_err_and(StoreOpError::is_fleet_guard_mark_unpublished),
        "unexpected recheck outcome: {reply:?}",
    );
    let verified = std::fs::read(&mark_path).unwrap();
    assert_eq!(&unverified[..32], &verified[..32]);
    assert_ne!(&unverified[32..], &verified[32..]);
    assert_eq!(reports.sent().len(), before_reports + 1);
    assert_eq!(
        store
            .fleet_held_record(&record_key(&revoke))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Accepted
    );
}

#[tokio::test]
async fn identical_redelivery_dispatches_only_the_current_answer_once() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };

    let (grant, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&grant, Some(&payload), &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 20, &book, &reports).await,
        applied()
    );
    let revoke = revoke(2, 21, vec![cancel(1)]);
    let removal = signed(&revoke, None, &signer, &secret);
    assert_eq!(
        deliver(&guard, &store, &removal, 22, &book, &reports).await,
        applied()
    );
    let (count, seq) = {
        let sent = reports.sent();
        assert_eq!(sent.len(), 3);
        (sent.len(), sent.last().unwrap().seq)
    };

    let changed = signed(&grant, Some(&payload), &signer, &key(4));
    assert_ne!(changed, bytes);
    assert_eq!(
        guard
            .deliver(&store, &changed, || 23, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("cancelled")
    );
    assert_eq!(reports.sent().len(), count);

    assert_eq!(
        guard
            .deliver(&store, &bytes, || 24, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("cancelled")
    );
    let sent = reports.sent();
    assert_eq!(
        &sent[count..],
        &[FleetReport {
            key: record_key(&grant),
            answer: RecordAnswer {
                state: State::Removed,
                reason: None,
                superseded_by: None
            },
            seq: seq + 1,
        }]
    );
}

#[tokio::test]
async fn identical_redelivery_of_verified_final_answer_dispatches_once() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let (grant, payload) = grant(grant_input(1), 10, 100);
    let bytes = signed(&grant, Some(&payload), &signer, &secret);
    let refusal = answer("window_ended");
    assert_eq!(
        deliver(&guard, &store, &bytes, 101, &book, &reports).await,
        refusal
    );
    assert_eq!(
        store
            .fleet_held_record(&record_key(&grant))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Final
    );

    let changed = signed(&grant, Some(&payload), &signer, &key(4));
    assert_eq!(
        guard
            .deliver(&store, &changed, || 102, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        refusal
    );
    assert_eq!(reports.sent().len(), 1);
    assert_eq!(
        guard
            .deliver(&store, &bytes, || 103, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        refusal
    );
    let sent = reports.sent();
    assert_eq!(
        &sent[1..],
        &[FleetReport {
            key: record_key(&grant),
            answer: refusal,
            seq: 2
        }]
    );
}

fn key_pair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn remember_peer_key(store: &EncryptedStore, box_id: &str, pair: &Ed25519KeyPair) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.reconcile_peer_keys(&[PeerKey {
                box_id: box_id.into(),
                public_key: pair.public_key().as_ref().try_into().unwrap(),
                first_seen_at_ms: 10,
            }])
        })
        .unwrap();
}

fn computer_revoke(id: u8, pair: &Ed25519KeyPair) -> Vec<u8> {
    signed_computer_revoke(id, MACHINE, pair)
}

fn signed_computer_revoke(id: u8, machine: &str, pair: &Ed25519KeyPair) -> Vec<u8> {
    let record = revoke(id, 10, vec![cancel(1)]);
    let signer = Signer::Computer {
        box_id: machine.into(),
    };
    let signature = pair.sign(&records::signing_input(&record, &signer));
    records::encode_container(&record, &signer, signature.as_ref(), None).unwrap()
}

fn watched_book(
    store: &EncryptedStore,
    computer: Option<(&str, &Ed25519KeyPair)>,
    hold: Option<&str>,
) -> WatchedKeyRows {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let rows = computer
        .into_iter()
        .map(|(id, pair)| {
            let mut row = json!({"box_id": id,
                "public_keys_b64url": [URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())]});
            if id != MACHINE {
                row["paired"] = json!(true);
            }
            row
        })
        .collect::<Vec<_>>();
    let value = json!({"box_id": MACHINE, "fleet_id": FLEET, "devices": [],
        "computers": rows, "membership": "M", "hold": hold});
    publish_watch_book(store, &value)
}

fn publish_watch_book(store: &EncryptedStore, value: &Value) -> WatchedKeyRows {
    use crate::store::fleet_guard_state::GuardBook;
    store.start_fleet_guard().unwrap();
    store
        .submit_fleet_guard_book(&GuardBook::decode(value, MACHINE).unwrap(), || {
            store.retry_fleet_guard_mark()
        })
        .unwrap();
    let rows = WatchedKeyRows::decode(value, MACHINE).unwrap();
    rows.record_left_out(store).unwrap();
    rows
}

#[tokio::test]
async fn watched_delivery_waits_for_the_book_of_the_records_fleet() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let pair = key_pair(5);
    let bytes = signed_computer_revoke(2, OTHER, &pair);
    let key = record_key(&revoke(2, 10, vec![cancel(1)]));
    let mut book = json!({"box_id": MACHINE, "fleet_id": FLEET_B, "devices": [],
        "computers": [{"box_id": OTHER, "paired": true,
            "public_keys_b64url": [URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())]}],
        "membership": "M"});

    let other = publish_watch_book(&store, &book);
    let epoch = store.fleet_guard_book_epoch().unwrap();
    assert_eq!(
        guard
            .deliver_watched(&store, &bytes, || 20, Some((epoch, &other)), &reports)
            .await
            .unwrap(),
        answer("keybook_unavailable")
    );

    book["fleet_id"] = json!(FLEET);
    let current = publish_watch_book(&store, &book);
    guard
        .recheck_watched(
            &store,
            || 21,
            Recheck::Retry,
            store
                .fleet_guard_book_epoch()
                .map(|epoch| (epoch, &current)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer,
        applied()
    );
}

#[tokio::test]
async fn watched_delivery_respects_a_removal_recorded_after_the_book() {
    use crate::store::fleet_records::DeviceObservation;

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let public_key = public(&secret, None).public_key;
    let fingerprint = records::fingerprint(&public_key);
    let mut counted = key_snapshot(10);
    counted.devices.devices.push(DeviceObservation {
        device_fingerprint: id(1),
        pairing_id: "fixture-pairing".into(),
        approval_key_fingerprint: fingerprint.clone(),
        approval_public_key: Some(public_key.clone()),
        fleet_records: true,
        fleet_since_ms: 10,
    });
    counted.reconcile_bookkeeping(&store).unwrap();
    let book = publish_watch_book(
        &store,
        &json!({"box_id": MACHINE, "fleet_id": FLEET,
        "computers": [], "membership": "M", "devices": [{"fingerprint": fingerprint,
            "public_key_b64url": URL_SAFE_NO_PAD.encode(public_key), "registered_at_ms": 10}]}),
    );
    let epoch = store.fleet_guard_book_epoch().unwrap();

    for (n, delivered, expected) in [(2, 19, applied()), (3, 21, answer("signer_removed"))] {
        if delivered > 20 {
            // The bookkeeping read observes the removal before it appears in the watch.
            key_snapshot(20).reconcile_bookkeeping(&store).unwrap();
        }
        let (_, bytes) = fixtures::device_grant(grant_input(n), FLEET, 19, 100, &secret);
        assert_eq!(
            guard
                .deliver_watched(&store, &bytes, || delivered, Some((epoch, &book)), &reports)
                .await
                .unwrap(),
            expected,
            "grant delivered at {delivered}"
        );
    }
}

#[tokio::test]
async fn watched_delivery_keeps_a_waiting_historical_signature_while_its_computer_is_named() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let old = key_pair(5);
    let new = key_pair(6);
    remember_peer_key(&store, OTHER, &new);
    let bytes = signed_computer_revoke(2, OTHER, &new);
    let key = record_key(&revoke(2, 10, vec![cancel(1)]));
    let named = watched_book(&store, Some((OTHER, &old)), None);
    let epoch = store.fleet_guard_book_epoch().unwrap();
    assert_eq!(
        guard
            .deliver_watched(&store, &bytes, || 20, Some((epoch, &named)), &reports)
            .await
            .unwrap(),
        answer("signer_unknown")
    );

    let after_expiry = 20 + 91 * 24 * 60 * 60 * 1_000;
    guard
        .recheck_watched(
            &store,
            || after_expiry,
            Recheck::Retry,
            Some((epoch, &named)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store.fleet_held_record(&key).unwrap().map(|row| row.answer),
        Some(answer("signer_unknown")),
        "a named computer can still publish its new key"
    );

    let unnamed = watched_book(&store, None, None);
    guard
        .recheck_watched(
            &store,
            || after_expiry,
            Recheck::Retry,
            store
                .fleet_guard_book_epoch()
                .map(|epoch| (epoch, &unnamed)),
            &reports,
        )
        .await
        .unwrap();
    assert!(store.fleet_held_record(&key).unwrap().is_none());
}

fn waiting_usage(store: &EncryptedStore) -> (i64, i64) {
    store
        .with_fleet_record_read(|tx| tx.waiting_usage())
        .unwrap()
}

#[tokio::test]
async fn watched_delivery_new_peer_key_applies_without_redelivery_and_an_unknown_signer_expires_only_with_a_readable_book(
) {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let old = key_pair(5);
    let new = key_pair(6);
    let bogus = key_pair(7);
    remember_peer_key(&store, OTHER, &new);
    remember_peer_key(&store, FLEET_B, &bogus);
    let bytes = signed_computer_revoke(2, OTHER, &new);
    let forged = signed_computer_revoke(3, OTHER, &bogus);
    let unlisted = signed_computer_revoke(3, FLEET_B, &bogus);
    let first = watched_book(&store, Some((OTHER, &old)), None);
    let epoch = store.fleet_guard_book_epoch().unwrap();
    guard
        .recheck_watched(
            &store,
            || 19,
            Recheck::Retry,
            Some((epoch, &first)),
            &reports,
        )
        .await
        .unwrap();
    store.fleet_guard_rechecked(epoch).unwrap();
    let request = store.fleet_guard_catch_up_request().unwrap().unwrap();
    for (container, code) in [
        (&bytes, "signer_unknown"),
        (&forged, "signature_invalid"),
        (&unlisted, "signer_unknown"),
    ] {
        assert_eq!(
            guard
                .deliver_watched(&store, container, || 20, Some((epoch, &first)), &reports)
                .await
                .unwrap(),
            answer(code)
        );
    }
    store
        .record_fleet_caught_up(Some(FLEET), 22, Some(&request))
        .unwrap();
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(22));
    let revoked = || record_key(&revoke(2, 10, vec![cancel(1)]));
    let unsigned = || record_key(&revoke(3, 10, vec![cancel(1)]));
    let next = watched_book(&store, Some((OTHER, &new)), None);
    guard
        .recheck_watched(
            &store,
            || 21,
            Recheck::Retry,
            store.fleet_guard_book_epoch().map(|epoch| (epoch, &next)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store.fleet_held_record(&revoked()).unwrap().unwrap().answer,
        applied()
    );
    assert_eq!(
        store
            .fleet_held_record(&unsigned())
            .unwrap()
            .unwrap()
            .answer,
        answer("signer_unknown")
    );
    assert_eq!(waiting_usage(&store).0, 1);

    let days = |n: u64| n * 24 * 60 * 60 * 1000;
    let empty = watched_book(&store, None, None);
    let epoch = store.fleet_guard_book_epoch().unwrap();
    guard
        .recheck_watched(
            &store,
            || 19 + days(90),
            Recheck::Retry,
            Some((epoch, &empty)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(waiting_usage(&store).0, 1);
    store.fleet_guard_book_unreadable();
    guard
        .recheck_watched(
            &store,
            || 20 + days(91),
            Recheck::Retry,
            Some((epoch, &empty)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(waiting_usage(&store).0, 1);
    let held = watched_book(&store, None, Some("hold"));
    guard
        .recheck_watched(
            &store,
            || 20 + days(91),
            Recheck::Retry,
            store.fleet_guard_book_epoch().map(|epoch| (epoch, &held)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(waiting_usage(&store).0, 1);
    let empty = watched_book(&store, None, None);
    guard
        .recheck_watched(
            &store,
            || 20 + days(90),
            Recheck::Retry,
            store.fleet_guard_book_epoch().map(|epoch| (epoch, &empty)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(waiting_usage(&store).0, 0);
    assert!(store.fleet_held_record(&unsigned()).unwrap().is_none());
}

#[tokio::test]
async fn watched_delivery_earlier_own_key_survives_restart_but_waits_for_its_key_in_the_book() {
    let (dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    let old = key_pair(6);
    let new = key_pair(7);
    let bytes = computer_revoke(2, &old);
    let incoming = delivery::Delivery::decode(&bytes).unwrap();
    let key = incoming.header.key.clone();
    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state, record, record_digest, machine_id)
         VALUES (?1, 'grant', ?2, 10, 'accepted', ?3, ?4, ?5)",
        rusqlite::params![key.id, FLEET, incoming.raw, key.digest, MACHINE],
    )).unwrap();
    store
        .append_own_fleet_record_key(MACHINE, old.public_key().as_ref())
        .unwrap();
    drop(store);
    let store = reopen(&descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let intent = || {
        conn.query_row(
            "SELECT state FROM fleet_local_revoke_intents WHERE record_id = ?1",
            [&key.id],
            |r| r.get::<_, String>(0),
        )
        .unwrap()
    };
    assert_eq!(
        guard
            .deliver_watched(&store, &bytes, || 20, None, &reports)
            .await
            .unwrap(),
        answer("keybook_unavailable")
    );
    assert_eq!(intent(), "accepted");
    let book = watched_book(&store, Some((MACHINE, &new)), None);
    guard
        .recheck_watched(
            &store,
            || 21,
            Recheck::Retry,
            store.fleet_guard_book_epoch().map(|epoch| (epoch, &book)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer,
        answer("signer_unknown")
    );
    assert_eq!(intent(), "accepted");
    let book = watched_book(&store, Some((MACHINE, &old)), None);
    guard
        .recheck_watched(
            &store,
            || 22,
            Recheck::Retry,
            store.fleet_guard_book_epoch().map(|epoch| (epoch, &book)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .fleet_held_record(&record_key(&revoke(2, 10, vec![cancel(1)])))
            .unwrap()
            .unwrap()
            .answer,
        applied()
    );
    assert_eq!(intent(), "signed");
}

#[test]
fn waiting_capacity_admits_through_each_inclusive_bound_and_rejects_the_next() {
    let setup = [
        (16, 1, 1, true, true),
        (256, 1, 1, false, true),
        (1024, 1, 1, false, false),
        (128, 65_536, 1, false, false),
    ];
    for (count, size, excess, one_record, one_signer) in setup {
        let (_dir, _, store) = rig();
        store
            .with_fleet_record_transaction(|tx| {
                let key = |n: i64| RecordKey {
                    id: if one_record {
                        "reused".into()
                    } else {
                        n.to_string()
                    },
                    digest: "digest".into(),
                };
                let signer = |n: i64| Signer::Computer {
                    box_id: if one_signer {
                        OTHER.into()
                    } else {
                        format!("{n:032x}")
                    },
                };
                for n in 0..count {
                    assert!(tx.track_waiting_container(
                        &key(n),
                        &n.to_string(),
                        &signer(n),
                        size,
                        1,
                        true
                    )?);
                }
                assert_eq!(tx.waiting_usage()?, (count, count * size as i64));
                assert!(tx.track_waiting_container(&key(0), "0", &signer(0), size, 2, true)?);
                assert!(!tx.track_waiting_container(
                    &key(count),
                    "overflow",
                    &signer(count),
                    excess,
                    2,
                    true
                )?);
                tx.note_container_key_checked(&key(0), "0")?;
                assert!(tx.track_waiting_container(
                    &key(count),
                    "overflow",
                    &signer(count),
                    excess,
                    3,
                    true
                )?);
                Ok(())
            })
            .unwrap();
    }
}

#[tokio::test]
async fn watched_delivery_full_record_returns_transient_without_evicting_any_container() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let key = record_key(&revoke(2, 10, vec![cancel(1)]));
    for n in 1..=16 {
        let bytes = signed_computer_revoke(2, OTHER, &key_pair(n));
        assert_eq!(
            guard
                .deliver_watched(&store, &bytes, || 20, None, &reports)
                .await
                .unwrap(),
            answer("keybook_unavailable")
        );
    }
    let bytes = signed_computer_revoke(2, OTHER, &key_pair(17));
    assert!(matches!(
        guard
            .deliver_watched(&store, &bytes, || 20, None, &reports)
            .await,
        Err(StoreOpError::Store(_))
    ));
    assert_eq!(waiting_usage(&store).0, 16);
    assert_eq!(
        store
            .with_fleet_record_read(|tx| tx.containers(&key))
            .unwrap()
            .len(),
        16
    );
    let first = key_pair(1);
    let book = watched_book(&store, Some((OTHER, &first)), None);
    let epoch = store.fleet_guard_book_epoch().unwrap();
    guard
        .recheck_watched(
            &store,
            || 21,
            Recheck::Retry,
            Some((epoch, &book)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(waiting_usage(&store).0, 0);
    assert_eq!(
        guard
            .deliver_watched(&store, &bytes, || 22, Some((epoch, &book)), &reports)
            .await
            .unwrap(),
        applied()
    );
}

async fn deliver_computer_revoke(store: &EncryptedStore, bytes: &[u8], now: u64) -> RecordAnswer {
    let guard = FleetRecordGuard::new(MACHINE.into());
    let book = key_snapshot(now).reconcile(store, &guard).unwrap();
    guard
        .deliver(store, bytes, || now, ready(Some(book)), &Reports::default())
        .await
        .unwrap()
}

#[tokio::test]
async fn own_key_history_verifies_earlier_keys_only_under_the_current_machine() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let current = store.get(RECORD_KEY_ID).unwrap();
    let current =
        ed25519_public_bytes(std::str::from_utf8(current.payload.expose()).unwrap()).unwrap();
    let old = key_pair(7);
    let foreign = key_pair(8);
    let old_public: [u8; 32] = old.public_key().as_ref().try_into().unwrap();
    let foreign_public: [u8; 32] = foreign.public_key().as_ref().try_into().unwrap();
    assert_ne!(old_public, current);
    store
        .append_own_fleet_record_key(MACHINE, &old_public)
        .unwrap();
    store
        .append_own_fleet_record_key(OTHER, &foreign_public)
        .unwrap();

    let guard = FleetRecordGuard::new(MACHINE.into());
    let keys = key_snapshot(20).reconcile(&store, &guard).unwrap();
    assert_eq!(keys.computer(MACHINE), [old_public, current]);
    assert!(keys.computer(OTHER).is_empty());
    assert_eq!(
        deliver_computer_revoke(&store, &computer_revoke(2, &old), 20).await,
        applied()
    );
    assert_eq!(
        deliver_computer_revoke(&store, &computer_revoke(3, &foreign), 21).await,
        answer("signature_invalid")
    );
}

#[tokio::test]
async fn restoring_backup_retains_earlier_own_keys_but_loses_keys_added_after_backup() {
    use crate::recovery::{recover::RecoveryPreflight, RecoveryKey};

    let (dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let retained = key_pair(7);
    let lost = key_pair(8);
    store
        .append_own_fleet_record_key(MACHINE, retained.public_key().as_ref())
        .unwrap();
    let recovery_key = RecoveryKey::new([67; 32]);
    let dir = dir.canonicalize().unwrap();
    store.publish_recovery_wrap(&dir, &recovery_key).unwrap();

    let source = dir.join("store.db");
    let backup = dir.join("before-key.db");
    let busy: i64 = rusqlite::Connection::open(&source)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0);
    std::fs::copy(source, &backup).unwrap();

    store
        .append_own_fleet_record_key(MACHINE, lost.public_key().as_ref())
        .unwrap();
    let lost_revoke = computer_revoke(2, &lost);
    assert_eq!(
        deliver_computer_revoke(&store, &lost_revoke, 20).await,
        applied()
    );
    drop(store);

    let backup_descriptor = StorageDescriptor {
        backend: StorageBackend::Sqlite {
            path: backup.to_str().unwrap().into(),
        },
        ..descriptor
    };
    let (restored, _, _) = RecoveryPreflight::open(&backup_descriptor)
        .unwrap()
        .authenticate(recovery_key)
        .unwrap()
        .commit()
        .unwrap();
    assert_eq!(
        deliver_computer_revoke(&restored, &lost_revoke, 21).await,
        answer("signature_invalid")
    );
    assert_eq!(
        deliver_computer_revoke(&restored, &computer_revoke(3, &retained), 22).await,
        applied()
    );
}
