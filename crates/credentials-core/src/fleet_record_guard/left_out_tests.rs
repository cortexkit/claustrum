//! A device of a class that this version doesn't know is left out of the key book. That is
//! neither a removal of the device nor a reason to miss a removal that it signed.

use std::collections::BTreeSet;

use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;
use crate::store::fleet_records::{DeviceObservation, LeftOut, PeerKey};

fn phone(signer: &SigningKey, since: u64) -> DeviceObservation {
    let public_key = public(signer, None).public_key;
    DeviceObservation {
        device_fingerprint: id(8),
        pairing_id: "pairing".into(),
        approval_key_fingerprint: records::fingerprint(&public_key),
        approval_public_key: Some(public_key),
        fleet_records: true,
        fleet_since_ms: since,
    }
}

fn one(id: Option<String>) -> BTreeSet<Option<String>> {
    BTreeSet::from([id])
}

#[test]
fn a_left_out_device_doesnt_count_but_isnt_removed() {
    let phone_key = key(3);
    let fingerprint = records::fingerprint(&public(&phone_key, None).public_key);
    let book = |store: &EncryptedStore, now: u64, listed: bool, left_out: LeftOut| {
        let mut snapshot = key_snapshot(now);
        if listed {
            snapshot.devices.devices.push(phone(&phone_key, 10));
        }
        snapshot.devices.left_out = left_out;
        snapshot
            .reconcile(store, &FleetRecordGuard::new(MACHINE.into()))
            .unwrap()
            .device(&fingerprint)
    };
    let left_out = |key: Option<&str>| LeftOut {
        approval_keys: one(key.map(Into::into)),
        ..LeftOut::default()
    };
    let states = |store: &EncryptedStore| -> String {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_query("SELECT state FROM fleet_counted_device_keys", [], |r| {
                    r.get(0)
                })
            })
            .unwrap()
    };
    let removed = |store: &EncryptedStore| {
        store
            .with_fleet_record_transaction(|tx| tx.removed_keys())
            .unwrap()
            .len()
    };
    // The vault may be able to read whose key it is, or not.
    for named in [Some(fingerprint.as_str()), None] {
        let (_dir, _, store) = rig();
        assert!(book(&store, 20, true, LeftOut::default()).is_some());
        for now in [30, 31] {
            assert!(book(&store, now, false, left_out(named)).is_none());
            assert_eq!(
                (states(&store).as_str(), removed(&store)),
                ("unreconciled", 0)
            );
        }
        // An update knows the class. The key counts from the same moment as before.
        let again = book(&store, 40, true, LeftOut::default()).unwrap();
        assert_eq!((again.registered_at_ms, again.removed_after), (10, None));
        assert_eq!(states(&store), "counting");
        // Another device that is left out says nothing about this one.
        book(&store, 50, false, left_out(Some(&"0a".repeat(32))));
        assert_eq!(
            (states(&store).as_str(), removed(&store)),
            ("not_counting", 1)
        );
    }
    // A device that is really gone afterwards counts as removed.
    let (_dir, _, store) = rig();
    book(&store, 20, true, LeftOut::default());
    book(&store, 30, false, left_out(None));
    let gone = book(&store, 40, false, LeftOut::default()).unwrap();
    assert_eq!(gone.removed_after, Some(30));
}

/// A removal signed by a left out computer can't be checked. Until it can, the vault doesn't take
/// the fleet's records for complete, or the removed permission would come into effect.
#[tokio::test]
async fn a_removal_by_a_left_out_computer_keeps_the_fleet_paused() {
    let computer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let approver = key(3);
    let box_signer = Signer::Computer {
        box_id: OTHER.into(),
    };
    let snapshot = |now: u64, known: bool, left_out: Option<Option<String>>| {
        let mut snapshot = key_snapshot(now);
        snapshot.devices.devices.push(phone(&approver, 1));
        if known {
            snapshot.paired_boxes.insert(OTHER.into());
            snapshot.peer_versions.push(PeerKey {
                box_id: OTHER.into(),
                public_key: computer.public_key().as_ref().try_into().unwrap(),
                first_seen_at_ms: now,
            });
        }
        snapshot.devices.left_out.computers = left_out.into_iter().collect();
        snapshot
    };
    for (left_out, known_later, bot) in [
        (Some(OTHER.to_owned()), true, answer("cancelled")),
        (None, true, answer("cancelled")),
        // The computer isn't paired any more. Its signature can never count then.
        (Some(OTHER.to_owned()), false, applied()),
    ] {
        let (_dir, descriptor, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                    [FLEET],
                )
            })
            .unwrap();
        let paused = |store: &EncryptedStore| {
            store
                .with_fleet_record_transaction(|tx| tx.fleet_is_paused(FLEET))
                .unwrap()
        };
        let guard = FleetRecordGuard::new(MACHINE.into());
        let (permission, bytes) = fixtures::device_grant(grant_input(1), FLEET, 10, 100, &approver);
        let removal = revoke(2, 11, vec![cancel(1)]);
        let signature = computer.sign(&records::signing_input(&removal, &box_signer));
        let removal =
            records::encode_container(&removal, &box_signer, signature.as_ref(), None).unwrap();
        for (bytes, expected) in [(&bytes, applied()), (&removal, answer("signer_unknown"))] {
            let book = snapshot(20, false, Some(left_out.clone()))
                .reconcile(&store, &guard)
                .unwrap();
            let reply = guard
                .deliver(&store, bytes, || 20, ready(Some(book)), &Reports::default())
                .await
                .unwrap();
            assert_eq!(reply.reason, expected.reason);
        }
        let old_question = store.test_fleet_catch_up_question(FLEET).unwrap();
        assert!(!store
            .record_fleet_caught_up(Some(FLEET), 7, Some(&old_question))
            .unwrap());
        assert!(paused(&store));
        let store = restart(store, &descriptor);
        let recheck = |now: u64, book: FleetKeyBook| {
            guard.recheck(
                &store,
                move || now,
                Recheck::Startup,
                ready(Some(book)),
                NO_REPORTS,
            )
        };
        let still_left_out = snapshot(21, false, Some(left_out.clone()))
            .reconcile(&store, &guard)
            .unwrap();
        recheck(21, still_left_out).await.unwrap();
        let first = store.test_fleet_catch_up_question(FLEET).unwrap();
        assert!(!store
            .record_fleet_caught_up(Some(FLEET), 7, Some(&old_question))
            .unwrap());
        let current = store.fleet_guard_catch_up_request().unwrap().unwrap();
        assert_ne!(first, current, "a name from before restart is unknown");
        assert!(!store
            .record_fleet_caught_up(Some(FLEET), 7, Some(&current))
            .unwrap());
        assert!(paused(&store));
        assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), None);

        let now_known = snapshot(22, known_later, None)
            .reconcile(&store, &guard)
            .unwrap();
        recheck(22, now_known).await.unwrap();
        store
            .fleet_guard_rechecked(store.fleet_guard_book_epoch().unwrap())
            .unwrap();
        assert!(!paused(&store), "the notice that was kept back counts now");
        assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(7));
        assert_eq!(
            store
                .fleet_held_record(&permission)
                .unwrap()
                .unwrap()
                .answer,
            bot
        );
    }
}

struct Ignore;
impl ReportSink for Ignore {
    fn enqueue(&self, _: FleetReport) {}
}
const NO_REPORTS: &Ignore = &Ignore;

/// A removal that waits for another reason holds nothing back, as before.
#[tokio::test]
async fn an_unknown_signer_who_wasnt_left_out_doesnt_keep_the_fleet_paused() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let removal = signed(
        &revoke(2, 11, vec![cancel(1)]),
        None,
        &device(&key(9)),
        &key(9),
    );
    let mut other = key_snapshot(20);
    other.devices.left_out = LeftOut {
        computers: one(None),
        approval_keys: one(Some("0a".repeat(32))),
    };
    let book = other.reconcile(&store, &guard).unwrap();
    guard
        .deliver(&store, &removal, || 20, ready(Some(book)), NO_REPORTS)
        .await
        .unwrap();
    store.fleet_records_caught_up(FLEET, 7).unwrap();
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(7));
}
