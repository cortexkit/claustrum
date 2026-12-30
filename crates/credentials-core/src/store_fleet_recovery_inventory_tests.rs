use super::*;
use crate::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    store::fleet_records::{RecordAnswer, RecordHeader},
    test_support::{
        fleet_records::{grant, grant_input, signed},
        open_ready_sqlite, TestTempDir,
    },
    MasterKey,
};
use cortexkit_fleet_records::{result::State, Cancel, Computers, Revoke, Signer};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use p256::ecdsa::SigningKey;
use serde_json::json;

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const COMPUTER: &str = "cccccccccccccccccccccccccccccccc";
const OTHER: &str = "dddddddddddddddddddddddddddddddd";
const HOLD: &str = "hold-one";

fn rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let dir = TestTempDir::new("fleet-recovery-inventory");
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
    EncryptedStore::migrate_with_key(&open_ready_sqlite(&descriptor).unwrap(), &master).unwrap();
    let store = reopen(&descriptor);
    set_hold(&store, HOLD);
    (dir, descriptor, store)
}

fn reopen(descriptor: &StorageDescriptor) -> EncryptedStore {
    EncryptedStore::open(
        open_ready_sqlite(descriptor).unwrap(),
        MasterKey::from_bytes([61; 32]),
    )
    .unwrap()
}

fn set_hold(store: &EncryptedStore, hold: &str) {
    store.with_fleet_record_transaction(|tx| {
        tx.tx.execute(
            "INSERT INTO fleet_guard_state (singleton, hold, hold_fleet, mark_number) VALUES (1, ?1, ?2, zeroblob(32))
             ON CONFLICT(singleton) DO UPDATE SET hold = excluded.hold, hold_fleet = excluded.hold_fleet",
            params![hold, FLEET],
        )?;
        Ok(())
    }).unwrap();
}

fn revoke(index: u64, computers: Computers) -> Record {
    Record::Revoke(Revoke {
        id: format!("{index:032x}"),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers,
        cancels: vec![Cancel::Grant {
            grant_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            row_key: None,
            action_id: None,
        }],
        issued_at_ms: 10,
    })
}

fn sign(record: &Record, payload: Option<&[u8]>, seed: u8) -> Vec<u8> {
    let key = SigningKey::from_slice(&[seed; 32]).unwrap();
    signed(
        record,
        payload,
        &Signer::Device {
            fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
        },
        &key,
    )
}

fn ordinary(tx: &FleetRecordTransaction<'_, '_>, bytes: &[u8]) -> rusqlite::Result<RecordHeader> {
    let (header, _) = recovery_evidence(bytes, COMPUTER).unwrap();
    tx.hold(
        &header,
        bytes,
        &RecordAnswer {
            state: State::Waiting,
            reason: Some("signer_unknown".into()),
            superseded_by: None,
        },
    )?;
    Ok(header)
}

fn own(tx: &FleetRecordTransaction<'_, '_>, record: &Record, built: bool) -> rusqlite::Result<()> {
    let Record::Revoke(revoke) = record else {
        panic!("expected a removal")
    };
    tx.tx.execute(
        "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state,
         record, record_digest, refused) VALUES (?1, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', ?2, 10, 'refused', ?3, ?4, 1)",
        params![revoke.id, FLEET, built.then(|| record.canonical_bytes().unwrap()),
            built.then(|| record.canonical_digest().unwrap())],
    )?;
    Ok(())
}

fn first(store: &EncryptedStore, now: u64) -> RecoveryInventoryPage {
    store
        .fleet_recovery_inventory(COMPUTER, FLEET, HOLD, None, 1, now)
        .unwrap()
}

fn continuation(page: &RecoveryInventoryPage) -> RecoveryInventoryContinuation<'_> {
    RecoveryInventoryContinuation {
        snapshot: &page.snapshot,
        cursor: page.next_cursor.as_deref().unwrap(),
    }
}

fn next(
    store: &EncryptedStore,
    page: &RecoveryInventoryPage,
    now: u64,
) -> Result<RecoveryInventoryPage, RecoveryInventoryError> {
    store.fleet_recovery_inventory(COMPUTER, FLEET, HOLD, Some(continuation(page)), 1, now)
}

#[test]
fn empty_inventory_and_hold_only_changes() {
    let (_dir, _, store) = rig();
    let empty = first(&store, 10);
    assert!(fixed_hex(&empty.snapshot, 64));
    assert_eq!(
        json!(empty),
        json!({"snapshot": empty.snapshot, "containers_b64url": [], "to_sign": 0})
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('unrelated', 'write', 1)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(first(&store, 30), empty);
    assert_eq!(
        store
            .fleet_recovery_inventory(COMPUTER, FLEET, HOLD, None, 2, 40)
            .unwrap(),
        empty
    );
    set_hold(&store, "hold-two");
    assert_ne!(
        store
            .fleet_recovery_inventory(COMPUTER, FLEET, "hold-two", None, 1, 10)
            .unwrap()
            .snapshot,
        store
            .fleet_recovery_inventory(OTHER, FLEET, "hold-two", None, 1, 10)
            .unwrap()
            .snapshot
    );
    assert_ne!(
        store
            .fleet_recovery_inventory(COMPUTER, FLEET, "hold-two", None, 1, 10)
            .unwrap()
            .snapshot,
        empty.snapshot
    );
}

#[test]
fn continuation_errors_follow_hold_form_registration_snapshot_offset_order() {
    use RecoveryInventoryError::*;

    let (_dir, descriptor, store) = rig();
    let (grant, payload) = grant(
        grant_input("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(), COMPUTER),
        FLEET,
        10,
        20,
    );
    let first_bytes = sign(&revoke(1, Computers::Fleet), None, 61);
    store
        .with_fleet_record_transaction(|tx| {
            ordinary(tx, &sign(&grant, Some(&payload), 61))?;
            ordinary(tx, &first_bytes)?;
            for i in 2..=64 {
                ordinary(tx, &sign(&revoke(i, Computers::Fleet), None, 61))?;
            }
            Ok(())
        })
        .unwrap();
    let page = first(&store, 20);
    assert_eq!(page.containers_b64url.len(), 64);
    assert_eq!(
        page.containers_b64url[0],
        URL_SAFE_NO_PAD.encode(&first_bytes)
    );
    let tail = next(&store, &page, 20).unwrap();
    assert_eq!(
        tail.containers_b64url,
        [URL_SAFE_NO_PAD.encode(sign(&grant, Some(&payload), 61))]
    );
    assert_eq!(tail.snapshot, page.snapshot);
    assert!(tail.next_cursor.is_none());
    let read = |fleet: &str, hold: &str, snapshot: &str, cursor: &str, registration, now| {
        store.fleet_recovery_inventory(
            COMPUTER,
            fleet,
            hold,
            Some(RecoveryInventoryContinuation { snapshot, cursor }),
            registration,
            now,
        )
    };
    let held = store.fleet_held_container_page(0, 20, 1).unwrap()[0]
        .0
        .to_string();
    assert_eq!(
        read(OTHER, HOLD, &page.snapshot, &held, 1, 21),
        Err(HoldUnknown)
    );
    assert_eq!(
        read(FLEET, "unknown", &page.snapshot, &held, 1, 21),
        Err(HoldUnknown)
    );
    assert_eq!(
        read(FLEET, HOLD, &page.snapshot, &held, 2, 21),
        Err(CursorInvalid)
    );
    let cursor = page.next_cursor.as_deref().unwrap();
    assert!(cursor.parse::<i64>().is_err());
    let different = Cursor {
        registration: 1,
        snapshot: EMPTY_SNAPSHOT,
        offset: 64,
    }
    .encode();
    assert_eq!(
        read(FLEET, HOLD, EMPTY_SNAPSHOT, &different, 1, 20),
        Err(SnapshotChanged)
    );
    assert_eq!(
        read(FLEET, HOLD, &page.snapshot, &different, 1, 20),
        Err(CursorInvalid)
    );
    assert_eq!(
        read(FLEET, HOLD, &page.snapshot, &different, 1, 21),
        Err(SnapshotChanged)
    );
    assert_eq!(
        read(FLEET, HOLD, &page.snapshot, cursor, 2, 20),
        Err(SnapshotChanged)
    );
    assert_eq!(next(&store, &page, 21), Err(SnapshotChanged));
    for offset in [0, 65, u64::MAX] {
        let invalid = Cursor {
            registration: 1,
            snapshot: &page.snapshot,
            offset,
        }
        .encode();
        assert_eq!(
            read(FLEET, HOLD, &page.snapshot, &invalid, 1, 20),
            Err(CursorInvalid)
        );
    }
    drop(store);
    let store = reopen(&descriptor);
    assert_eq!(
        store.fleet_recovery_inventory(COMPUTER, FLEET, HOLD, Some(continuation(&page)), 2, 20),
        Err(SnapshotChanged)
    );
    assert_eq!(first(&store, 20).snapshot, page.snapshot);
}

fn retain(
    tx: &FleetRecordTransaction<'_, '_>,
    record: &Record,
    bytes: &[u8],
) -> rusqlite::Result<()> {
    let (header, addressed) = recovery_evidence(bytes, COMPUTER).unwrap();
    assert!(!addressed);
    assert!(tx.retain_verified_signed_return(
        &header,
        &record.canonical_bytes().unwrap(),
        &sha256_hex_of_bytes(bytes),
        bytes
    )?);
    Ok(())
}

#[test]
fn recovery_returns_only_retained_bytes_and_counts_an_own_removal_until_proven() {
    let (_dir, _, store) = rig();
    let foreign = revoke(1, Computers::Fleet);
    let foreign_bytes = sign(&foreign, None, 61);
    let copied = revoke(2, Computers::Listed(vec![OTHER.into()]));
    let copied_bytes = sign(&copied, None, 61);
    store
        .with_fleet_record_transaction(|tx| {
            ordinary(tx, &foreign_bytes)?;
            Ok(())
        })
        .unwrap();
    let only_foreign = first(&store, 10);
    assert_eq!(only_foreign.to_sign, 0);
    assert_eq!(
        only_foreign.containers_b64url,
        [URL_SAFE_NO_PAD.encode(&foreign_bytes)]
    );
    store
        .with_fleet_record_transaction(|tx| own(tx, &copied, false))
        .unwrap();
    let unbuilt = first(&store, 10);
    assert_ne!(unbuilt.snapshot, only_foreign.snapshot);
    assert_eq!(unbuilt.to_sign, 1);
    let canonical = copied.canonical_bytes().unwrap();
    let record_digest = copied.canonical_digest().unwrap();
    let id = format!("{:032x}", 2);
    store.with_fleet_record_transaction(|tx| {
        tx.tx.execute("UPDATE fleet_local_revoke_intents SET record = ?1, record_digest = ?2", params![canonical, record_digest])?;
        tx.tx.execute(
            "INSERT INTO fleet_secret_off_target_revokes (fleet_id, record_id, record_digest, record) VALUES (?1, ?2, ?3, ?4)",
            params![FLEET, id, record_digest, canonical],
        )?;
        tx.tx.execute("INSERT INTO fleet_secret_off_target_containers VALUES (?1, ?2, ?3)",
            params![FLEET, sha256_hex_of_bytes(&copied_bytes), copied_bytes])?;
        Ok(())
    }).unwrap();
    let waiting = first(&store, 10);
    assert_eq!(waiting.to_sign, 1);
    assert_ne!(waiting.snapshot, unbuilt.snapshot);
    assert_eq!(waiting.containers_b64url, only_foreign.containers_b64url);

    let readdressed = revoke(
        2,
        Computers::Listed(vec!["ffffffffffffffffffffffffffffffff".into()]),
    );
    let readdressed_bytes = sign(&readdressed, None, 61);
    store.with_fleet_record_transaction(|tx| {
        tx.tx.execute("UPDATE fleet_local_revoke_intents SET record = ?1, record_digest = ?2, latest_offer_result = 'accepted'",
            params![readdressed.canonical_bytes().unwrap(), readdressed.canonical_digest().unwrap()])?;
        Ok(())
    }).unwrap();
    let rebuilt = first(&store, 10);
    assert_eq!(rebuilt.to_sign, 1);
    assert_ne!(rebuilt.snapshot, waiting.snapshot);
    store
        .finish_local_fleet_revoke_fixture(
            &id,
            crate::store::fleet_records::LocalRevokeSubmission::Refused,
        )
        .unwrap();
    assert_eq!(first(&store, 10), rebuilt);

    store
        .with_fleet_record_transaction(|tx| retain(tx, &readdressed, &readdressed_bytes))
        .unwrap();
    let returned = first(&store, 10);
    assert_eq!(returned.to_sign, 0);
    assert_eq!(
        returned.containers_b64url,
        [
            URL_SAFE_NO_PAD.encode(foreign_bytes),
            URL_SAFE_NO_PAD.encode(readdressed_bytes)
        ]
    );
    assert_ne!(returned.snapshot, rebuilt.snapshot);
    assert_eq!(store.fleet_held_container_page(0, 10, 64).unwrap().len(), 1);
}

#[test]
fn raw_malformed_intent_columns_still_count_and_changed_bytes_change_the_snapshot() {
    let (_dir, _, store) = rig();
    let record = revoke(1, Computers::Fleet);
    let before = sign(&record, None, 61);
    let after = sign(&record, None, 62);
    store.with_fleet_record_transaction(|tx| {
        ordinary(tx, &before)?;
        for id in [&[0xffu8][..], &[0xfeu8][..]] {
            tx.tx.execute("INSERT INTO fleet_local_revoke_intents
                (record_id, grant_id, fleet_id, issued_at_ms, state) VALUES (?1, 'grant', ?2, X'40', 'refused')",
                params![id, FLEET])?;
        }
        Ok(())
    }).unwrap();
    let initial = first(&store, 10);
    assert_eq!(initial.to_sign, 2);
    store
        .with_fleet_record_transaction(|tx| {
            tx.tx.execute(
                "UPDATE fleet_record_containers SET container = ?1, container_hash = ?2",
                params![after, sha256_hex_of_bytes(&after)],
            )?;
            Ok(())
        })
        .unwrap();
    let changed = first(&store, 10);
    assert_eq!(changed.to_sign, initial.to_sign);
    assert_ne!(changed.snapshot, initial.snapshot);
    store.with_fleet_record_transaction(|tx| {
        tx.tx.execute("UPDATE fleet_local_revoke_intents SET issued_at_ms = X'41' WHERE record_id = X'FF'", [])?;
        Ok(())
    }).unwrap();
    let changed_raw = first(&store, 10);
    assert_eq!(changed_raw.to_sign, 2);
    assert_eq!(changed_raw.containers_b64url, changed.containers_b64url);
    assert_ne!(changed_raw.snapshot, changed.snapshot);
}

#[test]
fn a_return_and_a_new_revocation_cannot_mix_snapshot_bytes_and_counts() {
    let (_dir, _, store) = rig();
    let copied = revoke(1, Computers::Listed(vec![OTHER.into()]));
    let bytes = sign(&copied, None, 61);
    store
        .with_fleet_record_transaction(|tx| own(tx, &copied, true))
        .unwrap();

    fn race(
        store: &EncryptedStore,
        write: impl FnOnce(&FleetRecordTransaction<'_, '_>) -> rusqlite::Result<()> + Send,
    ) -> RecoveryInventoryPage {
        use std::{sync::Barrier, thread};

        let before = first(store, 10);
        let read_started = Barrier::new(2);
        let write_started = Barrier::new(2);
        thread::scope(|scope| {
            let (read, write_now) = (&read_started, &write_started);
            let writer = scope.spawn(move || {
                read.wait();
                write_now.wait();
                store.with_fleet_record_transaction(write).unwrap();
            });
            let during = store
                .with_fleet_record_read(|tx| {
                    // Establish the read view before allowing the writer to start its transaction.
                    assert!(StandingHold::read(tx.tx)?.is_some());
                    read_started.wait();
                    write_started.wait();
                    read_inventory::<MAX_ENTRIES>(tx, COMPUTER, FLEET, HOLD, None, 1, 10)
                })
                .unwrap()
                .unwrap();
            assert_eq!(during, before);
            writer.join().unwrap();
        });
        let after = first(store, 10);
        assert_ne!(before.snapshot, after.snapshot);
        after
    }

    let after_return = race(&store, |tx| retain(tx, &copied, &bytes));
    assert_eq!(after_return.to_sign, 0);
    assert_eq!(
        after_return.containers_b64url,
        [URL_SAFE_NO_PAD.encode(bytes)]
    );
    let after_new = race(&store, |tx| own(tx, &revoke(2, Computers::Fleet), false));
    assert_eq!(after_new.to_sign, 1);
    assert_eq!(after_new.containers_b64url, after_return.containers_b64url);
}

#[test]
fn unreadable_evidence_after_the_first_page_never_returns_a_partial_view() {
    let (_dir, _, store) = rig();
    store
        .with_fleet_record_transaction(|tx| {
            for i in 1..=65 {
                ordinary(tx, &sign(&revoke(i, Computers::Fleet), None, 61))?;
            }
            let last = format!("{:032x}", 65);
            tx.tx.execute(
                "UPDATE fleet_record_containers SET container = X'00' WHERE record_id = ?1",
                [last],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.fleet_recovery_inventory(COMPUTER, FLEET, HOLD, None, 1, 10),
        Err(RecoveryInventoryError::StoreError)
    );
}

#[test]
fn pages_do_not_truncate_4097_distinct_removals() {
    let (_dir, _, store) = rig();
    let expected = store
        .with_fleet_record_transaction(|tx| {
            let mut expected = Vec::new();
            for i in (1..=4097).rev() {
                let record = revoke(i, Computers::Fleet);
                let bytes = sign(&record, None, 61);
                ordinary(tx, &bytes)?;
                own(tx, &record, true)?;
                expected.push(URL_SAFE_NO_PAD.encode(bytes));
            }
            Ok(expected)
        })
        .unwrap();
    let mut page = first(&store, 10);
    let snapshot = page.snapshot.clone();
    let mut returned = 0;
    loop {
        assert_eq!(page.snapshot, snapshot);
        assert_eq!(
            page.to_sign, 4097,
            "waiting evidence is not a verified own return"
        );
        let end = returned + page.containers_b64url.len();
        assert_eq!(page.containers_b64url, expected[returned..end]);
        returned = end;
        if page.next_cursor.is_none() {
            break;
        }
        assert_eq!(page.containers_b64url.len(), 64);
        page = next(&store, &page, 10).unwrap();
    }
    assert_eq!(returned, 4097);
}

#[test]
fn wrapped_byte_limit_does_not_skip_the_first_removal_that_did_not_fit() {
    let mut first = Page::new(0, 12345).unwrap();
    let mut second;
    let mut expected = Vec::new();
    for index in 0..40u8 {
        let bytes = vec![index; cortexkit_fleet_records::MAX_CONTAINER_BYTES];
        first.offer::<MAX_ENTRIES>(&bytes);
        expected.push(URL_SAFE_NO_PAD.encode(bytes));
    }
    let first = first.finish(EMPTY_SNAPSHOT.to_owned(), 1).unwrap();
    assert!(first.containers_b64url.len() < MAX_ENTRIES);
    let size =
        |page: &RecoveryInventoryPage| serde_json::to_vec(&json!({"result": page})).unwrap().len();
    assert!(size(&first) <= MAX_WRAPPED_BYTES);
    assert!(size(&first) + expected[0].len() + 3 > MAX_WRAPPED_BYTES);
    let offset = Cursor::parse(first.next_cursor.as_deref().unwrap())
        .unwrap()
        .offset;
    assert_eq!(offset as usize, first.containers_b64url.len());
    second = Page::new(offset, 12345).unwrap();
    for bytes in &expected {
        second.offer::<MAX_ENTRIES>(&URL_SAFE_NO_PAD.decode(bytes).unwrap());
    }
    let second = second.finish(EMPTY_SNAPSHOT.to_owned(), 1).unwrap();
    assert!(second.next_cursor.is_none());
    assert_eq!(
        [first.containers_b64url, second.containers_b64url].concat(),
        expected
    );
}
