use super::*;
use crate::{
    store::{
        fleet_guard_state::GuardBook, fleet_records::LocalRevokeSubmission, sha256_hex_of_bytes,
    },
    test_support::log_capture::CapturedLogs,
};

fn queue_local_offer(
    store: &EncryptedStore,
    fleet_id: &str,
    record_id: &str,
) -> PendingLocalRevoke {
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(fleet_id, &id(40), &[], record_id.into(), Some(MACHINE), 2)
        })
        .unwrap();
    let offer = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(offer.record_id, record_id);
    offer
}

fn local_offer_result(
    store: &EncryptedStore,
    fleet: &str,
    record_id: &str,
) -> (bool, Option<String>) {
    store
        .with_fleet_record_read(|tx| {
            tx.test_query(
                "SELECT refused, latest_offer_result FROM fleet_local_revoke_intents
                 WHERE fleet_id = ?1 AND record_id = ?2",
                params![fleet, record_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

fn submit_removal_book(store: &EncryptedStore, hold: Option<&str>) {
    let mut value = json!({"box_id": MACHINE, "fleet_id": FLEET, "devices": [], "computers": []});
    if let Some(hold) = hold {
        value["hold"] = json!(hold);
    }
    let book = GuardBook::decode(&value, MACHINE).unwrap();
    store.start_fleet_guard().unwrap();
    store
        .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
        .unwrap();
}

#[test]
fn a_removal_offer_read_rejects_the_hold_that_has_ended() {
    let (_dir, _, store) = secret_rig();
    let pending = queue_local_offer(&store, FLEET, &id(41));
    submit_removal_book(&store, Some("held"));
    let (fleet, hold, _) = store.fleet_revoke_scope().unwrap();
    let hold = hold.unwrap();
    assert_eq!(hold.id, "held");
    let read = |hold| {
        store
            .next_revoke_offer(MACHINE, "", Some((&fleet, hold)), |_, _| true)
            .unwrap()
            .map(|offer| offer.record_id)
    };
    assert_eq!(
        read(Some(&hold.id)).as_deref(),
        Some(pending.record_id.as_str())
    );

    submit_removal_book(&store, None);
    assert_eq!(read(Some(&hold.id)), None);
    assert_eq!(read(None).as_deref(), Some(pending.record_id.as_str()));
}

#[test]
fn repeated_offer_reads_warn_only_once_about_the_same_bad_removal() {
    let (_dir, _, store) = secret_rig();
    let pending = queue_local_offer(&store, FLEET, &id(41));
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_local_revoke_intents SET record_digest = 'bad-digest' WHERE record_id = ?1",
                [&pending.record_id],
            )
        })
        .unwrap();

    let logs = CapturedLogs::new();
    logs.during(|| {
        for _ in 0..2 {
            assert!(store
                .next_local_fleet_revoke(MACHINE, "")
                .unwrap()
                .is_none());
        }
    });
    let warnings = logs.lines_where(|line| {
        line.message() == "stored fleet revoke intent could not be processed"
            && line.field("identity") == pending.record_id
    });
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

#[tokio::test]
async fn shown_removal_status_follows_the_readdressed_record_until_its_signed_return() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let (_dir, descriptor, store) = secret_rig();
    store.ensure_fleet_keys(1).unwrap();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let grant = id(40);
    let old = listed_revoke(91, 3, on(&[OTHER]), vec![whole(&grant)]);
    let old_key = record_key(&old);
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_off_target_removal(FLEET, OTHER, &grant, None, &old_key.id, 3)?;
            tx.test_execute(
                "UPDATE fleet_secret_off_target_removal_intents
             SET record_digest = ?1, record = ?2, completed_at_ms = 9, open_request = NULL",
                params![old_key.digest, old.canonical_bytes().unwrap()],
            )?;
            let display = json!({"name":"sample","holder":{"kind":"agent","agent_id":"fixture","workers":false},
                "duration":"permanent","methods":null,"sign_in":false});
            tx.test_execute(
                "INSERT INTO fleet_pending_shown_revokes (fleet_id, grant_id, target_computer_id,
                   pairing_fingerprint, grant_digest, display_json, pressed_at_ms, revoke_id, revoke_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 3, ?7, ?8)",
                params![FLEET, grant, OTHER, "ab".repeat(16), "cd".repeat(32),
                    display.to_string(), old_key.id, old_key.digest],
            )
        })
        .unwrap();
    let status_key = |store: &EncryptedStore| {
        let probes = store.fleet_shown_revoke_probes().unwrap();
        assert_eq!(probes.len(), 1);
        probes.into_iter().next().unwrap().revoke.unwrap()
    };
    assert_eq!(status_key(&store), old_key);
    let hold = "held";
    submit_removal_book(&store, Some(hold));
    assert_eq!(unresolved(&store), 1);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let offer = |store: &EncryptedStore| {
        store
            .next_revoke_offer(MACHINE, "", Some((FLEET, Some(hold))), |_, _| true)
            .unwrap()
            .expect("the completed removal has no retained signature")
    };
    let first = offer(&store);
    assert_ne!(first.record_id, old_key.id);
    let revoke = revoke_record(&first);
    assert_eq!(revoke.computers, Computers::Fleet);
    assert_eq!(revoke.issued_at_ms, 3);
    let new_key = record_key(&Record::Revoke(revoke.clone()));
    assert_eq!(
        status_key(&store),
        new_key,
        "removal status must follow the fleet-wide record instead of waiting on the old one"
    );

    let store = restart(store, &descriptor);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let current = offer(&store);
    assert_eq!(current.record, first.record);
    assert_eq!(status_key(&store), new_key);
    let completed = store
        .with_fleet_record_read(|tx| {
            tx.test_query(
                "SELECT completed_at_ms FROM fleet_secret_off_target_removal_intents",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(completed, 9);
    let signed = sign_record(
        &store,
        Some(&guard),
        &URL_SAFE_NO_PAD.encode(&current.record),
        10,
    )
    .unwrap();
    let container = records::encode_container(
        &Record::Revoke(revoke),
        &signed.signer,
        &URL_SAFE_NO_PAD.decode(signed.signature_b64url).unwrap(),
        None,
    )
    .unwrap();
    let keys = FleetBook {
        device: public(&key(52), None),
        computers: vec![(MACHINE.to_owned(), vault_key(&store))],
    };
    assert_eq!(
        deliver_to(&guard, &store, &container, 10, keys).await,
        applied()
    );
    assert_eq!(unresolved(&store), 0);
    assert!(
        store
            .next_revoke_offer(MACHINE, "", Some((FLEET, Some(hold))), |_, _| true)
            .unwrap()
            .is_none(),
        "the signed return stops offers even while the hold is still standing"
    );
}

#[test]
fn own_revoke_keeps_refusal_history_after_a_later_acceptance() {
    let (_dir, _, store) = secret_rig();
    let offer = queue_local_offer(&store, FLEET, &id(41));
    let result = || local_offer_result(&store, FLEET, &offer.record_id);
    assert_eq!(result(), (false, None));

    for (reply, latest) in [
        (LocalRevokeSubmission::Refused, "refused"),
        (LocalRevokeSubmission::Accepted, "accepted"),
        (LocalRevokeSubmission::Accepted, "accepted"),
    ] {
        store.finish_local_fleet_revoke(&offer, reply).unwrap();
        assert_eq!(result(), (true, Some(latest.into())));
    }
}

#[test]
fn late_own_revoke_reply_cannot_touch_a_reused_record_id_in_another_fleet() {
    let (_dir, _, store) = secret_rig();
    let record_id = id(41);
    let old = queue_local_offer(&store, FLEET, &record_id);

    // Reset clears the old queue, but a sender can still hold its original offer.
    store
        .with_recovery_transaction(|tx| tx.reset_fleet_records(3))
        .unwrap();
    fleet(&store, FLEET_B);
    let current = queue_local_offer(&store, FLEET_B, &record_id);
    assert_ne!(old.record, current.record);

    store
        .finish_local_fleet_revoke(&old, LocalRevokeSubmission::Refused)
        .unwrap();
    assert_eq!(
        local_offer_result(&store, FLEET_B, &record_id),
        (false, None)
    );
    store
        .finish_local_fleet_revoke(&current, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert_eq!(
        local_offer_result(&store, FLEET_B, &record_id),
        (false, Some("accepted".into()))
    );
}

#[test]
fn building_an_unbuilt_own_revoke_includes_every_grant_on_the_intent() {
    let (_dir, _, store) = secret_rig();
    let grants = [id(43), id(44), id(45)];
    let record_id = id(41);
    // Exercise preparation from a stored intent, before a machine or record is attached.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_local_revoke_intents
                    (fleet_id, record_id, grant_id, more_grants, issued_at_ms, state)
                 VALUES (?1, ?2, ?3, ?4, 2, 'unbuilt')",
                params![FLEET, record_id, grants[0], json!(&grants[1..]).to_string()],
            )
        })
        .unwrap();
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let offer = store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .expect("the built revoke must match every grant on the stored intent");
    assert_eq!(offer.record_id, record_id);
    assert_eq!(
        revoke_record(&offer).cancels,
        grants.map(|grant| whole(&grant))
    );
}

#[tokio::test]
async fn signed_own_revoke_return_stores_the_hash_of_its_container_on_the_intent() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let grant = apply_flow(&guard, &store, &versioned("sample", 1), &signer, 2).await;
    assert_eq!(
        store
            .secret_permissions_revoke(&grant.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let offer = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let stored_hash = || -> Option<String> {
        store
            .with_fleet_record_read(|tx| {
                tx.test_query(
                    "SELECT signed_container_hash FROM fleet_local_revoke_intents
                     WHERE fleet_id = ?1 AND record_id = ?2",
                    params![FLEET, offer.record_id],
                    |r| r.get(0),
                )
            })
            .unwrap()
    };
    assert_eq!(stored_hash(), None);

    let bytes = sign_queued(&offer, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            4,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    assert_eq!(stored_hash(), Some(sha256_hex_of_bytes(&bytes)));
}

#[tokio::test]
async fn a_refused_off_target_removal_is_not_reopened_after_its_signed_return() {
    let t = RemovedElsewhere::new().await;
    let (_, store, guard) = &t.here;
    let next = || store.next_local_fleet_revoke(MACHINE, "").unwrap();
    let offer = next().unwrap();
    let bytes = signed_by_vault(guard, store, 4);
    store
        .finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Refused)
        .unwrap();
    assert!(next().is_none());
    assert_eq!(unresolved(store), 1);

    assert_eq!(
        deliver_to(guard, store, &bytes, 5, t.book(true)).await,
        applied()
    );
    assert_eq!(unresolved(store), 0);

    // The grant is already marked removed, so a repeat from its listing would skip
    // the queue. Call the shared queue directly to check that it also refuses to reopen it.
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_off_target_removal(FLEET, OTHER, &t.grant, None, &id(42), 6)
        })
        .unwrap();
    assert!(
        next().is_none(),
        "the signed removal must stay off the queue"
    );
    assert_eq!(off_target_intents(store).len(), 1);
}

#[tokio::test]
async fn off_target_revoke_redelivery_keeps_the_first_completion_time_after_reopening() {
    let t = RemovedElsewhere::new().await;
    let (_, store, guard) = &t.here;
    let next = || store.next_local_fleet_revoke(MACHINE, "").unwrap();
    let offer = next().unwrap();
    let bytes = signed_by_vault(guard, store, 4);
    let completed_at = || -> Option<i64> {
        store
            .with_fleet_record_read(|tx| {
                tx.test_query(
                    "SELECT completed_at_ms FROM fleet_secret_off_target_removal_intents
                     WHERE fleet_id = ?1 AND record_id = ?2",
                    params![FLEET, offer.record_id],
                    |r| r.get(0),
                )
            })
            .unwrap()
    };
    store
        .finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Refused)
        .unwrap();
    assert_eq!(completed_at(), None);
    assert_eq!(
        deliver_to(guard, store, &bytes, 5, t.book(true)).await,
        applied()
    );
    assert_eq!(completed_at(), Some(5));

    // Recovery discards the saved signed revoke but keeps the intent and its history.
    // Without that evidence, a retry opens a new request for the same record.
    store
        .with_recovery_transaction(|tx| tx.reset_fleet_records(6))
        .unwrap();
    assert_eq!(unresolved(store), 1);
    assert_eq!(
        store
            .secret_permissions_revoke(&t.grant, "operator", 7)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    let reopened = next().unwrap();
    assert_eq!(reopened.record_id, offer.record_id);
    assert_eq!(reopened.record, offer.record);

    assert_eq!(
        deliver_to(guard, store, &bytes, 8, t.book(true)).await,
        applied()
    );
    assert!(next().is_none(), "redelivery must close the new request");
    assert_eq!(completed_at(), Some(5));
}
