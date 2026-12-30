use super::*;
use crate::store::fleet_records::LocalRevokeSubmission;
use cortexkit_fleet_records::{fingerprint, Cancel, Record};
use serde_json::json;

#[path = "store_grant_revoke_recovery_tests.rs"]
mod proof_recovery;

const GRANT: &str = "00000000000000000000000000000001";
const SIBLING: &str = "00000000000000000000000000000002";
const OTHER_FLEET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn reviewed_request<'a>(revoke_id: &'a str, grant: &'a str) -> GrantRevokeRequest<'a> {
    GrantRevokeRequest {
        fleet: Some(ReviewedGrantRevoke {
            grant_id: grant,
            row_key: ROW_KEY,
            fleet_id: None,
        }),
        ..request(revoke_id, ROW_ID)
    }
}

/// A removal of a grant that was accepted after the grant of [`reviewed_request`], so that
/// each of the two requests ends only its own.
fn later_reviewed_request(revoke_id: &str) -> GrantRevokeRequest<'_> {
    GrantRevokeRequest {
        requested_at_ms: REQUESTED + 1,
        ..reviewed_request(revoke_id, SIBLING)
    }
}

fn run(
    store: &EncryptedStore,
    request: &GrantRevokeRequest<'_>,
    machine: Option<&str>,
    now: i64,
) -> GrantRevokeApplication {
    store
        .apply_grant_revoke_at(request, machine, || now, true)
        .unwrap()
}

fn read_intent(store: &EncryptedStore, kind: &str) -> (String, String, Vec<u8>) {
    store
        .with_raw_conn(|db| {
            db.query_row(
        "SELECT record_id, record_digest, record FROM fleet_local_revoke_intents WHERE kind = ?1",
        [kind], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
        })
        .unwrap()
}

fn sql(store: &EncryptedStore, sql: &str) {
    store.with_raw_conn(|db| db.execute_batch(sql)).unwrap();
}

#[test]
fn reviewed_replay_keeps_review_links_for_offering_and_signing_after_queue_completion() {
    use crate::{
        fleet_record_guard::{sign_record, FleetRecordGuard},
        store::fleet_guard_state::GuardBook,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let (_root, store) = rig("grant-revoke-fleet-worker-replay-links", 71);
    name_fleet(&store);
    store.ensure_fleet_keys(NOW).unwrap();
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    assert_eq!(
        run(
            &store,
            &reviewed_request("completed", GRANT),
            Some(MACHINE),
            NOW
        ),
        GrantRevokeApplication::AwaitingProof
    );
    let first = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    store.record_late_revoke_acceptance(&first).unwrap();
    let result = || -> (String, Option<String>, String) {
        store
            .with_raw_conn(|db| {
                db.query_row(
                    "SELECT state, accepted_record_digest, latest_offer_result
                 FROM fleet_local_revoke_intents WHERE record_id = ?1",
                    [&first.record_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
            })
            .unwrap()
    };
    assert_eq!(result(), ("unsent".into(), None, "accepted".into()));
    store
        .finish_local_fleet_revoke(&first, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert_eq!(
        result(),
        (
            "accepted".into(),
            Some(fingerprint(&first.record)),
            "accepted".into()
        )
    );
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());

    let book = GuardBook::decode(
        &json!({"box_id": MACHINE, "fleet_id": FLEET, "devices": [], "computers": [], "hold": "H"}),
        MACHINE,
    )
    .unwrap();
    store.start_fleet_guard().unwrap();
    store
        .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
        .unwrap();
    let replay = || {
        store
            .next_revoke_offer(MACHINE, "", Some((FLEET, Some("H"))), |_, _| true)
            .unwrap()
    };
    assert_eq!(replay().unwrap().record, first.record);
    sql(
        &store,
        "UPDATE fleet_local_revoke_intents SET state = 'signed'",
    );
    let guard = FleetRecordGuard::new(MACHINE.into());
    let sign = || {
        sign_record(
            &store,
            Some(&guard),
            &URL_SAFE_NO_PAD.encode(&first.record),
            NOW as u64,
        )
    };
    assert!(sign().is_ok());

    sql(&store, "DELETE FROM grant_revoke_narrowed_pairs");
    assert!(replay().is_none());
    assert_eq!(sign().unwrap_err().code, "revoke_not_requested");
}

#[test]
fn fleet_worker_skips_corrupt_candidates_and_finalizes_independent_applications() {
    let (root, store) = rig("grant-revoke-fleet-worker-isolation", 71);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
    let first = reviewed_request("first", GRANT);
    let second = later_reviewed_request("second");
    for request in [&first, &second] {
        assert_eq!(
            run(&store, request, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
    }
    let (bad, good): (String, String) = store
        .with_raw_conn(|db| {
            let mut stmt =
                db.prepare("SELECT record_id FROM fleet_local_revoke_intents ORDER BY record_id")?;
            let ids = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((ids[0].clone(), ids[1].clone()))
        })
        .unwrap();
    let bad_bytes = b"not JSON";
    store.with_raw_conn(|db| {
        db.execute("UPDATE fleet_local_revoke_intents SET record = ?2, record_digest = ?3 WHERE record_id = ?1",
            params![bad, bad_bytes, fingerprint(bad_bytes)])?;
        db.execute(
            "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, row_key, fleet_id, issued_at_ms, state)
             VALUES ('00000000000000000000000000000000', X'ff', 'broken', ?1, 1, 'unbuilt')",
            [FLEET],
        )?;
        db.execute(
            "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, row_key, fleet_id, issued_at_ms, state)
             VALUES ('fffffffffffffffffffffffffffffffe', ?1, 'direct', ?2, 1, 'unbuilt')",
            params![GRANT, FLEET],
        )?;
        Ok(())
    }).unwrap();
    let bad_off_target = "00000000000000000000000000000001";
    let good_off_target = "ffffffffffffffffffffffffffffffff";
    store
        .with_fleet_record_transaction(|tx| {
            // Off-target entries do not have a persisted issue-time column to compare.
            tx.queue_off_target_removal(
                FLEET,
                OTHER_MACHINE,
                GRANT,
                Some(ROW_KEY),
                bad_off_target,
                NOW as u64,
            )?;
            tx.queue_off_target_removal(
                FLEET,
                OTHER_MACHINE,
                SIBLING,
                Some(ROW_KEY),
                good_off_target,
                7,
            )
        })
        .unwrap();
    sql(
        &store,
        "UPDATE fleet_secret_off_target_removal_intents SET grant_id = 'wrong'
                 WHERE record_id = '00000000000000000000000000000001'",
    );
    drop(store);

    let store = reopen(&root, 71);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM fleet_local_revoke_intents WHERE typeof(grant_id) = 'blob' AND state = 'unbuilt'"), 1);
    let mut after = String::new();
    let mut candidates = Vec::new();
    while let Some(intent) = store.next_local_fleet_revoke(MACHINE, &after).unwrap() {
        after = intent.record_id;
        candidates.push(after.clone());
    }
    assert_eq!(
        candidates,
        [
            good.clone(),
            "fffffffffffffffffffffffffffffffe".into(),
            good_off_target.into()
        ]
    );
    store
        .finish_local_fleet_revoke_fixture(&good, LocalRevokeSubmission::Accepted)
        .unwrap();
    store.finalize_pending_grant_revokes().unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        1
    );
    let results = [&first, &second].map(|request| run(&store, request, Some(MACHINE), NOW + 100));
    assert!(results.contains(&GrantRevokeApplication::Rejected(
        GrantRevokeRejection::StoreIntegrity
    )));
    assert!(results
        .iter()
        .any(|result| matches!(result, GrantRevokeApplication::Confirmed(_))));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM fleet_local_revoke_intents WHERE state = 'unsent'"
        ),
        2
    );
}

#[test]
fn fleet_worker_finalization_is_idle_until_proof_or_first_terminal_cause() {
    let (_root, store) = rig("grant-revoke-fleet-worker-finalize", 71);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
    let signed = reviewed_request("signed-before-reply", GRANT);
    let switched = later_reviewed_request("switched");
    for request in [&signed, &switched] {
        assert_eq!(
            run(&store, request, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
    }
    let mut writes = store.subscribe_writes();
    store.finalize_pending_grant_revokes().unwrap();
    assert!(!writes.has_changed().unwrap());
    let mut record = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let Record::Revoke(revoke) = Record::decode(&record.record).unwrap() else {
        panic!("expected revoke")
    };
    if !matches!(&revoke.cancels[0], Cancel::Grant { grant_id, .. } if grant_id == GRANT) {
        record = store
            .next_local_fleet_revoke(MACHINE, &record.record_id)
            .unwrap()
            .unwrap();
    }
    store
        .with_fleet_record_transaction(|tx| {
            tx.complete_local_revoke(&record.record_id, &record.record)
        })
        .unwrap();
    store
        .finish_local_fleet_revoke_fixture(&record.record_id, LocalRevokeSubmission::Refused)
        .unwrap();
    store.with_raw_conn(|db| {
        let member = format!("fed-computer:{MACHINE}");
        db.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)", [&member])?;
        for fleet in [FLEET, OTHER_FLEET] {
            db.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                        VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)", params![fleet, member])?;
        }
        Ok(())
    }).unwrap();
    store.fleet_adopt(OTHER_FLEET).unwrap();
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    store.fleet_adopt(FLEET).unwrap();
    store.finalize_pending_grant_revokes().unwrap();
    for (request, field, expected) in [
        (
            &signed,
            "fleet_revoke",
            json!({"id":record.record_id,"digest":fingerprint(&record.record)}),
        ),
        (&switched, "fleet_error", json!({"code":"fleet_changed"})),
    ] {
        let GrantRevokeApplication::Confirmed(confirmation) =
            run(&store, request, Some(MACHINE), NOW + 100)
        else {
            panic!("expected the saved confirmation");
        };
        let body: serde_json::Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(body[field], expected);
        assert_eq!(body["outcome"], "revoked");
        assert_eq!(body["applied_at_ms"], NOW);
    }
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    let _ = writes.borrow_and_update();
    store.finalize_pending_grant_revokes().unwrap();
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn fleet_worker_checks_local_history_before_submitting_a_reviewed_intent() {
    let (root, store) = rig("grant-revoke-fleet-worker-local-history", 71);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
    let blocked = reviewed_request("blocked", GRANT);
    let independent = later_reviewed_request("independent");
    for request in [&blocked, &independent] {
        assert_eq!(
            run(&store, request, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
    }
    let local = "00000000000000000000000000000000";
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(
                FLEET,
                GRANT,
                &[ROW_KEY.into()],
                local.into(),
                Some(MACHINE),
                NOW as u64,
            )
        })
        .unwrap();
    sql(
        &store,
        "UPDATE fleet_local_revoke_intents SET record_digest = 'wrong' WHERE kind = 'local'",
    );
    let independent_id: String = store.with_raw_conn(|db| {
        db.query_row("SELECT intent_record_id FROM grant_revoke_applications WHERE revoke_id = 'independent'", [], |r| r.get(0))
    }).unwrap();
    drop(store);

    let store = reopen(&root, 71);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let next = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(next.record_id, independent_id);
    assert!(store
        .next_local_fleet_revoke(MACHINE, &next.record_id)
        .unwrap()
        .is_none());
    store
        .finish_local_fleet_revoke_fixture(&next.record_id, LocalRevokeSubmission::Accepted)
        .unwrap();
    store.finalize_pending_grant_revokes().unwrap();
    assert_eq!(
        run(&store, &blocked, Some(MACHINE), NOW + 100),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::StoreIntegrity)
    );
    assert!(matches!(
        run(&store, &independent, Some(MACHINE), NOW + 100),
        GrantRevokeApplication::Confirmed(_)
    ));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM fleet_local_revoke_intents WHERE state = 'unsent'"
        ),
        2
    );
}

#[test]
fn pending_replay_keeps_exact_reference_scope_time_and_sibling() {
    let (root, store) = rig("grant-revoke-reviewed-pending", 71);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    // Accepted after the removal was asked for, so it stays.
    seed_fleet_pair(&store, SIBLING, MACHINE, NOW + 600_001, ROW_KEY);
    let request = GrantRevokeRequest {
        requested_at_ms: NOW + 600_000,
        ..reviewed_request("pending", GRANT)
    };
    let audit = store.audit_tip().unwrap();
    assert_eq!(
        store
            .apply_local_grant_revoke(&request, Some(MACHINE))
            .unwrap(),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::FleetUnsupported)
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_applications"),
        0
    );
    assert_eq!(
        run(&store, &request, None, NOW),
        GrantRevokeApplication::AwaitingMachine
    );
    assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE outcome IS NULL AND intent_record_id IS NULL"), 1);
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert_eq!(
        run(&store, &request, Some(MACHINE), NOW),
        GrantRevokeApplication::AwaitingProof
    );
    let saved = read_intent(&store, "reviewed");
    let Record::Revoke(record) = Record::decode(&saved.2).unwrap() else {
        panic!("expected revoke")
    };
    assert_eq!(saved.0.len(), 32);
    assert_eq!(record.id, saved.0);
    assert_eq!(record.fleet_id, FLEET);
    assert_eq!(record.computers, Computers::Listed(vec![MACHINE.into()]));
    assert_eq!(record.issued_at_ms, NOW as u64);
    assert_eq!(
        record.cancels,
        [Cancel::Grant {
            grant_id: GRANT.into(),
            row_key: Some(ROW_KEY.into()),
            action_id: None
        }]
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
    let narrowed = store
        .with_raw_conn(|db| {
            db.query_row(
                "SELECT fleet_id, grant_id, row_key FROM grant_revoke_narrowed_pairs",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
        })
        .unwrap();
    assert_eq!(narrowed, (FLEET.into(), GRANT.into(), ROW_KEY.into()));
    let remaining = store
        .with_fleet_record_read(|tx| {
            crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, None, NOW as u64)
        })
        .unwrap();
    assert_eq!(
        remaining
            .iter()
            .map(|g| g.key.id.as_str())
            .collect::<Vec<_>>(),
        [SIBLING]
    );
    let committed_audit = store.audit_tip().unwrap();
    assert_ne!(committed_audit, audit);
    drop(store);

    let store = reopen(&root, 71);
    assert_eq!(
        run(&store, &request, None, NOW + 5),
        GrantRevokeApplication::AwaitingProof
    );
    assert_eq!(read_intent(&store, "reviewed"), saved);
    assert_eq!(store.audit_tip().unwrap(), committed_audit);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
    assert_eq!(store.with_raw_conn(|db| db.query_row(
        "SELECT outcome, applied_at_ms, intent_record_id, intent_fleet_id, intent_issued_at_ms FROM grant_revoke_applications",
        [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, i64>(4)?)),
    )).unwrap(), ("revoked".into(), NOW, saved.0, FLEET.into(), NOW));
}

#[test]
fn reviewed_local_history_is_valid_and_reuse_prefers_recorded_proof() {
    for (state, expected_proof) in [("unsent", true), ("accepted", false), ("unbuilt", false)] {
        let (_root, store) = rig("grant-revoke-reviewed-reuse", 72);
        name_fleet(&store);
        seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
        // A foreground removal can precede the reviewed request, with no machine ID yet.
        if state == "unbuilt" {
            store
                .with_fleet_record_transaction(|tx| {
                    tx.queue_local_grant_revoke(
                        FLEET,
                        GRANT,
                        &[ROW_KEY.into()],
                        "abc".into(),
                        None,
                        1,
                    )
                })
                .unwrap();
        } else {
            assert_eq!(
                outcome(&apply(&store, &request("local", ROW_ID), Some(MACHINE))),
                "revoked"
            );
            if state == "accepted" {
                store
                    .finish_local_fleet_revoke_fixture(
                        &read_intent(&store, "local").0,
                        crate::store::fleet_records::LocalRevokeSubmission::Accepted,
                    )
                    .unwrap();
            }
        }
        let audit = store.audit_tip().unwrap();
        let first = reviewed_request("reviewed", GRANT);
        assert_eq!(
            run(&store, &first, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
        let saved = read_intent(&store, "reviewed");
        let second = reviewed_request("reuse-pending", GRANT);
        assert_eq!(
            run(&store, &second, Some(MACHINE), NOW + 1),
            GrantRevokeApplication::AwaitingProof
        );
        assert_eq!(
            run(&store, &second, None, NOW + 2),
            GrantRevokeApplication::AwaitingProof
        );
        assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE intent_issued_at_ms < applied_at_ms"), 1);
        sql(
            &store,
            if expected_proof {
                "UPDATE fleet_local_revoke_intents SET state='refused', refusal_cause='signer_refused', accepted_record_digest=record_digest WHERE kind='reviewed'"
            } else {
                "UPDATE fleet_local_revoke_intents SET state='refused', refusal_cause='signer_refused' WHERE kind='reviewed'"
            },
        );
        let third = reviewed_request("reuse-evidence", GRANT);
        let confirmation = confirmed(run(&store, &third, Some(MACHINE), NOW + 3));
        let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        let extension = if expected_proof {
            json!({"fleet_revoke":{"id": saved.0,"digest": saved.1}})
        } else {
            json!({"fleet_error":{"code":"signer_refused"}})
        };
        assert_eq!(body.as_object().unwrap().len(), 5);
        for (field, value) in extension.as_object().unwrap() {
            assert_eq!(&body[field], value);
        }
        assert_eq!(body["outcome"], "not_found");
        assert_eq!(body["applied_at_ms"], NOW + 3);
        assert_eq!(confirmed(run(&store, &third, None, NOW + 4)), confirmation);
        assert_eq!(read_intent(&store, "reviewed"), saved);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM fleet_local_revoke_intents WHERE kind='local'"
            ),
            1
        );
        assert_eq!(store.audit_tip().unwrap(), audit);
    }
}

#[test]
fn absent_pair_marks_only_the_exact_identity_and_replays_unchanged() {
    let (_root, store) = rig("grant-revoke-reviewed-marker", 73);
    name_fleet(&store);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
    let wrong = GrantRevokeRequest {
        grant_id: "fleet:wrong",
        ..reviewed_request("mismatch", GRANT)
    };
    assert_eq!(
        run(&store, &wrong, Some(MACHINE), NOW),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::MismatchedPair)
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_applications"),
        0
    );
    let request = reviewed_request("missing", GRANT);
    store
        .with_raw_conn(|db| {
            db.execute(
                "INSERT INTO first_verified_fleet (grant_id,row_key,fleet_id) VALUES (?1,?2,?3)",
                params![GRANT, ROW_KEY, OTHER_FLEET],
            )
        })
        .unwrap();
    let first = confirmed(run(&store, &request, Some(MACHINE), NOW));
    assert_eq!(outcome(&first), "kept_regranted");
    assert_eq!(store.with_raw_conn(|db| db.query_row(
        "SELECT suppression_fleet_id, reviewed_grant_id, reviewed_row_key FROM grant_revoke_applications WHERE suppression",
        [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
    )).unwrap(), (OTHER_FLEET.into(), GRANT.into(), ROW_KEY.into()));
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, "another-row");
    assert_eq!(confirmed(run(&store, &request, None, NOW + 1)), first);
    let mut wrong_row = reviewed_request("stored-grant-has-no-row", GRANT);
    wrong_row.fleet.as_mut().unwrap().fleet_id = Some(FLEET);
    assert_eq!(
        outcome(&confirmed(run(&store, &wrong_row, Some(MACHINE), NOW))),
        "kept_regranted"
    );
    assert_eq!(store.with_raw_conn(|db| db.query_row(
        "SELECT suppression_fleet_id FROM grant_revoke_applications WHERE revoke_id='stored-grant-has-no-row' AND suppression",
        [], |r| r.get::<_, String>(0),
    )).unwrap(), FLEET);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        2
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );
}

#[test]
fn a_conclusively_absent_pair_is_narrowed_whenever_it_was_accepted() {
    for kind in [
        "previous_machine",
        "previous_fleet",
        "expired",
        "superseded",
    ] {
        for accepted_at in [REQUESTED, REQUESTED + 1] {
            let (_root, store) = rig("grant-revoke-reviewed-absent", 74);
            name_fleet(&store);
            let machine = if kind == "previous_machine" {
                OTHER_MACHINE
            } else {
                MACHINE
            };
            seed_fleet_pair(&store, GRANT, machine, accepted_at, ROW_KEY);
            let mut expected = "not_found";
            match kind {
                "previous_fleet" => {
                    store
                        .with_raw_conn(|db| {
                            db.execute(
                                "UPDATE fleet_accepted_grants SET fleet_id=?1",
                                [OTHER_FLEET],
                            )
                        })
                        .unwrap();
                }
                "expired" => sql(&store, "UPDATE fleet_accepted_grants SET expires_at_ms=1"),
                "superseded" => {
                    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
                    store.with_raw_conn(|db| db.execute("UPDATE fleet_accepted_grants SET replaces=json_array(?1) WHERE grant_id=?2", params![GRANT, SIBLING])).unwrap();
                    expected = "kept_regranted";
                }
                _ => {}
            }
            let request = reviewed_request("absent", GRANT);
            assert_eq!(
                outcome(&confirmed(run(&store, &request, Some(MACHINE), NOW))),
                expected,
                "{kind} {accepted_at}"
            );
            let expected_fleet = if kind == "previous_fleet" {
                OTHER_FLEET
            } else {
                FLEET
            };
            let narrowed = store.with_raw_conn(|db| db.query_row(
                "SELECT count(*) FROM grant_revoke_narrowed_pairs WHERE fleet_id=?1 AND grant_id=?2 AND row_key=?3",
                params![expected_fleet, GRANT, ROW_KEY], |r| r.get::<_, i64>(0),
            )).unwrap();
            assert_eq!(narrowed, 1, "{kind} {accepted_at}");
            assert_eq!(
                count(&store, "SELECT count(*) FROM fleet_local_removals"),
                narrowed
            );
            assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE suppression OR intent_record_id IS NOT NULL"), 0);
            assert_eq!(
                count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
                0
            );
        }
    }
}

fn effective_grants(store: &EncryptedStore) -> Vec<String> {
    store
        .with_fleet_record_read(|tx| {
            crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, None, NOW as u64)
        })
        .unwrap()
        .into_iter()
        .map(|grant| grant.key.id)
        .collect()
}

/// The page shows one row for all grants of a bot in a repository and names the newest. One
/// signed removal ends that grant and each earlier one, whether or not the named grant is
/// still here, and leaves the grant that was accepted after the person asked.
#[test]
fn removing_a_row_ends_every_earlier_grant_of_it_with_one_signed_removal() {
    const NEWER: &str = "00000000000000000000000000000003";
    const UNKNOWN: &str = "00000000000000000000000000000009";
    for (named, ended) in [
        (SIBLING, vec![SIBLING, GRANT]),
        (GRANT, vec![GRANT, SIBLING]),
        (UNKNOWN, vec![SIBLING, GRANT]),
    ] {
        let (root, store) = rig("grant-revoke-reviewed-row", 77);
        name_fleet(&store);
        seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED - 1, ROW_KEY);
        seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED, ROW_KEY);
        seed_fleet_pair(&store, NEWER, MACHINE, REQUESTED + 1, ROW_KEY);
        let request = reviewed_request("row", named);
        assert_eq!(
            run(&store, &request, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
        assert_eq!(effective_grants(&store), [NEWER]);
        let (id, digest, bytes) = read_intent(&store, "reviewed");
        let Record::Revoke(revoke) = Record::decode(&bytes).unwrap() else {
            panic!("expected revoke")
        };
        assert_eq!(revoke.computers, Computers::Listed(vec![MACHINE.into()]));
        assert_eq!(
            revoke.cancels,
            ended
                .iter()
                .map(|&grant_id| Cancel::Grant {
                    grant_id: grant_id.into(),
                    row_key: Some(ROW_KEY.into()),
                    action_id: None,
                })
                .collect::<Vec<_>>(),
            "{named}"
        );
        drop(store);

        let store = reopen(&root, 77);
        assert_eq!(effective_grants(&store), [NEWER]);
        assert_eq!(
            store
                .next_local_fleet_revoke(MACHINE, "")
                .unwrap()
                .unwrap()
                .record_id,
            id
        );
        store
            .finish_local_fleet_revoke_fixture(&id, LocalRevokeSubmission::Accepted)
            .unwrap();
        store.finalize_pending_grant_revokes().unwrap();
        let confirmation = confirmed(run(&store, &request, Some(MACHINE), NOW + 5));
        let body: serde_json::Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(body["outcome"], "revoked");
        assert_eq!(body["fleet_revoke"], json!({"id":id, "digest":digest}));
        assert!(body.get("fleet_error").is_none());

        // The signed removal comes back and takes over from the narrowing of all its grants.
        store
            .with_fleet_record_transaction(|tx| tx.complete_local_revoke(&id, &bytes))
            .unwrap();
        assert_eq!(
            count(&store, "SELECT count(*) FROM fleet_local_removals"),
            0,
            "{named}"
        );
    }
}

/// Without a grant that this computer may sign for, nothing is signed and the answer says so
/// by leaving both fleet members out.
#[test]
fn a_row_of_grants_for_another_computer_id_is_ended_without_a_signed_removal() {
    let (_root, store) = rig("grant-revoke-reviewed-row-unsigned", 78);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, OTHER_MACHINE, REQUESTED, ROW_KEY);
    let request = reviewed_request("unsigned", SIBLING);
    let confirmation = confirmed(run(&store, &request, Some(MACHINE), NOW));
    let body: serde_json::Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(
        body,
        json!({"revoke_id":"unsigned", "grant_id":ROW_ID, "outcome":"revoked", "applied_at_ms":NOW})
    );
    assert_eq!(effective_grants(&store), Vec::<String>::new());
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );
}

/// A clock that was ahead when the permission was accepted can't protect it from a removal
/// that names it.
#[test]
fn a_named_pair_is_removed_although_it_was_accepted_after_the_request() {
    for narrowed in [false, true] {
        let (_root, store) = rig("grant-revoke-reviewed-newer", 75);
        name_fleet(&store);
        seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED + 1, ROW_KEY);
        if narrowed {
            store
                .with_fleet_record_transaction(|tx| tx.narrow_durable_local_pair(GRANT, ROW_KEY))
                .unwrap();
        }
        let request = reviewed_request("newer", GRANT);
        assert_eq!(
            run(&store, &request, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof,
            "a signed removal goes to the other computers"
        );
        assert_eq!(effective_grants(&store), Vec::<String>::new());
        assert_eq!(
            count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
            1
        );
    }
}

#[test]
fn stored_corruption_precedes_time_and_absence_and_never_reserves_a_new_id() {
    use GrantRevokeApplication::Rejected;
    use GrantRevokeRejection::StoreIntegrity;
    for mutation in [
        "invalid-computers",
        "non-listed",
        "bad-digest",
        "acceptance",
        "reviewed-unbuilt",
        "undecodable",
        "wrong-id",
        "extra-cancel",
        "tampered-local",
    ] {
        let (root, store) = rig("grant-revoke-reviewed-corrupt", 76);
        name_fleet(&store);
        seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
        let initial = reviewed_request("initial", GRANT);
        if mutation == "tampered-local" {
            assert_eq!(
                outcome(&apply(&store, &request("direct", ROW_ID), Some(MACHINE))),
                "revoked"
            );
        }
        assert_eq!(
            run(&store, &initial, Some(MACHINE), NOW),
            GrantRevokeApplication::AwaitingProof
        );
        match mutation {
            "invalid-computers" => {}
            "non-listed" => {
                store
                    .with_raw_conn(|db| {
                        db.execute(
                            "UPDATE fleet_accepted_grants SET computers=?1",
                            [serde_json::to_string(&Computers::Fleet).unwrap()],
                        )
                    })
                    .unwrap();
            }
            "bad-digest" => sql(
                &store,
                "UPDATE fleet_local_revoke_intents SET record_digest='wrong'",
            ),
            "acceptance" => sql(
                &store,
                "UPDATE fleet_local_revoke_intents SET accepted_record_digest='wrong'",
            ),
            "reviewed-unbuilt" => {
                sql(
                    &store,
                    "UPDATE fleet_local_revoke_intents SET state='unbuilt', record=NULL,
                     record_digest=NULL, machine_id=NULL, computers=NULL WHERE kind='reviewed'",
                );
                store.prepare_local_fleet_revokes(MACHINE).unwrap();
            }
            "tampered-local" => sql(
                &store,
                "UPDATE fleet_local_revoke_intents SET record_digest='wrong' WHERE kind='local'",
            ),
            _ => {
                let full = read_intent(&store, "reviewed");
                let bytes = if mutation == "undecodable" {
                    b"{\"incomplete\":".to_vec()
                } else {
                    let Record::Revoke(mut revoke) = Record::decode(&full.2).unwrap() else {
                        panic!("expected revoke")
                    };
                    if mutation == "wrong-id" {
                        revoke.id = SIBLING.into();
                    } else {
                        revoke.cancels.push(Cancel::Grant {
                            grant_id: SIBLING.into(),
                            row_key: None,
                            action_id: None,
                        });
                    }
                    Record::Revoke(revoke).canonical_bytes().unwrap()
                };
                store
                    .with_raw_conn(|db| {
                        db.execute(
                            "UPDATE fleet_local_revoke_intents SET record=?1, record_digest=?2",
                            params![bytes, fingerprint(&bytes)],
                        )
                    })
                    .unwrap();
            }
        }
        let audit = store.audit_tip().unwrap();
        drop(store);
        let store = reopen(&root, 76);
        // Opening a grants vault refreshes its inventory and would detect this
        // corruption before the revoke endpoint could see it.
        if mutation == "invalid-computers" {
            sql(&store, "UPDATE fleet_accepted_grants SET computers='{'");
        }
        assert_eq!(
            run(&store, &initial, None, NOW + 1),
            Rejected(StoreIntegrity),
            "{mutation}"
        );
        let mut newer = reviewed_request("new-request", GRANT);
        newer.requested_at_ms = REQUESTED - 1;
        assert_eq!(
            run(&store, &newer, Some(OTHER_MACHINE), NOW + 1),
            Rejected(StoreIntegrity),
            "{mutation}"
        );
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM grant_revoke_applications WHERE revoke_id='new-request'"
            ),
            0
        );
        assert_eq!(store.audit_tip().unwrap(), audit);
    }
}

#[test]
fn pending_linkage_cannot_use_another_valid_intent_from_the_same_instant() {
    let (root, store) = rig("grant-revoke-reviewed-linkage", 77);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED + 1, ROW_KEY);
    let first = reviewed_request("first", GRANT);
    let second = later_reviewed_request("second");
    assert_eq!(
        run(&store, &first, Some(MACHINE), NOW),
        GrantRevokeApplication::AwaitingProof
    );
    assert_eq!(
        run(&store, &second, Some(MACHINE), NOW),
        GrantRevokeApplication::AwaitingProof
    );
    sql(&store, "UPDATE grant_revoke_applications SET intent_record_id=(SELECT intent_record_id FROM grant_revoke_applications WHERE revoke_id='second') WHERE revoke_id='first'");
    drop(store);
    let store = reopen(&root, 77);
    assert_eq!(
        run(&store, &first, None, NOW + 1),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::StoreIntegrity)
    );
    assert_eq!(
        run(&store, &second, None, NOW + 1),
        GrantRevokeApplication::AwaitingProof
    );
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    store.finalize_pending_grant_revokes().unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
}

#[test]
fn reviewed_secret_uses_the_whole_grant_and_its_own_completion_can_discharge_the_narrowing() {
    let (_root, store) = rig("grant-revoke-reviewed-secret", 78);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    // The effect evaluator identifies an accepted secret row by its stored subject.
    sql(
        &store,
        "UPDATE fleet_grant_rows SET subject='{\"kind\":\"secret\",\"id\":\"fixture\"}'",
    );
    let request = reviewed_request("secret", GRANT);
    assert_eq!(
        run(&store, &request, Some(MACHINE), NOW),
        GrantRevokeApplication::AwaitingProof
    );
    let (id, _, bytes) = read_intent(&store, "reviewed");
    let Record::Revoke(revoke) = Record::decode(&bytes).unwrap() else {
        panic!("expected a revoke")
    };
    assert_eq!(
        revoke.cancels,
        [Cancel::Grant {
            grant_id: GRANT.into(),
            row_key: None,
            action_id: None
        }]
    );
    store
        .with_fleet_record_transaction(|tx| tx.complete_local_revoke(&id, &bytes))
        .unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
        1
    );
}

#[test]
fn cleanup_cannot_restore_an_accepted_pair_in_another_fleet() {
    let (_root, store) = rig("grant-revoke-reviewed-cleanup", 79);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    let request = reviewed_request("protected", GRANT);
    assert_eq!(
        run(&store, &request, Some(MACHINE), NOW),
        GrantRevokeApplication::AwaitingProof
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(
                OTHER_FLEET,
                GRANT,
                &[ROW_KEY.into()],
                SIBLING.into(),
                Some(MACHINE),
                NOW as u64,
            )
        })
        .unwrap();
    let (id, _, bytes) = read_intent(&store, "local");
    // Completing a different fleet's intent cannot cancel this accepted record.
    store
        .with_fleet_record_transaction(|tx| tx.complete_local_revoke(&id, &bytes))
        .unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        1
    );
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    let effective = store
        .with_fleet_record_read(|tx| {
            crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, None, NOW as u64)
        })
        .unwrap();
    assert!(effective.is_empty());
}
