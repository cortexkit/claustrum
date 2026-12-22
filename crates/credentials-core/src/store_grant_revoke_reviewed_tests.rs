use super::*;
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
fn pending_replay_keeps_exact_reference_scope_time_and_sibling() {
    let (root, store) = rig("grant-revoke-reviewed-pending", 71);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, ROW_KEY);
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED, ROW_KEY);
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
            crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, NOW as u64)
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
                    .finish_local_fleet_revoke(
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
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED, ROW_KEY);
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
fn conclusively_absent_pair_is_narrowed_only_if_not_newer() {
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
                    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED, ROW_KEY);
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
            assert_eq!(
                narrowed,
                i64::from(accepted_at == REQUESTED),
                "{kind} {accepted_at}"
            );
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

#[test]
fn eligible_newer_pair_never_uses_history_to_remove_it() {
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
            outcome(&confirmed(run(&store, &request, Some(MACHINE), NOW))),
            "kept_regranted"
        );
        assert_eq!(
            count(&store, "SELECT count(*) FROM fleet_local_removals"),
            i64::from(narrowed)
        );
        assert_eq!(
            count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
            0
        );
        assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE suppression OR intent_record_id IS NOT NULL"), 0);
        assert_eq!(
            count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
            0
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
            "invalid-computers" => sql(&store, "UPDATE fleet_accepted_grants SET computers='{'"),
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
    seed_fleet_pair(&store, SIBLING, MACHINE, REQUESTED, ROW_KEY);
    let first = reviewed_request("first", GRANT);
    let second = reviewed_request("second", SIBLING);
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
            crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, NOW as u64)
        })
        .unwrap();
    assert!(effective.is_empty());
}
