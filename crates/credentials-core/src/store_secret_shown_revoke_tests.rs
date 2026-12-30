use super::*;
use crate::{
    agent_secret::SecretScope,
    fleet_record_guard::record_shown,
    store::{fleet_records::LocalRevokeSubmission, taxonomy_tests},
    test_support::{fleet_records, secret_page},
};
use cingulate_grant::GrantInput;
use cortexkit_fleet_records::{
    fingerprint, Cancel, Computers, DeviceKey, KeyBook, Kind, Record, Revoke, Signer,
};
use p256::ecdsa::SigningKey;
use std::collections::BTreeSet;

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "00000000000000000000000000000001";
const A: &str = "00000000000000000000000000000002";
const B: &str = "00000000000000000000000000000003";
const FP_A: &str = "11111111111111111111111111111111";
const FP_B: &str = "22222222222222222222222222222222";
const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01";
const ACTOR: &str = "fed-phone:33333333333333333333333333333333";
const NOW: i64 = 20;

fn input(target: &str, name: &str, expiry: Option<i64>) -> GrantInput {
    secret_page::agent_grant_input(
        ID,
        target,
        name,
        &SecretScope::ApiKey {
            host: "api.test".into(),
            location: "header:X-Api-Key".into(),
            path_prefix: None,
        },
        "agent_a",
        expiry.is_none(),
        expiry,
    )
}

fn offer(
    store: &EncryptedStore,
    target: &str,
    name: &str,
    expires: Option<i64>,
    seed: u8,
) -> (ShownRevokeRequest, Vec<u8>) {
    let signer = SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
    let (key, bytes) =
        fleet_records::device_grant(input(target, name, expires), FLEET, 10, 11, &signer);
    record_shown(store, Some(MACHINE), &bytes, 10).unwrap();
    let fp = if target == A { FP_A } else { FP_B };
    (
        ShownRevokeRequest {
            grant_id: key.id,
            record_digest: key.digest,
            computer: format!("fed-computer:{fp}"),
        },
        bytes,
    )
}

fn snapshot(store: &EncryptedStore, r: &ShownRevokeRequest) -> ShownGroup {
    store
        .shown_revoke_group(r, Some(MACHINE), NOW)
        .unwrap()
        .unwrap()
}

fn reply(statuses: &[(&ShownRevokeRequest, ShownStatus)]) -> ShownRevokeReply {
    ShownRevokeReply {
        roster: BTreeMap::from([(A.into(), FP_A.into()), (B.into(), FP_B.into())]),
        statuses: statuses
            .iter()
            .map(|(r, status)| {
                (
                    RecordKey {
                        id: r.grant_id.clone(),
                        digest: r.record_digest.clone(),
                    },
                    status.clone(),
                )
            })
            .collect(),
    }
}

fn apply_at(
    store: &EncryptedStore,
    r: &ShownRevokeRequest,
    evidence: &ShownRevokeEvidence,
    machine: Option<&str>,
    now: i64,
) -> Result<Value, SecretError> {
    store
        .secret_operator_revoke_shown(r, machine, evidence, ACTOR, || now)
        .map_err(|_| SecretError::StoreError)?
}

fn apply(
    store: &EncryptedStore,
    r: &ShownRevokeRequest,
    evidence: &ShownRevokeEvidence,
) -> Result<Value, SecretError> {
    apply_at(store, r, evidence, Some(MACHINE), NOW)
}

fn state(store: &EncryptedStore) -> (i64, i64) {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM fleet_secret_off_target_removal_intents),
                (SELECT count(*) FROM audit_log WHERE op='secret_grant_revoke')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

fn exec(store: &EncryptedStore, sql: &str) {
    store
        .store
        .with_conn_mut(|conn| conn.execute_batch(sql))
        .unwrap();
}

fn applied_a() -> ShownStatus {
    ShownStatus::Applied(FP_A.into())
}

#[test]
fn shown_revoke_pins_reply_precedence_and_no_candidate_changes() {
    let (_root, store) = taxonomy_tests::rig("shown-revoke-precedence", 70);
    secret_page::switched(&store, FLEET, true);
    let (r, _) = offer(&store, A, "first", None, 44);
    let (second, _) = offer(&store, B, "second", None, 45);
    let (third, _) = offer(&store, B, "third", None, 46);
    let found = || Ok(json!({"outcome":"not_found"}));
    let missing = || Err(SecretError::PairingUnavailable);
    let original = snapshot(&store, &r);
    for (requested, sibling, expected) in [
        (ShownStatus::Ended, ShownStatus::Undecided, found()),
        (
            ShownStatus::Undecided,
            ShownStatus::Applied(FP_B.into()),
            missing(),
        ),
        (applied_a(), ShownStatus::Applied(FP_B.into()), found()),
        (applied_a(), ShownStatus::Ended, missing()),
    ] {
        let evidence = ShownRevokeEvidence::Lookup {
            group: snapshot(&store, &r),
            reply: Some(reply(&[
                (&r, requested),
                (&second, sibling),
                (&third, ShownStatus::Undecided),
            ])),
        };
        assert_eq!(apply(&store, &r, &evidence), expected);
    }
    let mut unpaired = reply(&[(&r, ShownStatus::Undecided)]);
    unpaired.roster.remove(A);
    let wrong = ShownRevokeRequest {
        computer: format!("fed-computer:{FP_B}"),
        ..r.clone()
    };
    for (reply, req, expected) in [
        (None, &wrong, missing()),
        (Some(reply(&[(&r, applied_a())])), &wrong, found()),
        (Some(unpaired), &r, found()),
    ] {
        let evidence = ShownRevokeEvidence::Lookup {
            group: snapshot(&store, &r),
            reply,
        };
        assert_eq!(apply(&store, req, &evidence), expected);
    }
    assert_eq!(state(&store), (0, 0));
    assert!(snapshot(&store, &r).same_candidates(&original));
}

#[test]
fn shown_revoke_checks_local_gates_before_and_after_lookup_even_on_failure() {
    let (_root, store) = taxonomy_tests::rig("shown-revoke-gates", 71);
    secret_page::switched(&store, FLEET, true);
    let (r, _) = offer(&store, A, "first", Some(30), 44);
    let found = Ok(json!({"outcome":"not_found"}));
    for (close, open) in [
        ("UPDATE secret_permission_state SET mode='forwarded'", "UPDATE secret_permission_state SET mode='fleet'"),
        ("UPDATE secret_switch_runs SET caught_up_receipt_id=NULL", "UPDATE secret_switch_runs SET caught_up_receipt_id=1"),
        ("UPDATE fleet_paused_fleets SET paused = 1", "UPDATE fleet_paused_fleets SET paused = 0"),
        ("INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)", "DELETE FROM settings WHERE name='fleet.computer_removed_from_account'"),
    ] {
        let good = ShownRevokeEvidence::Lookup { group: snapshot(&store, &r), reply: Some(reply(&[(&r, applied_a())])) };
        let failed = ShownRevokeEvidence::Lookup { group: snapshot(&store, &r), reply: None };
        exec(&store, close);
        assert!(store.shown_revoke_group(&r, Some(MACHINE), NOW).unwrap().is_none(), "{close}");
        assert_eq!(apply(&store, &r, &good), found, "{close}");
        assert_eq!(apply(&store, &r, &failed), found, "{close}");
        exec(&store, open);
        assert_eq!(apply(&store, &r, &ShownRevokeEvidence::NotFound), found);
        assert!(store.shown_revoke_group(&r, Some(MACHINE), NOW).unwrap().is_some());
    }
    let good = ShownRevokeEvidence::Lookup {
        group: snapshot(&store, &r),
        reply: Some(reply(&[(&r, applied_a())])),
    };
    assert!(store.shown_revoke_group(&r, None, NOW).unwrap().is_none());
    assert_eq!(apply_at(&store, &r, &good, None, NOW), found);
    assert_eq!(apply_at(&store, &r, &good, Some(MACHINE), 30), found);
    assert_eq!(state(&store), (0, 0));
}

fn evidence(
    store: &EncryptedStore,
    r: &ShownRevokeRequest,
    statuses: &[(&ShownRevokeRequest, ShownStatus)],
) -> ShownRevokeEvidence {
    ShownRevokeEvidence::Lookup {
        group: snapshot(store, r),
        reply: Some(reply(statuses)),
    }
}

fn drop_candidate(store: &EncryptedStore, r: &ShownRevokeRequest) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.drop_shown_delivery(
                FLEET,
                &RecordKey {
                    id: r.grant_id.clone(),
                    digest: r.record_digest.clone(),
                },
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn shown_revoke_fences_the_requested_instance_and_every_sibling() {
    let (_root, store) = taxonomy_tests::rig("shown-revoke-generation", 72);
    secret_page::switched(&store, FLEET, true);
    let (r, bytes) = offer(&store, A, "first", None, 44);
    let original = evidence(&store, &r, &[(&r, applied_a())]);
    let (sibling, sibling_bytes) = offer(&store, B, "second", None, 45);
    let found = Ok(json!({"outcome":"not_found"}));
    let transient = Err(SecretError::PairingUnavailable);
    assert_eq!(apply(&store, &r, &original), transient);
    let statuses = [(&r, applied_a()), (&sibling, ShownStatus::Ended)];
    let current = evidence(&store, &r, &statuses);
    drop_candidate(&store, &sibling);
    assert_eq!(apply(&store, &r, &current), transient);
    record_shown(&store, Some(MACHINE), &sibling_bytes, 10).unwrap();
    assert_eq!(apply(&store, &r, &current), transient);
    let current = evidence(&store, &r, &statuses);
    let (same, _) = offer(&store, B, "second", None, 46);
    assert_eq!(same, sibling);
    assert_eq!(apply(&store, &r, &current), transient);

    let current = evidence(&store, &r, &statuses);
    drop_candidate(&store, &r);
    assert_eq!(apply(&store, &r, &current), found);
    record_shown(&store, Some(MACHINE), &bytes, 10).unwrap();
    assert_eq!(apply(&store, &r, &current), found);
    let current = evidence(&store, &r, &statuses);
    let (same, _) = offer(&store, A, "first", None, 47);
    assert_eq!(same, r);
    assert_eq!(apply(&store, &r, &current), found);

    let current = evidence(&store, &r, &statuses);
    let signer = snapshot(&store, &r)
        .members()
        .iter()
        .find(|m| m.grant.key.digest == r.record_digest)
        .unwrap()
        .grant
        .signer
        .clone();
    store
        .store
        .with_conn_mut(|conn| {
            conn.execute(
                "INSERT INTO fleet_approver_key_removals VALUES (?1, x'03', 1, 2)",
                [&signer],
            )
        })
        .unwrap();
    assert_eq!(apply(&store, &r, &current), found);
    exec(&store, "DELETE FROM fleet_approver_key_removals");
    let checked = secret_page::keep_inert_copy(&store, FLEET, input(B, "verified", None), 10);
    assert_ne!(checked.digest, r.record_digest);
    assert_eq!(apply(&store, &r, &current), found);
    assert_eq!(state(&store), (0, 0));
}

#[test]
fn shown_revoke_large_group_is_not_queried_and_crossing_the_limit_wins_over_group_change() {
    let (_root, store) = taxonomy_tests::rig("shown-revoke-oversize", 73);
    secret_page::switched(&store, FLEET, true);
    let (r, _) = offer(&store, A, "first", None, 44);
    for n in 1..64 {
        offer(&store, B, &format!("second_{n}"), None, 45);
    }
    let queried = snapshot(&store, &r);
    assert_eq!(queried.members().len(), 64);
    offer(&store, B, "too_many", None, 45);
    assert!(store
        .shown_revoke_group(&r, Some(MACHINE), NOW)
        .unwrap()
        .is_none());
    assert_eq!(
        apply(
            &store,
            &r,
            &ShownRevokeEvidence::Lookup {
                group: queried,
                reply: None
            }
        ),
        Ok(json!({"outcome":"not_found"}))
    );
    assert_eq!(state(&store), (0, 0));
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), NOW as u64).unwrap()[0]
            .members()
            .len(),
        65
    );
}

fn queued(store: &EncryptedStore) -> (String, Vec<u8>, String, Option<String>) {
    store.store.with_conn(|conn| conn.query_row(
        "SELECT record_id, record, target_computer_id, row_key FROM fleet_secret_off_target_removal_intents
         WHERE open_request IS NOT NULL ORDER BY rowid DESC",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )).unwrap()
}

#[tokio::test]
async fn terminal_history_remote_secret_revokes_keep_only_the_checked_permission_words() {
    for shown in [false, true] {
        let (_root, store) = taxonomy_tests::rig("terminal-history-remote-secret", u8::from(shown));
        secret_page::switched(&store, FLEET, true);
        let (r, bytes) = offer(&store, A, "notes-key", None, 44);
        assert_eq!(
            store.secret_permissions_list(None, NOW).unwrap()["grants"],
            json!([])
        );
        assert_eq!(store.terminal_history_end().unwrap(), 0);
        if !shown {
            let key = SigningKey::from_bytes((&[44; 32]).into()).unwrap();
            deliver(&store, &bytes, &key).await;
            assert_eq!(store.terminal_history_end().unwrap(), 0);
        }
        let good = shown.then(|| evidence(&store, &r, &[(&r, applied_a())]));
        let command = || match &good {
            Some(good) => store
                .secret_terminal_revoke_shown(&r, Some(MACHINE), good, "terminal", || NOW)
                .unwrap()
                .unwrap(),
            None => crate::admin_ops::apply_terminal(
                &store,
                crate::admin_ops::AdminOpBody::SecretRevokeGrant {
                    v: 2,
                    request: crate::admin_ops::SecretRevokeGrantRequest::Plain {
                        grant_id: r.grant_id.clone(),
                    },
                },
                "terminal",
                crate::admin_approval::ApprovalContext::Offline,
                None,
                None,
            )
            .unwrap(),
        };
        assert_eq!(command(), json!({"outcome":"revoked"}));
        assert_eq!(command(), json!({"outcome":"revoked"}));
        let report: String = store
            .store
            .with_conn(|conn| {
                let count: i64 =
                    conn.query_row("SELECT count(*) FROM terminal_history_outbox", [], |r| {
                        r.get(0)
                    })?;
                assert_eq!(count, 1);
                conn.query_row("SELECT removed FROM terminal_history_outbox", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert!(!report.contains(A));
        assert!(!report.contains(FP_A));
        let report: Value = serde_json::from_str(&report).unwrap();
        assert_eq!(report["scope"], "all_computers");
        assert_eq!(report["by"], json!({"place":"this_computer"}));
        assert_eq!(
            report["rows"],
            json!([{
                "id":ID, "module":"claustrum", "subject_label":"notes-key", "scope":"api_key",
                "scope_label":"use notes-key on api.test on another computer", "agent_id":"agent_a",
                "holder":{"kind":"agent", "agent_id":"agent_a", "workers": true}, "granted_at_ms":10
            }])
        );
    }
}

#[test]
fn shown_revoke_is_atomic_and_refused_history_does_not_block_another_computer() {
    let (_root, store) = taxonomy_tests::rig("shown-revoke-queue", 74);
    secret_page::switched(&store, FLEET, true);
    let (r, _) = offer(&store, A, "first", None, 44);
    let good = evidence(&store, &r, &[(&r, applied_a())]);
    for table in [
        "fleet_secret_off_target_removal_intents",
        "fleet_pending_shown_revokes",
        "audit_log",
    ] {
        exec(&store, &format!("CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'test write failure'); END;"));
        assert_eq!(apply(&store, &r, &good), Err(SecretError::StoreError));
        assert_eq!(state(&store), (0, 0));
        assert!(store.fleet_shown_revoke_probes().unwrap().is_empty());
        exec(&store, "DROP TRIGGER fail_write");
    }
    let revoked = Ok(json!({"outcome":"revoked"}));
    // Both calls have separate successful observations; neither needs to see the other's reply.
    let first = evidence(&store, &r, &[(&r, applied_a())]);
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            start.wait();
            apply(&store, &r, &first)
        });
        start.wait();
        assert_eq!(apply(&store, &r, &good), revoked);
        assert_eq!(one.join().unwrap(), revoked);
    });
    assert_eq!(apply(&store, &r, &good), revoked);
    assert_eq!(state(&store), (1, 1));
    assert_eq!(store.fleet_shown_revoke_probes().unwrap().len(), 1);
    let (first_id, record, target, row_key) = queued(&store);
    assert_eq!((target.as_str(), row_key), (A, None));
    let Record::Revoke(wire) = Record::decode(&record).unwrap() else {
        panic!("expected a revoke")
    };
    assert_eq!(wire.computers, Computers::Fleet);
    assert_eq!(
        wire.cancels,
        [Cancel::Grant {
            grant_id: ID.into(),
            row_key: None,
            action_id: None
        }]
    );
    let audit = store.store.with_conn(|conn| conn.query_row(
        "SELECT actor, credential_id, payload_hash FROM audit_log WHERE op='secret_grant_revoke'", [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?)),
    )).unwrap();
    let mut expected = Vec::new();
    crate::agent_secret::push_field(&mut expected, b"fleet");
    crate::agent_secret::push_field(&mut expected, ID.as_bytes());
    assert_eq!(
        audit,
        (
            ACTOR.to_owned(),
            None,
            super::super::phone::hex(&payload_hash(&expected))
        )
    );

    let (other, _) = offer(&store, B, "other_version", None, 45);
    let statuses = [
        (&r, ShownStatus::Ended),
        (&other, ShownStatus::Applied(FP_B.into())),
    ];
    let good = evidence(&store, &other, &statuses);
    let page = store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                shown_groups: &[snapshot(&store, &other)],
                shown_statuses: Some(&reply(&statuses).statuses),
                ..FleetPageInputs::default()
            },
            || NOW,
        )
        .unwrap();
    assert_eq!(page["shown_grants"][0]["grant"]["removing"], true);
    assert_eq!(page["shown_grants"][0]["grant"]["removing_since_ms"], NOW);
    assert_eq!(page["shown_grants"][0]["name"], "first");
    assert_eq!(page["shown_grants"][0]["can_revoke"], false);
    // Listing retired the ended sibling; a new request uses the new group.
    assert_eq!(
        apply(&store, &other, &good),
        Err(SecretError::PairingUnavailable)
    );
    let good = evidence(&store, &other, &statuses[1..]);
    assert_eq!(apply(&store, &other, &good), revoked);
    assert_eq!(queued(&store).2, A);
    assert_eq!(state(&store), (1, 1));
    store
        .finish_local_fleet_revoke_fixture(&first_id, LocalRevokeSubmission::Refused)
        .unwrap();
    assert_eq!(state(&store), (1, 1));
    assert!(store.fleet_shown_revoke_probes().unwrap().is_empty());
    let restored = store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                shown_groups: &[snapshot(&store, &other)],
                shown_statuses: Some(&reply(&statuses[1..]).statuses),
                ..Default::default()
            },
            || NOW + 1,
        )
        .unwrap();
    assert_eq!(restored["shown_grants"][0]["can_revoke"], true);
    assert_eq!(apply(&store, &other, &good), revoked);
    assert_eq!(state(&store), (2, 2));
    assert_ne!(queued(&store).0, first_id);
    assert_eq!(queued(&store).2, B);
}

#[test]
fn kept_shown_revocations_expire_or_end_with_the_pairing_or_fleet() {
    const OTHER_FLEET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    for end in ["expiry", "pairing", "fleet"] {
        let (_root, store) = taxonomy_tests::rig("kept-shown-scope", 74);
        if end == "fleet" {
            store.fleet_name_current(OTHER_FLEET).unwrap();
            store
                .seed_agent_move_epoch_for_tests(&format!("fed-computer:{MACHINE}"))
                .unwrap();
        }
        secret_page::switched(&store, FLEET, true);
        let expires = (end == "expiry").then_some(NOW + 100);
        let (r, _) = offer(&store, A, "first", expires, 44);
        let good = evidence(&store, &r, &[(&r, applied_a())]);
        assert_eq!(apply(&store, &r, &good), Ok(json!({"outcome":"revoked"})));
        let kept = |now| store.secret_desktop_list(|| now).unwrap();
        assert_eq!(
            kept(NOW)["shown_grants"][0]["grant"]["removing_since_ms"],
            NOW
        );
        let probes = store.fleet_shown_revoke_probes().unwrap();
        assert_eq!(probes.len(), 1);
        let mut ended = BTreeSet::new();
        let mut roster = reply(&[]).roster;
        let mut now = NOW as u64;
        match end {
            "expiry" => {
                now = expires.unwrap() as u64;
                assert_eq!(
                    kept(now as i64 - 1)["shown_grants"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
            }
            "pairing" => {
                roster.insert(A.into(), FP_B.into());
                ended.insert((A.into(), FP_A.into()));
            }
            "fleet" => {
                let change = store.fleet_adopt(OTHER_FLEET).unwrap();
                assert!(change.adopted);
            }
            _ => unreachable!(),
        }
        store
            .settle_shown_revokes(&probes, Some(&roster), &ended, &BTreeSet::new(), now)
            .unwrap();
        assert!(kept(now as i64).get("shown_grants").is_none());
        let count = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM fleet_pending_shown_revokes",
                    [],
                    |r| r.get::<_, i64>(0),
                )
            })
            .unwrap();
        assert_eq!(count, 0, "{end}");
    }
}

fn checked_cancel(
    store: &EncryptedStore,
    n: u16,
    computers: Computers,
    row_key: Option<String>,
    action_id: Option<String>,
) {
    let id = format!("{n:032x}");
    let bytes = Record::Revoke(Revoke {
        id: id.clone(),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers,
        issued_at_ms: 20,
        cancels: vec![Cancel::Grant {
            grant_id: ID.into(),
            row_key,
            action_id,
        }],
    })
    .canonical_bytes()
    .unwrap();
    let header = crate::store::fleet_records::RecordHeader {
        key: RecordKey {
            id,
            digest: fingerprint(&bytes),
        },
        kind: Kind::Revoke,
        fleet_id: FLEET.into(),
        deliver_until_ms: None,
    };
    store
        .with_fleet_record_transaction(|tx| tx.keep_off_target_revoke(&header, &bytes, 20))
        .unwrap();
}

#[test]
fn shown_revoke_checked_cancel_is_decided_per_member_and_selector() {
    let found = Ok(json!({"outcome":"not_found"}));
    let revoked = Ok(json!({"outcome":"revoked"}));
    for (selector, retire) in [("whole", false), ("row", false), ("action", true)] {
        let (_root, store) = taxonomy_tests::rig("shown-revoke-cancels", 75);
        secret_page::switched(&store, FLEET, true);
        let (r, _) = offer(&store, A, "first", None, 44);
        let (sibling, _) = offer(&store, B, "second", None, 45);
        let group = snapshot(&store, &r);
        let m = &r.member(&group).unwrap().grant;
        let statuses = [(&r, applied_a()), (&sibling, ShownStatus::Ended)];
        checked_cancel(&store, 1, Computers::Listed(vec![B.into()]), None, None);
        checked_cancel(
            &store,
            2,
            Computers::Listed(vec![A.into(), B.into()]),
            None,
            None,
        );
        checked_cancel(
            &store,
            3,
            Computers::Listed(vec![A.into()]),
            Some("0".repeat(64)),
            None,
        );
        let good = evidence(&store, &r, &statuses);
        assert_eq!(apply(&store, &r, &good), revoked);
        let (revoke_id, _, _, _) = queued(&store);
        store
            .finish_local_fleet_revoke_fixture(&revoke_id, LocalRevokeSubmission::Refused)
            .unwrap();
        if retire {
            let page = store
                .secret_desktop_list_with(
                    FleetPageInputs {
                        machine: Some(MACHINE),
                        shown_groups: &[snapshot(&store, &r)],
                        shown_statuses: Some(&reply(&statuses).statuses),
                        ..FleetPageInputs::default()
                    },
                    || NOW,
                )
                .unwrap();
            assert_eq!(
                page["shown_grants"][0]["grant"]["record_digest"],
                r.record_digest
            );
            let fresh = evidence(&store, &r, &statuses[..1]);
            assert_eq!(apply(&store, &r, &fresh), revoked);
        }
        let (row, action) = match selector {
            "row" => (Some(m.row_key.clone()), None),
            "action" => (None, Some(m.action_id.clone())),
            _ => (None, None),
        };
        let before = state(&store);
        let fresh = evidence(&store, &r, &statuses);
        checked_cancel(&store, 4, Computers::Listed(vec![A.into()]), row, action);
        assert!(store
            .shown_revoke_group(&r, Some(MACHINE), NOW)
            .unwrap()
            .is_none());
        assert_eq!(apply(&store, &r, &fresh), found);
        assert_eq!(state(&store), before);
    }
}

struct Book(DeviceKey);
impl KeyBook for Book {
    fn device(&self, claimed: &str) -> Option<DeviceKey> {
        (claimed == fingerprint(&self.0.public_key)).then(|| self.0.clone())
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

struct NoReports;
impl crate::fleet_record_guard::ReportSink for NoReports {
    fn enqueue(&self, _: crate::fleet_record_guard::FleetReport) {}
}

async fn deliver(store: &EncryptedStore, bytes: &[u8], key: &SigningKey) {
    let book = Book(DeviceKey {
        public_key: key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        registered_at_ms: 0,
        removed_after: None,
    });
    crate::fleet_record_guard::FleetRecordGuard::new(MACHINE.into())
        .deliver(
            store,
            bytes,
            || 20,
            std::future::ready(Some(book)),
            &NoReports,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn refused_shown_revoke_reopens_the_same_record_and_clears_on_confirmation() {
    let (_root, store) = taxonomy_tests::rig("refused-shown-retry", 76);
    secret_page::switched(&store, FLEET, true);
    let (request, _) = offer(&store, A, "first", None, 44);
    let statuses = [(&request, applied_a())];
    let good = evidence(&store, &request, &statuses);
    let revoked = Ok(json!({"outcome":"revoked"}));
    assert_eq!(apply(&store, &request, &good), revoked);
    let first = store
        .fleet_shown_revoke_probes()
        .unwrap()
        .remove(0)
        .revoke
        .unwrap();
    let first_offer = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(first_offer.record_id, first.id);
    store
        .finish_local_fleet_revoke(&first_offer, LocalRevokeSubmission::Refused)
        .unwrap();
    assert_eq!(state(&store), (1, 1));
    assert!(store.fleet_shown_revoke_probes().unwrap().is_empty());
    let page = store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                shown_groups: &[snapshot(&store, &request)],
                shown_statuses: Some(&reply(&statuses).statuses),
                ..Default::default()
            },
            || NOW + 1,
        )
        .unwrap();
    assert_eq!(page["shown_grants"][0]["can_revoke"], true);

    assert_eq!(apply(&store, &request, &good), revoked);
    let retry = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(retry.record_id, first.id);
    assert_eq!(retry.record, first_offer.record);
    assert_eq!(state(&store), (1, 2));
    // A reply from the original request must not remove the marker for its retry.
    store
        .finish_local_fleet_revoke(&first_offer, LocalRevokeSubmission::Refused)
        .unwrap();
    let probes = store.fleet_shown_revoke_probes().unwrap();
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].revoke.as_ref(), Some(&first));
    store
        .finish_local_fleet_revoke(&retry, LocalRevokeSubmission::Accepted)
        .unwrap();
    store
        .settle_shown_revokes(
            &probes,
            Some(&reply(&[]).roster),
            &BTreeSet::new(),
            &BTreeSet::from([(A.into(), first)]),
            21,
        )
        .unwrap();
    assert!(store.fleet_shown_revoke_probes().unwrap()[0]
        .revoke
        .is_none());

    let signer = SigningKey::from_bytes((&[47; 32]).into()).unwrap();
    let identity = Signer::Device {
        fingerprint: fingerprint(signer.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signed = fleet_records::signed(
        &Record::decode(&retry.record).unwrap(),
        None,
        &identity,
        &signer,
    );
    for _ in 0..2 {
        deliver(&store, &signed, &signer).await;
        assert!(store.fleet_shown_revoke_probes().unwrap().is_empty());
        store
            .store
            .with_conn(|conn| {
                let finished: (bool, bool, bool) = conn.query_row(
                    "SELECT refused, open_request IS NULL, completed_at_ms IS NOT NULL
                 FROM fleet_secret_off_target_removal_intents",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                assert_eq!(finished, (true, true, true));
                Ok(())
            })
            .unwrap();
    }
}

#[tokio::test]
async fn racing_confirmations_survive_restart_before_signed_delivery() {
    let (root, store) = taxonomy_tests::rig("confirmed-shown-restart", 76);
    secret_page::switched(&store, FLEET, true);
    let (request, offer_bytes) = offer(&store, A, "first", None, 44);
    let good = evidence(&store, &request, &[(&request, applied_a())]);
    assert_eq!(
        apply(&store, &request, &good),
        Ok(json!({"outcome":"revoked"}))
    );
    let probes = store.fleet_shown_revoke_probes().unwrap();
    let key = probes[0].revoke.as_ref().unwrap();
    let exact = BTreeSet::from([(A.to_owned(), key.clone())]);
    let wrong = [
        (
            reply(&[]).roster,
            BTreeSet::from([(
                A.into(),
                RecordKey {
                    id: request.grant_id.clone(),
                    digest: request.record_digest.clone(),
                },
            )]),
        ),
        (
            reply(&[]).roster,
            BTreeSet::from([(
                A.into(),
                RecordKey {
                    id: "other".into(),
                    digest: key.digest.clone(),
                },
            )]),
        ),
        (BTreeMap::from([(A.into(), FP_B.into())]), exact.clone()),
    ];
    for (roster, applied) in wrong {
        store
            .settle_shown_revokes(&probes, Some(&roster), &BTreeSet::new(), &applied, 21)
            .unwrap();
        assert_eq!(
            store.secret_desktop_list(|| 21).unwrap()["shown_grants"][0]["grant"]
                ["removing_since_ms"],
            NOW
        );
    }
    let roster = reply(&[]).roster;
    exec(
        &store,
        "CREATE TABLE test_confirmations (at_ms INTEGER);
         CREATE TRIGGER count_confirmation AFTER UPDATE ON fleet_pending_shown_revokes
         WHEN NEW.confirmed_at_ms IS NOT NULL
         BEGIN INSERT INTO test_confirmations VALUES (NEW.confirmed_at_ms); END;",
    );
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let settle = || {
            start.wait();
            store
                .settle_shown_revokes(&probes, Some(&roster), &BTreeSet::new(), &exact, 22)
                .unwrap();
        };
        let other = scope.spawn(settle);
        settle();
        other.join().unwrap();
    });
    let confirmations = store
        .store
        .with_conn(|conn| {
            conn.query_row("SELECT count(*) FROM test_confirmations", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .unwrap();
    assert_eq!(confirmations, 1);
    let state = |store: &EncryptedStore| {
        store.store.with_conn(|conn| conn.query_row(
        "SELECT pressed_at_ms IS NULL AND grant_digest IS NULL AND display_json IS NULL
                AND expires_at_ms IS NULL AND revoke_id IS NULL AND revoke_digest IS NULL,
                confirmed_at_ms, (SELECT completed_at_ms IS NULL FROM fleet_secret_off_target_removal_intents)
         FROM fleet_pending_shown_revokes",
        [], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?, r.get::<_, bool>(2)?)),
    )).unwrap()
    };
    assert_eq!(state(&store), (true, 22, true));
    let (_, queued_bytes, _, _) = queued(&store);
    let path = root.join("confirmed-copy.db");
    store
        .store
        .with_conn(|conn| conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()]))
        .unwrap();
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    let reopened = EncryptedStore::open(
        crate::test_support::open_ready_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([76; 32]),
    )
    .unwrap();
    assert_eq!(state(&reopened), (true, 22, true));
    record_shown(&reopened, Some(MACHINE), &offer_bytes, 23).unwrap();
    let page = reopened
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                shown_groups: &reopened.fleet_shown_groups(Some(MACHINE), 23).unwrap(),
                shown_statuses: Some(&reply(&[(&request, applied_a())]).statuses),
                ..Default::default()
            },
            || 23,
        )
        .unwrap();
    assert!(page.get("shown_grants").is_none());
    assert!(reopened
        .shown_revoke_group(&request, Some(MACHINE), 23)
        .unwrap()
        .is_none());

    let signer = SigningKey::from_bytes((&[47; 32]).into()).unwrap();
    let identity = Signer::Device {
        fingerprint: fingerprint(signer.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signed = fleet_records::signed(
        &Record::decode(&queued_bytes).unwrap(),
        None,
        &identity,
        &signer,
    );
    deliver(&reopened, &signed, &signer).await;
    assert!(reopened.fleet_shown_revoke_probes().unwrap().is_empty());
    assert!(reopened
        .shown_revoke_group(&request, Some(MACHINE), 23)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn shown_revoke_and_checked_delivery_precedence_in_both_orders() {
    let key = SigningKey::from_bytes((&[44; 32]).into()).unwrap();
    let revoke_key = SigningKey::from_bytes((&[47; 32]).into()).unwrap();
    let revoke_signer = Signer::Device {
        fingerprint: fingerprint(
            revoke_key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        ),
    };
    let found = Ok(json!({"outcome":"not_found"}));
    let revoked = Ok(json!({"outcome":"revoked"}));
    for revoke_before_delivery in [false, true] {
        let (_root, store) = taxonomy_tests::rig("shown-revoke-delivery", 76);
        secret_page::switched(&store, FLEET, true);
        let (r, bytes) = offer(&store, A, "first", None, 44);
        let good = evidence(&store, &r, &[(&r, applied_a())]);
        assert_eq!(apply(&store, &r, &good), revoked);
        let (_, queued_bytes, _, _) = queued(&store);
        let record = Record::decode(&queued_bytes).unwrap();
        let signed_revoke = fleet_records::signed(&record, None, &revoke_signer, &revoke_key);
        if revoke_before_delivery {
            deliver(&store, &signed_revoke, &revoke_key).await;
        }
        deliver(&store, &bytes, &key).await;
        assert_eq!(apply(&store, &r, &good), found);
        if !revoke_before_delivery {
            deliver(&store, &signed_revoke, &revoke_key).await;
        }
        let (late, _) = offer(&store, B, "late_version", None, 48);
        let groups = store.fleet_shown_groups(Some(MACHINE), NOW as u64).unwrap();
        assert!(groups[0].members().iter().all(|m| !m.locally_eligible));
        assert!(store
            .shown_revoke_group(&late, Some(MACHINE), NOW)
            .unwrap()
            .is_none());
        assert_eq!(state(&store), (1, 1));
        assert!(!store
            .store
            .with_conn(|conn| conn.query_row(
                "SELECT completed_at_ms IS NULL FROM fleet_secret_off_target_removal_intents",
                [],
                |r| r.get::<_, bool>(0)
            ))
            .unwrap());
    }

    let (_root, store) = taxonomy_tests::rig("shown-delivery-before-fence", 77);
    secret_page::switched(&store, FLEET, true);
    let (r, bytes) = offer(&store, A, "first", None, 44);
    let good = evidence(&store, &r, &[(&r, applied_a())]);
    deliver(&store, &bytes, &key).await;
    assert_eq!(apply(&store, &r, &good), found);
    assert_eq!(state(&store), (0, 0));
    assert_eq!(store.fleet_secret_inert_listing().unwrap().copies.len(), 1);
}
