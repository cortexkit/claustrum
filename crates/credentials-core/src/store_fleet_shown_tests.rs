use cortexkit_fleet_records::{Cancel, Computers, Kind, Record, Revoke, Signer};
use rusqlite::params;

use super::*;
use crate::{
    audit::{AuditCtx, AuditOp},
    fleet::FleetError,
    store::{
        fleet_records::{RecordAnswer, RecordHeader},
        taxonomy_tests,
    },
    test_support::secret_page,
};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_FLEET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MACHINE: &str = "00000000000000000000000000000001";
const TARGET: &str = "00000000000000000000000000000002";
const THIRD: &str = "00000000000000000000000000000003";

fn applied() -> ShownStatus {
    ShownStatus::Applied("1234567890abcdef1234567890abcdef".into())
}

fn grant(id: usize, digest: usize) -> ShownGrant {
    ShownGrant {
        history_row: None,
        fleet: FLEET.into(),
        key: RecordKey {
            id: format!("{id:032x}"),
            digest: format!("{digest:064x}"),
        },
        target: TARGET.into(),
        signer: "f".repeat(64),
        issued_at_ms: 10,
        expires_at_ms: None,
        name: "test-key".into(),
        row_key: "e".repeat(64),
        action_id: "use".into(),
        holder: ShownHolder::Agent {
            agent_id: "agent_example_a".into(),
            workers: false,
        },
        methods: None,
        sign_in: false,
    }
}

fn size(p: &ShownProjection) -> usize {
    p.groups.values().map(BTreeMap::len).sum()
}

#[test]
fn shown_projection_caps_256_records_and_evicts_whole_ids_in_both_arrival_orders() {
    for digests in [[0, 1], [1, 0]] {
        let mut p = ShownProjection::default();
        for id in (2..=254).rev() {
            p.insert(grant(id, 0));
        }
        for digest in digests {
            p.insert(grant(1, digest));
        }
        assert_eq!(size(&p), 255);
        let ranked = p.groups(FLEET);
        assert_eq!(
            ranked
                .last()
                .unwrap()
                .iter()
                .map(|g| &g.key)
                .collect::<Vec<_>>(),
            [&grant(1, 1).key, &grant(1, 0).key]
        );
        p.insert(grant(255, 0));
        assert_eq!(size(&p), 256);
        assert_eq!(p.groups(FLEET)[0][0].key, grant(255, 0).key);
        p.insert(grant(256, 0));
        assert_eq!(size(&p), 255);
        assert!(p
            .groups(FLEET)
            .iter()
            .flatten()
            .all(|member| member.key.id != grant(1, 0).key.id));
    }
    let mut p = ShownProjection::default();
    for digest in 0..256 {
        p.insert(grant(1, digest));
    }
    assert_eq!(size(&p), 256);
    p.insert(grant(1, 256));
    assert_eq!(size(&p), 0);

    // A group is ranked by its newest member, even when its sibling is older than every ID.
    for id in 1..=254 {
        p.insert(grant(id, 0));
    }
    let mut oldest = grant(1, 1);
    oldest.issued_at_ms = 9;
    let mut newest = grant(1, 2);
    newest.issued_at_ms = 11;
    p.insert(oldest);
    p.insert(newest);
    p.insert(grant(255, 0));
    let ranked = p.groups(FLEET);
    assert_eq!(ranked[0].len(), 3);
    assert_eq!(ranked[0][0].key, grant(1, 2).key);
    assert!(!ranked.iter().flatten().any(|g| g.key == grant(2, 0).key));
}

#[test]
fn shown_groups_of_64_fit_while_65_do_not_split_or_hide_other_ids() {
    let (_root, store) = taxonomy_tests::rig("shown-group-bounds", 41);
    secret_page::switched(&store, FLEET, true);
    store.keep_shown(grant(1, 0), MACHINE).unwrap();
    for digest in 0..64 {
        let mut g = grant(2, digest);
        // Local expiry cannot split the group or make it fit.
        g.expires_at_ms = (digest == 0).then_some(20);
        store.keep_shown(g, MACHINE).unwrap();
    }
    let before = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(before[0].members().len(), 64);
    assert!(before[0].can_query());
    assert!(before[1].can_query());
    store.keep_shown(grant(2, 64), MACHINE).unwrap();
    let after = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(after[0].members().len(), 65);
    assert_eq!(
        after[0]
            .members()
            .iter()
            .filter(|m| m.locally_eligible)
            .count(),
        64
    );
    assert!(!after[0].can_query());
    let mut ended: BTreeMap<_, _> = after[0]
        .members()
        .iter()
        .map(|m| (m.grant.key.clone(), ShownStatus::Ended))
        .collect();
    ended.insert(grant(2, 1).key, applied());
    assert!(after[0].applied_member(&ended).is_none());
    assert!(after[1].can_query());
    assert!(after[1].same_candidates(&before[1]));
}

#[test]
fn shown_status_needs_one_applied_and_all_other_digests_ended() {
    let (_root, store) = taxonomy_tests::rig("shown-conflict", 42);
    secret_page::switched(&store, FLEET, true);
    store.keep_shown(grant(1, 1), MACHINE).unwrap();
    let mut sibling = grant(1, 2);
    sibling.expires_at_ms = Some(20);
    sibling.target = THIRD.into();
    store.keep_shown(sibling, MACHINE).unwrap();
    let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    let group = &groups[0];
    assert!(!group.members()[0].locally_eligible);
    assert!(group.members()[1].locally_eligible);
    let mut evidence = BTreeMap::from([(grant(1, 1).key, applied())]);
    assert!(group.applied_member(&evidence).is_none());
    for status in [ShownStatus::Undecided, applied()] {
        evidence.insert(grant(1, 2).key, status);
        assert!(group.applied_member(&evidence).is_none());
    }
    evidence.insert(grant(1, 2).key, ShownStatus::Ended);
    assert_eq!(
        group.applied_member(&evidence).unwrap().grant.key,
        grant(1, 1).key
    );
}

#[test]
fn shown_group_identity_checks_every_digest_and_each_insertion() {
    let (_root, store) = taxonomy_tests::rig("shown-instance", 43);
    secret_page::switched(&store, FLEET, true);
    let read = || {
        store
            .fleet_shown_groups(Some(MACHINE), 20)
            .unwrap()
            .remove(0)
    };
    store.keep_shown(grant(1, 1), MACHINE).unwrap();
    store.keep_shown(grant(1, 2), MACHINE).unwrap();
    let old = read();
    store.keep_shown(grant(1, 2), MACHINE).unwrap();
    assert!(read().same_candidates(&old));

    let mut new_signer = grant(1, 2);
    new_signer.signer = "a".repeat(64);
    store.keep_shown(new_signer, MACHINE).unwrap();
    let replaced = read();
    assert_eq!(replaced.members()[0].grant.key, old.members()[0].grant.key);
    assert!(!replaced.same_candidates(&old));
    assert!(Arc::ptr_eq(
        &replaced.members()[1].grant,
        &old.members()[1].grant
    ));

    store
        .with_fleet_record_transaction(|tx| {
            tx.drop_shown_delivery(FLEET, &grant(1, 1).key);
            Ok(())
        })
        .unwrap();
    store.keep_shown(grant(1, 1), MACHINE).unwrap();
    assert!(!read().same_candidates(&replaced));
}

#[test]
fn shown_list_never_retires_an_ended_member_of_a_changed_group() {
    use crate::store::FleetPageInputs;

    for replace_requested in [false, true] {
        let (_root, store) = taxonomy_tests::rig("shown-retirement-race", 53);
        secret_page::switched(&store, FLEET, true);
        for id in 1..=2 {
            store.keep_shown(grant(id, 1), MACHINE).unwrap();
        }
        store.keep_shown(grant(1, 2), MACHINE).unwrap();
        let old = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
        if replace_requested {
            let mut replacement = grant(1, 1);
            replacement.signer = "a".repeat(64);
            store.keep_shown(replacement, MACHINE).unwrap();
        } else {
            store
                .with_fleet_record_transaction(|tx| {
                    tx.drop_shown_delivery(FLEET, &grant(1, 2).key);
                    Ok(())
                })
                .unwrap();
            store.keep_shown(grant(1, 2), MACHINE).unwrap();
        }
        let statuses = BTreeMap::from([
            (grant(1, 1).key, ShownStatus::Ended),
            (grant(1, 2).key, ShownStatus::Undecided),
            (grant(2, 1).key, ShownStatus::Ended),
        ]);
        store
            .secret_desktop_list_with(
                FleetPageInputs {
                    machine: Some(MACHINE),
                    shown_groups: &old,
                    shown_statuses: Some(&statuses),
                    ..FleetPageInputs::default()
                },
                || 20,
            )
            .unwrap();
        let remaining = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].members().len(), 2);
        assert_eq!(remaining[0].members()[1].grant.key, grant(1, 1).key);
    }
}

#[test]
fn shown_list_failure_after_terminal_evidence_keeps_the_candidate() {
    use crate::store::FleetPageInputs;

    let (_root, store) = taxonomy_tests::rig("shown-retirement-store-failure", 54);
    secret_page::switched(&store, FLEET, true);
    store.keep_shown(grant(1, 1), MACHINE).unwrap();
    let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    let statuses = BTreeMap::from([(grant(1, 1).key, ShownStatus::Ended)]);
    let inputs = FleetPageInputs {
        machine: Some(MACHINE),
        shown_groups: &groups,
        shown_statuses: Some(&statuses),
        ..FleetPageInputs::default()
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "ALTER TABLE secret_grants RENAME TO inaccessible_secret_grants",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        store.secret_desktop_list_with(inputs, || 20),
        Err(crate::agent_secret::SecretError::StoreError)
    );
    assert!(store.fleet_shown_groups(Some(MACHINE), 20).unwrap()[0].same_candidates(&groups[0]));
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "ALTER TABLE inaccessible_secret_grants RENAME TO secret_grants",
                [],
            )
        })
        .unwrap();
    store.secret_desktop_list_with(inputs, || 20).unwrap();
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
}

#[test]
fn shown_signers_count_unreconciled_removed_and_local_keys_without_reconciling() {
    let (_root, store) = taxonomy_tests::rig("shown-signers", 44);
    secret_page::switched(&store, FLEET, true);
    let candidate = |id, digest| {
        let mut g = grant(id, digest);
        g.signer = cortexkit_fleet_records::fingerprint(&[id as u8]);
        g
    };
    for id in 1..=4 {
        store.keep_shown(candidate(id, 0), MACHINE).unwrap();
    }
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_counted_device_keys
                 (fingerprint, public_key, fleet_since_ms, is_local, state)
                 VALUES (?1, x'01', 1, 0, 'counting')",
                [&candidate(1, 0).signer],
            )?;
            tx.test_execute(
                "INSERT INTO fleet_counted_device_keys
                 (fingerprint, public_key, fleet_since_ms, is_local, state, restored_at_ms)
                 VALUES (?1, x'02', 1, 0, 'unreconciled', 2)",
                [&candidate(2, 0).signer],
            )?;
            tx.test_execute(
                "INSERT INTO fleet_approver_key_removals VALUES (?1, x'03', 1, 2)",
                [&candidate(3, 0).signer],
            )?;
            tx.test_execute("INSERT INTO fleet_desktop_key VALUES (1, x'04')", [])
        })
        .unwrap();
    for id in 1..=4 {
        // A newly offered digest for a known signer is not even kept as a sibling.
        store.keep_shown(candidate(id, 1), MACHINE).unwrap();
    }
    let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(groups.len(), 4);
    assert!(groups
        .iter()
        .all(|group| group.members().len() == 1 && !group.members()[0].locally_eligible));
    store
        .with_fleet_record_read(|tx| {
            assert_eq!(tx.non_unknown_shown_signers()?.len(), 4);
            assert_eq!(tx.removed_keys()?.len(), 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn shown_checked_ids_look_across_fleets_but_ignore_unverified_holds() {
    let (_root, store) = taxonomy_tests::rig("shown-checked-id", 45);
    secret_page::switched(&store, FLEET, true);
    for id in 1..=6 {
        store.keep_shown(grant(id, 0), MACHINE).unwrap();
    }
    store.with_fleet_record_transaction(|tx| {
        tx.test_execute(
            "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id,
             computers, issued_at_ms, deliver_until_ms, replaces, accepted_at_ms)
             VALUES (?1, ?2, 'claustrum', ?3, ?4, 10, 11, '[]', 10)",
            params![grant(6, 0).key.id, grant(6, 1).key.digest, OTHER_FLEET,
                serde_json::to_string(&Computers::Listed(vec![MACHINE.into()])).unwrap()])?;
        tx.test_execute("INSERT INTO first_verified_fleet (grant_id, row_key, fleet_id) VALUES (?1, ?2, ?3)",
            params![grant(1, 0).key.id, grant(1, 0).row_key, OTHER_FLEET])?;
        tx.test_execute("INSERT INTO fleet_record_removals VALUES (?1, ?2, ?3, 'null', '[]', 10, 'null')",
            params![grant(2, 0).key.id, grant(2, 1).key.digest, OTHER_FLEET])?;
        let header = |id| RecordHeader { key: grant(id, 1).key, kind: Kind::Grant,
            fleet_id: OTHER_FLEET.into(), deliver_until_ms: Some(50) };
        tx.keep_inert_copy(&header(3), TARGET, b"checked record", b"checked payload")?;
        tx.hold(&header(4), b"held container", &RecordAnswer {
            state: crate::fleet_record_guard::ResultState::Waiting,
            reason: Some("signer_unknown".into()), superseded_by: None,
        })?;
        tx.hold_off_target_container(FLEET, &grant(5, 0).key.digest, b"unchecked off-target container")
    }).unwrap();
    let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(groups.len(), 6);
    assert_eq!(
        groups
            .iter()
            .map(|g| g.members()[0].locally_eligible)
            .collect::<Vec<_>>(),
        [false, true, true, false, false, false]
    );
}

fn keep_cancel(store: &EncryptedStore, revoke_id: usize, computers: Computers, cancel: Cancel) {
    let key = grant(revoke_id, 0).key;
    let record = Record::Revoke(Revoke {
        id: key.id.clone(),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers,
        issued_at_ms: 20,
        cancels: vec![cancel],
    });
    let bytes = record.canonical_bytes().unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            let header = RecordHeader {
                key,
                kind: Kind::Revoke,
                fleet_id: FLEET.into(),
                deliver_until_ms: None,
            };
            tx.keep_off_target_revoke(&header, &bytes, 20)
        })
        .unwrap();
}

#[test]
fn shown_checked_cancel_matches_only_covered_members_and_keeps_the_conflict() {
    let (_root, store) = taxonomy_tests::rig("shown-checked-cancel", 46);
    secret_page::switched(&store, FLEET, true);
    store.keep_shown(grant(1, 1), MACHINE).unwrap();
    let mut sibling = grant(1, 2);
    sibling.target = THIRD.into();
    store.keep_shown(sibling, MACHINE).unwrap();
    let read = || {
        store
            .fleet_shown_groups(Some(MACHINE), 20)
            .unwrap()
            .remove(0)
    };
    let cancel = |row_key, action_id| Cancel::Grant {
        grant_id: grant(1, 0).key.id,
        row_key,
        action_id,
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_off_target_removal(
                FLEET,
                TARGET,
                &grant(1, 1).key.id,
                None,
                &grant(20, 0).key.id,
                20,
            )
        })
        .unwrap();
    keep_cancel(
        &store,
        21,
        Computers::Listed(vec![TARGET.into(), THIRD.into()]),
        cancel(None, None),
    );
    keep_cancel(
        &store,
        22,
        Computers::Listed(vec![TARGET.into()]),
        cancel(Some("0".repeat(64)), None),
    );
    keep_cancel(
        &store,
        23,
        Computers::Listed(vec![TARGET.into()]),
        cancel(None, Some("github.actions.job_log".into())),
    );
    let before = read();
    assert!(before.members().iter().all(|m| m.locally_eligible));

    keep_cancel(
        &store,
        24,
        Computers::Listed(vec![THIRD.into()]),
        cancel(Some(grant(1, 2).row_key), Some("use".into())),
    );
    let checked = read();
    assert!(checked.same_candidates(&before));
    assert!(!checked.members()[0].locally_eligible);
    assert!(checked.members()[1].locally_eligible);
    let mut outcomes = BTreeMap::from([(grant(1, 1).key, applied()), (grant(1, 2).key, applied())]);
    assert!(checked.applied_member(&outcomes).is_none());
    outcomes.insert(grant(1, 2).key, ShownStatus::Ended);
    assert_eq!(
        checked.applied_member(&outcomes).unwrap().grant.key,
        grant(1, 1).key
    );

    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_record_removals VALUES (?1, ?2, ?3, ?4, ?5, 20, ?6)",
                params![
                    grant(25, 0).key.id,
                    grant(25, 0).key.digest,
                    FLEET,
                    serde_json::to_string(&Computers::Fleet).unwrap(),
                    serde_json::to_string(&vec![cancel(None, None)]).unwrap(),
                    serde_json::to_string(&Signer::Device {
                        fingerprint: "9".repeat(64)
                    })
                    .unwrap()
                ],
            )
        })
        .unwrap();
    store.keep_shown(grant(1, 3), MACHINE).unwrap();
    assert!(read().members().iter().all(|m| !m.locally_eligible));
}

#[test]
fn shown_candidates_are_pruned_on_commit_but_not_on_fleet_adoption_rollback() {
    let (_root, store) = taxonomy_tests::rig("shown-fleet-change", 47);
    let member = format!("fed-computer:{MACHINE}");
    store
        .set_federation_self_member_audited(&member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store.ensure_fleet_keys(1).unwrap();

    // Mint epoch keys for two fleets. Change the current fleet directly only during setup;
    // the actual round trip below uses the production adoption transactions.
    let set = |fleet: &str| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE settings SET value = ?1 WHERE name = 'fleet.current'",
                    [fleet],
                )
            })
            .unwrap()
    };
    let mint = || {
        let epoch = store
            .fleet_epoch_mint(std::slice::from_ref(&member), &[])
            .unwrap();
        store
            .fleet_epoch_commit(epoch.epoch, &epoch.mint_id)
            .unwrap();
    };
    store.fleet_name_current(OTHER_FLEET).unwrap();
    mint();
    set(FLEET);
    mint();
    secret_page::switched(&store, FLEET, true);
    store.keep_shown(grant(1, 0), MACHINE).unwrap();
    let old = store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .remove(0);

    store.with_fleet_record_transaction(|tx| {
        tx.test_execute("CREATE TABLE shown_test_parent (id INTEGER PRIMARY KEY)", [])?;
        tx.test_execute("CREATE TABLE shown_test_child (id INTEGER REFERENCES shown_test_parent(id) DEFERRABLE INITIALLY DEFERRED)", [])?;
        tx.test_execute("CREATE TRIGGER shown_test_rollback AFTER UPDATE ON settings
            WHEN NEW.name = 'fleet.current' BEGIN INSERT INTO shown_test_child VALUES (1); END", [])
    }).unwrap();
    assert!(matches!(
        store.fleet_adopt(OTHER_FLEET),
        Err(FleetError::StoreError)
    ));
    assert_eq!(store.fleet_current_id().unwrap(), FLEET);
    assert!(store.fleet_shown_groups(Some(MACHINE), 20).unwrap()[0].same_candidates(&old));
    store
        .with_fleet_record_transaction(|tx| tx.test_execute("DROP TRIGGER shown_test_rollback", []))
        .unwrap();

    assert!(store.fleet_adopt(OTHER_FLEET).unwrap().adopted);
    assert!(store.fleet_adopt(FLEET).unwrap().adopted);
    store.keep_shown(grant(2, 0), MACHINE).unwrap();
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 22)
        .unwrap()
        .is_empty());
    store.fleet_records_caught_up(FLEET, 22).unwrap();
    let unpaused = store.fleet_shown_groups(Some(MACHINE), 22).unwrap();
    assert_eq!(unpaused.len(), 1);
    assert_eq!(unpaused[0].members()[0].grant.key, grant(2, 0).key);
    store.keep_shown(grant(1, 0), MACHINE).unwrap();
    let after = store.fleet_shown_groups(Some(MACHINE), 22).unwrap();
    assert_eq!(after.len(), 2);
    assert!(!after[1].same_candidates(&old));
}
