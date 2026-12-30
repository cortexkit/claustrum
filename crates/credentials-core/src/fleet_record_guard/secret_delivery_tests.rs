use super::*;

use crate::store::fleet_records::SecretCatchUpStatus;
use cingulate_grant::{Holder, SecretDestination, SecretKind, Subject};
use rusqlite::params;
use serde_json::json;

#[path = "approvals_list_replay_tests.rs"]
mod approvals_list_replay_tests;
#[path = "arrival_tests.rs"]
mod arrival_tests;
#[path = "flow_binding_tests.rs"]
mod flow_binding_tests;
#[path = "flow_pin_carry_tests.rs"]
mod flow_pin_carry_tests;
#[path = "install_revoke_tests.rs"]
mod install_revoke_tests;
#[path = "join_keep_tests.rs"]
mod join_keep_tests;
#[path = "left_out_tests.rs"]
mod left_out_tests;
#[path = "off_target_tests.rs"]
mod off_target_tests;
#[path = "permission_row_tests.rs"]
mod permission_row_tests;
#[path = "secret_agent_holder_tests.rs"]
mod secret_agent_holder_tests;
#[path = "secret_catch_up_tests.rs"]
mod secret_catch_up_tests;
#[path = "secret_delete_tests.rs"]
mod secret_delete_tests;
#[path = "secret_listing_tests.rs"]
mod secret_listing_tests;
#[path = "secret_permission_list_tests.rs"]
mod secret_permission_list_tests;
#[path = "secret_preparation_tests.rs"]
mod secret_preparation_tests;
#[path = "secret_recovery_tests.rs"]
mod secret_recovery_tests;
#[path = "secret_release_tests.rs"]
mod secret_release_tests;
#[path = "secret_removal_tests.rs"]
mod secret_removal_tests;
#[path = "secret_suppression_tests.rs"]
mod secret_suppression_tests;
#[path = "secret_switch_tests.rs"]
mod secret_switch_tests;

const UNTIL: u64 = 20;
const SECRET_INC: &str = "00000000000000000000000000000001";

fn secret_rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let (dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    commit_switch(&store, 1);
    assert!(store.test_answer_fleet_catch_up(FLEET, 0).unwrap());
    (dir, descriptor, store)
}

fn commit_switch(store: &EncryptedStore, now: u64) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline)
                 VALUES ('switch', 'remote', x'00')",
                [],
            )?;
            tx.test_execute(
                "UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1",
                [],
            )?;
            tx.commit_secret_catch_up("switch", now)
        })
        .unwrap();
}

fn restart(store: EncryptedStore, descriptor: &StorageDescriptor) -> EncryptedStore {
    drop(store);
    reopen(descriptor)
}

fn secret_input(n: u8) -> GrantInput {
    let mut input = grant_input(n);
    let row = &mut input.rows[0];
    row.holder = Holder::Agent {
        agent_id: AGENT.into(),
        workers: Some(false),
    };
    row.subject = Subject {
        kind: SubjectKind::Secret,
        id: "sample".into(),
        destination: Some(SecretDestination {
            kind: SecretKind::AgentApiKey,
            r#use: json!({"host":"x.test", "location":"header:X-Api-Key", "path_prefix":"/repos/a"}),
            machine_id: None,
        }),
    };
    row.actions = vec![
        crate::agent_policy::secret_vocabulary::load()
            .unwrap()
            .only_use,
    ];
    row.resource = None;
    input
}

fn credential_input(n: u8) -> GrantInput {
    let mut input = secret_input(n);
    let row = &mut input.rows[0];
    row.holder = Holder::Flow {
        machine_id: MACHINE.into(),
        flow_id: "flow-test".into(),
        install_id: "install-test".into(),
        version: 1,
        code_hash: "f".repeat(64),
    };
    row.subject = Subject {
        kind: SubjectKind::Credential,
        id: "credential:sample".into(),
        // An automation's saved key signs its reviewed destination since 0.4.0.
        destination: Some(SecretDestination {
            kind: SecretKind::AgentApiKey,
            r#use: json!({"host":"x.test", "location":"header:X-Api-Key", "path_prefix":"/repos/a"}),
            machine_id: None,
        }),
    };
    row.methods = Some(vec!["GET".into(), "POST".into()]);
    input
}

fn prepare(
    store: &EncryptedStore,
    record: &Record,
    payload: &[u8],
    request: Option<&str>,
    destination: &str,
) {
    let Record::Grant(grant) = record else {
        panic!("expected a grant")
    };
    let key = record_key(record);
    seed_secret(store);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO secret_prepared_records
               (record_id, record_digest, payload_digest, record, payload, deliver_until_ms,
                 incarnation, binding_name, request_id, destination, covered)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?9, 'sample', ?7, ?8,
                      (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation = ?9))",
                params![
                    key.id,
                    key.digest,
                    grant.payload_digest,
                    record.canonical_bytes().unwrap(),
                    payload,
                    i64::try_from(grant.deliver_until_ms).unwrap(),
                    request,
                    destination,
                    SECRET_INC,
                ],
            )
        })
        .unwrap();
}

fn seed_secret(store: &EncryptedStore) {
    store.with_fleet_record_transaction(|tx| {
        if tx.test_execute(
            "INSERT OR IGNORE INTO agent_secrets
             (name, kind, incarnation, state, host, path_prefix, location, record_version, key_id, envelope, created_at_ms)
             VALUES ('sample', 'agent_api_key', ?1, 'active', 'x.test', '/repos/a', 'header:X-Api-Key', 1, 'test', x'00', 1)",
            [SECRET_INC],
        )? == 1 {
            // Some delivery fixtures make the same reviewed row temporarily unavailable.
            tx.test_execute(
                "INSERT INTO agent_secret_rules (incarnation, local_id, rule) VALUES (?1, ?2, ?3)",
                params![SECRET_INC, "1".repeat(32), r#"{"host":"x.test","path_prefix":"/repos/a"}"#],
            )?;
        }
        Ok(())
    }).unwrap();
}

fn known_secret(n: u8) -> (String, Record, Vec<u8>) {
    let input = secret_input(n);
    let destination =
        serde_json::to_string(input.rows[0].subject.destination.as_ref().unwrap()).unwrap();
    let (record, payload) = grant(input, 1, UNTIL);
    (destination, record, payload)
}

fn assert_no_effect(store: &EncryptedStore, record: &Record) {
    let key = record_key(record);
    store
        .with_fleet_record_transaction(|tx| {
            assert!(tx.reserved_digest(&key.id)?.is_none());
            assert!(tx.removals(FLEET)?.is_empty());
            assert!(!tx
                .accepted_grants(FLEET)?
                .iter()
                .any(|grant| grant.key == key));
            Ok(())
        })
        .unwrap();
}

fn assert_answer(answer: RecordAnswer, state: ResultState, code: &'static str) {
    assert_eq!((answer.state, answer.reason), (state, reason(code)));
}

/// A claustrum revoke listing exactly this computer, the only scope that can cut a secret
/// grant accepted here.
fn machine_revoke(n: u8, issued: u64, cancels: Vec<Cancel>) -> Record {
    let Record::Revoke(mut removal) = revoke(n, issued, cancels) else {
        unreachable!()
    };
    removal.computers = Computers::Listed(vec![MACHINE.into()]);
    Record::Revoke(removal)
}

async fn recheck(guard: &FleetRecordGuard, store: &EncryptedStore, now: u64, keys: Vec<DeviceKey>) {
    guard
        .recheck(
            store,
            || now,
            Recheck::Startup,
            ready(Some(Book {
                keys,
                calls: &Cell::new(0),
            })),
            &Reports::default(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn verified_secret_requires_active_preparation_and_cancellation_does_not_take_bot_path() {
    let (_dir, descriptor, mut store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let (_, unprepared, payload) = known_secret(81);
    let bytes = signed(&unprepared, Some(&payload), &device(&signer), &signer);
    assert_answer(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert_no_effect(&store, &unprepared);

    for (n, invalidate) in [
        (
            82,
            "UPDATE secret_prepared_records SET active = 0 WHERE record_id = ?1",
        ),
        (
            83,
            "INSERT INTO secret_prepared_cancellations VALUES (?1, 3)",
        ),
    ] {
        let (destination, record, payload) = known_secret(n);
        prepare(&store, &record, &payload, None, &destination);
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        assert_answer(
            deliver(
                &guard,
                &store,
                &bytes,
                2,
                &Book {
                    keys: vec![],
                    calls: &Cell::new(0),
                },
                &reports,
            )
            .await,
            ResultState::Waiting,
            "signer_unknown",
        );
        let key = record_key(&record);
        store
            .with_fleet_record_transaction(|tx| tx.test_execute(invalidate, [&key.id]))
            .unwrap();
        store = restart(store, &descriptor);
        recheck(&guard, &store, 4, book.keys.clone()).await;
        assert_answer(
            store.fleet_held_record(&key).unwrap().unwrap().answer,
            ResultState::Refused,
            "not_prepared",
        );
        assert_no_effect(&store, &record);
    }
}

#[tokio::test]
async fn mixed_subjects_are_refused_and_bot_delivery_is_unchanged() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let mut mixed = secret_input(84);
    mixed.rows.push(grant_input(84).rows.remove(0));
    let (record, payload) = grant(mixed, 1, UNTIL);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_answer(
        guard
            .deliver(&store, &bytes, || 2, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        ResultState::Refused,
        "subject_invalid",
    );
    assert_no_effect(&store, &record);
    let (record, payload) = grant(grant_input(84), 1, UNTIL);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
}

#[tokio::test]
async fn credential_vocabulary_precedes_preparation_and_unknown_actions_never_replace() {
    let (_dir, descriptor, mut store) = secret_rig();
    app(&store, "demo", "20418", Some(AGENT));
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();

    let (bot, bot_payload) = grant(grant_input(85), 1, UNTIL);
    let bytes = signed(&bot, Some(&bot_payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );

    let mut bad_display = credential_input(86);
    bad_display.rows[0].actions[0].label = "Different display".into();
    let mut bad_digest = credential_input(87);
    bad_digest.rows[0].actions[0].definition_digest = "f".repeat(64);
    for input in [bad_display, bad_digest] {
        let (record, payload) = grant(input, 3, UNTIL);
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        assert_answer(
            deliver(&guard, &store, &bytes, 4, &book, &reports).await,
            ResultState::Refused,
            "display_mismatch",
        );
        assert_no_effect(&store, &record);
    }

    let mut future = credential_input(88);
    future.rows[0].actions[0].id = "future-vocabulary-action".into();
    future.replaces = vec![id(85)];
    let expanded = Box::leak(Box::new(future.rows[0].actions[0].clone()));
    for n in [88, 89] {
        future.grant_id = id(n);
        let (record, payload) = grant(future.clone(), 3, UNTIL);
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        assert_answer(
            deliver(&guard, &store, &bytes, 4, &book, &reports).await,
            ResultState::Waiting,
            "vocabulary_unknown",
        );
        assert_no_effect(&store, &record);
        store = restart(store, &descriptor);
        let mut restarted_guard = FleetRecordGuard::new(MACHINE.into());
        let (now, state, code) = if n == 88 {
            restarted_guard.secret_action = Some(expanded);
            (5, ResultState::Refused, "not_prepared")
        } else {
            // It came in time, so it waits for a version that knows the action.
            (UNTIL + 1, ResultState::Waiting, "vocabulary_unknown")
        };
        recheck(&restarted_guard, &store, now, book.keys.clone()).await;
        assert_answer(
            store
                .fleet_held_record(&record_key(&record))
                .unwrap()
                .unwrap()
                .answer,
            state,
            code,
        );
        assert_no_effect(&store, &record);
        assert_eq!(
            store
                .fleet_held_record(&record_key(&bot))
                .unwrap()
                .unwrap()
                .answer,
            applied()
        );
    }
}

#[tokio::test]
async fn signer_refusals_are_per_container_and_late_or_unchecked_secrets_have_no_effect() {
    let (_dir, descriptor, mut store) = secret_rig();
    let signer = key(52);
    let removed = key(53);
    let book = Book {
        keys: vec![public(&signer, None), public(&removed, Some(2))],
        calls: &Cell::new(0),
    };
    let empty = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();

    let (destination, record, payload) = known_secret(90);
    prepare(&store, &record, &payload, None, &destination);
    let bytes = signed(&record, Some(&payload), &device(&removed), &removed);
    assert_answer(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        ResultState::Refused,
        "signer_removed",
    );
    assert_no_effect(&store, &record);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_answer(
        deliver(&guard, &store, &bytes, 3, &empty, &reports).await,
        ResultState::Waiting,
        "signer_unknown",
    );
    assert_no_effect(&store, &record);
    store = restart(store, &descriptor);
    recheck(&guard, &store, UNTIL, book.keys.clone()).await;
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .answer,
        applied()
    );

    for (n, delivered_at, verifier, expected) in [
        (92, UNTIL + 1, &book, (ResultState::Refused, "window_ended")),
        (93, UNTIL + 1, &empty, (ResultState::Expired, "expired")),
        (94, 2, &empty, (ResultState::Waiting, "signer_unknown")),
    ] {
        let mut input = secret_input(n);
        input.replaces = vec![id(90)];
        let (late, payload) = grant(input, 1, UNTIL);
        prepare(&store, &late, &payload, None, &destination);
        let bytes = signed(&late, Some(&payload), &device(&signer), &signer);
        let initial = deliver(&guard, &store, &bytes, delivered_at, verifier, &reports).await;
        if delivered_at <= UNTIL {
            assert_answer(initial, ResultState::Waiting, "signer_unknown");
            store = restart(store, &descriptor);
            recheck(&guard, &store, UNTIL + 1, vec![]).await;
        } else {
            assert_answer(initial, expected.0, expected.1);
        }
        assert_answer(
            store
                .fleet_held_record(&record_key(&late))
                .unwrap()
                .unwrap()
                .answer,
            expected.0,
            expected.1,
        );
        assert_no_effect(&store, &late);
        assert_eq!(
            store
                .fleet_held_record(&record_key(&record))
                .unwrap()
                .unwrap()
                .answer,
            applied()
        );
    }
}

fn pending_answer(store: &EncryptedStore, request: &str, bytes: &[u8]) {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO secret_pending_answers
            (card_id, request_id, answered_choice_id, expires_at_ms, container, container_hash)
         VALUES (?1, ?1, 'allow', ?2, ?3, ?4)",
                params![
                    request,
                    i64::try_from(UNTIL).unwrap(),
                    bytes,
                    crate::store::sha256_hex_of_bytes(bytes)
                ],
            )
        })
        .unwrap();
}

#[tokio::test]
async fn card_answer_opens_only_for_the_exact_verified_container() {
    let (_dir, descriptor, mut store) = secret_rig();
    let signer = key(52);
    let chosen = key(53);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    for (n, removed_after, expected) in
        [(95, None, applied()), (96, Some(2), answer("not_prepared"))]
    {
        let (destination, record, payload) = known_secret(n);
        let request = id(n);
        prepare(&store, &record, &payload, Some(&request), &destination);
        let alternate = signed(&record, Some(&payload), &device(&signer), &signer);
        let exact = signed(&record, Some(&payload), &device(&chosen), &chosen);
        assert_answer(
            deliver(&guard, &store, &alternate, 2, &book, &reports).await,
            ResultState::Waiting,
            "answer_pending",
        );
        pending_answer(&store, &request, &exact);
        assert_answer(
            deliver(&guard, &store, &exact, 3, &book, &reports).await,
            ResultState::Waiting,
            "answer_pending",
        );
        assert_no_effect(&store, &record);
        store = restart(store, &descriptor);
        recheck(
            &guard,
            &store,
            4,
            vec![public(&signer, None), public(&chosen, removed_after)],
        )
        .await;
        let key = record_key(&record);
        assert_eq!(
            store.fleet_held_record(&key).unwrap().unwrap().answer,
            expected
        );
        let kept = store
            .with_fleet_record_transaction(|tx| tx.containers(&key))
            .unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept[0].bytes,
            if removed_after.is_none() {
                exact
            } else {
                alternate
            }
        );
    }
}

#[tokio::test]
async fn own_apps_grant_bytes_work_as_a_shared_grant_but_not_as_a_local_card_answer() {
    use crate::store::fleet_records::OwnAppObservation;

    let (_local_root, _, local) = secret_rig();
    let (_shared_root, _, shared) = secret_rig();
    let signer = key(52);
    let public = public(&signer, None).public_key;
    let fingerprint = records::fingerprint(&public);
    let (destination, record, payload) = known_secret(95);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    let record_key = record_key(&record);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let mut snapshot = key_snapshot(1);
    snapshot.devices.own_apps.push(OwnAppObservation {
        approval_key_fingerprint: fingerprint,
        approval_public_key: public,
        fleet_since_ms: 0,
    });
    prepare(&local, &record, &payload, Some("request"), &destination);
    prepare(&shared, &record, &payload, None, &destination);
    let deadline = i64::try_from(UNTIL).unwrap();
    local.with_fleet_record_transaction(|tx| {
        tx.test_execute(
            "INSERT INTO secret_filed_requests (request_id, statement_bytes, statement_sha256, request_expires_at_ms, mode)
             VALUES ('request', x'00', '', ?1, 'fleet')", [deadline],
        )?;
        tx.test_execute(
            "INSERT INTO secret_agent_cards (request_id, fleet_id, computer_id, head_agent_id, secret_name,
                incarnation, asking_owner, asking_kind, asking_ref, asking_epoch, coverage, request_body,
                expires_at_ms, local_program, settled_card_id, answer_until_ms)
             VALUES ('request', ?1, ?2, ?3, 'sample', ?4, 'reserved:prefrontal', 'head', 'head-scope',
                1, 'scope', x'7b7d', ?5, 0, 'card', ?5)", params![FLEET, MACHINE, AGENT, SECRET_INC, deadline],
        )?;
        tx.test_execute(
            "INSERT INTO secret_pending_answers (card_id, request_id, answered_choice_id, expires_at_ms, container, container_hash)
             VALUES ('card', 'request', 'grant:' || ?1, ?2, ?3, ?4)",
            params![record_key.id, deadline, bytes, crate::store::sha256_hex_of_bytes(&bytes)],
        )
    }).unwrap();
    let local_keys = snapshot.reconcile(&local, &guard).unwrap();
    let shared_keys = snapshot.reconcile(&shared, &guard).unwrap();
    assert_eq!(
        guard
            .deliver(
                &local,
                &bytes,
                || 2,
                std::future::ready(Some(local_keys)),
                &reports
            )
            .await
            .unwrap(),
        answer("answer_pending")
    );
    local.finish_fleet_card_answer_delivery(&bytes).unwrap();
    let status: (i64, i64) = local
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT sum(active=1 AND settled_card_id IS NULL AND answer_until_ms IS NULL),
                (SELECT count(*) FROM secret_pending_answers) FROM secret_agent_cards",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(status, (1, 0));
    assert_no_effect(&local, &record);
    assert_eq!(
        guard
            .deliver(
                &shared,
                &bytes,
                || 2,
                std::future::ready(Some(shared_keys)),
                &reports
            )
            .await
            .unwrap(),
        applied()
    );

    snapshot.devices.own_apps.clear();
    snapshot.observed_at_ms = 3;
    let after_removal = snapshot.reconcile(&local, &guard).unwrap();
    assert_answer(
        guard
            .deliver(
                &local,
                &bytes,
                || 4,
                std::future::ready(Some(after_removal)),
                &reports,
            )
            .await
            .unwrap(),
        ResultState::Refused,
        "signer_removed",
    );
    assert_no_effect(&local, &record);
}

#[test]
fn own_apps_unpairing_without_removal_preserves_older_record_signatures() {
    use crate::store::fleet_records::{DeviceObservation, OwnAppObservation};

    let (_root, _, store) = secret_rig();
    let signer = key(52);
    let public = public(&signer, None).public_key;
    let fingerprint = records::fingerprint(&public);
    let signed_at = |id, time| {
        let (record, payload) = grant(secret_input(id), time, 320);
        signed(&record, Some(&payload), &device(&signer), &signer)
    };
    let old = signed_at(95, 140);
    let fresh = signed_at(96, 152);
    let verify = |book: &FleetKeyBook, bytes: &[u8]| {
        records::verify(
            bytes,
            &records::Context {
                expected_kinds: &[Kind::Grant],
                fleet_id: FLEET,
                machine_id: MACHINE,
                now_ms: 310,
                keys: book,
                first_apply: true,
            },
        )
        .is_ok()
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut snapshot = key_snapshot(145);
    snapshot.devices.devices.push(DeviceObservation {
        device_fingerprint: "paired".into(),
        pairing_id: "pair".into(),
        approval_key_fingerprint: fingerprint.clone(),
        approval_public_key: Some(public.clone()),
        fleet_records: true,
        fleet_since_ms: 100,
    });
    snapshot.devices.own_apps.push(OwnAppObservation {
        approval_key_fingerprint: fingerprint,
        approval_public_key: public,
        fleet_since_ms: 120,
    });
    assert!(verify(&snapshot.reconcile(&store, &guard).unwrap(), &old));

    let mut paired = snapshot.devices.devices.pop().unwrap();
    snapshot.devices.own_apps[0].fleet_since_ms = 151;
    snapshot.observed_at_ms = 150;
    let records_only = snapshot.reconcile(&store, &guard).unwrap();
    assert!(verify(&records_only, &old));
    assert!(verify(&records_only, &fresh));

    paired.fleet_since_ms = 300;
    snapshot.devices.devices.push(paired);
    snapshot.observed_at_ms = 310;
    let paired_again = snapshot.reconcile(&store, &guard).unwrap();
    assert!(verify(&paired_again, &old));
    assert!(verify(&paired_again, &fresh));
}

#[tokio::test]
async fn own_apps_arrival_verifies_a_held_grant_signed_before_the_key_counted() {
    use crate::store::fleet_records::OwnAppObservation;

    let (_root, _, store) = secret_rig();
    let signer = key(52);
    let input = secret_input(95);
    let destination =
        serde_json::to_string(input.rows[0].subject.destination.as_ref().unwrap()).unwrap();
    let (record, payload) = grant(input, 100, 320);
    prepare(&store, &record, &payload, None, &destination);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let empty = Book {
        keys: Vec::new(),
        calls: &Cell::new(0),
    };
    assert_answer(
        deliver(&guard, &store, &bytes, 101, &empty, &reports).await,
        ResultState::Waiting,
        "signer_unknown",
    );
    let public = public(&signer, None).public_key;
    let mut snapshot = key_snapshot(200);
    snapshot.devices.own_apps.push(OwnAppObservation {
        approval_key_fingerprint: records::fingerprint(&public),
        approval_public_key: public,
        fleet_since_ms: 200,
    });
    let keys = snapshot.reconcile(&store, &guard).unwrap();
    guard
        .recheck(
            &store,
            || 201,
            Recheck::Startup,
            ready(Some(keys)),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .answer,
        applied()
    );
}

#[tokio::test]
async fn accepted_credential_snapshots_the_prepared_destination_and_signed_methods() {
    let (_dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let provider =
        crate::store::flow_entries::FlowProvider::by_key(guard.secret_catalog(), "openai").unwrap();
    let credential_id = provider.default_id;
    store
        .create(
            credential_id,
            &crate::VaultRecord::new_static(
                crate::CredentialKind::ApiKey,
                "operator",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    let mut call = secret_preparation_tests::flow_call();
    call.methods = Some(vec!["GET".into(), "POST".into()]);
    let crate::agent_secret::UseTarget::ApiKey { host, path, .. } = &mut call.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    let expected_use = json!({"host":host, "location":"authorization_bearer", "path_prefix":path});
    let built = guard
        .prepare_secret_permission(
            &store,
            1,
            SecretPreparation::FlowCredential {
                call: &call,
                credential_id,
                provider: provider.key,
            },
        )
        .unwrap();
    assert_eq!(built.destination.r#use, expected_use);
    let record = Record::decode(&built.record_bytes).unwrap();
    let key = record_key(&record);

    // The same record id signing another destination is malformed, and the genuine record
    // still applies afterwards.
    let mut forged: Value = serde_json::from_slice(&built.payload_bytes).unwrap();
    forged["rows"][0]["subject"]["destination"]["use"]["path_prefix"] = json!("/other");
    let forged_payload =
        cingulate_grant::canonicalize(&serde_json::to_vec(&forged).unwrap()).unwrap();
    let Record::Grant(mut forged_record) = record.clone() else {
        unreachable!()
    };
    forged_record.payload_digest = records::fingerprint(&forged_payload);
    let forged_record = Record::Grant(forged_record);
    let forged_bytes = signed(
        &forged_record,
        Some(&forged_payload),
        &device(&signer),
        &signer,
    );
    assert_answer(
        deliver(&guard, &store, &forged_bytes, 2, &book, &reports).await,
        ResultState::Refused,
        "payload_mismatch",
    );
    assert_no_effect(&store, &forged_record);

    let bytes = signed(
        &record,
        Some(&built.payload_bytes),
        &device(&signer),
        &signer,
    );
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
    let (row, no_bot_pairs) = store
        .with_fleet_record_transaction(|tx| {
            let grant = &tx.accepted_grants(FLEET)?[0];
            Ok((grant.rows[0].clone(), fleet_inventory(tx, 2)?.is_empty()))
        })
        .unwrap();
    assert_eq!(row.subject["kind"], "credential");
    assert!(row.actions[0].checked);
    assert!(no_bot_pairs);

    let live = store
        .with_fleet_record_transaction(|tx| guard.fleet_secret_use_state(tx, &key, &row.row_key, 2))
        .unwrap()
        .unwrap();
    assert_eq!(live.destination.r#use, expected_use);
    assert_eq!(live.methods.unwrap(), ["GET", "POST"]);

    drop(store);
    let db = open_sqlite(&descriptor).unwrap();
    db.with_conn(|conn| {
        let copied: bool = conn.query_row(
            "SELECT u.destination = p.destination AND u.incarnation = p.incarnation
                   AND u.credential_id = p.credential_id AND u.entry_fingerprint = p.entry_fingerprint
                   AND length(u.entry_fingerprint) = 32 AND u.entry_replaced = 0 AND p.entry_replaced = 0
                   AND u.binding_name = p.binding_name AND u.resolved_provider = p.resolved_provider
                   AND u.first_released = 0 AND u.last_use_ms IS NULL AND p.active = 0
             FROM fleet_secret_grant_use u JOIN secret_prepared_records p ON p.record_id = u.grant_id
             WHERE u.grant_id = ?1 AND u.row_key = ?2",
            params![key.id, row.row_key], |r| r.get(0),
        )?;
        assert!(copied);
        Ok(())
    })
    .unwrap();
    drop(db);

    let store = reopen(&descriptor);
    let (destination, secret, secret_payload) = known_secret(98);
    let other_destination = destination.replace("/repos/a", "/repos/b");
    assert_ne!(other_destination, destination);
    prepare(&store, &secret, &secret_payload, None, &other_destination);
    let bytes = signed(&secret, Some(&secret_payload), &device(&signer), &signer);
    assert_answer(
        deliver(&guard, &store, &bytes, 3, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert_no_effect(&store, &secret);
}

#[tokio::test]
async fn pinned_decoder_refuses_invalid_secret_shapes_before_loading_keys() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let (_, record, payload) = known_secret(99);
    let mut credential = credential_input(100);
    credential.rows[0].resource = grant_input(100).rows.remove(0).resource;
    let (credential_record, credential_payload) = grant(credential, 1, UNTIL);
    let mut cases = vec![(credential_record, credential_payload)];
    for (pointer, value) in [
        ("/holder/kind", json!("future_holder")),
        ("/subject/kind", json!("future_subject")),
        ("/subject/destination/kind", json!("future_destination")),
        ("/actions/0/id", json!("future_action")),
    ] {
        let mut malformed: Value = serde_json::from_slice(&payload).unwrap();
        *malformed["rows"][0].pointer_mut(pointer).unwrap() = value;
        let bytes = serde_json::to_vec(&malformed).unwrap();
        let Record::Grant(mut malformed_record) = record.clone() else {
            unreachable!()
        };
        malformed_record.payload_digest = records::fingerprint(&bytes);
        cases.push((Record::Grant(malformed_record), bytes));
    }
    for (record, payload) in cases {
        let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
        assert_answer(
            guard
                .deliver(&store, &bytes, || 2, unexpected_keybook(), &reports)
                .await
                .unwrap(),
            ResultState::Refused,
            "payload_mismatch",
        );
        assert_no_effect(&store, &record);
    }
    let mut bot = grant_input(101);
    bot.rows[0].resource = None;
    let (record, payload) = grant(bot, 1, UNTIL);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_answer(
        guard
            .deliver(&store, &bytes, || 2, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        ResultState::Refused,
        "resource_invalid",
    );
}

#[tokio::test]
async fn secret_received_in_time_applies_if_verification_runs_after_the_deadline() {
    let (_dir, _, store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (destination, record, payload) = known_secret(102);
    prepare(&store, &record, &payload, None, &destination);
    let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
    let now = Cell::new(UNTIL);
    let calls = Cell::new(0);
    let result = guard
        .deliver(
            &store,
            &bytes,
            || now.get(),
            async {
                now.set(UNTIL + 1);
                Some(Book {
                    keys: vec![public(&signer, None)],
                    calls: &calls,
                })
            },
            &Reports::default(),
        )
        .await
        .unwrap();
    assert_eq!(result, applied());
}
