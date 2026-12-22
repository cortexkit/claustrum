use std::cell::Cell;
use std::future::ready;
use std::sync::{Arc, Mutex};

use cortexkit_fleet_records::{self as records, DeviceKey, KeyBook, Record, Signer};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

use super::*;
use crate::agent_secret::SecretError;
use crate::broker_action::{BrokerActionScope, BROKER_ACTION_ENVELOPE_VERSION};
use crate::fleet_record_guard::{FleetRecordGuard, FleetReport, Recheck, ReportSink, ResultState};
use crate::store::fleet_records::{RecordAnswer, RecordKey, RecordPhase};
use crate::store::{PhoneOperation, PolicyTokenCandidate, PolicyTokenError};
use crate::test_support::fleet_records as fixtures;

#[path = "proposal_tests.rs"]
mod proposal_tests;

const NOW: u64 = START_MS as u64 + 100;

struct Book(DeviceKey);

impl KeyBook for Book {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (records::fingerprint(&self.0.public_key) == fingerprint).then(|| self.0.clone())
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

#[derive(Default)]
struct Reports(Mutex<Vec<FleetReport>>);

impl ReportSink for Reports {
    fn enqueue(&self, report: FleetReport) {
        self.0.lock().unwrap().push(report);
    }
}

impl Reports {
    fn take(&self) -> Vec<FleetReport> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

fn pin_status(store: &EncryptedStore, tag: &str) {
    let mut status = serde_json::to_value(store.migration_status(NOW as i64).unwrap()).unwrap();
    // Both the id and the record digests derived from it vary with the minted batch.
    status["grant_id"] = json!("0".repeat(32));
    for (i, other) in status["other_digests"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        other["digest"] = json!(format!("{:064x}", i + 1));
    }
    samples::pin(tag, &status);
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes((&[9; 32]).into()).unwrap()
}

fn book() -> Book {
    Book(DeviceKey {
        public_key: signing_key()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        registered_at_ms: 0,
        removed_after: None,
    })
}

async fn unexpected_keys() -> Option<Book> {
    panic!("a stage-one refusal or a settled replay must not load a keybook")
}

fn sign(record: &Record, payload: &[u8]) -> Vec<u8> {
    fixtures::signed(
        record,
        Some(payload),
        &Signer::Device {
            fingerprint: records::fingerprint(&book().0.public_key),
        },
        &signing_key(),
    )
}

struct Batch {
    key: RecordKey,
    record: records::Grant,
    payload: Vec<u8>,
}

impl Batch {
    fn start(store: &EncryptedStore) -> Self {
        let started = start(store, START_MS).unwrap();
        let filing = store
            .claim_migration_filing(&started.grant_id, || START_MS)
            .unwrap()
            .unwrap();
        let Record::Grant(record) = Record::decode(&filing.record_bytes).unwrap() else {
            panic!()
        };
        Self {
            key: RecordKey {
                id: started.grant_id,
                digest: records::fingerprint(&filing.record_bytes),
            },
            record,
            payload: filing.payload_bytes,
        }
    }

    fn signed(&self) -> Vec<u8> {
        sign(&Record::Grant(self.record.clone()), &self.payload)
    }

    fn drifted(&self) -> (RecordKey, Vec<u8>) {
        let mut grant = self.record.clone();
        grant.issued_at_ms += 1;
        let record = Record::Grant(grant);
        let key = RecordKey {
            id: self.key.id.clone(),
            digest: records::fingerprint(&record.canonical_bytes().unwrap()),
        };
        (key, sign(&record, &self.payload))
    }
}

async fn deliver(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    reports: &Reports,
) -> RecordAnswer {
    guard
        .deliver(store, bytes, || NOW, ready(Some(book())), reports)
        .await
        .unwrap()
}

fn reason(answer: &RecordAnswer, state: ResultState, expected: &str) {
    assert_eq!(answer.state, state);
    assert_eq!(answer.reason.as_deref(), Some(expected));
}

fn state(store: &EncryptedStore) -> (String, String, i64, i64) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
        "SELECT COALESCE((SELECT value FROM settings WHERE name = 'authorization.mode'), 'policy'),
                COALESCE((SELECT phase FROM agent_policy_migration), 'none'),
                (SELECT COUNT(*) FROM fleet_accepted_grants),
                (SELECT COUNT(*) FROM agent_policy_migration_refusals)",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
        })
        .unwrap()
}

fn held_for(store: &EncryptedStore, key: &RecordKey, expected: &str) {
    let held = store.fleet_held_record(key).unwrap().unwrap();
    assert_eq!(held.phase, RecordPhase::Held);
    reason(&held.answer, ResultState::Waiting, "migration_held");
    let stored: (String, String) = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT code, reason FROM agent_policy_migration_refusals
         WHERE grant_id = ?1 AND record_digest = ?2",
                params![key.id, key.digest],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(stored, ("migration_held".into(), expected.into()));
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(tx.reserved_digest(&key.id)?, None);
            assert_eq!(tx.containers(key)?.len(), 1);
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn suppression_after_migration_hold_keeps_the_inventory_check_and_switch() {
    use crate::fleet_record_guard::{fleet_inventory, fleet_permission_id};
    use crate::store::grant_revoke::{
        GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke,
    };

    for cause in [
        "paused",
        "inventory",
        "policy_changed",
        "bot_changed",
        "drift",
    ] {
        let (_dir, store) = taxonomy_tests::rig("migration-suppression", 90);
        let policy = setup(&store, release(), bindings(1, 1));
        let batch = Batch::start(&store);
        let binding = &policy.bindings[0];
        let row_key = bot_grant_row_key(&binding.agent, "100", &binding.resources[0]);
        let guard = if cause == "drift" {
            FleetRecordGuard::without_groups_for_test(MACHINE.into())
        } else {
            FleetRecordGuard::new(MACHINE.into())
        };
        let reports = Reports::default();
        let (other, bytes) = unrelated(&batch, &"1".repeat(32));
        match cause {
            "paused" => store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                        [FLEET],
                    )
                })
                .map(|_| ())
                .unwrap(),
            "inventory" => assert_eq!(
                deliver(&guard, &store, &bytes, &reports).await.state,
                ResultState::Applied
            ),
            "policy_changed" => store
                .with_raw_conn(|conn| conn.execute("DELETE FROM gh_manifest_activations", []))
                .map(|_| ())
                .unwrap(),
            "bot_changed" => store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "UPDATE credentials SET github_app_id = '101' WHERE github_app_id = '100'",
                        [],
                    )
                })
                .map(|_| ())
                .unwrap(),
            _ => (),
        }
        deliver(&guard, &store, &batch.signed(), &reports).await;
        held_for(&store, &batch.key, cause);
        let application = store
            .apply_grant_revoke(
                &GrantRevokeRequest {
                    account: "box_fixture",
                    revoke_id: "review",
                    module: "claustrum",
                    grant_id: &fleet_permission_id(&row_key),
                    granted_at_ms: None,
                    requested_at_ms: NOW as i64,
                    device_checked: false,
                    fleet: Some(ReviewedGrantRevoke {
                        grant_id: &batch.key.id,
                        row_key: &row_key,
                        fleet_id: None,
                    }),
                },
                Some(MACHINE),
            )
            .unwrap();
        let GrantRevokeApplication::Confirmed(confirmation) = application else {
            panic!("expected confirmation")
        };
        let confirmation: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(
            confirmation["outcome"],
            if cause == "inventory" {
                "kept_regranted"
            } else {
                "not_found"
            }
        );
        assert_eq!(confirmation.as_object().unwrap().len(), 4);
        let guard = FleetRecordGuard::new(MACHINE.into());
        if cause == "inventory" {
            let revoke = Record::Revoke(records::Revoke {
                id: "2".repeat(32),
                fleet_id: FLEET.into(),
                issuer: "claustrum".into(),
                computers: records::Computers::Fleet,
                issued_at_ms: NOW,
                cancels: vec![records::Cancel::Grant {
                    grant_id: other.id,
                    row_key: None,
                    action_id: None,
                }],
            });
            let revoke = fixtures::signed(
                &revoke,
                None,
                &Signer::Device {
                    fingerprint: records::fingerprint(&book().0.public_key),
                },
                &signing_key(),
            );
            assert_eq!(
                deliver(&guard, &store, &revoke, &reports).await.state,
                ResultState::Applied
            );
        } else if cause == "paused" {
            store.fleet_records_caught_up(FLEET, 0).unwrap();
        } else if cause == "policy_changed" {
            store
                .with_raw_conn(|conn| activation(conn, MACHINE, 8))
                .unwrap();
        } else if cause == "bot_changed" {
            store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "UPDATE credentials SET github_app_id = '100' WHERE github_app_id = '101'",
                        [],
                    )
                })
                .unwrap();
        }
        guard
            .recheck(
                &store,
                || NOW + 1,
                Recheck::LocalChange,
                ready(Some(book())),
                &reports,
            )
            .await
            .unwrap();
        let held = store.fleet_held_record(&batch.key).unwrap().unwrap();
        assert_eq!(held.phase, RecordPhase::Accepted, "{cause}");
        assert_eq!(
            store.migration_status(NOW as i64 + 1).unwrap().phase,
            "switched"
        );
        store
            .with_fleet_record_read(|tx| {
                assert!(fleet_inventory(tx, NOW + 1)?.is_empty());
                assert_eq!(
                    tx.local_removals(FLEET)?,
                    [(batch.key.id.clone(), row_key.clone())]
                );
                assert_eq!(
                    tx.test_query(
                        "SELECT count(*) FROM grant_revoke_narrowed_pairs",
                        [],
                        |r| r.get::<_, i64>(0)
                    )?,
                    1
                );
                assert_eq!(
                    tx.test_query("SELECT count(*) FROM fleet_local_revoke_intents", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                Ok(())
            })
            .unwrap();
    }
}

fn unrelated(batch: &Batch, id: &str) -> (RecordKey, Vec<u8>) {
    let mut input = fixtures::grant_input(id.into(), MACHINE);
    input.rows[0].holder = Holder::Agent {
        agent_id: "agent_0000000000000000".into(),
        workers: None,
    };
    input.rows[0].subject.id = "github_app:100".into();
    input.rows[0].resource = Some(Resource {
        kind: ResourceKind::Repository,
        key: "github:example-org/fixture-00-00".into(),
        label: "example-org/fixture-00-00".into(),
    });
    fixtures::device_grant(
        input,
        FLEET,
        batch.record.issued_at_ms,
        batch.record.deliver_until_ms,
        &signing_key(),
    )
}

#[tokio::test]
async fn bot_grants_generation_is_current_after_each_writer_commit() {
    use crate::audit::{AuditCtx, AuditOp};

    let (_dir, store) = taxonomy_tests::rig("bot-grants-writer-coverage", 93);
    let policy = setup(&store, release(), bindings(2, 2));
    let batch = Batch::start(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    // Inspect durable state before an active read has a chance to repair it.
    let stored = |generation, expected: Option<&[Binding]>| {
        let state: (i64, Option<String>, bool) = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT generation, digest, dirty FROM bot_grants_view",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
            })
            .unwrap();
        let digest = expected.map(|bindings| policy_sha256(&serde_json::to_vec(bindings).unwrap()));
        assert_eq!(state, (generation, digest, false));
    };
    stored(0, None);
    assert_eq!(
        deliver(&guard, &store, &batch.signed(), &reports)
            .await
            .state,
        ResultState::Applied
    );
    stored(1, Some(&policy.bindings));
    pin_status(&store, "status-switched");

    let bot = &policy.bindings[0];
    let other = &policy.bindings[1..];
    store
        .retire_and_revoke_all_audited(&bot.identity, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    stored(2, Some(other));
    assert!(store
        .reactivate_audited(&bot.identity, AuditCtx::admin(AuditOp::Reactivate))
        .unwrap());
    stored(3, Some(&policy.bindings));

    let mut additional = policy.bindings.clone();
    additional[0].resources.push("example-org/new-repo".into());
    let id = "ab".repeat(16);
    let mut input = fixtures::grant_input(id.clone(), MACHINE);
    input.rows[0].holder = Holder::Agent {
        agent_id: bot.agent.clone(),
        workers: None,
    };
    input.rows[0].subject.id = "github_app:100".into();
    input.rows[0].resource.as_mut().unwrap().key = "github:example-org/new-repo".into();
    input.rows[0].resource.as_mut().unwrap().label = "example-org/new-repo".into();
    let (_, signed) = fixtures::device_grant(input, FLEET, NOW, NOW + 100, &signing_key());
    assert_eq!(
        deliver(&guard, &store, &signed, &reports).await.state,
        ResultState::Applied
    );
    stored(4, Some(&additional));
    let revoke = fixtures::device_revoke("cd".repeat(16), FLEET, id, NOW, &signing_key());
    assert_eq!(
        deliver(&guard, &store, &revoke, &reports).await.state,
        ResultState::Applied
    );
    stored(5, Some(&policy.bindings));

    let row_id = "fleet:agent:agent_0000000000000000|bot:github_app:100|repository:github:example-org/fixture-00-00";
    assert_eq!(
        store
            .secret_permissions_revoke_on_machine(row_id, "test", NOW as i64, Some(OTHER_MACHINE))
            .unwrap()["outcome"],
        "revoked"
    );
    stored(6, Some(other));
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    stored(7, Some(&policy.bindings));

    let replacement = store.get(&bot.identity).unwrap();
    store
        .overwrite_unconditional_audited(
            &bot.identity,
            &replacement,
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    stored(8, Some(other));
    let view = store.bot_grants_snapshot(|| NOW).unwrap();
    assert_eq!(view.generation, Some(8));
    assert_eq!(view.bindings.as_deref(), Some(other));
}

#[tokio::test]
async fn migration_gate_checks_phase_and_grant_id_before_reading_keys() {
    let (_dir, store) = taxonomy_tests::rig("migration-apply-gate", 81);
    setup(&store, release(), bindings(1, 1));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let batch = Batch::start(&store);
    let mut input = fixtures::grant_input("22222222222222222222222222222222".into(), MACHINE);
    input.decision = Decision::KeepExisting;
    input.rows[0].actions.clear();
    input.rows[0].groups.push(
        DEFAULT_GITHUB_VOCABULARY
            .migration_groups()
            .next()
            .unwrap()
            .grant_group(),
    );
    let (wrong_key, wrong) = fixtures::device_grant(
        input,
        FLEET,
        START_MS as u64,
        batch.record.deliver_until_ms,
        &signing_key(),
    );
    reason(
        &guard
            .deliver(&store, &wrong, || NOW, unexpected_keys(), &reports)
            .await
            .unwrap(),
        ResultState::Refused,
        "keep_existing_not_covered",
    );
    assert!(store.fleet_held_record(&wrong_key).unwrap().is_none());

    store.cancel_policy_migration().unwrap();
    reason(
        &guard
            .deliver(&store, &batch.signed(), || NOW, unexpected_keys(), &reports)
            .await
            .unwrap(),
        ResultState::Refused,
        "keep_existing_not_covered",
    );
    assert!(store.fleet_held_record(&batch.key).unwrap().is_none());
    assert_eq!(state(&store), ("policy".into(), "none".into(), 0, 0));
    assert!(reports.take().is_empty());
}

#[tokio::test]
async fn migration_inventory_rolls_back_reservation_and_other_digests_in_either_recheck_order() {
    for batch_first in [true, false] {
        let (dir, store) = taxonomy_tests::rig("migration-apply-order", 82);
        setup(&store, release(), bindings(1, 1));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let batch = Batch::start(&store);
        // Policy-mode held rows are read in id order, not delivery order.
        let use_id = if batch_first {
            "f".repeat(32)
        } else {
            "0".repeat(32)
        };
        let (use_key, use_grant) = unrelated(&batch, &use_id);
        assert_eq!(batch.key.id < use_key.id, batch_first);
        let (drift_key, drifted) = batch.drifted();
        let signed = batch.signed();
        let mut order = [&signed, &use_grant];
        if !batch_first {
            order.reverse();
        }
        for bytes in order {
            reason(
                &guard
                    .deliver(&store, bytes, || NOW, ready(None::<Book>), &reports)
                    .await
                    .unwrap(),
                ResultState::Waiting,
                "keybook_unavailable",
            );
        }
        guard
            .deliver(&store, &drifted, || NOW, ready(None::<Book>), &reports)
            .await
            .unwrap();
        let reports_before = reports.take();
        assert_eq!(reports_before.len(), 3);
        assert!(reports_before
            .iter()
            .all(|report| report.answer.reason.as_deref() == Some("guard_unavailable")));
        guard
            .recheck(
                &store,
                || NOW,
                Recheck::LocalChange,
                ready(Some(book())),
                &reports,
            )
            .await
            .unwrap();
        let changes = reports.take();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].key, use_key);
        assert_eq!(changes[0].answer.state, ResultState::Applied);
        let mut writes = store.subscribe_writes();
        writes.borrow_and_update();
        guard
            .recheck(
                &store,
                || NOW + 1,
                Recheck::LocalChange,
                ready(Some(book())),
                &reports,
            )
            .await
            .unwrap();
        assert!(
            !writes.has_changed().unwrap(),
            "rolled-back writes cannot wake the recheck watcher"
        );

        drop(store);
        let store = reopen_migration_store(&dir, 82);
        assert_eq!(state(&store), ("policy".into(), "frozen".into(), 1, 2));
        held_for(&store, &batch.key, "inventory");
        held_for(&store, &drift_key, "record_bytes");
    }
}

#[tokio::test]
async fn migration_inventory_compares_pairs_not_just_row_keys() {
    let (_dir, store) = taxonomy_tests::rig("migration-apply-pairs", 83);
    let policy = setup(&store, release(), bindings(1, 1));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let batch = Batch::start(&store);
    let binding = &policy.bindings[0];
    let row_key = bot_grant_row_key(&binding.agent, "100", &binding.resources[0]);
    let action_id = DEFAULT_GITHUB_VOCABULARY
        .migration_groups()
        .next()
        .unwrap()
        .members[0]
        .id;
    let revoke = Record::Revoke(records::Revoke {
        id: "11111111111111111111111111111111".into(),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: records::Computers::Fleet,
        issued_at_ms: NOW,
        cancels: vec![records::Cancel::Grant {
            grant_id: batch.key.id.clone(),
            row_key: Some(row_key),
            action_id: Some(action_id.into()),
        }],
    });
    let revoke = fixtures::signed(
        &revoke,
        None,
        &Signer::Device {
            fingerprint: records::fingerprint(&book().0.public_key),
        },
        &signing_key(),
    );
    assert_eq!(
        deliver(&guard, &store, &revoke, &reports).await.state,
        ResultState::Applied
    );
    reason(
        &deliver(&guard, &store, &batch.signed(), &reports).await,
        ResultState::Waiting,
        "migration_held",
    );
    held_for(&store, &batch.key, "inventory");
    assert_eq!(state(&store), ("policy".into(), "frozen".into(), 0, 1));
}

#[tokio::test]
async fn migration_retires_held_batches_without_preventing_other_records_from_settling() {
    for restart_batch in [false, true] {
        let (dir, store) = taxonomy_tests::rig("migration-apply-retire", 84);
        setup(&store, release(), bindings(1, 1));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let batch = Batch::start(&store);
        let (use_key, use_grant) = unrelated(&batch, &"1".repeat(32));
        let signed = batch.signed();
        for bytes in [&signed, &use_grant] {
            reason(
                &guard
                    .deliver(&store, bytes, || NOW, ready(None::<Book>), &reports)
                    .await
                    .unwrap(),
                ResultState::Waiting,
                "keybook_unavailable",
            );
        }
        let waiting = reports.take();
        assert_eq!(waiting.len(), 2);
        assert!(waiting
            .iter()
            .all(|report| report.answer.state == ResultState::Waiting
                && report.answer.reason.as_deref() == Some("guard_unavailable")));
        let mut writes = store.subscribe_writes();
        store.cancel_policy_migration().unwrap();
        assert!(
            writes.has_changed().unwrap(),
            "cancel must wake the local-change recheck"
        );
        writes.borrow_and_update();
        if restart_batch {
            start(&store, START_MS + 1).unwrap();
        }
        guard
            .recheck(
                &store,
                || NOW,
                Recheck::LocalChange,
                ready(Some(book())),
                &reports,
            )
            .await
            .unwrap();
        let changes = reports.take();
        assert_eq!(changes.len(), 2);
        let retired = changes.iter().find(|r| r.key == batch.key).unwrap();
        reason(
            &retired.answer,
            ResultState::Refused,
            "keep_existing_not_covered",
        );
        assert_eq!(
            changes
                .iter()
                .find(|r| r.key == use_key)
                .unwrap()
                .answer
                .state,
            ResultState::Applied
        );
        guard
            .recheck(
                &store,
                || NOW,
                Recheck::LocalChange,
                unexpected_keys(),
                &reports,
            )
            .await
            .unwrap();
        assert!(reports.take().is_empty());
        drop(store);

        let store = reopen_migration_store(&dir, 84);
        let guard = FleetRecordGuard::new(MACHINE.into());
        guard
            .recheck(
                &store,
                || NOW,
                Recheck::Startup,
                unexpected_keys(),
                &reports,
            )
            .await
            .unwrap();
        let startup = reports.take();
        assert_eq!(startup.iter().filter(|r| r.key == batch.key).count(), 1);
        assert_eq!(
            startup.iter().find(|r| r.key == batch.key).unwrap().answer,
            retired.answer
        );
        let phase = store.fleet_held_record(&batch.key).unwrap().unwrap().phase;
        assert_eq!(phase, RecordPhase::Final);
        assert_eq!(
            guard
                .deliver(&store, &signed, || NOW, unexpected_keys(), &reports)
                .await
                .unwrap(),
            retired.answer
        );
        assert!(reports
            .take()
            .iter()
            .all(|r| r.key == batch.key && r.answer == retired.answer));
        assert_eq!(
            state(&store),
            (
                "policy".into(),
                if restart_batch { "frozen" } else { "none" }.into(),
                1,
                0
            )
        );
    }
}

fn seed_pending(store: &EncryptedStore) {
    let expires = START_MS + 200;
    store.with_raw_conn(|conn| {
        for i in 0..3 {
            conn.execute(
                "INSERT INTO gh_manifest_proposals
                 (proposal_id, agent_id, app_id, app_slug, repo, installation_permissions,
                  base_version, manifest_bytes, manifest_sha256, statement_bytes, statement_sha256,
                  created_at_ms, expires_at_ms, state)
                 VALUES (?1, 'fixture', 100, 'fixture-00', ?2, X'01', 8, X'01', ?3, X'01', ?3, 1, ?4, 'pending')",
                params![format!("proposal-{i}"), format!("example-org/proposal-{i}"), HASH, expires],
            )?;
            conn.execute(
                "INSERT INTO broker_action_requests
                 (request_id, principal, agent_id, scope_json, statement_bytes, statement_sha256,
                  policy_version, identity, legs_json, created_at_ms, expires_at_ms)
                 VALUES (?1, 'reserved:aft', 'fixture', '{}', X'01', ?2, 8, 'github_app:fixture-00', '[{}]', 1, ?3)",
                params![format!("request-{i}"), HASH, expires],
            )?;
        }
        Ok(())
    }).unwrap();
}

fn transition_counts(store: &EncryptedStore) -> (i64, i64) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM gh_manifest_proposals WHERE state = 'superseded'),
                (SELECT COUNT(*) FROM broker_action_requests WHERE withdrawn_at_ms IS NOT NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

#[tokio::test]
async fn migration_abort_before_commit_and_retry_switches_everything_once() {
    let (dir, store) = taxonomy_tests::rig("migration-apply-abort", 85);
    setup(&store, release(), bindings(1, 2));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let batch = Batch::start(&store);
    let signed = batch.signed();
    seed_pending(&store);
    let before = store.read_audit(None).unwrap();

    // Report authorization is part of the same transaction, after the switch writes.
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
        "CREATE TRIGGER fixture_abort_switch BEFORE UPDATE OF reported_answer ON fleet_held_records
         WHEN NEW.record_id = (SELECT grant_id FROM agent_policy_migration WHERE phase = 'switched')
         BEGIN SELECT RAISE(ABORT, 'fixture abort before switch commit'); END;",
    )
        })
        .unwrap();
    assert!(guard
        .deliver(&store, &signed, || NOW, ready(Some(book())), &reports)
        .await
        .is_err());
    assert!(reports.take().is_empty());
    drop(store);

    let store = reopen_migration_store(&dir, 85);
    assert_eq!(state(&store), ("policy".into(), "frozen".into(), 0, 0));
    assert_eq!(transition_counts(&store), (0, 0));
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert!(store.fleet_held_record(&batch.key).unwrap().is_none());
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER fixture_abort_switch"))
        .unwrap();

    let guard = FleetRecordGuard::new(MACHINE.into());
    let applied = deliver(&guard, &store, &signed, &reports).await;
    assert_eq!(applied.state, ResultState::Applied);
    assert_eq!(reports.take().len(), 1);
    assert_eq!(state(&store), ("grants".into(), "switched".into(), 1, 0));
    assert_eq!(transition_counts(&store), (3, 3));
    let committed = store.read_audit(None).unwrap();
    let delta = &committed[before.len()..];
    assert_eq!(delta.len(), 7);
    let switch = delta
        .iter()
        .find(|row| row.op == "agent_policy_switch")
        .unwrap();
    assert_eq!(
        switch.credential_id.as_deref(),
        Some(format!("agent-policy-migration|8|{}|2", batch.key.id).as_str())
    );
    for i in 0..3 {
        for (op, subject) in [
            (
                "gh_manifest_proposal_state",
                format!("gh-manifest-proposal|proposal-{i}"),
            ),
            (
                "broker_action_withdraw",
                format!("broker-action|request-{i}"),
            ),
        ] {
            assert_eq!(
                delta
                    .iter()
                    .filter(|row| row.op == op && row.credential_id.as_deref() == Some(&subject))
                    .count(),
                1
            );
        }
    }
    assert_eq!(
        guard
            .deliver(&store, &signed, || NOW, unexpected_keys(), &reports)
            .await
            .unwrap(),
        applied
    );
    reason(
        &guard
            .deliver(
                &store,
                &batch.drifted().1,
                || NOW,
                unexpected_keys(),
                &reports,
            )
            .await
            .unwrap(),
        ResultState::Refused,
        "record_conflict",
    );
    assert_eq!(store.read_audit(None).unwrap(), committed);
    assert_eq!(transition_counts(&store), (3, 3));
}

#[tokio::test]
async fn migration_withdrawn_once_request_refuses_valid_device_approval_without_writes() {
    const PHONE: &str = "11111111111111111111111111111111";
    const KIND: &str = "github.issue.get";
    let (_dir, store) = taxonomy_tests::rig("migration-withdrawn-once", 89);
    let mut rules = release();
    rules
        .kinds
        .iter_mut()
        .find(|rule| rule.kind == KIND)
        .unwrap()
        .approval = Approval::Once;
    let mut policy = setup(&store, rules, bindings(1, 1));
    let binding = policy.bindings[0].clone();
    let request_hash = "1".repeat(64);
    let mint = || {
        store
            .request_broker_action(
                Some("plexus"),
                json!({
                    "identity": binding.identity, "service": "github", "action": KIND, "kind": KIND,
                    "method": "GET", "host": policy.rule_sets["github"].hosts.first().unwrap(),
                    "resource": binding.resources[0], "request_sha256": request_hash,
                    "fields": [], "stamp": {},
                }),
                |_| {
                    Ok((
                        binding.agent.clone(),
                        BrokerActionScope {
                            owner: "reserved:prefrontal".into(),
                            kind: "head".into(),
                            scope_ref: "fixture-scope".into(),
                            epoch: 1,
                        },
                    ))
                },
                || START_MS - 1,
            )
            .unwrap()
    };
    let request = mint();
    let approved = mint();

    let key = signing_key();
    let phone = |op: &PhoneOperation| {
        store.secret_phone_operation(
            PHONE,
            Some("fixture-pairing"),
            NOW as i64,
            op,
            || true,
            || NOW as i64,
        )
    };
    assert_eq!(
        phone(&PhoneOperation::Register {
            deposit_pub: vec![46; 32],
            approval_pub: key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        })
        .unwrap(),
        json!({"status": "stored"})
    );

    let approve = |request: &crate::store::BrokerActionRequestReply| {
        let mut envelope = json!({
            "v": std::str::from_utf8(BROKER_ACTION_ENVELOPE_VERSION).unwrap(),
            "request_id": request.request_id, "statement_sha256": request.statement_sha256,
            "decision": "allow", "device_fingerprint": PHONE, "issued_at_ms": NOW,
        });
        envelope.sort_all_objects();
        let envelope = serde_json::to_vec(&envelope).unwrap();
        let signature: Signature = key.sign(&envelope);
        phone(&PhoneOperation::BrokerActionApprove {
            envelope,
            signature: signature.to_der().as_bytes().to_vec(),
        })
    };
    let token_request = |id: &str, version| PolicyTokenRequest {
        identity: binding.identity.clone(),
        service: "github".into(),
        kind: KIND.into(),
        resource: binding.resources[0].clone(),
        policy_version: Some(version),
        action: None,
        action_digest: None,
        approval_request_id: Some(json!(id)),
        request_sha256: Some(json!(request_hash)),
    };
    approve(&approved).unwrap();
    let approved_request = token_request(&approved.request_id, 8);
    let (plan, _) = store
        .prepare_policy_token("plexus", Some(&approved_request), || NOW as i64)
        .unwrap_or_else(|_| panic!("the approved proof must authorize prepare before the switch"));

    // The live request predates the new policy, which no longer requires
    // one-time approval for the action.
    policy.version = 9;
    policy.rule_sets.insert("github".into(), release());
    store
        .with_raw_conn(|conn| {
            pair(conn, 9, &policy)?;
            activation(conn, MACHINE, 9)?;
            Ok(())
        })
        .unwrap();
    let batch = Batch::start(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(
        deliver(&guard, &store, &batch.signed(), &Reports::default())
            .await
            .state,
        ResultState::Applied
    );
    assert_eq!(transition_counts(&store), (0, 1));

    let before = every_table_row(&store.store);
    assert_eq!(approve(&request), Err(SecretError::ApprovalInvalid));

    for token_request in [
        token_request(&request.request_id, 9),
        approved_request,
        token_request("01ARZ3NDEKTSV4RRFFQ69G5FAV", 9),
    ] {
        let failure = store
            .prepare_policy_token("plexus", Some(&token_request), || NOW as i64)
            .err()
            .unwrap();
        assert_eq!(failure.error, PolicyTokenError::OnceApprovalUnavailable);
        let failure = store
            .handoff_policy_token(
                "plexus",
                &token_request,
                PolicyTokenCandidate {
                    record_key: &plan.record.key,
                    expires_at_ms: NOW as i64 + 100,
                    approval_leg: plan.approval_leg,
                    repositories: &plan.repositories,
                    permissions: &plan.permissions,
                },
                || NOW as i64,
            )
            .err()
            .unwrap();
        assert_eq!(failure.error, PolicyTokenError::OnceApprovalUnavailable);
    }
    assert_eq!(every_table_row(&store.store), before);
}

#[tokio::test]
async fn migration_cancel_and_apply_follow_writer_commit_order() {
    for apply_first in [false, true] {
        let (_dir, store) = taxonomy_tests::rig("migration-apply-cancel-order", 86);
        let store = Arc::new(store);
        setup(&store, release(), bindings(1, 1));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let batch = Batch::start(&store);
        let signed = batch.signed();
        if apply_first {
            let (inside_writer, wait_writer) = std::sync::mpsc::channel();
            let (cancel_started, wait_cancel) = std::sync::mpsc::channel();
            let cancel_store = Arc::clone(&store);
            let cancel = std::thread::spawn(move || {
                wait_writer.recv().unwrap();
                cancel_started.send(()).unwrap();
                cancel_store.cancel_policy_migration()
            });
            let calls = Cell::new(0);
            let answer = guard
                .deliver(
                    &store,
                    &signed,
                    || {
                        calls.set(calls.get() + 1);
                        if calls.get() == 2 {
                            inside_writer.send(()).unwrap();
                            wait_cancel.recv().unwrap();
                        }
                        NOW
                    },
                    ready(Some(book())),
                    &reports,
                )
                .await;
            drop(inside_writer);
            assert_eq!(answer.unwrap().state, ResultState::Applied);
            let error = cancel.join().unwrap().unwrap_err();
            assert_eq!(error.wire_code(), Some("already_switched"));
            pin_refusal(&error);
            let error = store
                .derive_agent_policy_admin(9, &BTreeMap::new(), None)
                .unwrap_err();
            assert_eq!(error.wire_code(), Some("grants_mode"));
            pin_refusal(&error);
            assert_eq!(state(&store), ("grants".into(), "switched".into(), 1, 0));
        } else {
            let answer = guard
                .deliver(
                    &store,
                    &signed,
                    || NOW,
                    async {
                        // The first pass has admitted the batch; the second pass must
                        // read the phase again after the keybook fetch releases the writer.
                        assert_eq!(store.cancel_policy_migration().unwrap(), batch.key.id);
                        Some(book())
                    },
                    &reports,
                )
                .await
                .unwrap();
            reason(&answer, ResultState::Refused, "keep_existing_not_covered");
            assert_eq!(state(&store), ("policy".into(), "none".into(), 0, 0));
            assert!(reports.take().is_empty());
        }
    }
}

#[tokio::test]
async fn migration_checks_prioritize_card_payload_policy_bot_and_pause() {
    for (case, expected) in [
        ("declined", "card_closed"),
        ("redigested", "payload_bytes"),
        ("new_policy", "policy_changed"),
        ("recreated_bot", "bot_changed"),
        ("paused", "paused"),
    ] {
        let (dir, store) = taxonomy_tests::rig("migration-apply-precedence", 87);
        let mut policy = setup(&store, release(), bindings(1, 1));
        let batch = Batch::start(&store);
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        if matches!(case, "new_policy" | "recreated_bot") {
            store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "DELETE FROM credentials WHERE credential_id = ?1",
                        [&policy.bindings[0].identity],
                    )
                })
                .unwrap();
            create_bot(&store, &policy.bindings[0], 100);
        }
        if case == "new_policy" {
            policy.version = 9;
            store.with_raw_conn(|conn| pair(conn, 9, &policy)).unwrap();
        }
        if case == "declined" {
            store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "UPDATE agent_policy_migration SET card_state = 'declined'",
                        [],
                    )
                })
                .unwrap();
        }
        if case == "paused" {
            let (_, grant) = unrelated(&batch, &"1".repeat(32));
            assert_eq!(
                deliver(&guard, &store, &grant, &reports).await.state,
                ResultState::Applied
            );
            store
                .with_raw_conn(|conn| {
                    conn.execute(
                        "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                        [FLEET],
                    )
                })
                .unwrap();
        }
        let (key, bytes) = if matches!(case, "declined" | "redigested") {
            let mut input = fixtures::grant_input(batch.key.id.clone(), MACHINE);
            input.decision = Decision::KeepExisting;
            input.rows[0].actions.clear();
            let mut group = DEFAULT_GITHUB_VOCABULARY
                .migration_groups()
                .next()
                .unwrap()
                .grant_group();
            group.id = "github.group.unknown".into();
            input.rows[0].groups.push(group);
            fixtures::device_grant(
                input,
                FLEET,
                batch.record.issued_at_ms,
                batch.record.deliver_until_ms,
                &signing_key(),
            )
        } else {
            (batch.key.clone(), batch.signed())
        };
        reports.take();
        reason(
            &deliver(&guard, &store, &bytes, &reports).await,
            ResultState::Waiting,
            "migration_held",
        );
        let changes = reports.take();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].key, key);
        reason(
            &changes[0].answer,
            ResultState::Waiting,
            "guard_unavailable",
        );
        drop(store);
        let store = reopen_migration_store(&dir, 87);
        held_for(&store, &key, expected);
        pin_status(&store, &format!("status-held-{expected}"));
        assert_eq!(
            state(&store),
            (
                "policy".into(),
                "frozen".into(),
                i64::from(case == "paused"),
                1
            )
        );
    }
}

#[tokio::test]
async fn migration_status_preserves_each_digest_reason_in_both_orders_across_restart() {
    for drifted_first in [true, false] {
        let (dir, store) = taxonomy_tests::rig("migration-status-digests", 89);
        setup(&store, release(), bindings(1, 1));
        let batch = Batch::start(&store);
        let signed = batch.signed();
        let (drifted_key, drifted) = batch.drifted();
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE agent_policy_migration SET card_state = 'answered'",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                    [FLEET],
                )?;
                Ok(())
            })
            .unwrap();
        let cases = if drifted_first {
            [&drifted, &signed]
        } else {
            [&signed, &drifted]
        };
        deliver(&guard, &store, cases[0], &reports).await;
        let status = store.migration_status(NOW as i64).unwrap();
        assert_eq!(
            status.delivery_state.as_deref(),
            Some(if drifted_first {
                "answered, waiting for the signed record"
            } else {
                "received, held: paused"
            })
        );
        if drifted_first {
            pin_status(&store, "status-answered-awaiting-record");
        }
        deliver(&guard, &store, cases[1], &reports).await;
        let check = |store: &EncryptedStore| {
            let status = store.migration_status(NOW as i64).unwrap();
            assert_eq!(status.phase, "frozen");
            assert_eq!(status.card_state.as_deref(), Some("answered"));
            assert_eq!(
                status.delivery_state.as_deref(),
                Some("received, held: paused")
            );
            assert_eq!(status.other_digests.len(), 1);
            assert_eq!(status.other_digests[0].digest, drifted_key.digest);
            assert_eq!(
                status.other_digests[0].delivery_state,
                "received, held: record_bytes"
            );
        };
        check(&store);
        if drifted_first {
            pin_status(&store, "status-held-record_bytes");
        }
        drop(store);
        check(&reopen_migration_store(&dir, 89));
    }
}

#[tokio::test]
async fn migration_status_shows_current_guard_reason_before_and_after_the_card_answer() {
    let (_dir, store) = taxonomy_tests::rig("migration-status-keybook", 90);
    let mut policy = setup(&store, release(), bindings(1, 1));
    let batch = Batch::start(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let delivery_state = || {
        store
            .migration_status(NOW as i64)
            .unwrap()
            .delivery_state
            .unwrap()
    };
    assert_eq!(delivery_state(), "not received");
    pin_status(&store, "status-frozen-no-card");
    guard
        .deliver(
            &store,
            &batch.signed(),
            || NOW,
            ready(None::<Book>),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(delivery_state(), "received, held: keybook_unavailable");
    pin_status(&store, "status-held-keybook_unavailable");
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE agent_policy_migration SET card_state = 'answered'",
                [],
            )
        })
        .unwrap();
    assert_eq!(delivery_state(), "received, held: keybook_unavailable");
    policy.version = 9;
    store.with_raw_conn(|conn| pair(conn, 9, &policy)).unwrap();
    guard
        .recheck(
            &store,
            || NOW,
            Recheck::LocalChange,
            ready(Some(book())),
            &reports,
        )
        .await
        .unwrap();
    assert_eq!(delivery_state(), "received, held: policy_changed");
}

#[tokio::test]
async fn migration_pause_clears_on_recheck_and_expired_card_does_not_block_delivery() {
    for late in [false, true] {
        let (dir, store) = taxonomy_tests::rig("migration-apply-window", 88);
        setup(&store, release(), bindings(1, 1));
        let batch = Batch::start(&store);
        let (drifted_key, drifted) = batch.drifted();
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        store.with_raw_conn(|conn| {
            conn.execute("UPDATE agent_policy_migration SET card_state = 'expired'", [])?;
            conn.execute("INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)", [FLEET])?;
            conn.execute("UPDATE credentials SET record_version = record_version + 1 WHERE github_app_id = '100'", [])?;
            Ok(())
        }).unwrap();
        deliver(&guard, &store, &drifted, &reports).await;
        deliver(&guard, &store, &batch.signed(), &reports).await;
        held_for(&store, &drifted_key, "record_bytes");
        held_for(&store, &batch.key, "paused");
        assert_eq!(
            store
                .migration_status(NOW as i64)
                .unwrap()
                .delivery_state
                .as_deref(),
            Some("received, held: paused")
        );
        store.fleet_records_caught_up(FLEET, 0).unwrap();
        let now = if late {
            batch.record.deliver_until_ms + 1
        } else {
            NOW
        };
        guard
            .recheck(
                &store,
                || now,
                Recheck::LocalChange,
                ready(Some(book())),
                &reports,
            )
            .await
            .unwrap();
        let delivery = if late {
            "received, refused: window_ended"
        } else {
            "received, applied"
        };
        assert_eq!(
            store
                .migration_status(now as i64)
                .unwrap()
                .delivery_state
                .as_deref(),
            Some(delivery)
        );
        drop(store);
        let store = reopen_migration_store(&dir, 88);
        let status = store.migration_status(now as i64).unwrap();
        assert_eq!(status.delivery_state.as_deref(), Some(delivery));
        let current = store.fleet_held_record(&batch.key).unwrap().unwrap();
        if late {
            assert_eq!(status.phase, "frozen");
            assert_eq!(status.other_digests.len(), 1);
            assert_eq!(status.other_digests[0].digest, drifted_key.digest);
            assert_eq!(
                status.other_digests[0].delivery_state,
                "received, refused: window_ended"
            );
            reason(&current.answer, ResultState::Refused, "window_ended");
            assert_eq!(current.phase, RecordPhase::Final);
            assert_eq!(state(&store), ("policy".into(), "frozen".into(), 0, 2));
            assert_eq!(
                start(&store, now as i64).unwrap_err().wire_code(),
                Some("migration_batch_closed")
            );
        } else {
            assert_eq!(status.phase, "switched");
            assert!(status.other_digests.is_empty());
            assert_eq!(current.answer.state, ResultState::Applied);
            assert_eq!(current.phase, RecordPhase::Accepted);
            assert!(store.fleet_held_record(&drifted_key).unwrap().is_none());
            let card = store
                .migration_start_result(&batch.key.id)
                .unwrap()
                .unwrap();
            assert_eq!(card.card_state, "answered");
            assert_eq!(state(&store), ("grants".into(), "switched".into(), 1, 1));
            let installed = store.with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT accepted_at_ms, provenance FROM fleet_accepted_grants WHERE grant_id = ?1",
                    [&batch.key.id],
                    |row| Ok((crate::store::get_sql_uint::<u64>(row, 0)?, row.get::<_, String>(1)?)),
                )
            }).unwrap();
            assert_eq!(installed, (now, "card".into()));
        }
    }
}
