use super::*;
use crate::admin_approval::ApprovalContext;
use crate::admin_ops::{
    apply, apply_on_machine, AdminOpBody, AgentPolicyMigrateDryRunArgs, ADMIN_OP_SCHEMA_V2,
};
use crate::agent_policy::{
    github_rule_set_for_named_release, policy_sha256, Binding, Class, AGENT_POLICY_SCHEMA_V1,
};
use crate::store::{
    migration_10_tests::every_table_row, taxonomy_tests, GitHubAppCreation, PolicyTokenRequest,
};
use rusqlite::{params, Connection};

#[path = "store_agent_policy_migration/apply_tests.rs"]
mod apply_tests;

const MACHINE: &str = "0000000000000000000000000000000a";
const OTHER_MACHINE: &str = "0000000000000000000000000000000b";
const FLEET: &str = "0000000000000000000000000000000f";
const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_ID: &str = "0123456789abcdef";
const MISSING_READ: &str = "github.pull_request.review_comments";

use crate::switch_samples as samples;

fn release() -> RuleSet {
    github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap()
}

fn bindings(bots: usize, repos: usize) -> Vec<Binding> {
    (0..bots)
        .map(|i| Binding {
            service: "github".into(),
            agent: format!("agent_{i:016x}"),
            identity: format!("github_app:fixture-{i:02}"),
            resources: (0..repos / bots + usize::from(i < repos % bots))
                .map(|j| format!("example-org/fixture-{i:02}-{j:02}"))
                .collect(),
        })
        .collect()
}

fn create_bot(store: &EncryptedStore, binding: &Binding, id: u64) {
    let pem = include_str!("../tests/fixtures/github_app/test_private_key_pkcs1.pem")
        .to_owned()
        .into();
    store
        .create_visible_github_app_for_test(
            GitHubAppCreation {
                slug: binding.identity.strip_prefix("github_app:").unwrap(),
                agent: &binding.agent,
                app_id: id,
                pem: &pem,
                client_id: "fixture-client",
                relay: None,
            },
            "test",
        )
        .unwrap();
}

fn setting(conn: &Connection, name: &str, value: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)
                  ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        params![name, value],
    )
}

fn manifest(conn: &Connection, version: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO gh_manifests VALUES (?1, X'01', ?2, ?3, zeroblob(64), 1, 'import', NULL)",
        params![version, HASH, KEY_ID],
    )
}

fn activation(conn: &Connection, machine: &str, manifest_version: i64) -> rusqlite::Result<usize> {
    conn.execute("INSERT INTO gh_manifest_activations
        (member_id, version, payload_sha256, verdict, reported_at_ms) VALUES (?1, ?2, ?3, 'valid', 1)
        ON CONFLICT(member_id) DO UPDATE SET version = excluded.version",
        params![format!("fed-computer:{machine}"), manifest_version, HASH])
}

fn pair(conn: &Connection, version: i64, document: &AgentPolicy) -> rusqlite::Result<()> {
    manifest(conn, version)?;
    insert_policy(conn, version, document)
}

fn insert_policy(conn: &Connection, version: i64, document: &AgentPolicy) -> rusqlite::Result<()> {
    let bytes = document.canonical_signing_bytes().unwrap();
    conn.execute(
        "INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, zeroblob(64), 1, 'ceremony', 1, ?1)",
        params![version, bytes, policy_sha256(&bytes), KEY_ID],
    )?;
    Ok(())
}

fn setup(store: &EncryptedStore, rules: RuleSet, bindings: Vec<Binding>) -> AgentPolicy {
    for (i, binding) in bindings.iter().enumerate() {
        create_bot(store, binding, 100 + i as u64);
    }
    let document = AgentPolicy {
        schema: AGENT_POLICY_SCHEMA_V1.into(),
        version: 8,
        issued_at_unix_secs: 1,
        root_key_id: KEY_ID.into(),
        rule_sets: BTreeMap::from([("github".into(), rules)]),
        bindings,
    };
    store
        .with_raw_conn(|conn| {
            setting(
                conn,
                crate::federation::SELF_MEMBER_SETTING,
                &format!("fed-computer:{MACHINE}"),
            )?;
            setting(
                conn,
                super::super::fleet_store::CURRENT_FLEET_SETTING,
                FLEET,
            )?;
            pair(conn, 8, &document)?;
            activation(conn, MACHINE, 8)?;
            Ok(())
        })
        .unwrap();
    document
}

fn run(store: &EncryptedStore) -> Value {
    apply_on_machine(
        store,
        AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs {
            v: ADMIN_OP_SCHEMA_V2,
        }),
        "test",
        ApprovalContext::Offline,
        MACHINE,
    )
    .unwrap()
}

fn reasons(report: &Value) -> Vec<&str> {
    report["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|failure| failure["kind"].as_str().unwrap())
        .collect()
}

const START_MS: i64 = 120_000;
const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;

fn reopen_migration_store(dir: &crate::test_support::TestTempDir, seed: u8) -> EncryptedStore {
    let sqlite = cortexkit_store::open_sqlite(&cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([seed; 32])).unwrap()
}

fn verify_migration_record(record: &cortexkit_fleet_records::Record, payload: &[u8]) {
    use cortexkit_fleet_records::{self as records, DeviceKey, KeyBook};
    struct Book(DeviceKey);
    impl KeyBook for Book {
        fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
            (records::fingerprint(&self.0.public_key) == fingerprint).then(|| self.0.clone())
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }
    let signing_key = p256::ecdsa::SigningKey::from_bytes((&[9; 32]).into()).unwrap();
    let public_key = signing_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let signer = records::Signer::Device {
        fingerprint: records::fingerprint(&public_key),
    };
    let keys = Book(DeviceKey {
        public_key,
        registered_at_ms: 0,
        removed_after: None,
    });
    let container =
        crate::test_support::fleet_records::signed(record, Some(payload), &signer, &signing_key);
    records::verify(
        &container,
        &records::Context {
            expected_kinds: &[records::Kind::Grant],
            fleet_id: FLEET,
            machine_id: MACHINE,
            now_ms: (START_MS + DAY_MS - 1) as u64,
            keys: &keys,
            first_apply: true,
        },
    )
    .unwrap_or_else(|error| panic!("stored batch did not verify at W - 1: {error:?}"));
}

fn start(store: &EncryptedStore, now: i64) -> Result<MigrationStart, StoreOpError> {
    store.start_policy_migration(true, Some(MACHINE), || now)
}

fn pin_refusal(error: &StoreOpError) {
    let code = error.wire_code().unwrap();
    samples::pin(
        &format!("admin-refused-{code}"),
        &json!({"message":error.to_string()}),
    );
}

#[test]
fn migration_start_uses_current_policy_and_commits_the_exact_unsigned_batch() {
    use cortexkit_fleet_records::{self as records, Computers, Record};

    let (_dir, store) = taxonomy_tests::rig("migration-start", 71);
    let mut policy = setup(&store, release(), bindings(1, 2));
    assert_eq!(run(&store)["policy_version"], 8);
    let before = every_table_row(&store.store);
    let error = store
        .start_policy_migration(false, Some(MACHINE), || START_MS)
        .unwrap_err();
    assert_eq!(error.wire_code(), Some("grant_cards_unavailable"));
    assert_eq!(error.wire_class(), Some("transient"));
    pin_refusal(&error);
    assert_eq!(every_table_row(&store.store), before);

    policy.version = 9;
    policy
        .rule_sets
        .get_mut("github")
        .unwrap()
        .kinds
        .retain(|kind| kind.kind != MISSING_READ);
    store
        .with_raw_conn(|conn| {
            pair(conn, 9, &policy)?;
            activation(conn, MACHINE, 9)
        })
        .unwrap();
    let error = start(&store, START_MS).unwrap_err();
    pin_refusal(&error);
    match error {
        StoreOpError::PolicyMigrationRefused {
            code: "policy_not_representable",
            reason: Some(reason),
        } => {
            assert_eq!(reason, run(&store)["reason"]);
            assert_eq!(reason["kind"], "difference");
        }
        other => panic!("expected current policy difference, got {other:?}"),
    }
    let error = store.cancel_policy_migration().unwrap_err();
    assert_eq!(error.wire_code(), Some("not_frozen"));
    pin_refusal(&error);

    policy.version = 10;
    policy.rule_sets.insert("github".into(), release());
    store
        .with_raw_conn(|conn| {
            pair(conn, 10, &policy)?;
            activation(conn, MACHINE, 10)
        })
        .unwrap();
    let started = start(&store, START_MS).unwrap();
    assert_eq!(started.policy_version, 10);
    assert_eq!(started.policy_sha256, run(&store)["policy_sha256"]);
    assert!(!started.attempted);
    let filing = store
        .claim_migration_filing(&started.grant_id, || START_MS)
        .unwrap()
        .unwrap();
    let record = Record::decode(&filing.record_bytes).unwrap();
    let Record::Grant(ref grant) = record else {
        panic!("not a grant")
    };
    assert_eq!(grant.id, started.grant_id);
    assert_eq!(grant.fleet_id, FLEET);
    assert_eq!(grant.computers, Computers::Listed(vec![MACHINE.into()]));
    assert_eq!(grant.issuer, "claustrum");
    assert_eq!(grant.issued_at_ms, START_MS as u64);
    assert_eq!(grant.deliver_until_ms, (START_MS + DAY_MS) as u64);
    assert_eq!(
        grant.payload_digest,
        records::fingerprint(&filing.payload_bytes)
    );
    let payload: Value = serde_json::from_slice(&filing.payload_bytes).unwrap();
    assert_eq!(payload["kind"], "grant-payload/v2");
    assert_eq!(payload["decision"], "keep_existing");
    assert_eq!(payload["replaces"], json!([]));
    verify_migration_record(&record, &filing.payload_bytes);
    let frozen_bots = store.with_raw_conn(|conn| conn.query_row(
        "SELECT count(*) FROM agent_policy_migration_bots AS frozen JOIN credentials AS live
         USING (credential_id, incarnation, github_app_id, github_app_agent)", [], |r| r.get::<_, u32>(0),
    )).unwrap();
    assert_eq!(frozen_bots, 1);
}

#[test]
fn migration_refile_accepts_one_hour_remaining_and_refuses_one_ms_less() {
    let (_dir, store) = taxonomy_tests::rig("migration-refile", 72);
    setup(&store, release(), bindings(1, 1));
    let id = start(&store, START_MS).unwrap().grant_id;
    let first = store
        .claim_migration_filing(&id, || START_MS)
        .unwrap()
        .unwrap();
    assert!(!first.retry);
    let lost = store
        .record_migration_filing(&id, MigrationFilingOutcome::Unknown, || START_MS)
        .unwrap()
        .unwrap();
    assert_eq!(lost.filing, "unknown");
    let retry_at = START_MS + DAY_MS - HOUR_MS;
    assert_eq!(start(&store, retry_at).unwrap().grant_id, id);
    let retry = store
        .claim_migration_filing(&id, || retry_at)
        .unwrap()
        .unwrap();
    assert!(retry.retry);
    assert_eq!(retry.record_bytes, first.record_bytes);
    assert_eq!(retry.payload_bytes, first.payload_bytes);
    assert_eq!(
        start(&store, retry_at + 1).unwrap_err().wire_code(),
        Some("migration_batch_closed")
    );
    assert_eq!(
        store
            .claim_migration_filing(&id, || retry_at + 1)
            .err()
            .unwrap()
            .wire_code(),
        Some("migration_batch_closed")
    );

    store
        .record_migration_filing(&id, MigrationFilingOutcome::Filed("open-card"), || retry_at)
        .unwrap();
    assert!(!start(&store, START_MS + DAY_MS).unwrap().needs_filing);
    assert_eq!(
        start(&store, START_MS + DAY_MS + 1)
            .unwrap_err()
            .wire_code(),
        Some("migration_batch_closed")
    );
}

#[test]
fn migration_start_closes_only_for_final_refusal_on_expected_digest() {
    use crate::store::fleet_records::{HoldOutcome, RecordAnswer, RecordHeader, RecordKey};
    use cortexkit_fleet_records::{self as records, result::State, Kind};

    let (_dir, store) = taxonomy_tests::rig("migration-final", 73);
    setup(&store, release(), bindings(1, 1));
    let batch = start(&store, START_MS).unwrap();
    let id = batch.grant_id;
    let filing = store
        .claim_migration_filing(&id, || START_MS)
        .unwrap()
        .unwrap();
    store
        .record_migration_filing(&id, MigrationFilingOutcome::Filed("approved-card"), || {
            START_MS
        })
        .unwrap();
    let expected = records::fingerprint(&filing.record_bytes);
    let finalize = |digest: String| {
        let header = RecordHeader {
            key: RecordKey {
                id: id.clone(),
                digest,
            },
            kind: Kind::Grant,
            fleet_id: FLEET.into(),
            deliver_until_ms: Some(filing.deliver_until_ms as u64),
        };
        store
            .with_fleet_record_transaction(|tx| {
                let HoldOutcome::Held { container_hash } = tx.hold(
                    &header,
                    b"test container",
                    &RecordAnswer {
                        state: State::Waiting,
                        reason: Some("migration_held".into()),
                        superseded_by: None,
                    },
                )?
                else {
                    panic!("expected held container")
                };
                assert!(tx.finalize(
                    &header.key,
                    &container_hash,
                    &RecordAnswer {
                        state: State::Refused,
                        reason: Some("display_mismatch".into()),
                        superseded_by: None,
                    }
                )?);
                Ok(())
            })
            .unwrap();
    };
    finalize(records::fingerprint(b"another digest"));
    assert_eq!(start(&store, START_MS).unwrap().card_state, "open");
    finalize(expected);
    let error = start(&store, START_MS).unwrap_err();
    assert_eq!(error.wire_code(), Some("migration_batch_closed"));
    pin_refusal(&error);
}

#[test]
fn migration_cancel_tracks_claims_but_ignores_late_replies_and_unclaimed_batches() {
    let (dir, store) = taxonomy_tests::rig("migration-cancel", 74);
    let open = || reopen_migration_store(&dir, 74);
    setup(&store, release(), bindings(1, 1));
    let unclaimed = start(&store, START_MS).unwrap().grant_id;
    drop(store);
    let store = open();
    assert_eq!(store.cancel_policy_migration().unwrap(), unclaimed);
    assert!(store
        .claim_migration_filing(&unclaimed, || START_MS)
        .unwrap()
        .is_none());
    assert!(store.migration_withdrawals(START_MS).unwrap().is_empty());

    let first = start(&store, START_MS).unwrap().grant_id;
    assert_ne!(first, unclaimed);
    store
        .claim_migration_filing(&first, || START_MS)
        .unwrap()
        .unwrap();
    store
        .record_migration_filing(&first, MigrationFilingOutcome::Unknown, || START_MS)
        .unwrap();
    // The retry commits its claim before cancel; its late reply cannot supply the card id.
    assert!(
        store
            .claim_migration_filing(&first, || START_MS + 1)
            .unwrap()
            .unwrap()
            .retry
    );
    assert_eq!(store.cancel_policy_migration().unwrap(), first);
    let second = start(&store, START_MS + 10).unwrap().grant_id;
    assert!(store
        .record_migration_filing(
            &first,
            MigrationFilingOutcome::Filed("late-card"),
            || START_MS + 10
        )
        .unwrap()
        .is_none());
    assert!(
        !store
            .migration_start_result(&second)
            .unwrap()
            .unwrap()
            .attempted
    );
    store
        .claim_migration_filing(&second, || START_MS + 10)
        .unwrap()
        .unwrap();
    store
        .record_migration_filing(&second, MigrationFilingOutcome::Filed("known-card"), || {
            START_MS + 10
        })
        .unwrap();
    store.cancel_policy_migration().unwrap();
    drop(store);

    let store = open();
    let withdrawals = store.migration_withdrawals(START_MS).unwrap();
    assert_eq!(
        withdrawals,
        [
            MigrationWithdrawal {
                grant_id: first.clone(),
                card_id: None,
                drop_after_ms: START_MS + DAY_MS
            },
            MigrationWithdrawal {
                grant_id: second.clone(),
                card_id: Some("known-card".into()),
                drop_after_ms: START_MS + DAY_MS + 10
            },
        ]
    );
    assert_eq!(
        store
            .migration_withdrawals(START_MS + DAY_MS)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store
            .migration_withdrawals(START_MS + DAY_MS + 1)
            .unwrap()
            .len(),
        1
    );
    let finished = MigrationCardAnswer::Answered {
        card_id: "late-card",
        grant_id: Some(&first),
        declined: false,
    };
    store
        .apply_consent_answers_page(0, 1, true, &[], &[finished], || START_MS + 11)
        .unwrap();
    assert_eq!(
        store.migration_withdrawals(START_MS + 11).unwrap(),
        [withdrawals.into_iter().nth(1).unwrap()]
    );
    store
        .confirm_migration_withdrawal(&second, "wrong-card")
        .unwrap();
    assert_eq!(store.migration_withdrawals(START_MS + 11).unwrap().len(), 1);
    store
        .sweep_access_requests(|| START_MS + DAY_MS + 11)
        .unwrap();
    assert!(store
        .migration_withdrawals(START_MS + 11)
        .unwrap()
        .is_empty());
}

#[test]
fn migration_feed_tombstone_and_answer_survive_reopening_before_the_filing_reply() {
    let (dir, mut store) = taxonomy_tests::rig("migration-feed", 75);
    let open = || reopen_migration_store(&dir, 75);
    setup(&store, release(), bindings(1, 1));
    assert!(!store.access_feed_needed(|| START_MS).unwrap());
    for (since, state) in [(0, "expired"), (1, "answered"), (2, "declined")] {
        let id = start(&store, START_MS).unwrap().grant_id;
        assert!(store.access_feed_needed(|| START_MS).unwrap());
        store
            .claim_migration_filing(&id, || START_MS)
            .unwrap()
            .unwrap();
        let card = format!("card-{state}");
        let answer = match state {
            "expired" => MigrationCardAnswer::Tombstone { card_id: &card },
            _ => MigrationCardAnswer::Answered {
                card_id: &card,
                grant_id: Some(&id),
                declined: state == "declined",
            },
        };
        store
            .apply_consent_answers_page(since, since + 1, true, &[], &[answer], || START_MS + 1)
            .unwrap();
        drop(store);
        store = open();
        assert_eq!(store.access_answers_cursor().unwrap(), since + 1);
        let reply = store
            .record_migration_filing(&id, MigrationFilingOutcome::Filed(&card), || START_MS + 2)
            .unwrap()
            .unwrap();
        assert_eq!(reply.card_state, state);
        assert!(store
            .claim_migration_filing(&id, || START_MS + 3)
            .map_or_else(
                |error| error.wire_code() == Some("migration_batch_closed") && state != "answered",
                |claim| claim.is_none() && state == "answered",
            ));
        store.cancel_policy_migration().unwrap();
    }
}

#[test]
fn migration_freeze_refuses_policy_writers_and_derive_but_not_policy_reads() {
    use crate::admin_approval::ApprovalGuard;
    use crate::audit::{AuditCtx, AuditOp};
    use crate::store::{GhManifestSource, GhManifestVersion};

    let (_dir, store) = taxonomy_tests::rig("migration-freeze", 76);
    let policy = setup(&store, release(), bindings(1, 1));
    start(&store, START_MS).unwrap();
    let before = every_table_row(&store.store);
    let bytes = String::from_utf8(policy.canonical_signing_bytes().unwrap()).unwrap();
    let sign = store.sign_agent_policy_admin(&bytes, 9, "test", "test", ApprovalGuard::EXEMPT);
    let derive = store.derive_agent_policy_admin(9, &BTreeMap::new(), None);
    let change =
        serde_json::from_value(json!({"action":"remove","repo":"example-org/fixture-00-00"}))
            .unwrap();
    let base = serde_json::from_value(json!({"manifest_version":8,"policy_version":8})).unwrap();
    let move_binding =
        store.commit_github_binding_admin(&change, base, "test", ApprovalGuard::EXEMPT);
    let manifest = store.store_gh_manifest(
        &GhManifestVersion {
            version: 9,
            manifest_bytes: b"{}",
            manifest_sha256: HASH,
            key_id: KEY_ID,
            signature: &[0; 64],
            signed_at_ms: START_MS,
            source: GhManifestSource::Import,
            approval_audit_seq: None,
        },
        AuditCtx::admin(AuditOp::GhManifestStore),
    );
    for (i, error) in [
        sign.unwrap_err(),
        derive.unwrap_err(),
        move_binding.unwrap_err(),
        manifest.unwrap_err(),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(error.wire_code(), Some("policy_frozen"));
        assert_eq!(error.wire_class(), Some("permanent"));
        if i == 0 {
            pin_refusal(&error);
        }
    }
    assert!(store.list_agent_policies_admin().is_ok());
    assert!(store.export_agent_policy_admin(8).is_ok());
    assert_eq!(every_table_row(&store.store), before);
}

fn published() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../test-vectors/github-vocabulary-v1.3/github-vocabulary.json"
    ))
    .unwrap()
}

fn install_preview(store: &EncryptedStore, report: &Value) {
    store.with_raw_conn(|conn| {
        conn.execute("INSERT INTO fleet_accepted_grants
            (grant_id, record_digest, issuer, fleet_id, computers, issued_at_ms, deliver_until_ms, replaces, accepted_at_ms)
            VALUES ('preview-fixture', ?1, 'claustrum', ?2, ?3, 1, 3, '[]', 2)",
            params![HASH, FLEET, json!([MACHINE]).to_string()])?;
        for row in report["rows"].as_array().unwrap() {
            let groups: Vec<_> = row["groups"].as_array().unwrap().iter()
                .map(|group| json!({"id": group["id"], "digest": group["digest"]})).collect();
            conn.execute("INSERT INTO fleet_grant_rows
                (grant_id, row_key, holder, subject, resource, actions, groups)
                VALUES ('preview-fixture', ?1, ?2, ?3, ?4, '[]', ?5)", params![
                    row["row_key"].as_str(),
                    json!({"kind":"agent", "agent_id": row["agent"]}).to_string(),
                    json!({"kind":"bot", "id": row["subject"]}).to_string(),
                    json!({"kind":"repository", "key": row["resource"], "label": row["resource"].as_str().unwrap().strip_prefix("github:")}).to_string(),
                    json!(groups).to_string(),
                ])?;
        }
        Ok(())
    }).unwrap();
}

fn assert_reader_parity(store: &EncryptedStore, policy: &AgentPolicy, actions_per_row: usize) {
    let published = published();
    let mut cases = Vec::new();
    let rules = &policy.rule_sets["github"];
    for binding in &policy.bindings {
        for repo in &binding.resources {
            let mut action_count = 0;
            for action in published["actions"].as_array().unwrap() {
                let kinds: Option<Vec<_>> = action["definition"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|kind| {
                        rules
                            .kinds
                            .iter()
                            .find(|rule| kind == &rule.kind && rule.class != Class::Denied)
                    })
                    .collect();
                let Some(kinds) = kinds else { continue };
                action_count += 1;
                for kind in kinds {
                    let request = PolicyTokenRequest {
                        identity: binding.identity.clone(),
                        service: "github".into(),
                        kind: kind.kind.clone(),
                        resource: repo.clone(),
                        policy_version: Some(8),
                        action: Some(action["id"].clone()),
                        action_digest: Some(action["definition_digest"].clone()),
                    };
                    let (plan, mode) = store
                        .prepare_policy_token("plexus", Some(&request), || 2)
                        .unwrap();
                    assert_eq!(mode, super::super::policy_token::AuthorizationMode::Policy);
                    assert_eq!(plan.repositories, std::slice::from_ref(repo));
                    assert_eq!(
                        plan.permissions,
                        kind.credential.as_ref().unwrap().github_permissions
                    );
                    cases.push((request, plan.permissions));
                }
            }
            assert_eq!(action_count, actions_per_row);
        }
    }
    store.set_authorization_mode_for_test("grants").unwrap();
    for (request, permissions) in cases {
        let (plan, mode) = store
            .prepare_policy_token("plexus", Some(&request), || 2)
            .unwrap();
        assert_eq!(mode, super::super::policy_token::AuthorizationMode::Grants);
        assert_eq!(plan.repositories, [request.resource]);
        assert_eq!(plan.permissions, permissions);
    }
}

#[test]
fn converged_v8_shape_previews_37_rows_writes_nothing_and_preserves_every_member() {
    let (_dir, store) = taxonomy_tests::rig("migration-v8", 61);
    let policy = setup(&store, release(), bindings(30, 37));
    let before = every_table_row(&store.store);
    let report = run(&store);
    samples::pin("dry-run-pass", &report);
    assert_eq!(report["ready"], true, "{report}");
    assert_eq!(report["policy_version"], 8);
    assert_eq!(report["row_count"], 37);
    assert_eq!(report["differences"], json!([]));
    assert_eq!(report["excluded_groups"], json!([]));
    assert_eq!(report["preview_digest"].as_str().unwrap().len(), 64);
    assert_eq!(run(&store), report);
    let offline = apply(
        &store,
        AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs { v: 2 }),
        "test",
        ApprovalContext::Offline,
    )
    .unwrap();
    assert_eq!(reasons(&offline), ["no_machine_id"]);
    assert_eq!(offline["rows"], report["rows"]);
    assert_eq!(offline["differences"], report["differences"]);
    assert!(offline["byte_size"].is_null());
    assert!(offline["preview_digest"].is_null());
    for (i, binding) in policy.bindings.iter().enumerate() {
        for repo in &binding.resources {
            let app_id = 100 + i;
            let expected = format!(
                "agent:{}|bot:github_app:{app_id}|repository:github:{repo}",
                binding.agent
            );
            let row = report["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["row_key"] == expected)
                .unwrap();
            assert_eq!(row["groups"].as_array().unwrap().len(), 3);
        }
    }
    assert_eq!(every_table_row(&store.store), before);
    install_preview(&store, &report);
    assert_reader_parity(&store, &policy, 57);
}

#[test]
fn missing_read_causes_both_kind_and_action_differences_but_is_not_a_difference() {
    let (_dir, store) = taxonomy_tests::rig("migration-missing-read", 62);
    let mut rules = release();
    rules.kinds.retain(|kind| kind.kind != MISSING_READ);
    setup(&store, rules, bindings(2, 3));
    let report = run(&store);
    samples::pin("dry-run-difference", &report);
    assert_eq!(report["reason"]["kind"], "difference", "{report}");
    assert_eq!(report["excluded_groups"][0]["group"]["label"], "Read");
    assert_eq!(report["excluded_groups"][0]["kinds"], json!([MISSING_READ]));
    let differences = report["differences"].as_array().unwrap();
    let published = published();
    let actions = published["actions"].as_array().unwrap();
    let covered: BTreeSet<_> = actions
        .iter()
        .filter(|a| a["effect"] != "read")
        .flat_map(|a| a["definition"].as_array().unwrap())
        .map(|kind| kind.as_str().unwrap())
        .collect();
    let read_kinds: BTreeSet<_> = actions
        .iter()
        .filter(|a| a["effect"] == "read")
        .flat_map(|a| a["definition"].as_array().unwrap())
        .map(|kind| kind.as_str().unwrap())
        .collect();
    let expected_actions: BTreeSet<_> = actions
        .iter()
        .filter(|a| {
            a["effect"] == "read"
                && !a["definition"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(MISSING_READ))
        })
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    let expected_kinds: BTreeSet<_> = read_kinds
        .difference(&covered)
        .copied()
        .filter(|kind| *kind != MISSING_READ)
        .collect();
    for row in report["rows"].as_array().unwrap() {
        let row_diffs: Vec<_> = differences
            .iter()
            .filter(|diff| diff["row_key"] == row["row_key"])
            .collect();
        assert_eq!(
            row_diffs
                .iter()
                .filter_map(|d| d["kind"].as_str())
                .collect::<BTreeSet<_>>(),
            expected_kinds
        );
        assert_eq!(
            row_diffs
                .iter()
                .filter_map(|d| d["action"].as_str())
                .collect::<BTreeSet<_>>(),
            expected_actions
        );
        assert!(!expected_kinds.contains("github.issue_comment.get"));
        assert!(expected_actions.contains("github.issue_comment.get"));
    }
}

#[test]
fn a_policy_without_the_fallback_read_is_not_ready_to_migrate() {
    // The group Read would add the fallback read, which this policy doesn't allow.
    let (_dir, store) = taxonomy_tests::rig("migration-before-fallback", 87);
    let rules = github_rule_set_for_named_release("cortexkit-defaults-2026.12.6").unwrap();
    setup(&store, rules, bindings(1, 1));
    let report = run(&store);
    assert_eq!(report["ready"], false);
    assert_eq!(report["reason"]["kind"], "difference", "{report}");
    assert_eq!(report["excluded_groups"][0]["group"]["label"], "Read");
    assert_eq!(
        report["excluded_groups"][0]["kinds"],
        json!(["github.repo.read_other"])
    );
}

fn denied_send(keep: Option<&str>) -> RuleSet {
    let published = published();
    let actions = published["actions"].as_array().unwrap();
    let kinds = |send: bool| {
        actions
            .iter()
            .filter(|a| (a["effect"] == "send") == send)
            .flat_map(|a| a["definition"].as_array().unwrap())
            .map(|k| k.as_str().unwrap())
            .collect::<BTreeSet<_>>()
    };
    let send = kinds(true);
    let retained = kinds(false);
    let mut rules = release();
    for kind in &mut rules.kinds {
        if send.contains(kind.kind.as_str())
            && !retained.contains(kind.kind.as_str())
            && keep != Some(&kind.kind)
        {
            kind.class = Class::Denied;
            kind.requests.clear();
            kind.credential = None;
            kind.ownership = None;
            kind.consent = None;
        }
    }
    rules.actions.retain(|action| {
        action.legs.iter().all(|leg| {
            rules
                .kinds
                .iter()
                .any(|kind| kind.kind == leg.kind && kind.class != Class::Denied)
        })
    });
    rules
}

#[test]
fn excluded_send_group_passes_when_all_remaining_actions_keep_their_pairs() {
    let (_dir, store) = taxonomy_tests::rig("migration-no-send", 63);
    let policy = setup(&store, denied_send(None), bindings(1, 1));
    let report = run(&store);
    samples::pin("dry-run-excluded-group", &report);
    assert_eq!(report["ready"], true, "{report}");
    assert_eq!(report["excluded_groups"][0]["group"]["label"], "Send");
    assert_eq!(report["differences"], json!([]));
    assert_eq!(report["rows"][0]["groups"].as_array().unwrap().len(), 2);
    install_preview(&store, &report);
    assert_reader_parity(&store, &policy, 44);
}

#[test]
fn excluded_group_strands_one_allowed_leg_of_a_multi_kind_action() {
    let (_dir, store) = taxonomy_tests::rig("migration-uncovered-leg", 64);
    let denied = denied_send(None);
    let published = published();
    let (definition, leg) = published["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|action| action["effect"] == "send")
        .filter_map(|action| {
            let definition = action["definition"].as_array().unwrap();
            let denied_legs = definition.iter().filter(|leg| {
                denied
                    .kinds
                    .iter()
                    .any(|k| *leg == &k.kind && k.class == Class::Denied)
            });
            (denied_legs.clone().count() > 1).then(|| {
                (
                    action,
                    denied_legs.into_iter().next().unwrap().as_str().unwrap(),
                )
            })
        })
        .next()
        .expect("send action with at least two denied kinds");
    setup(&store, denied_send(Some(leg)), bindings(1, 1));
    let report = run(&store);
    assert_eq!(report["reason"]["kind"], "difference", "{report}");
    assert!(report["differences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diff| diff["kind"] == leg));
    assert!(!report["differences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diff| diff["action"] == definition["id"]));
}

#[test]
fn failure_order_lists_once_maps_missing_bots_holders_activity_and_fleet() {
    let (_dir, store) = taxonomy_tests::rig("migration-failure-order", 65);
    let mut rules = release();
    for (name, change) in [
        ("github.issue.get", "once"),
        ("github.issue_comments.list", "narrow"),
        ("github.issue_comment.get", "wide"),
    ] {
        let kind = rules.kinds.iter_mut().find(|k| k.kind == name).unwrap();
        match change {
            "once" => kind.approval = Approval::Once,
            "narrow" => {
                kind.credential
                    .as_mut()
                    .unwrap()
                    .github_permissions
                    .remove("pull_requests")
                    .unwrap();
            }
            _ => {
                kind.credential
                    .as_mut()
                    .unwrap()
                    .github_permissions
                    .insert("contents".into(), "write".into());
            }
        }
    }
    setup(&store, rules, bindings(4, 4));
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "DELETE FROM credentials WHERE credential_id = 'github_app:fixture-00';
         UPDATE credentials SET github_app_agent = NULL, github_app_created_at_ms = NULL
             WHERE credential_id = 'github_app:fixture-01';
         UPDATE credentials SET github_app_agent = 'agent_bbbbbbbbbbbbbbbb'
             WHERE credential_id = 'github_app:fixture-02';
         UPDATE credentials SET state = 'invalid' WHERE credential_id = 'github_app:fixture-03';
         DELETE FROM settings WHERE name = 'fleet.current';",
            )
        })
        .unwrap();
    let report = apply(
        &store,
        AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs { v: 2 }),
        "test",
        ApprovalContext::Offline,
    )
    .unwrap();
    assert_eq!(report["code"], "policy_not_representable");
    assert_eq!(report["class"], "permanent");
    assert_eq!(
        report["reason"],
        json!({"kind":"once_kind", "policy_kind":"github.issue.get"})
    );
    assert_eq!(
        &reasons(&report)[..9],
        [
            "once_kind",
            "permission_map",
            "permission_map",
            "bot_missing",
            "no_holder",
            "holder_mismatch",
            "bot_not_active",
            "no_current_fleet",
            "no_machine_id"
        ]
    );
    assert_eq!(report["failures"][8]["remedy"], "Restart the module.");
    assert_eq!(report["row_count"], 4);
    assert!(report["byte_size"].is_null());
    assert!(report["preview_digest"].is_null());
}

#[test]
fn a_failed_snapshot_read_is_a_transient_admin_error_not_a_policy_diagnostic() {
    let (_dir, store) = taxonomy_tests::rig("migration-snapshot-error", 72);
    setup(&store, release(), bindings(1, 1));
    store
        .with_raw_conn(|conn| conn.execute("DROP TABLE gh_manifest_activations", []))
        .unwrap();
    let result = apply_on_machine(
        &store,
        AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs { v: 2 }),
        "test",
        ApprovalContext::Offline,
        MACHINE,
    );
    let error = result.unwrap_err();
    assert_eq!(error.wire_code(), Some("store_error"));
    assert_eq!(error.wire_class(), Some("transient"));
}

#[test]
fn convergence_checks_newest_and_reported_pairs_but_ignores_unreported_history() {
    let (_dir, store) = taxonomy_tests::rig("migration-convergence", 66);
    let mut older = AgentPolicy {
        schema: AGENT_POLICY_SCHEMA_V1.into(),
        version: 6,
        issued_at_unix_secs: 1,
        root_key_id: KEY_ID.into(),
        rule_sets: BTreeMap::from([("github".into(), release())]),
        bindings: bindings(1, 1),
    };
    store.with_raw_conn(|conn| pair(conn, 6, &older)).unwrap();
    store.with_raw_conn(|conn| manifest(conn, 7)).unwrap();
    setup(&store, release(), bindings(1, 2));
    assert_eq!(
        run(&store)["ready"],
        true,
        "unreported old manifest may be unpaired"
    );
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO member_grants (member_id, operation, selector_kind, selector, pairing_id, created_at_ms)
                 VALUES (?1, 'secret_use', 'none', '', '', 1)",
                [format!("fed-computer:{OTHER_MACHINE}")],
            )?;
            activation(conn, OTHER_MACHINE, 6)
        })
        .unwrap();
    let report = run(&store);
    assert_eq!(report["reason"]["kind"], "policy_rollout_pending");
    samples::pin("dry-run-rollout-pending", &report);
    store
        .with_raw_conn(|conn| activation(conn, OTHER_MACHINE, 7))
        .unwrap();
    let report = run(&store);
    assert_eq!(report["reason"]["kind"], "policy_not_converged");
    samples::pin("dry-run-not-converged", &report);
    store
        .with_raw_conn(|conn| activation(conn, OTHER_MACHINE, 8))
        .unwrap();
    assert_eq!(run(&store)["ready"], true);
    store.with_raw_conn(|conn| manifest(conn, 9)).unwrap();
    assert_eq!(run(&store)["reason"]["kind"], "policy_not_converged");
    store
        .with_raw_conn(|conn| {
            older.version = 9;
            insert_policy(conn, 9, &older)
        })
        .unwrap();
    assert_eq!(run(&store)["code"], "policy_rollout_pending");
}

#[test]
fn paused_inventory_has_the_exact_grant_and_row_to_remove() {
    let (_dir, store) = taxonomy_tests::rig("migration-inventory", 67);
    setup(&store, release(), bindings(1, 1));
    let initial = run(&store);
    install_preview(&store, &initial);
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                [FLEET],
            )
        })
        .unwrap();
    let report = run(&store);
    let key = initial["rows"][0]["row_key"].as_str().unwrap();
    assert_eq!(
        report["reason"],
        json!({"kind":"inventory_not_empty", "grant_id":"preview-fixture",
        "row_key":key, "remedy":"Revoke this row on this computer first."})
    );
    store.with_raw_conn(|conn| conn.execute("INSERT INTO fleet_local_removals (grant_id, row_key) VALUES ('preview-fixture', ?1)", [key])).unwrap();
    assert_eq!(run(&store), initial);
}

#[test]
fn payload_limits_preserve_differences_but_have_no_preview_digest_or_byte_size() {
    let (_dir, store) = taxonomy_tests::rig("migration-row-limit", 68);
    let mut rules = release();
    rules.kinds.retain(|kind| kind.kind != MISSING_READ);
    setup(&store, rules, bindings(1, 65));
    let report = run(&store);
    assert_eq!(report["row_count"], 65);
    assert_eq!(reasons(&report), ["difference", "rows_over_limit"]);
    assert!(report["byte_size"].is_null());
    assert!(report["preview_digest"].is_null());

    let groups = coverage(Some(&release()), &mut Vec::new()).unwrap().groups;
    let row = |i: usize, long: bool| {
        let agent = format!(
            "agent_{i:02}{}",
            if long { "a".repeat(245) } else { String::new() }
        );
        let repo = format!("{}/repo-{i:02}{}", "o".repeat(35), "r".repeat(70));
        PreviewRow {
            row_key: Some(bot_grant_row_key(&agent, "100", &repo)),
            credential_id: "github_app:fixture".into(),
            agent,
            subject: Some("github_app:100".into()),
            resource: format!("github:{repo}"),
            groups: groups.clone(),
        }
    };
    let mut failures = Vec::new();
    let limit: Vec<_> = (0..64).map(|i| row(i, false)).collect();
    assert_eq!(
        preview_payload(&limit, Some(MACHINE), 1, &mut failures)
            .unwrap()
            .rows()
            .len(),
        64
    );
    assert!(failures.is_empty());
    let oversized: Vec<_> = (0..64).map(|i| row(i, true)).collect();
    assert!(preview_payload(&oversized, Some(MACHINE), 1, &mut failures).is_none());
    assert_eq!(failures, [Reason::BytesOverLimit]);
}

#[test]
fn a_binding_with_no_group_lists_no_group_after_its_difference() {
    let (_dir, store) = taxonomy_tests::rig("migration-no-group", 71);
    let mut rules = release();
    rules.kinds.retain(|kind| kind.kind == "node_repository");
    rules.actions.clear();
    setup(&store, rules, bindings(1, 1));
    let report = run(&store);
    assert_eq!(reasons(&report), ["difference", "no_group"]);
    assert_eq!(report["rows"][0]["groups"], json!([]));
    assert!(report["differences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["kind"] == "node_repository"));
    assert!(report["byte_size"].is_null());
    assert!(report["preview_digest"].is_null());
}

#[test]
fn zero_rows_no_group_duplicates_and_decoder_failure_do_not_make_a_preview() {
    let (_dir, store) = taxonomy_tests::rig("migration-invalid-payloads", 69);
    setup(&store, release(), vec![]);
    let report = run(&store);
    samples::pin("dry-run-unencodable", &report);
    assert_eq!(report["reason"]["kind"], "rows_zero");
    assert!(report["byte_size"].is_null());
    assert!(report["preview_digest"].is_null());

    let groups = coverage(Some(&release()), &mut Vec::new()).unwrap().groups;
    let mut row = PreviewRow {
        row_key: Some("agent:example|bot:github_app:100|repository:github:example-org/repo".into()),
        credential_id: "github_app:fixture".into(),
        agent: "example".into(),
        subject: Some("github_app:100".into()),
        resource: "github:example-org/repo".into(),
        groups: groups.clone(),
    };
    let mut failures = Vec::new();
    row.groups.clear();
    assert!(preview_payload(std::slice::from_ref(&row), Some(MACHINE), 1, &mut failures).is_none());
    row.groups = groups;
    assert!(preview_payload(
        &[&row, &row].map(|row| PreviewRow {
            row_key: row.row_key.clone(),
            credential_id: row.credential_id.clone(),
            agent: row.agent.clone(),
            subject: row.subject.clone(),
            resource: row.resource.clone(),
            groups: row.groups.clone(),
        }),
        Some(MACHINE),
        1,
        &mut failures
    )
    .is_none());
    assert_eq!(
        failures,
        [Reason::RowDuplicate {
            row_key: row.row_key.clone().unwrap()
        }]
    );

    row.subject = Some("github_app:invalid".into());
    failures.clear();
    assert!(preview_payload(&[row], Some(MACHINE), 1, &mut failures).is_none());
    assert!(
        matches!(&failures[..], [Reason::PayloadUndecodable { code: "invalid_field", field }] if field == "rows[0].subject.id")
    );
}

#[test]
fn migration_70_pins_state_columns_and_rejects_impossible_writes() {
    let (_dir, sqlite) = taxonomy_tests::sqlite("migration-state-schema", 70);
    super::super::migrate_through_for_test(&sqlite, 69).unwrap();
    super::super::migrate_through_for_test(&sqlite, 70).unwrap();
    sqlite.with_conn(|conn| {
        for (table, columns) in [
            ("agent_policy_migration", "singleton phase policy_version policy_sha256 grant_id record_bytes payload_bytes deliver_until_ms filing card_id last_attempt_ms last_filing_error card_state frozen_at_ms switched_at_ms"),
            ("agent_policy_migration_bots", "grant_id credential_id incarnation github_app_id github_app_agent"),
            ("agent_policy_migration_refusals", "grant_id record_digest code reason refused_at_ms"),
            ("agent_policy_migration_withdrawals", "grant_id card_id drop_after_ms"),
            ("bot_grant_proposals", "proposal_id agent_id app_id app_slug repo grant_id record_bytes payload_bytes deliver_until_ms filing last_attempt_ms card_id card_state state"),
            ("bot_grants_view", "singleton generation digest dirty"),
            ("grant_card_tombstones", "card_id seen_at_ms"),
        ] {
            let actual = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
                .query_map([table], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(actual.join(" "), columns);
            let count: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get(0))?;
            assert_eq!(count, i64::from(table == "bot_grants_view"), "{table}");
        }
        const INSERT: &str = "INSERT INTO agent_policy_migration
            (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
             payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms, switched_at_ms)
            VALUES (?1, ?2, 8, ?3, 'batch', X'01', X'02', 3, 'pending', 'none', 1, ?4)";
        let constraint = |result: rusqlite::Result<usize>| {
            assert_eq!(result.unwrap_err().sqlite_error_code(), Some(rusqlite::ErrorCode::ConstraintViolation));
        };
        for (singleton, phase, hash, switched) in [
            (2, "frozen", HASH.to_owned(), None),
            (1, "none", HASH.to_owned(), None),
            (1, "frozen", "A".repeat(64), None),
            (1, "frozen", "a".repeat(63), None),
            (1, "frozen", format!("{HASH}\0"), None),
            (1, "switched", HASH.to_owned(), None),
            (1, "frozen", HASH.to_owned(), Some(2)),
        ] {
            constraint(conn.execute(INSERT, params![singleton, phase, hash, switched]));
        }
        let insert = || conn.execute(INSERT, params![1, "frozen", HASH, Option::<i64>::None]);
        assert_eq!(insert()?, 1);
        constraint(insert());
        constraint(conn.execute("UPDATE agent_policy_migration SET filing = 'new'", []));
        constraint(conn.execute("UPDATE agent_policy_migration SET card_state = 'new'", []));
        conn.execute("UPDATE agent_policy_migration SET card_state = 'declined'", [])?;
        for state in [Some("open"), Some("none"), None] {
            constraint(conn.execute("UPDATE agent_policy_migration SET card_state = ?1", [state]));
        }
        conn.execute("INSERT INTO agent_policy_migration_bots VALUES ('batch', 'bot', 'first', '100', 'agent')", [])?;
        conn.execute("INSERT INTO agent_policy_migration_refusals VALUES ('batch', 'digest', 'migration_held', 'paused', 2)", [])?;
        constraint(conn.execute("INSERT INTO agent_policy_migration_refusals VALUES ('batch', 'digest', 'migration_held', 'inventory', 3)", []));
        conn.execute("INSERT INTO agent_policy_migration_withdrawals VALUES ('batch', NULL, 3)", [])?;
        assert_eq!(conn.execute("DELETE FROM agent_policy_migration", [])?, 1);
        let counts: (i64, i64, i64) = conn.query_row("SELECT
            (SELECT count(*) FROM agent_policy_migration_bots),
            (SELECT count(*) FROM agent_policy_migration_refusals),
            (SELECT count(*) FROM agent_policy_migration_withdrawals WHERE drop_after_ms = 3)",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        assert_eq!(counts, (0, 0, 1));
        assert_eq!(insert()?, 1);
        conn.execute("UPDATE agent_policy_migration SET phase = 'switched', switched_at_ms = 2", [])?;
        constraint(conn.execute("UPDATE agent_policy_migration SET phase = 'frozen', switched_at_ms = NULL", []));
        constraint(conn.execute("DELETE FROM agent_policy_migration", []));
        constraint(conn.execute(&INSERT.replacen("INSERT", "INSERT OR REPLACE", 1), params![1, "frozen", HASH, Option::<i64>::None]));
        Ok(())
    }).unwrap();
}

#[test]
fn migration_neither_starts_nor_sends_its_card_again_on_a_removed_computer() {
    let (_dir, store) = taxonomy_tests::rig("migration-computer-removed", 72);
    setup(&store, release(), bindings(1, 2));
    let refused = || match start(&store, START_MS).unwrap_err() {
        StoreOpError::PolicyMigrationRefused {
            reason: Some(reason),
            ..
        } => assert_eq!(reason["kind"], "no_current_fleet"),
        other => panic!("expected a refusal, got {other:?}"),
    };
    store.record_removal_from_account(true).unwrap();
    refused();
    store.record_removal_from_account(false).unwrap();
    assert!(start(&store, START_MS).unwrap().needs_filing);
    store.record_removal_from_account(true).unwrap();
    refused();
    store.record_removal_from_account(false).unwrap();
    assert!(start(&store, START_MS).unwrap().needs_filing);
}
