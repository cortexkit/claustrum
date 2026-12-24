use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_role_agent_data::Op;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rusqlite::{params, types::Value as SqlValue};

use super::*;
use crate::admin_approval::ApprovalContext;
use crate::admin_ops::{
    apply, apply_on_machine, AdminOpBody, AgentPolicyMigrateDryRunArgs, ADMIN_OP_SCHEMA_V1,
    ADMIN_OP_SCHEMA_V2,
};
use crate::agent_policy::{
    github_rule_set_for_named_release, policy_sha256, signed_input, AGENT_POLICY_SCHEMA_V1,
};
use crate::audit::AuditCtx;
use crate::oauth::OAuthCredential;
use crate::record::{CredentialKind, VaultRecord};
use crate::refresh_adapters::github_app::{GithubAppIdentity, ADAPTER_NAME};
use crate::store::agent_moves::{fixtures, SourceWork};
use crate::store::{
    migration_10_tests::every_table_row, taxonomy_tests, DeclaredGrantSet, GitHubAppAttestation,
    GitHubAppCreation, GitHubAppRelayError, GrantOperation, SelectorKind,
};
use crate::test_support::TestTempDir;

const MACHINE: &str = "0000000000000000000000000000000a";
const FLEET: &str = "0000000000000000000000000000000f";
const MANIFEST_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY: &str = include_str!("../tests/fixtures/github_app/test_private_key_pkcs1.pem");

fn agent(n: usize) -> String {
    format!("agent_{n:016x}")
}

fn binding(agent: &str, slug: &str) -> Binding {
    Binding {
        service: "github".into(),
        agent: agent.into(),
        identity: format!("github_app:{slug}"),
        resources: vec![format!("example-org/{slug}")],
    }
}

/// Save an App the way `ck auth put` does: only its key and client id.
fn save_by_hand(store: &EncryptedStore, slug: &str, pem: &str) -> String {
    let id = format!("github_app:{slug}");
    let oauth = OAuthCredential {
        access_token: String::new().into(),
        refresh_token: pem.to_owned().into(),
        expires_at_ms: None,
        token_url: String::new(),
        client_id: Some("fixture-client".into()),
        client_secret: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    store
        .create(
            &id,
            &VaultRecord::new_oauth("operator", ADAPTER_NAME, oauth, Vec::new()),
        )
        .unwrap();
    id
}

/// A hand-saved App learns its App id and slug from its first refresh.
fn refresh_identity(store: &EncryptedStore, id: &str, app_id: usize) {
    let mut record = store.get(id).unwrap();
    record.oauth.as_mut().unwrap().access_token = "fixture-token".to_owned().into();
    store
        .commit_refresh(
            id,
            record.record_version,
            &store.credential_incarnation(id).unwrap(),
            &record,
            Some(&GithubAppIdentity {
                app_id: app_id.to_string(),
                slug: id.strip_prefix("github_app:").unwrap().into(),
            }),
        )
        .unwrap();
}

fn hand_saved(store: &EncryptedStore, slug: &str, app_id: usize) -> String {
    let id = save_by_hand(store, slug, KEY);
    refresh_identity(store, &id, app_id);
    id
}

fn install_root(store: &EncryptedStore) -> Ed25519KeyPair {
    let der = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der.as_ref())
    );
    store
        .put_legacy_manifest_root_for_tests(
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "operator",
                pem.into_bytes(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap()
}

/// Store `bindings` as a policy that this computer reports as active. `sign` turns the
/// signing input into the stored signature, so a test can store a wrong one.
fn activate_policy(
    store: &EncryptedStore,
    key_id: &str,
    mut bindings: Vec<Binding>,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) {
    bindings.sort_by(|a, b| a.agent.cmp(&b.agent));
    let policy = AgentPolicy {
        schema: AGENT_POLICY_SCHEMA_V1.into(),
        version: 8,
        issued_at_unix_secs: 1,
        root_key_id: key_id.into(),
        rule_sets: BTreeMap::from([(
            "github".into(),
            github_rule_set_for_named_release("cortexkit-defaults-2026.12.7").unwrap(),
        )]),
        bindings,
    };
    let bytes = policy.canonical_signing_bytes().unwrap();
    let signature = sign(&signed_input(&bytes).unwrap());
    let member = format!("fed-computer:{MACHINE}");
    store
        .with_raw_conn(|conn| {
            for (name, value) in [
                (crate::federation::SELF_MEMBER_SETTING, member.as_str()),
                (crate::store::fleet_store::CURRENT_FLEET_SETTING, FLEET),
            ] {
                conn.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                    [name, value],
                )?;
            }
            conn.execute(
                "INSERT INTO gh_manifests VALUES (8, X'01', ?1, ?2, zeroblob(64), 1, 'import', NULL)",
                [MANIFEST_HASH, key_id],
            )?;
            conn.execute(
                "INSERT INTO agent_policies VALUES (8, ?1, ?2, ?3, ?4, 1, 'ceremony', 1, 8)",
                params![bytes, policy_sha256(&bytes), key_id, signature],
            )?;
            conn.execute(
                "INSERT INTO gh_manifest_activations
                 (member_id, version, payload_sha256, verdict, reported_at_ms)
                 VALUES (?1, 8, ?2, 'valid', 1)",
                [&member, MANIFEST_HASH],
            )
        })
        .unwrap();
}

fn signed_rig(label: &str, seed: u8, bindings: Vec<Binding>) -> (TestTempDir, EncryptedStore) {
    let (dir, store) = taxonomy_tests::rig(label, seed);
    let root = install_root(&store);
    let key_id = crate::signing::key_id_for_public(root.public_key().as_ref());
    activate_policy(&store, &key_id, bindings, |input| {
        root.sign(input).as_ref().to_vec()
    });
    (dir, store)
}

fn record(store: &EncryptedStore, dry_run: bool) -> Result<Value, StoreOpError> {
    apply(
        store,
        AdminOpBody::GitHubAppRecordFonsos {
            v: ADMIN_OP_SCHEMA_V1,
            dry_run,
        },
        "test-admin",
        ApprovalContext::Offline,
    )
}

fn counts(report: &Value) -> [u64; 3] {
    ["recorded", "already_recorded", "refused"].map(|key| report[key].as_u64().unwrap())
}

/// Every column of every credential, by id.
fn credential_rows(store: &EncryptedStore) -> BTreeMap<String, Vec<SqlValue>> {
    store
        .with_raw_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT credential_id, * FROM credentials ORDER BY credential_id")?;
            let columns = stmt.column_count();
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get(0)?,
                    (1..columns)
                        .map(|column| row.get(column))
                        .collect::<rusqlite::Result<_>>()?,
                ))
            })?;
            rows.collect()
        })
        .unwrap()
}

type Owner = (Option<String>, Option<i64>, Option<String>);

fn owner(store: &EncryptedStore, id: &str) -> Owner {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT github_app_agent, github_app_created_at_ms, github_app_relay_slot
                 FROM credentials WHERE credential_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
        })
        .unwrap()
}

/// Audit rows this operation wrote, as (credential, actor), in chain order.
fn owner_audits(store: &EncryptedStore) -> Vec<(String, String)> {
    store
        .with_raw_conn(|conn| {
            conn.prepare(
                "SELECT credential_id, actor FROM audit_log
                 WHERE op = 'github_app.owner_record' AND payload_hash IS NOT NULL ORDER BY seq",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
        })
        .unwrap()
}

fn migration_reasons(store: &EncryptedStore) -> BTreeSet<String> {
    apply_on_machine(
        store,
        AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs {
            v: ADMIN_OP_SCHEMA_V2,
        }),
        "test",
        ApprovalContext::Offline,
        MACHINE,
    )
    .unwrap()["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|failure| failure["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn recording_copies_the_signed_owner_once_and_a_second_run_writes_nothing() {
    // The registry's earliest ids have 8 digits and are still in use.
    let early = "agent_00c0ffee".to_owned();
    let (_dir, store) = signed_rig(
        "app-owner-record",
        31,
        vec![binding(&agent(1), "first"), binding(&early, "second")],
    );
    let first = hand_saved(&store, "first", 101);
    let second = hand_saved(&store, "second", 102);
    assert_eq!(
        migration_reasons(&store),
        BTreeSet::from(["no_holder".to_owned()])
    );

    let before = every_table_row(&store.store);
    let preview = record(&store, true).unwrap();
    assert_eq!(every_table_row(&store.store), before, "a dry run wrote");
    assert_eq!(preview["dry_run"], true);

    let started = now_ms();
    let report = record(&store, false).unwrap();
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["policy_version"], 8);
    assert_eq!(counts(&report), [2, 0, 0]);
    assert_eq!(
        preview["apps"], report["apps"],
        "the dry run foretold another result"
    );
    assert_eq!(
        report["apps"][0],
        json!({"credential_id": first, "agent": agent(1), "outcome": "recorded"})
    );
    for (id, agent) in [(&first, agent(1)), (&second, early.clone())] {
        let (recorded, at, slot) = owner(&store, id);
        assert_eq!(recorded, Some(agent));
        assert!((started..=now_ms()).contains(&at.unwrap()));
        assert_eq!(slot, None);
    }
    assert_eq!(
        owner_audits(&store),
        [
            (first.clone(), format!("test-admin/owner:{}", agent(1))),
            (second, format!("test-admin/owner:{early}")),
        ]
    );

    let recorded = every_table_row(&store.store);
    assert_eq!(counts(&record(&store, false).unwrap()), [0, 2, 0]);
    assert_eq!(
        every_table_row(&store.store),
        recorded,
        "a second run wrote"
    );

    // The readers that looked for an owner now find one.
    assert_eq!(migration_reasons(&store), BTreeSet::new());
    assert!(store.github_app_present(101).unwrap());
    assert!(matches!(
        store.github_app_relay("first"),
        Err(GitHubAppRelayError::NoRelay)
    ));
}

#[test]
fn a_recorded_app_moves_with_its_fonso_and_keeps_its_identity_on_refresh() {
    let (_dir, store) = signed_rig(
        "app-owner-readers",
        32,
        vec![binding(fixtures::AGENT, "mover")],
    );
    // Moving an App seals it with the fleet's key.
    store
        .seed_agent_move_epoch_for_tests(&format!("fed-computer:{MACHINE}"))
        .unwrap();
    let id = hand_saved(&store, "mover", 101);
    let prepare = |cut: &str| {
        let request = fixtures::request(Op::Prepare, cut, json!({}));
        match store.agent_move_begin_prepare(&request).unwrap() {
            SourceWork::Items(items) => items.into_iter().map(|item| item.agent).collect(),
            SourceWork::Reply(reply) => panic!("a new cut has no stored reply: {reply}"),
        }
    };
    let nothing: Vec<String> = prepare(&"c".repeat(32));
    assert!(nothing.is_empty(), "an App without an owner was found");
    store
        .with_raw_conn(|conn| conn.execute("DELETE FROM agent_moves", []))
        .unwrap();

    record(&store, false).unwrap();
    refresh_identity(&store, &id, 999);
    let app_id: String = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT github_app_id FROM credentials WHERE credential_id = ?1",
                [&id],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(app_id, "101", "a refresh changed a recorded identity");

    let moved: Vec<String> = prepare(&"d".repeat(32));
    assert_eq!(moved, [fixtures::AGENT]);
}

#[test]
fn each_refused_app_keeps_its_row_while_the_others_are_recorded() {
    let moving = fixtures::AGENT;
    let (_dir, store) = signed_rig(
        "app-owner-refusals",
        33,
        vec![
            binding(&agent(1), "good"),
            binding(&agent(2), "taken"),
            binding(&agent(3), "missing"),
            binding(&agent(4), "inactive"),
            binding(&agent(5), "unrefreshed"),
            binding(&agent(6), "pending"),
            binding(&agent(7), "bad-key"),
            binding(&agent(8), "second-app"),
            binding(&agent(9), "elsewhere"),
            binding(moving, "moving"),
            binding("worker", "old-name"),
        ],
    );
    for (app_id, slug) in [
        "good",
        "taken",
        "inactive",
        "pending",
        "second-app",
        "elsewhere",
        "moving",
        "old-name",
    ]
    .into_iter()
    .enumerate()
    {
        hand_saved(&store, slug, 200 + app_id);
    }
    save_by_hand(&store, "unrefreshed", KEY);
    let bad_key = save_by_hand(&store, "bad-key", "not a private key");
    refresh_identity(&store, &bad_key, 300);
    let other_app = binding(&agent(8), "first-app").identity;
    store
        .create_visible_github_app_for_test(
            GitHubAppCreation {
                slug: "first-app",
                app_id: 301,
                agent: &agent(8),
                pem: &KEY.to_owned().into(),
                client_id: "fixture-client",
                relay: None,
            },
            "test",
        )
        .unwrap();
    store
        .agent_move_begin_prepare(&fixtures::request(Op::Prepare, &"c".repeat(32), json!({})))
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET github_app_agent = ?1, github_app_created_at_ms = 7
                 WHERE credential_id = 'github_app:taken'",
                [agent(90)],
            )?;
            conn.execute_batch(
                "UPDATE credentials SET state = 'needs_reauth'
                     WHERE credential_id = 'github_app:inactive';
                 UPDATE credentials SET github_app_install_pending = 1
                     WHERE credential_id = 'github_app:pending';
                 INSERT INTO agent_moves (cut_id, side, step, refs, operations)
                     VALUES ('gone', 'source', 'released', '[]', '{}');",
            )?;
            conn.execute(
                "INSERT INTO agent_move_refs (cut_id, agent_id, released, holder_box)
                 VALUES ('gone', ?1, 1, 'fed-computer:elsewhere')",
                [agent(9)],
            )
        })
        .unwrap();

    let before = credential_rows(&store);
    let report = record(&store, false).unwrap();
    assert_eq!(counts(&report), [1, 0, 10]);
    let refused: BTreeMap<&str, (&str, Option<&str>)> = report["apps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|app| app["outcome"] == "refused")
        .map(|app| {
            (
                app["credential_id"].as_str().unwrap(),
                (
                    app["reason"].as_str().unwrap(),
                    app["conflicts_with"].as_str(),
                ),
            )
        })
        .collect();
    assert_eq!(
        refused,
        BTreeMap::from([
            (
                "github_app:taken",
                ("owner_differs", Some(agent(90).as_str()))
            ),
            ("github_app:missing", ("app_missing", None)),
            ("github_app:inactive", ("app_not_active", None)),
            ("github_app:unrefreshed", ("app_identity_missing", None)),
            ("github_app:pending", ("app_install_pending", None)),
            ("github_app:bad-key", ("app_key_unusable", None)),
            (
                "github_app:second-app",
                ("agent_has_other_app", Some(other_app.as_str()))
            ),
            ("github_app:elsewhere", ("agent_held_elsewhere", None)),
            ("github_app:moving", ("agent_move_in_progress", None)),
            ("github_app:old-name", ("agent_invalid", None)),
        ])
    );

    let mut after = credential_rows(&store);
    assert_ne!(after["github_app:good"], before["github_app:good"]);
    after.insert("github_app:good".into(), before["github_app:good"].clone());
    assert_eq!(after, before, "a refused App's row changed");
    assert_eq!(owner(&store, "github_app:good").0, Some(agent(1)));
    assert_eq!(owner_audits(&store).len(), 1);
}

#[test]
fn a_doubled_pairing_refuses_every_app_it_touches() {
    let (_dir, store) = taxonomy_tests::rig("app-owner-doubled", 34);
    for (app_id, slug) in ["shared", "one", "two", "plain"].into_iter().enumerate() {
        hand_saved(&store, slug, 400 + app_id);
    }
    // The policy parser refuses these pairings, so give them to the check directly.
    let bindings = [
        binding(&agent(1), "shared"),
        binding(&agent(2), "shared"),
        binding(&agent(3), "one"),
        binding(&agent(3), "two"),
        binding(&agent(4), "plain"),
    ];
    let policy = AgentPolicySummary {
        version: 8,
        policy_sha256: MANIFEST_HASH.into(),
    };
    let apps = store
        .fenced_write_or_refuse(|tx| {
            Ok(store.record_owners(
                tx,
                &bindings.iter().collect::<Vec<_>>(),
                &policy,
                Some("test"),
            ))
        })
        .unwrap();
    let results: Vec<_> = apps
        .iter()
        .map(|app| app["reason"].as_str().or(app["outcome"].as_str()).unwrap())
        .collect();
    assert_eq!(
        results,
        [
            "policy_app_has_two_agents",
            "policy_app_has_two_agents",
            "policy_agent_has_two_apps",
            "policy_agent_has_two_apps",
            "recorded",
        ]
    );
    for slug in ["shared", "one", "two"] {
        assert_eq!(
            owner(&store, &format!("github_app:{slug}")),
            (None, None, None)
        );
    }
}

#[test]
fn a_policy_that_does_not_verify_or_is_not_active_records_nothing() {
    let refuses = |store: &EncryptedStore, code: &str| {
        let before = every_table_row(&store.store);
        for dry_run in [true, false] {
            match record(store, dry_run) {
                Err(StoreOpError::Encode(message)) => {
                    assert!(message.starts_with(&format!("{code}:")), "{message}")
                }
                other => panic!("expected {code}, got {other:?}"),
            }
        }
        assert_eq!(every_table_row(&store.store), before);
    };

    let (_dir, store) = taxonomy_tests::rig("app-owner-unsigned", 35);
    let root = install_root(&store);
    hand_saved(&store, "first", 101);
    refuses(&store, "policy_not_converged");
    let key_id = crate::signing::key_id_for_public(root.public_key().as_ref());
    // The right key over the wrong bytes: only checking the signature catches this.
    activate_policy(
        &store,
        &key_id,
        vec![binding(&agent(1), "first")],
        |input| root.sign(&input[1..]).as_ref().to_vec(),
    );
    refuses(&store, "policy_unavailable");
}

#[test]
fn a_frozen_or_finished_permission_move_refuses_the_whole_command() {
    let (_dir, store) = signed_rig("app-owner-frozen", 36, vec![binding(&agent(1), "first")]);
    hand_saved(&store, "first", 101);
    record(&store, false).unwrap();
    store
        .start_policy_migration(true, Some(MACHINE), || 120_000)
        .unwrap();
    let refuses = |code: &str| {
        let before = every_table_row(&store.store);
        for dry_run in [true, false] {
            assert_eq!(
                record(&store, dry_run).unwrap_err().wire_code(),
                Some(code),
                "dry_run {dry_run}"
            );
        }
        assert_eq!(every_table_row(&store.store), before);
    };
    refuses("policy_frozen");
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE agent_policy_migration SET phase = 'switched', switched_at_ms = 2",
                [],
            )?;
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'grants', 0)",
                [crate::store::policy_token::AUTHORIZATION_MODE_SETTING],
            )
        })
        .unwrap();
    refuses("grants_mode");
}

#[test]
fn a_listing_attests_a_recorded_owner_like_a_created_one() {
    let (_dir, store) = signed_rig("app-owner-listing", 37, vec![binding(&agent(1), "first")]);
    let id = hand_saved(&store, "first", 101);
    store
        .create_read_grant_audited(
            "reserved",
            "fixture",
            SelectorKind::Exact,
            &id,
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let listed = || {
        store
            .list_scoped_snapshot("reserved", "fixture", &DeclaredGrantSet::empty())
            .unwrap()
            .rows
            .into_iter()
            .next()
            .and_then(|row| row.github_app)
            .unwrap()
    };
    assert_eq!(listed().attestation, None);
    record(&store, false).unwrap();
    assert_eq!(
        listed().attestation,
        Some(GitHubAppAttestation::Vault {
            created_at_ms: owner(&store, &id).1.unwrap(),
            agent: agent(1),
        })
    );
}
