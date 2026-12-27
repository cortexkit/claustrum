use crate::agent_policy::{canonical_legacy_policy_for_test, github_default_rule_set, RuleSet};
use crate::key::MasterKey;
use crate::store::{
    migrate_through_for_test, read_schema_version, taxonomy_tests, AuditCtx, AuditOp,
    EncryptedStore, GrantOperation, SelectorKind, StoreOpError,
};
use rusqlite::{params, params_from_iter, types::Value, Connection, ErrorCode};

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_ID: &str = "0123456789abcdef";

fn assert_constraint(result: rusqlite::Result<usize>, case: &str) {
    let error = result.expect_err(case);
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{case}: {error}"
    );
}

fn raw_manifest(conn: &Connection, version: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO gh_manifests VALUES (?1, X'01', ?2, ?3, ?4, 1, 'import', NULL)",
        params![version, HASH, KEY_ID, &[4_u8; 64][..]],
    )
}

fn raw_policy(version: i64, manifest_version: i64) -> [Value; 9] {
    [
        version.into(),
        vec![1_u8].into(),
        HASH.to_owned().into(),
        KEY_ID.to_owned().into(),
        vec![7_u8; 64].into(),
        100_i64.into(),
        "ceremony".to_owned().into(),
        1_i64.into(),
        manifest_version.into(),
    ]
}

fn policy_state(conn: &Connection, manifest_version: i64) -> rusqlite::Result<(Option<i64>, bool)> {
    let head = conn.query_row("SELECT MAX(version) FROM agent_policies", [], |r| r.get(0))?;
    let paired = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_policies WHERE manifest_version = ?1)",
        [manifest_version],
        |r| r.get(0),
    )?;
    Ok((head, paired))
}

const MANIFEST_AGENT: &str = "agent_0123456789abcdef";
const MACHINE: &str = "22222222222222222222222222222222";

#[test]
fn historical_signed_bot_audit_entries_still_verify() {
    use crate::audit::AuditRecord;

    let (_dir, store) = taxonomy_tests::rig("historical-signed-bot-audit", 80);
    let cases = [
        (AuditOp::GhManifestPropose, "gh_manifest_propose"),
        (
            AuditOp::GhManifestProposalState,
            "gh_manifest_proposal_state",
        ),
        (AuditOp::GhManifestSign, "gh_manifest_sign"),
        (AuditOp::GhManifestStore, "gh_manifest_store"),
        (AuditOp::GhManifestActivation, "gh_manifest_activation"),
        (AuditOp::GhManifestRetire, "gh_manifest_retire"),
        (AuditOp::GhManifestOneTapSet, "gh_manifest_one_tap_set"),
        (AuditOp::AgentPolicySign, "agent_policy_sign"),
        (AuditOp::AgentPolicyStore, "agent_policy_store"),
        (AuditOp::AgentPolicySwitch, "agent_policy_switch"),
    ];
    for (op, expected) in cases {
        let entry = store
            .append_audit(&AuditRecord {
                op,
                actor: "offline-cli".into(),
                credential_id: None,
                payload_hash: Some(HASH.into()),
                alarm: None,
            })
            .unwrap();
        assert_eq!(entry.op, expected);
    }
    let stored = store.read_audit(None).unwrap();
    for (_, expected) in cases {
        assert!(
            stored.iter().any(|entry| entry.op == expected),
            "{expected}"
        );
    }
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

fn prepare(store: &EncryptedStore, agent: &str) -> Result<serde_json::Value, StoreOpError> {
    crate::admin_ops::apply_on_machine(
        store,
        crate::admin_ops::AdminOpBody::GitHubAppManifestPrepare {
            v: 1,
            agent: agent.into(),
        },
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
        MACHINE,
    )
}

fn name_fleet(store: &EncryptedStore) {
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
                ["11111111111111111111111111111111"],
            )
        })
        .unwrap();
}

#[test]
fn github_app_manifest_prepare_pins_permissions_from_newest_rules_release() {
    let (_dir, store) = taxonomy_tests::rig("github-app-prepare-newest", 77);
    name_fleet(&store);
    let rules = crate::agent_policy::github_rule_set_for_test("cortexkit-defaults-2026.12.10");
    store
        .with_raw_conn(|conn| {
            raw_manifest(conn, 41)?;
            let mut row = raw_policy(1, 41);
            row[1] = policy_fixture(1, KEY_ID, &rules).into();
            conn.execute(
                "INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params_from_iter(row),
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        prepare(&store, MANIFEST_AGENT).unwrap()["default_permissions"],
        serde_json::json!({
            "actions": "write",
            "checks": "read",
            "contents": "write",
            "issues": "write",
            "merge_queues": "write",
            "metadata": "read",
            "pull_requests": "write",
            "statuses": "read"
        })
    );
}

#[test]
fn github_app_manifest_prepare_defaults_checks_agent_and_writes_nothing() {
    let (_dir, store) = taxonomy_tests::rig("github-app-prepare", 77);
    name_fleet(&store);
    let before = store.audit_tip().unwrap();
    let reply = prepare(&store, MANIFEST_AGENT).unwrap();
    assert_eq!(reply["status"], "absent");
    assert!(reply.get("name").is_none());
    assert_eq!(
        reply["default_events"],
        serde_json::json!([
            "issues",
            "issue_comment",
            "pull_request",
            "pull_request_review",
            "pull_request_review_comment",
            "release",
            "workflow_job",
            "workflow_run"
        ])
    );
    assert_eq!(reply["default_permissions"]["actions"], "write");
    assert_eq!(reply["default_permissions"]["issues"], "write");
    assert_eq!(reply["default_permissions"]["pull_requests"], "write");
    for bad in [
        "agent_0123456",
        "agent_012345678",
        "agent_0123456789abcde",
        "agent_0123456789abcdef0",
        "agent_0123456789Abcdef",
        "agent_%2123456789abcde",
        "other_0123456789abcdef",
    ] {
        assert!(
            matches!(prepare(&store, bad), Err(StoreOpError::Encode(reason)) if reason.starts_with("agent_invalid:"))
        );
    }
    assert_eq!(store.audit_tip().unwrap(), before);
    assert!(store.meta("github_app:stored").is_err());
}

#[test]
fn github_app_manifest_prepare_ignores_narrowed_and_unreadable_policy() {
    let (_dir, store) = taxonomy_tests::rig("github-app-prepare-active", 79);
    name_fleet(&store);
    let defaults = prepare(&store, MANIFEST_AGENT).unwrap();
    let member = "fed-computer:22222222222222222222222222222222";
    let mut rules = github_default_rule_set().unwrap();
    let mut comment = rules.kind("add_issue_comment").unwrap().clone();
    comment
        .credential
        .as_mut()
        .unwrap()
        .github_permissions
        .remove("pull_requests");
    rules.kinds = vec![comment, rules.kind("node_repository").unwrap().clone()];
    rules.actions.clear();
    store.with_raw_conn(|conn| {
        conn.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 1)", params![crate::federation::SELF_MEMBER_SETTING, member])?;
        raw_manifest(conn, 41)?;
        let mut row = raw_policy(1, 41);
        row[1] = policy_fixture(1, KEY_ID, &rules).into();
        conn.execute("INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(row))?;
        conn.execute("INSERT INTO gh_manifest_activations (member_id, version, payload_sha256, verdict, reported_at_ms) VALUES (?1, 41, ?2, 'valid', 1)", params![member, HASH])?;
        Ok(())
    }).unwrap();
    let before = store.audit_tip().unwrap();
    assert_eq!(prepare(&store, MANIFEST_AGENT).unwrap(), defaults);

    store
        .with_raw_conn(|conn| {
            raw_manifest(conn, 42)?;
            conn.execute(
                "INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params_from_iter(raw_policy(2, 42)),
            )?;
            conn.execute(
                "UPDATE gh_manifest_activations SET version=42 WHERE member_id=?1",
                [member],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(prepare(&store, MANIFEST_AGENT).unwrap(), defaults);
    store
        .with_raw_conn(|conn| conn.execute("DROP TABLE gh_manifest_activations", []))
        .unwrap();
    assert_eq!(prepare(&store, MANIFEST_AGENT).unwrap(), defaults);
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn github_app_manifest_prepare_finds_inactive_apps_but_refuses_nonserving_stores() {
    let (_dir, store) = taxonomy_tests::rig("github-app-prepare-exists", 80);
    store
        .create("github_app:stored", &taxonomy_tests::api_record())
        .unwrap();
    store.with_raw_conn(|conn| conn.execute(
        "UPDATE credentials SET github_app_agent=?1, github_app_created_at_ms=1, state='needs_reauth' WHERE credential_id='github_app:stored'",
        [MANIFEST_AGENT],
    )).unwrap();
    let before = store.audit_tip().unwrap();
    assert_eq!(
        prepare(&store, MANIFEST_AGENT).unwrap(),
        serde_json::json!({"status":"installed", "slug":"stored"})
    );
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 1)",
                params![
                    crate::store::SECRET_HOME_SETTING,
                    "fed-computer:33333333333333333333333333333333"
                ],
            )
        })
        .unwrap();
    assert!(
        matches!(prepare(&store, MANIFEST_AGENT), Err(StoreOpError::Encode(reason)) if reason.starts_with("policy_unavailable:"))
    );
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn migration_51_rejects_invalid_policy_columns_in_an_empty_table() {
    let (_dir, store) = taxonomy_tests::rig("policy-sql-column-checks", 61);
    store.with_raw_conn(|conn| {
        conn.pragma_update(None, "foreign_keys", false)?;
        raw_manifest(conn, 1)?;
        let baseline = raw_policy(1, 1);
        const INSERT: &str = "INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
        assert_constraint(conn.execute(
            "INSERT INTO agent_policies (policy_bytes, policy_sha256, key_id, signature, \
             signed_at_ms, source, approval_seq, manifest_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params_from_iter(&baseline[1..]),
        ), "omitted version");

        let refuse = |index: usize, value: Value| {
            let mut row = baseline.clone();
            row[index] = value;
            assert_constraint(conn.execute(INSERT, params_from_iter(&row)), &format!("column {index}: {:?}", row[index]));
            assert_eq!(policy_state(conn, 1).unwrap(), (None, false));
        };
        for index in 0..baseline.len() {
            refuse(index, Value::Null);
        }
        for index in [0, 5, 7, 8] {
            refuse(index, Value::Real(1.5));
            refuse(index, Value::Text("not numeric".into()));
        }
        for index in [0, 5, 7] {
            refuse(index, Value::Integer(0));
            refuse(index, Value::Integer(-1));
        }
        refuse(1, Value::Blob(vec![]));
        refuse(1, Value::Text("a".into()));
        refuse(4, Value::Blob(vec![0; 63]));
        refuse(4, Value::Text("a".repeat(64)));
        for (index, width) in [(2, 64), (3, 16)] {
            refuse(index, Value::Blob(vec![b'a'; width]));
            refuse(index, Value::Text("a".repeat(width - 1)));
            refuse(index, Value::Text("A".repeat(width)));
            refuse(index, Value::Text(format!("{}\0f", "a".repeat(width))));
            refuse(index, Value::Text(format!("{}\0", "a".repeat(width - 1))));
        }
        refuse(6, Value::Text("import".into()));
        refuse(6, Value::Text("ceremony\0suffix".into()));
        refuse(6, Value::Blob(b"ceremony".to_vec()));
        refuse(8, Value::Integer(2));

        let mut valid = baseline;
        valid[0] = Value::Text("1".into());
        assert_eq!(conn.execute(INSERT, params_from_iter(&valid))?, 1);
        assert_eq!(policy_state(conn, 1)?, (Some(1), true));
        Ok(())
    }).unwrap();
}

#[test]
fn migration_51_policy_triggers_keep_rows_insert_only_and_paired_once() {
    let (_dir, store) = taxonomy_tests::rig("policy-sql-triggers", 62);
    store.with_raw_conn(|conn| {
        raw_manifest(conn, 1)?;
        raw_manifest(conn, 2)?;
        raw_manifest(conn, 3)?;
        conn.execute("INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(raw_policy(2, 1)))?;
        for recursive in [false, true] {
            conn.pragma_update(None, "recursive_triggers", recursive)?;
            assert_constraint(conn.execute("INSERT OR REPLACE INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(raw_policy(3, 1))), "replacement of a paired manifest");
            assert_eq!(policy_state(conn, 1)?, (Some(2), true));
            assert_constraint(conn.execute("INSERT OR REPLACE INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(raw_policy(2, 2))), "replacement of a policy version");
            assert_constraint(conn.execute("INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(raw_policy(1, 3))), "decreasing version");
            assert_constraint(conn.execute("UPDATE agent_policies SET signed_at_ms = 101", []), "update of a stored policy");
            assert_constraint(conn.execute("DELETE FROM agent_policies", []), "delete of a stored policy");
            let kept: (i64, i64, i64) = conn.query_row("SELECT version, manifest_version, signed_at_ms FROM agent_policies", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            assert_eq!(kept, (2, 1, 100));
        }
        assert_eq!(conn.execute("INSERT INTO agent_policies VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params_from_iter(raw_policy(3, 2)))?, 1);
        Ok(())
    }).unwrap();
}

#[test]
fn migration_51_binds_github_app_metadata_to_one_credential() {
    let (_dir, store) = taxonomy_tests::rig("policy-app-identity-columns", 63);
    for id in ["github_app:sample", "apikey:sample"] {
        store.create(id, &taxonomy_tests::api_record()).unwrap();
    }
    store.with_raw_conn(|conn| {
        let write = |credential, id: Value, slug: Value| conn.execute(
            "UPDATE credentials SET github_app_id = ?1, github_app_slug = ?2 WHERE credential_id = ?3",
            params![id, slug, credential],
        );
        let app = "github_app:sample";
        let text = |s: &str| Value::Text(s.into());
        assert_constraint(conn.execute("UPDATE credentials SET github_app_id = '31' WHERE credential_id = ?1", [app]), "updating only the App id");
        assert_constraint(write(app, Value::Null, text("sample")), "missing App id");
        assert_constraint(write(app, text("31"), Value::Null), "missing App slug");
        assert_constraint(write("apikey:sample", text("31"), text("sample")), "non-App credential");
        for invalid in ["", "0", "01", "+1", "-1", "1.5", "1 ", " 1", "3x", "٣", "31\0suffix"] {
            assert_constraint(write(app, text(invalid), text("sample")), invalid);
        }
        for (id, slug) in [
            (Value::Blob(b"31".to_vec()), text("sample")),
            (text("31"), Value::Blob(b"sample".to_vec())),
            (text("31"), text("other")),
            (text("31"), text("sample\0other")),
        ] {
            assert_constraint(write(app, id, slug), "malformed App metadata pair");
        }
        assert_eq!(write(app, text("31"), text("sample"))?, 1);
        assert_eq!(write(app, Value::Null, Value::Null)?, 1);
        Ok(())
    }).unwrap();
}

#[test]
fn migration_52_github_app_attestation_requires_a_pair_and_reserves_the_agent_in_any_state() {
    let (_dir, store) = taxonomy_tests::rig("github-app-attestation-schema", 93);
    for id in ["github_app:first", "github_app:second", "apikey:sample"] {
        store.create(id, &taxonomy_tests::api_record()).unwrap();
    }
    store
        .with_raw_conn(|conn| {
            let write = |id, created_at: Option<i64>, agent: Option<&str>, slot: Option<&str>| {
                conn.execute(
                    "UPDATE credentials SET github_app_created_at_ms=?1, github_app_agent=?2, \
                 github_app_relay_slot=?3 WHERE credential_id=?4",
                    params![created_at, agent, slot, id],
                )
            };
            let first = "github_app:first";
            let second = "github_app:second";
            let agent = Some("agent_0000000000000001");
            let slot = Some("slot");
            for (id, time, agent, slot, label) in [
                (first, None, None, slot, "slot without attestation"),
                (first, Some(1), None, None, "creation time alone"),
                (first, None, agent, None, "agent alone"),
                ("apikey:sample", Some(1), agent, slot, "non-App attestation"),
            ] {
                assert_constraint(write(id, time, agent, slot), label);
            }
            assert_eq!(write(first, Some(1), agent, None)?, 1);
            conn.execute(
                "UPDATE credentials SET state='needs_reauth' WHERE credential_id=?1",
                [first],
            )?;
            assert_constraint(
                write(second, Some(2), agent, slot),
                "agent held by invalidated App",
            );
            assert_eq!(write(first, None, None, None)?, 1);
            assert_eq!(write(second, Some(2), agent, slot)?, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn migration_51_preserves_every_grant_and_generation_in_a_schema_50_vault() {
    let (_dir, sqlite) = taxonomy_tests::sqlite("policy-grants-upgrade", 64);
    migrate_through_for_test(&sqlite, 50).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([64; 32])).unwrap();
    let initial_generation = store.grants_generation().unwrap();
    use GrantOperation::*;
    for (i, (op, kind, selector)) in [
        (Read, SelectorKind::Exact, "github_app:sample"),
        (Sign, SelectorKind::Category, "custom"),
        (Open, SelectorKind::Exact, "key"),
        (List, SelectorKind::Category, "custom"),
        (Deposit, SelectorKind::Category, "browser-session"),
        (AccountToken, SelectorKind::Audience, "cortexkit-runners"),
        (Seal, SelectorKind::Exact, "key"),
    ]
    .into_iter()
    .enumerate()
    {
        store
            .create_pre_provenance_grant_for_test(
                "reserved",
                &format!("principal-{i}"),
                kind,
                selector,
                op,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    let grants = store.list_read_grants().unwrap();
    let generation = store.grants_generation().unwrap();
    let audit = store.read_audit(None).unwrap();
    assert_eq!(grants.len(), 7);
    assert_eq!(generation, initial_generation + 7);
    assert_eq!(store.with_raw_conn(read_schema_version).unwrap(), 50);
    migrate_through_for_test(&store.store, 51).unwrap();
    assert_eq!(store.with_raw_conn(read_schema_version).unwrap(), 51);
    assert_eq!(store.list_read_grants().unwrap(), grants);
    assert_eq!(store.grants_generation().unwrap(), generation);
    assert_eq!(store.read_audit(None).unwrap(), audit);

    store
        .with_raw_conn(|conn| {
            for (kind, op) in [
                ("exact", "unknown"),
                ("category", "seal"),
                ("exact", "account_token"),
                ("audience", "policy_token"),
                ("category", "policy_token"),
            ] {
                assert_constraint(conn.execute(
                "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms)
                 VALUES ('reserved', 'sql', ?1, 'selector', ?2, 123)",
                params![kind, op],
            ), &format!("{kind} {op}"));
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(
        "policy_token".parse::<GrantOperation>().unwrap(),
        PolicyToken
    );
    assert_eq!(PolicyToken.as_str(), "policy_token");
    assert_eq!(
        serde_json::to_string(&PolicyToken).unwrap(),
        "\"policy_token\""
    );
    assert!(SelectorKind::Category
        .validate_operation(PolicyToken)
        .is_err());
    assert!(SelectorKind::Audience
        .validate_operation(PolicyToken)
        .is_err());
    store
        .create_pre_provenance_grant_for_test(
            "reserved",
            "policy-client",
            SelectorKind::Exact,
            "github_app:sample",
            PolicyToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    assert!(store
        .list_read_grants()
        .unwrap()
        .iter()
        .any(|g| g.operation == PolicyToken && g.selector == "github_app:sample"));
    assert_eq!(store.grants_generation().unwrap(), generation + 1);
}

fn policy_fixture(version: i64, key_id: &str, rules: &RuleSet) -> Vec<u8> {
    canonical_legacy_policy_for_test(&serde_json::json!({
        "schema":"ck-agent-policy/v1", "version":version, "issued_at_unix_secs":1,
        "root_key_id":key_id, "rule_sets":{"github":rules}, "bindings":[]
    }))
}
