use std::sync::Arc;

use super::*;
use crate::{
    admin_approval::ApprovalContext,
    admin_ops::{apply, apply_on_machine, AdminOpBody},
    audit::{AuditCtx, AuditOp},
    record::{CredentialKind, VaultRecord},
    store::{taxonomy_tests, AuthorizationMode},
};
use serde_json::json;

const AGENT: &str = "agent_ab64ea0873bbee0c";
const MACHINE: &str = "0000000000000000000000000000000a";
const MANIFEST: &str = "INSERT INTO gh_manifests VALUES \
    (1, x'7b7d', printf('%064d', 0), '0123456789abcdef', zeroblob(64), 1, 'import', NULL);";

fn sql(store: &EncryptedStore, sql: &str) {
    store.with_raw_conn(|conn| conn.execute_batch(sql)).unwrap();
}

fn mode(store: &EncryptedStore) -> Option<String> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT value FROM settings WHERE name = 'authorization.mode')",
                [],
                |row| row.get(0),
            )
        })
        .unwrap()
}

/// No refusal may write: neither the mode nor an audit row.
fn stays(store: &EncryptedStore, root: ServicePolicyRoot, why: &str) {
    let (before, tip) = (mode(store), store.audit_tip().unwrap());
    assert!(!store.start_with_approval_cards(root).unwrap(), "{why}");
    assert_eq!(mode(store), before, "{why}");
    assert_eq!(store.audit_tip().unwrap(), tip, "{why}");
}

#[test]
fn a_new_vault_begins_with_cards_once_and_records_why() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-mode", 101);
    let before = store.read_audit(None).unwrap().len();
    let view = store.bot_grants_snapshot(|| 1).unwrap();
    assert_eq!(
        (view.mode, view.generation),
        (AuthorizationMode::Policy, None)
    );

    assert!(store.may_start_with_approval_cards().unwrap());
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap());
    assert_eq!(mode(&store).as_deref(), Some("grants"));
    let audit = store.read_audit(None).unwrap();
    assert_eq!(audit.len(), before + 1);
    let row = audit.last().unwrap();
    assert_eq!(
        (
            row.op.as_str(),
            row.credential_id.as_deref(),
            row.actor.as_str()
        ),
        (
            "agent_policy_switch",
            Some("authorization-mode|grants|new-vault"),
            "vault"
        )
    );
    // What bot_grants.active and its watch serve, as after the migration of a policy: a
    // first generation that names an empty list.
    let view = store.bot_grants_snapshot(|| 1).unwrap();
    assert_eq!(
        (view.mode, view.generation, view.bindings.map(|b| b.len())),
        (AuthorizationMode::Grants, Some(1), Some(0))
    );
    assert!(store.active_agent_policy().unwrap().1.is_none());

    assert!(!store.may_start_with_approval_cards().unwrap());
    stays(&store, ServicePolicyRoot::Absent, "a second start");
}

#[test]
fn an_upgraded_vault_without_bots_begins_with_cards() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-upgraded", 102);
    store
        .create("apikey:openai", &taxonomy_tests::api_record())
        .unwrap();
    sql(
        &store,
        "INSERT INTO settings (name, value, updated_at_ms) VALUES
            ('fleet.current', '0000000000000000000000000000000f', 0), ('manifest.one_tap', 'false', 0);
         INSERT INTO gh_manifest_activations (member_id) VALUES ('fed-computer:22222222222222222222222222222222');",
    );
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap());
    assert_eq!(mode(&store).as_deref(), Some("grants"));
}

#[test]
fn anything_signed_or_stored_before_keeps_the_mode() {
    let policy = format!(
        "{MANIFEST} INSERT INTO agent_policies VALUES \
         (1, x'7b7d', printf('%064d', 0), '0123456789abcdef', zeroblob(64), 1, 'ceremony', 1, 1);"
    );
    let cases = [
        ("a signed list", MANIFEST.to_owned()),
        ("a policy", policy),
        (
            "a rejected old proposal",
            "INSERT INTO gh_manifest_proposals VALUES ('p', 'a', 1, 's', 'o/r', x'7b7d', 1, \
             x'7b7d', printf('%064d', 0), x'7b7d', printf('%064d', 0), 1, 2, 'superseded', NULL, NULL);"
                .to_owned(),
        ),
        (
            "a migration batch",
            "INSERT INTO agent_policy_migration \
             (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes, \
              payload_bytes, deliver_until_ms, frozen_at_ms) \
             VALUES (1, 'frozen', 1, printf('%064d', 0), 'g', x'00', x'00', 1, 1);"
                .to_owned(),
        ),
        (
            "a cancelled migration batch",
            "INSERT INTO agent_policy_migration_withdrawals VALUES ('g', NULL, 1);".to_owned(),
        ),
        (
            "a configured root",
            "INSERT INTO settings VALUES ('policy_root_credential', 'signing:policy-root:1', 0);"
                .to_owned(),
        ),
    ];
    for (seed, (why, statements)) in (103_u8..).zip(cases) {
        let (_dir, store) = taxonomy_tests::rig("new-vault-kept", seed);
        sql(&store, &statements);
        assert!(!store.may_start_with_approval_cards().unwrap(), "{why}");
        stays(&store, ServicePolicyRoot::Absent, why);
        assert_eq!(mode(&store), None, "{why}");
    }
}

#[test]
fn a_root_key_in_the_vault_keeps_the_mode_in_every_state() {
    let key =
        || VaultRecord::new_static(CredentialKind::SigningKey, "test", b"root".to_vec(), None);
    for (seed, state) in (110_u8..).zip(["active", "needs_reauth", "retired"]) {
        let (_dir, store) = taxonomy_tests::rig("new-vault-legacy-root", seed);
        store
            .put_legacy_manifest_root_for_tests(&key(), AuditCtx::admin(AuditOp::Put))
            .unwrap();
        sql(
            &store,
            &format!(
                "DELETE FROM settings WHERE name = 'policy_root_credential';
                 UPDATE credentials SET state = '{state}'
                 WHERE credential_id = 'signing:gh-manifest-root:1';"
            ),
        );
        stays(&store, ServicePolicyRoot::Absent, state);
    }
    let (_dir, store) = taxonomy_tests::rig("new-vault-own-root", 113);
    store.init_policy_root_admin("test").unwrap();
    sql(
        &store,
        "DELETE FROM settings WHERE name = 'policy_root_credential';",
    );
    stays(&store, ServicePolicyRoot::Absent, "signing:policy-root:1");
}

#[test]
fn only_a_clean_no_from_the_service_counts_as_no_root() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-pin", 114);
    stays(&store, ServicePolicyRoot::Pinned, "a root at the service");
    stays(
        &store,
        ServicePolicyRoot::Unknown,
        "the service was not asked",
    );
    assert_eq!(mode(&store), None);
    // The next start asks again.
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap());
}

#[test]
fn an_app_without_a_recorded_fonso_keeps_the_mode() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-app", 115);
    let id = "github_app:hand-added";
    store.create(id, &taxonomy_tests::api_record()).unwrap();
    stays(
        &store,
        ServicePolicyRoot::Absent,
        "an App GitHub has not named yet",
    );
    sql(
        &store,
        &format!(
            "UPDATE credentials SET github_app_id = '17', github_app_slug = 'hand-added',
                    state = 'needs_reauth' WHERE credential_id = '{id}';"
        ),
    );
    stays(&store, ServicePolicyRoot::Absent, "an App without a Fonso");
    sql(
        &store,
        &format!(
            "UPDATE credentials SET github_app_created_at_ms = 1, github_app_agent = '{AGENT}'
             WHERE credential_id = '{id}';"
        ),
    );
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap());
}

#[test]
fn a_stored_mode_is_never_replaced() {
    // A restored backup brings its mode row with it, so it is one of these cases, too.
    for (seed, stored) in (116_u8..).zip(["grants", "policy", "damaged", ""]) {
        let (_dir, store) = taxonomy_tests::rig("new-vault-stored-mode", seed);
        store.set_authorization_mode_for_test(stored).unwrap();
        assert!(!store.may_start_with_approval_cards().unwrap());
        stays(&store, ServicePolicyRoot::Absent, stored);
        assert_eq!(mode(&store).as_deref(), Some(stored));
    }
}

#[test]
fn two_starts_at_once_write_once() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-race", 120);
    let store = Arc::new(store);
    let before = store.read_audit(None).unwrap().len();
    // Both have already seen a new vault, so only the read under the writer decides.
    assert!(store.may_start_with_approval_cards().unwrap());
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let starts: Vec<_> = (0..2)
        .map(|_| {
            let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .start_with_approval_cards(ServicePolicyRoot::Absent)
                    .unwrap()
            })
        })
        .collect();
    let wrote = starts
        .into_iter()
        .map(|start| start.join().unwrap())
        .filter(|wrote| *wrote)
        .count();
    assert_eq!(wrote, 1);
    assert_eq!(store.read_audit(None).unwrap().len(), before + 1);
}

#[test]
fn a_failed_audit_row_leaves_the_mode_as_it_was() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-fault", 121);
    sql(
        &store,
        "CREATE TRIGGER refuse_switch BEFORE INSERT ON audit_log WHEN NEW.op = 'agent_policy_switch'
         BEGIN SELECT RAISE(ABORT, 'test audit failure'); END;",
    );
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .is_err());
    assert_eq!(mode(&store), None);
    sql(&store, "DROP TRIGGER refuse_switch;");
    assert!(store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap());
}

fn op(value: serde_json::Value) -> AdminOpBody {
    serde_json::from_value(value).unwrap()
}

#[test]
fn signing_operations_refuse_and_reads_still_answer_on_a_vault_with_cards() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-signing", 122);
    store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap();
    let tip = store.audit_tip().unwrap();
    let signing = [
        json!({"op":"admin.manifest_import","v":2,
               "envelope":{"key_id":"k","manifest_bytes":"{}","signature":"s"}}),
        json!({"op":"admin.manifest_sign","v":2,"manifest_bytes":"{}","approver":"a"}),
        json!({"op":"admin.manifest_one_tap_set","v":2,"enabled":true}),
        json!({"op":"admin.agent_policy_derive","v":2,"manifest_version":1,"identities":{}}),
        json!({"op":"admin.agent_policy_migrate_dry_run","v":2}),
        json!({"op":"admin.agent_policy_sign","v":2,"policy_bytes":"{}","manifest_version":1,
               "approver":"a"}),
        json!({"op":"admin.agent_policy_migrate_start","v":2}),
    ];
    for body in signing {
        let body = op(body);
        let name = body.op_name();
        assert_eq!(
            store.check_bot_signing_op(&body).unwrap_err().wire_code(),
            Some("grants_mode"),
            "{name}"
        );
        let error = apply(&store, body, "test", ApprovalContext::Exempt).unwrap_err();
        assert_eq!(error.wire_code(), Some("grants_mode"), "{name}");
    }
    assert_eq!(
        store
            .start_policy_migration(true, Some(MACHINE), || 1)
            .unwrap_err()
            .wire_code(),
        Some("grants_mode")
    );
    for body in [
        json!({"op":"admin.manifest_list","v":2}),
        json!({"op":"admin.manifest_one_tap_status","v":2}),
        json!({"op":"admin.manifest_one_tap_set","v":2,"enabled":false}),
        json!({"op":"admin.agent_policy_list","v":2}),
        json!({"op":"admin.agent_policy_migrate_status","v":2}),
    ] {
        let body = op(body);
        store.check_bot_signing_op(&body).unwrap();
        apply(&store, body, "test", ApprovalContext::Exempt).unwrap();
    }
    // Only turning one-tap off may leave a row behind.
    assert_ne!(store.audit_tip().unwrap(), tip);
    assert_eq!(
        store.read_audit(None).unwrap().last().unwrap().op,
        "gh_manifest_one_tap_set"
    );
}

#[test]
fn a_new_app_waits_for_what_its_approval_card_needs() {
    let (_dir, store) = taxonomy_tests::rig("new-vault-prepare", 123);
    let prepare = |machine: Option<&str>| {
        let body = op(json!({"op":"admin.github_app_manifest_prepare","v":1,"agent":AGENT}));
        match machine {
            Some(machine) => {
                apply_on_machine(&store, body, "test", ApprovalContext::Exempt, machine)
            }
            None => apply(&store, body, "test", ApprovalContext::Exempt),
        }
    };
    let refused = |machine: Option<&str>, code: &str| {
        let error = prepare(machine).unwrap_err().to_string();
        assert!(error.contains(code), "{error}");
    };
    // Signed permissions need no card.
    assert_eq!(prepare(None).unwrap()["status"], "absent");
    store
        .start_with_approval_cards(ServicePolicyRoot::Absent)
        .unwrap();
    refused(None, "machine_id_missing:");
    refused(Some(MACHINE), "fleet_unnamed:");
    sql(
        &store,
        "INSERT INTO settings VALUES ('fleet.current', '0000000000000000000000000000000f', 0);",
    );
    refused(None, "machine_id_missing:");
    assert_eq!(prepare(Some(MACHINE)).unwrap()["status"], "absent");
    // A saved App can finish its installation even while the name is missing.
    store
        .create("github_app:saved", &taxonomy_tests::api_record())
        .unwrap();
    sql(
        &store,
        &format!(
            "DELETE FROM settings WHERE name = 'fleet.current';
             UPDATE credentials SET github_app_id = '17', github_app_slug = 'saved',
                    github_app_created_at_ms = 1, github_app_agent = '{AGENT}'
             WHERE credential_id = 'github_app:saved';"
        ),
    );
    assert_eq!(prepare(None).unwrap()["slug"], "saved");
}
