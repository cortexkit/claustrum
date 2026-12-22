use std::collections::BTreeSet;

use credentials_core::admin_ops::AdminOpBody;
use credentials_core::record::{CredentialKind, VaultRecord};
use serde_json::{json, Value};

pub(super) fn bodies() -> Vec<(Value, bool)> {
    let id = "apikey:never-written";
    let record =
        VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None);
    let grant = json!({"principal_id":"fixture","credential_prefix":id,"operation":"read"});
    let grant_v2 = json!({"principal_kind":"reserved","principal_id":"fixture","selector_kind":"exact","selector":id,"operation":"read"});
    let binding = json!({"action":"remove","repo":"fixture/repo"});
    let member = "fed-computer:00000000000000000000000000000001";
    let member_grant = json!({"member":member,"operation":"remote_read","selector":{"kind":"exact","selector":id}});
    let allowed = [
        ("status", json!({})),
        ("remove", json!({"id":id})),
        ("logout", json!({"id":id})),
        ("reactivate", json!({"id":id})),
        ("set_plan", json!({"credential_id":id,"plan_tier":"pro"})),
        (
            "set_charge_basis",
            json!({"credential_id":id,"charge_basis":"metered_api","incarnation":"00000000000000000000000000000001"}),
        ),
        (
            "set_providers",
            json!({"credential_id":id,"mode":"add","provider_ids":[]}),
        ),
        ("clear_condition", json!({"credential_id":id})),
        ("grant_revoke_v2", grant_v2.clone()),
        ("enroll_deny", json!({"request_id":"fixture"})),
        ("enroll_revoke", json!({"name":"fixture"})),
        (
            "secret_put",
            json!({"kind":"api_key","name":"fixture","material_b64url":"inert"}),
        ),
        (
            "secret_set_this_computer_only",
            json!({"name":"fixture","this_computer_only":true}),
        ),
        ("secret_revoke_grant", json!({"grant_id":"fixture"})),
    ];
    let refused = [
        (
            "sync_resolve",
            json!({"id":"credential:opaque:example","keep":"a".repeat(32)}),
        ),
        (
            "sync_clear_condition",
            json!({"peer":"b".repeat(32),"reason":"handover_unavailable"}),
        ),
        (
            "approval_preview",
            json!({"body":{"op":"admin.status","v":1}}),
        ),
        (
            "provider_set",
            json!({"service":"fixture","categories":[],"provider_ids":[]}),
        ),
        ("provider_remove", json!({"service":"fixture"})),
        ("operator_sign", json!({"id":id,"payload_b64":""})),
        ("signing_public_key", json!({"id":id})),
        ("ssh_key_agent_allow", json!({"id":id,"targets":[]})),
        ("ssh_key_agent_deny", json!({"id":id})),
        (
            "manifest_import",
            json!({"envelope":{"key_id":"fixture","manifest_bytes":"","signature":""}}),
        ),
        (
            "manifest_sign",
            json!({"manifest_bytes":"","approver":"fixture"}),
        ),
        ("manifest_export", json!({"version":1})),
        ("manifest_list", json!({})),
        ("manifest_retire_machine", json!({"member_id":member})),
        ("manifest_one_tap_set", json!({"enabled":true})),
        ("manifest_one_tap_status", json!({})),
        ("github_binding_preview", json!({"change":binding})),
        (
            "github_binding_commit",
            json!({"change":binding,"base":{"manifest_version":1,"policy_version":1}}),
        ),
        ("policy_root_init", json!({})),
        ("policy_root_show", json!({})),
        ("github_app_manifest_prepare", json!({"agent":"fixture"})),
        ("github_app_install_check", json!({"agent":"fixture"})),
        ("github_app_relay_slot_open", json!({})),
        (
            "github_app_create_complete",
            json!({"agent":"fixture","code":"inert"}),
        ),
        ("github_app_relay_retry", json!({"slug":"fixture"})),
        ("github_app_webhook_rotate", json!({"slug":"fixture"})),
        ("github_app_record_fonsos", json!({"dry_run":true})),
        (
            "agent_policy_sign",
            json!({"policy_bytes":"","manifest_version":1,"approver":"fixture"}),
        ),
        ("agent_policy_list", json!({})),
        ("agent_policy_migrate_dry_run", json!({})),
        ("agent_policy_migrate_status", json!({})),
        ("agent_policy_migrate_start", json!({})),
        ("agent_policy_migrate_cancel", json!({})),
        ("secret_switch_dry_run", json!({"confirmed_readers":[]})),
        ("secret_switch_status", json!({})),
        ("secret_switch_start", json!({"confirmed_readers":[]})),
        ("agent_policy_export", json!({"version":1})),
        (
            "agent_policy_derive",
            json!({"manifest_version":1,"identities":{}}),
        ),
        (
            "store",
            json!({"id":id,"record":record,"audit_op":"put","mode":{"kind":"create"}}),
        ),
        (
            "store_with_media_choice",
            json!({"id":id,"record":record,"audit_op":"put","mode":{"kind":"create"},"media":true}),
        ),
        (
            "store_with_categories",
            json!({"id":id,"record":record,"categories":[]}),
        ),
        (
            "gateway_create",
            json!({"id":id,"record":record,"audit_op":"put","base_url":"","auth_header":"","auth_scheme":"","headers":[],"provider_ids":[]}),
        ),
        (
            "store_with_identity_policy",
            json!({"id":id,"record":record,"audit_op":"put","clear_identity":false}),
        ),
        ("set_identity", json!({"id":id,"identity":{}})),
        // Only v2 is offered; this body's unknown version and v1 are both refused.
        (
            "set_this_computer_only",
            json!({"credential_id":id,"this_computer_only":true}),
        ),
        ("invalidate", json!({"id":id})),
        ("mint_handle", json!({"id":id})),
        ("revoke_handle", json!({"handle":"inert"})),
        ("revoke_handle_by_hash", json!({"handle_hash":"inert"})),
        ("revoke_all_handles", json!({"id":id})),
        ("grant_create", grant.clone()),
        ("grant_revoke", grant),
        ("grant_create_v2", grant_v2),
        (
            "enroll_approve",
            json!({"request_id":"fixture","final_name":"fixture"}),
        ),
        ("enroll_label", json!({"name":"fixture"})),
        ("enroll_reissue", json!({"name":"fixture"})),
        (
            "set_category",
            json!({"credential_id":id,"mode":"add","categories":[]}),
        ),
        ("reclassify", json!({"force":false})),
        (
            "approval",
            json!({"credential_id":id,"artifact_sha256":"","approver":"fixture"}),
        ),
        ("federation_gate_set", json!({"enabled":true})),
        ("secret_phone_gate_set", json!({"enabled":true})),
        ("secret_multi_host_set", json!({"enabled":true})),
        ("secret_basic_auth_set", json!({"enabled":true})),
        ("secret_local_programs_set", json!({"enabled":true})),
        ("secret_dev_desktop_approvals_set", json!({"enabled":true})),
        ("secret_desktop_confirm_set", json!({"enabled":true})),
        ("secret_delete", json!({"name":"fixture"})),
        ("module_secret_list", json!({})),
        (
            "module_secret_delete",
            json!({"module":"fixture","name":"fixture"}),
        ),
        (
            "module_secret_move",
            json!({"from":"fixture","to":"fixture-2"}),
        ),
        ("secret_home_set", json!({"home":"self"})),
        ("federation_self_set", json!({"member":member})),
        ("transfer_init", json!({"self_member":member})),
        ("transfer_recover", json!({})),
        ("transfer_send", json!({"credential_id":id,"to":member})),
        ("transfer_resume", json!({"transfer_id":"fixture"})),
        ("transfer_receive", json!({})),
        (
            "transfer_accept",
            json!({"transfer_id":"fixture","from":member,"replace":false}),
        ),
        (
            "transfer_reject",
            json!({"transfer_id":"fixture","from":member}),
        ),
        ("remote_add", json!({"credential_id":id,"home":member})),
        ("remote_remove", json!({"credential_id":id})),
        ("remote_list", json!({})),
        ("member_grant", member_grant.clone()),
        ("member_revoke", member_grant),
        ("member_list", json!({})),
        ("recovery.passkey_phone_request", json!({})),
        (
            "recovery.passkey_phone_status",
            json!({"request_id":"00112233445566778899aabbccddeeff"}),
        ),
        ("recovery.key_create_prepare", json!({"replace":false})),
        (
            "recovery.password_file_create",
            json!({"password":"fixture-password"}),
        ),
        (
            "recovery.key_create_confirm",
            json!({"request_id":"00112233445566778899aabbccddeeff","recovery_key_id":"ffeeddccbbaa99887766554433221100"}),
        ),
    ];
    let cases: Vec<_> = allowed
        .into_iter()
        .map(|row| (row, true))
        .chain(refused.into_iter().map(|row| (row, false)))
        .map(|((name, mut body), allowed)| {
            body["op"] = if name.contains('.') {
                json!(name)
            } else {
                json!(format!("admin.{name}"))
            };
            // Version validation must run only after the allow-list accepts the body.
            body["v"] = json!(99);
            assert!(
                serde_json::from_value::<AdminOpBody>(body.clone()).is_ok(),
                "fixture body for {name} must decode"
            );
            (body, allowed)
        })
        .collect();
    // Keep an explicit case for every discriminator. A new AdminOpBody variant
    // is denied by default, but still needs a case that proves it at the handler.
    let source = include_str!("../../../credentials-core/src/admin_ops.rs");
    let body = source
        .split_once("pub enum AdminOpBody {")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    let variants: BTreeSet<_> = body
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("#[serde(rename = \"")?
                .strip_suffix("\")]")
        })
        .collect();
    let tested: BTreeSet<_> = cases
        .iter()
        .map(|(body, _)| body["op"].as_str().unwrap())
        .collect();
    assert_eq!(tested, variants);
    assert_eq!(tested.len(), cases.len());
    cases
}
