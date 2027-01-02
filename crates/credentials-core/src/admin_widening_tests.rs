use super::*;
use crate::audit::{AuditCtx, AuditOp};
use crate::store::taxonomy_tests::api_record;
use crate::store::{parse_declared_grants, SelectorKind, SettingsRefSet};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const KEY: &str = "apikey:openai:work";
const CUSTOM: &str = "apikey:custom-work:work";
const MEMBER: &str = "fed-computer:00000000000000000000000000000001";

#[track_caller]
fn rig() -> (crate::test_support::TestTempDir, EncryptedStore) {
    let label = format!("admin-widening-{}", std::panic::Location::caller().line());
    crate::store::taxonomy_tests::rig(&label, 17)
}

fn op(name: &str, mut fields: Value) -> AdminOpBody {
    fields["op"] = if name.contains('.') {
        json!(name)
    } else {
        json!(format!("admin.{name}"))
    };
    if fields["v"].is_null() {
        fields["v"] = json!(1);
    }
    serde_json::from_value(fields).unwrap_or_else(|error| panic!("{name}: {error}"))
}

#[test]
fn only_the_v2_mark_and_clearing_can_prompt_for_this_computer_only() {
    let setter = |v: u32, value: bool| {
        op(
            "set_this_computer_only",
            json!({"v": v, "credential_id": KEY, "this_computer_only": value}),
        )
    };
    assert_eq!(setter(1, true).widening_class(), WideningClass::Never);
    assert_eq!(setter(2, true).widening_class(), WideningClass::Conditional);
    assert_eq!(
        setter(1, false).widening_class(),
        WideningClass::Conditional
    );
    assert_eq!(
        setter(2, false).widening_class(),
        WideningClass::Conditional
    );
    assert_eq!(setter(2, true).keeps_only_here(), Some(KEY));
    assert_eq!(setter(1, true).keeps_only_here(), None);
    assert_eq!(setter(2, false).keeps_only_here(), None);
    // Only setting the mark with v2 takes a reviewed set.
    let items = json!([{"item_id": "a".repeat(32), "version": 1}]);
    let with_items = |v: u32, value: bool| {
        op(
            "set_this_computer_only",
            json!({"v": v, "credential_id": KEY, "this_computer_only": value, "items": items}),
        )
    };
    assert!(with_items(2, true).validate_sync_items().is_ok());
    assert!(with_items(2, false).validate_sync_items().is_err());
    assert!(!with_items(1, true).has_valid_schema_version());
    assert!(with_items(2, true).has_valid_schema_version());
    // A key with no live sync items keeps the mark local and needs no confirmation.
    let (_dir, store) = rig();
    store.create(KEY, &api_record()).unwrap();
    assert!(store
        .plan_admin_widening(&setter(2, true), &[])
        .effects
        .is_empty());
}

#[test]
fn the_secret_setter_prompts_to_clear_a_mark_but_not_to_mark_a_never_synced_secret() {
    let setter = |name: &str, value: bool| {
        op(
            "secret_set_this_computer_only",
            json!({"v": 1, "name": name, "this_computer_only": value}),
        )
    };
    assert_eq!(
        setter("plain", true).widening_class(),
        WideningClass::Conditional
    );
    assert_eq!(
        setter("plain", false).widening_class(),
        WideningClass::Conditional
    );
    assert_eq!(
        setter("plain", true).keeps_secret_only_here(),
        Some("plain")
    );
    assert_eq!(setter("plain", false).keeps_secret_only_here(), None);
    assert_eq!(setter("plain", true).keeps_only_here(), None);
    // Only setting the mark takes a reviewed set.
    let items = json!([{"item_id": "a".repeat(32), "version": 1}]);
    let with_items = |value: bool| {
        op(
            "secret_set_this_computer_only",
            json!({"v": 1, "name": "plain", "this_computer_only": value, "items": items}),
        )
    };
    assert!(with_items(true).validate_sync_items().is_ok());
    assert!(with_items(false).validate_sync_items().is_err());

    let (_dir, store) = rig();
    put_secret(&store, "plain", false);
    put_secret(&store, MARKED_SECRET, true);
    // No live sync items: marking stays local and needs no confirmation.
    assert!(store
        .plan_admin_widening(&setter("plain", true), &[])
        .effects
        .is_empty());
    // Clearing an unmarked secret changes nothing; clearing a marked one lets it sync.
    assert!(store
        .plan_admin_widening(&setter("plain", false), &[])
        .effects
        .is_empty());
    let plan = store.plan_admin_widening(&setter(MARKED_SECRET, false), &[]);
    assert_eq!(plan.effects.len(), 1);
}

const MARKED_SECRET: &str = "marked-fixture";

fn put_secret(store: &EncryptedStore, name: &str, this_computer_only: bool) {
    use base64::Engine as _;
    let material = crate::agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
        b"fixture-service-key".to_vec(),
    ));
    let put = crate::agent_secret::SecretPut {
        port: None,
        name: name.into(),
        kind: "agent_api_key".into(),
        host: Some("x.test".into()),
        path_prefix: None,
        location: Some("authorization_bearer".into()),
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(crate::agent_secret::deposit_plaintext(&material).expose()),
    };
    store
        .secret_put_approved(
            &put,
            "operator",
            crate::admin_approval::ApprovalGuard::EXEMPT,
            this_computer_only,
        )
        .unwrap();
}

#[test]
fn approval_preview_serialization_blanks_all_secret_material() {
    let payload = b"payload sentinel";
    let record = crate::VaultRecord::new_oauth(
        "fixture",
        "fixture",
        crate::oauth::OAuthCredential {
            access_token: "access-sentinel".to_owned().into(),
            refresh_token: "refresh-sentinel".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: Some("client-sentinel".to_owned().into()),
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        payload.to_vec(),
    );
    for (name, more) in [
        ("store", json!({"mode":{"kind":"create"}})),
        (
            "store_with_media_choice",
            json!({"v":2,"mode":{"kind":"create"},"media":true}),
        ),
        (
            "store_with_categories",
            json!({"categories":["llm-provider"]}),
        ),
        (
            "store_with_identity_policy",
            json!({"clear_identity":false}),
        ),
        (
            "gateway_create",
            json!({"v":2,"base_url":"","auth_header":"","auth_scheme":"",
            "headers":[{"name":"x-fixture","value":"header-sentinel"}],"provider_ids":[]}),
        ),
    ] {
        let mut fields = json!({"id":KEY,"record":record,"audit_op":"put"});
        fields
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let original = op(name, fields);
        let bytes = original.approval_preview().unwrap().to_bytes().unwrap();
        let decoded: AdminOpBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.op_name(), "admin.approval_preview");
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["v"], 2);
        assert_eq!(wire["body"]["record"]["payload"], json!([]));
        for field in ["access_token", "refresh_token", "client_secret"] {
            assert_eq!(wire["body"]["record"]["oauth"][field], "", "{field}");
        }
        if name == "gateway_create" {
            assert_eq!(
                wire["body"]["headers"],
                json!([{"name":"x-fixture","value":""}])
            );
        }
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("sentinel"));
        assert!(serde_json::to_value(&original).unwrap()["record"]["payload"] == json!(payload));
    }
    for (name, field, original) in [
        (
            "secret_put",
            "material_b64url",
            json!({"v":2,"kind":"agent_api_key","name":"fixture","material_b64url":"material-sentinel"}),
        ),
        (
            "github_app_create_complete",
            "code",
            json!({"agent":"fixture","code":"code-sentinel"}),
        ),
    ] {
        let original = op(name, original);
        let bytes = original.approval_preview().unwrap().to_bytes().unwrap();
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["body"][field], "");
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("sentinel"));
        assert!(serde_json::to_value(&original).unwrap()[field]
            .as_str()
            .unwrap()
            .ends_with("-sentinel"));
    }
}

#[test]
fn offline_approval_leaves_existing_validation_and_daemon_refusals_first() {
    use crate::admin_approval::ApprovalContext;
    use crate::admin_ops::{apply, FEDERATION_REQUIRES_DAEMON};
    use crate::store::StoreOpError;

    let (_dir, store) = rig();
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    let before = store.audit_tip().unwrap();
    let malformed = op(
        "secret_put",
        json!({
            "v":2,"kind":"agent_api_key","name":"fixture","host":"x.test",
            "location":"authorization_bearer","material_b64url":"!",
        }),
    );
    let baseline = apply(
        &store,
        malformed.clone(),
        "operator",
        ApprovalContext::Exempt,
    )
    .unwrap_err();
    let offline = apply(&store, malformed, "offline-cli", ApprovalContext::Offline).unwrap_err();
    assert_eq!(offline.wire_code(), Some("invalid_credential_id"));
    assert_eq!(offline.to_string(), baseline.to_string());

    let daemon = op(
        "github_app_create_complete",
        json!({"agent":"fixture","code":"fixture"}),
    );
    assert!(
        matches!(apply(&store, daemon, "offline-cli", ApprovalContext::Offline),
        Err(StoreOpError::Encode(message)) if message.starts_with(FEDERATION_REQUIRES_DAEMON))
    );
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn every_admin_variant_matches_the_widening_table() {
    let (_dir, store) = rig();
    store.create(KEY, &api_record()).unwrap();
    store
        .retire_and_revoke_all_audited(KEY, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    store.create(CUSTOM, &api_record()).unwrap();
    crate::admin_ops::apply(
        &store,
        provider_set(&["first"], None, &[]),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let signing_id = "signing:approval-fixture";
    store
        .create(
            signing_id,
            &crate::VaultRecord::new_static(
                CredentialKind::SigningKey,
                "operator",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    put_secret(&store, MARKED_SECRET, true);
    let owner = crate::store::module_secrets::ModuleSecretOwner::new("callosum").unwrap();
    store
        .put_module_secret(&owner, "identity", b"fixture", None, Some(true))
        .unwrap();
    let rows = [
        (WideningClass::Never, "status approval_preview signing_public_key policy_root_show module_secret_list remote_list member_list invalidate logout remove revoke_handle revoke_handle_by_hash revoke_all_handles grant_revoke_v2 enroll_deny enroll_revoke ssh_key_agent_deny secret_delete module_secret_delete secret_revoke_grant remote_remove member_revoke transfer_reject enroll_label set_identity set_plan clear_condition lost_login_drop operator_sign federation_self_set login_move_cancel transfer_resume transfer_receive github_app_manifest_prepare github_app_install_check github_app_create_approve github_app_relay_slot_open github_app_relay_retry github_app_webhook_rotate grant_create grant_revoke"),
        (WideningClass::Always, "grant_create_v2 enroll_approve enroll_reissue mint_handle approval github_app_create_complete transfer_send transfer_accept transfer_recover login_move remote_add member_grant module_secret_move module_secret_put_back module_secret_set_aside set_charge_basis"),
        (WideningClass::Conditional, "reactivate secret_multi_host_set secret_basic_auth_set secret_local_programs_set secret_desktop_confirm_set secret_phone_gate_set federation_gate_set transfer_init provider_set provider_remove ssh_key_agent_allow secret_put secret_home_set secret_set_this_computer_only"),
        (WideningClass::Reach, "store store_with_categories store_with_media_choice store_with_identity_policy gateway_create set_category set_providers reclassify"),
        (WideningClass::Never, "recovery.passkey_phone_request recovery.passkey_phone_status"),
        (WideningClass::Never, "recovery.key_create_prepare recovery.password_file_create recovery.key_create_confirm"),
        (WideningClass::Never, "recovery.transfer_status recovery.transfer_cancel recovery.transfer_start"),
        (WideningClass::Never, "secret_switch_dry_run secret_switch_status secret_switch_start"),
        (WideningClass::Never, "sync_resolve sync_clear_condition"),
        (WideningClass::Never, "secret_edit"),
        (WideningClass::Never, "relay_key"),
        (WideningClass::Never, "set_this_computer_only"),
    ];
    let mut tested = BTreeSet::new();
    for (class, names) in rows {
        for name in names.split_whitespace() {
            let mut fields = json!({
                "id": KEY, "credential_id": KEY, "member_id": MEMBER, "member": MEMBER,
                "self_member": MEMBER, "home": MEMBER, "from": MEMBER, "to": "destination",
                "kind": "api_key", "name": "fixture", "material_b64url": "", "module": "fixture",
                "grant_id": "fixture", "request_id": "fixture", "final_name": "fixture",
                "approver": "fixture", "agent": "fixture", "slug": "fixture", "code": "",
                "artifact_sha256": "", "payload_b64": "", "identity": {}, "targets": []
            });
            let extra = json!({
                "transfer_id": "fixture", "replace": false, "enabled": true, "force": true, "media": true,
                "service": "custom-work", "categories": [], "provider_ids": [], "base_url": "",
                "auth_header": "", "auth_scheme": "", "headers": [], "clear_identity": false,
                "record": api_record(), "audit_op": "put", "handle_hash": "fixture", "handle": "",
                "principal_id": "fixture", "principal_kind": "reserved", "selector_kind": "exact",
                "selector": KEY, "operation": "read", "credential_prefix": KEY,
            });
            fields
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            match name {
                "approval_preview" => fields["body"] = json!({"op":"admin.status", "v":1}),
                "module_secret_set_aside" => {
                    fields = json!({"module":"callosum","name":"identity","expected_version":1});
                }
                "secret_revoke_grant" => {
                    fields = json!({"v": 2, "grant_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV"});
                }
                "secret_switch_status" => fields = json!({"v": 2}),
                "relay_key" => fields = json!({"source":"github","action":"status"}),
                "secret_switch_dry_run" | "secret_switch_start" => {
                    fields = json!({"v": 2, "confirmed_readers": []});
                }
                "member_grant" | "member_revoke" => {
                    fields["operation"] = json!("remote_read");
                    fields["selector"] = json!({"kind": "exact", "selector": KEY});
                }
                "set_category" | "set_providers" => fields["mode"] = json!("add"),
                "sync_resolve" => {
                    fields = json!({"id": format!("credential:{KEY}"), "keep": "a".repeat(32)});
                }
                "secret_edit" => {
                    fields = json!({
                        "edit_id": "a".repeat(32), "name": "fixture",
                        "incarnation": "b".repeat(32), "revision": 1,
                    });
                }
                "sync_clear_condition" => {
                    fields = json!({"peer": "b".repeat(32), "reason": "handover_unavailable"});
                }
                "set_charge_basis" => fields["charge_basis"] = json!("subscription_included"),
                "set_this_computer_only" => fields["this_computer_only"] = json!(true),
                // Clearing a marked secret's mark lets it sync, which always prompts.
                "secret_set_this_computer_only" => {
                    fields["name"] = json!(MARKED_SECRET);
                    fields["this_computer_only"] = json!(false);
                }
                "store" | "store_with_media_choice" => fields["mode"] = json!({"kind": "create"}),
                "secret_home_set" => fields["home"] = json!("self"),
                "recovery.passkey_phone_request" | "recovery.passkey_phone_status" => {
                    fields["v"] = json!(crate::admin_ops::ADMIN_OP_SCHEMA_V2);
                    fields["request_id"] = json!("00112233445566778899aabbccddeeff");
                }
                "recovery.key_create_prepare" => {
                    fields = json!({"v": crate::admin_ops::ADMIN_OP_SCHEMA_V2, "replace": false});
                }
                "recovery.password_file_create" => {
                    fields =
                        json!({"v": crate::admin_ops::ADMIN_OP_SCHEMA_V2, "password": "fixture"});
                }
                "recovery.key_create_confirm" => {
                    fields = json!({
                        "v": crate::admin_ops::ADMIN_OP_SCHEMA_V2,
                        "request_id": "00112233445566778899aabbccddeeff",
                        "recovery_key_id": "ffeeddccbbaa99887766554433221100"
                    });
                }
                "recovery.transfer_status" => {
                    fields = json!({"v": crate::admin_ops::ADMIN_OP_SCHEMA_V2});
                }
                "recovery.transfer_cancel" => {
                    fields = json!({
                        "v": crate::admin_ops::ADMIN_OP_SCHEMA_V2,
                        "request_id": "00112233445566778899aabbccddeeff",
                    });
                }
                "recovery.transfer_start" => {
                    fields = json!({
                        "v": crate::admin_ops::ADMIN_OP_SCHEMA_V2,
                        "from": "fed-computer:00112233445566778899aabbccddeeff",
                        "expect_id": "ffeeddccbbaa99887766554433221100",
                        "replace": false,
                        "start_id": "00112233445566778899aabbccddeeff",
                    });
                }
                _ => {}
            }
            let body = op(name, fields);
            assert_eq!(body.widening_class(), class, "{}", body.op_name());
            assert_eq!(
                body.approval_preview().is_none(),
                class == WideningClass::Never || name == "module_secret_set_aside"
            );
            assert!(tested.insert(body.op_name()), "duplicate {name}");
            if matches!(class, WideningClass::Always | WideningClass::Conditional) {
                assert_unapproved_widening_is_refused(&store, body, signing_id);
            }
        }
    }
    let variants = include_str!("admin_ops.rs")
        .split_once("pub enum AdminOpBody {")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("#[serde(rename = \"")?
                .strip_suffix("\")]")
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(tested, variants);
}

#[test]
fn charge_basis_without_an_allowance_only_widens_for_subscription_included() {
    let (_dir, store) = rig();
    let id = "apikey:openai:billing-test";
    for (basis, expected) in [
        (Value::Null, WideningClass::Never),
        (json!("metered_api"), WideningClass::Never),
        (json!("subscription_included"), WideningClass::Always),
    ] {
        let body = op(
            "set_charge_basis",
            json!({"credential_id": id, "charge_basis": basis}),
        );
        assert_eq!(body.widening_class(), expected);
        let plan = store.plan_admin_widening(&body, &[]);
        if expected == WideningClass::Always {
            let summary = plan.summary.unwrap();
            for value in [id, "subscription_included", "for billing-test"] {
                assert!(summary.contains(value), "{summary}");
            }
        } else {
            assert!(plan.summary.is_none() && plan.effects.is_empty());
        }
    }
}

#[test]
fn charge_allowance_only_widens_on_add_raise_or_unit_change() {
    use crate::{admin_approval::ApprovalContext, store::StoreOpError};
    let (_dir, store) = rig();
    store.create(KEY, &api_record()).unwrap();
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    let body = |amount: &str, unit: &str| {
        op(
            "set_charge_basis",
            json!({
                "v": 3, "credential_id": KEY, "charge_basis": "metered_api",
                "allowance": {"amount": amount, "unit": unit},
            }),
        )
    };
    let initial = body("5.00", "usd");
    let apply = |body, context| crate::admin_ops::apply(&store, body, "fixture", context);
    let requires_approval = |body| {
        assert!(matches!(
            apply(body, ApprovalContext::Offline),
            Err(StoreOpError::ApprovalRequiresVault)
        ))
    };
    requires_approval(initial.clone());
    apply(initial, ApprovalContext::Exempt).unwrap();

    let raise = body("5.01", "usd");
    let summary = store.plan_admin_widening(&raise, &[]).summary.unwrap();
    assert!(
        summary.contains("Set monthly free allowance to 5.01 USD") && summary.contains(KEY),
        "{summary}"
    );
    requires_approval(raise);
    requires_approval(body("1", "request"));
    for (amount, unit) in [("5", "usd"), ("4.99", "usd")] {
        let body = body(amount, unit);
        assert!(store.plan_admin_widening(&body, &[]).effects.is_empty());
        apply(body, ApprovalContext::Offline).unwrap();
    }
    let clear = op(
        "set_charge_basis",
        json!({"v":3, "credential_id":KEY, "charge_basis":"metered_api"}),
    );
    assert!(store.plan_admin_widening(&clear, &[]).effects.is_empty());
    assert_eq!(
        apply(clear, ApprovalContext::Offline).unwrap(),
        json!({"charge_basis":"metered_api"})
    );
    requires_approval(body("4.99", "usd"));
}

#[test]
fn charge_basis_checks_offline_eligibility_before_asking_for_approval() {
    use crate::{admin_approval::ApprovalContext, store::StoreOpError};
    let (_dir, store) = rig();
    let ineligible = "opaque:charge-basis-fixture";
    store
        .create(
            ineligible,
            &crate::VaultRecord::new_static(
                CredentialKind::Opaque,
                "fixture",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    store.create(KEY, &api_record()).unwrap();
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    let audit_before = store.read_audit(None).unwrap().len();
    let apply = |id| {
        let body = op(
            "set_charge_basis",
            json!({"v": 2, "credential_id": id, "charge_basis": "subscription_included"}),
        );
        crate::admin_ops::apply(&store, body, "fixture", ApprovalContext::Offline)
    };
    assert!(matches!(
        apply(ineligible),
        Err(StoreOpError::ChargeBasisOverrideNotAllowed)
    ));
    assert!(matches!(
        apply("opaque:charge-basis-missing"),
        Err(StoreOpError::NotFound)
    ));
    assert!(matches!(
        apply(KEY),
        Err(StoreOpError::ApprovalRequiresVault)
    ));
    assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
}

fn assert_unapproved_widening_is_refused(
    store: &EncryptedStore,
    body: AdminOpBody,
    signing_id: &str,
) {
    use crate::admin_approval::{ApprovalContext, ApprovalGuard};
    use crate::store::StoreOpError;

    let name = body.op_name();
    let mut fields = serde_json::to_value(&body).unwrap();
    fields["v"] = json!(body.required_schema_version());
    match name {
        "admin.approval" => {
            fields["artifact_sha256"] = json!("0".repeat(64));
            fields["credential_id"] = json!(signing_id);
        }
        "admin.provider_set" => {
            fields = serde_json::to_value(provider_set(&["first", "second"], None, &[])).unwrap()
        }
        "admin.ssh_key_agent_allow" => {
            fields["id"] = json!(signing_id);
            fields["targets"] = json!([{"host":"first"}]);
        }
        "admin.secret_put" => {
            fields.as_object_mut().unwrap().remove("targets");
            fields["kind"] = json!("agent_api_key");
            fields["host"] = json!("x.test");
            fields["location"] = json!("authorization_bearer");
            let material = crate::agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
                b"fixture".to_vec(),
            ));
            fields["material_b64url"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(crate::agent_secret::deposit_plaintext(&material).expose(),));
        }
        "admin.secret_home_set" => fields["home"] = json!(MEMBER),
        "admin.module_secret_move" => fields["from"] = json!("source"),
        _ => {}
    }
    let body: AdminOpBody =
        serde_json::from_value(fields).unwrap_or_else(|error| panic!("{name}: {error}"));
    assert!(
        !store.plan_admin_widening(&body, &[]).effects.is_empty(),
        "{name} fixture must widen"
    );
    let effects = WideningEffects::new();
    let context = ApprovalContext::Confirmed {
        effects: &effects,
        live: &[],
    };
    let changes = store.subscribe_writes();
    let before = store.audit_tip().unwrap();
    let result = if body.requires_daemon() {
        store.check_admin_approval(ApprovalGuard::for_op(&body, context))
    } else {
        crate::admin_ops::apply(store, body.clone(), "operator", context).map(|_| ())
    };
    assert!(
        matches!(result, Err(StoreOpError::ApprovalStale)),
        "{name}: {result:?}"
    );
    if !body.requires_daemon() {
        let offline = crate::admin_ops::apply(store, body, "offline-cli", ApprovalContext::Offline);
        assert!(
            matches!(offline, Err(StoreOpError::ApprovalRequiresVault)),
            "{name}: {offline:?}"
        );
    }
    assert_eq!(
        store.audit_tip().unwrap(),
        before,
        "{name} appended audit on refusal"
    );
    assert!(
        !changes.has_changed().unwrap(),
        "{name} committed a write on refusal"
    );
}

#[test]
fn terminal_setting_read_failure_refuses_even_a_confirmed_widening_write() {
    use crate::admin_approval::ApprovalContext;
    use crate::store::StoreOpError;
    let (_root, store) = rig();
    let body = op(
        "grant_create_v2",
        json!({
            "v": 2, "principal_kind":"reserved", "principal_id":"fixture",
            "selector_kind":"exact", "selector":KEY, "operation":"read",
        }),
    );
    let plan = store.plan_admin_widening(&body, &[]);
    assert!(!plan.effects.is_empty());
    store
        .with_raw_conn(|conn| {
            conn.execute_batch("ALTER TABLE settings RENAME TO inaccessible_settings")
        })
        .unwrap();
    let before = store.audit_tip().unwrap();
    let grants = store.list_read_grants().unwrap();
    let result = crate::admin_ops::apply(
        &store,
        body,
        "terminal",
        ApprovalContext::Confirmed {
            effects: &plan.effects,
            live: &[],
        },
    );
    assert!(matches!(result, Err(StoreOpError::Store(_))));
    assert_eq!(store.list_read_grants().unwrap().len(), grants.len());
    assert_eq!(store.audit_tip().unwrap(), before);
}

fn create(id: &str) -> AdminOpBody {
    op(
        "store",
        json!({"id":id,"record":api_record(),"audit_op":"put","mode":{"kind":"create"}}),
    )
}

fn add_group(id: &str) -> AdminOpBody {
    op(
        "set_category",
        json!({"credential_id":id,"mode":"add","categories":["llm-provider"]}),
    )
}

fn grant(store: &EncryptedStore, principal: &str, kind: SelectorKind, selector: &str) {
    store
        .create_read_grant_audited(
            "reserved",
            principal,
            kind,
            selector,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn declared(module: &str, selector: &str) -> DeclaredGrantSet {
    let (set, diagnostics) = parse_declared_grants(
        module,
        &json!({"v":1,"grants":[{"category":selector,"operation":"read"}]}),
    );
    assert_eq!(set.grants().len(), 1, "{diagnostics:?}");
    set
}

fn reader(principal: &str, id: &str) -> WideningEffect {
    WideningEffect::Access {
        principal: Principal::new("reserved", principal),
        id: id.into(),
        operation: GrantOperation::Read,
    }
}

#[test]
fn audience_grant_reaches_a_new_account_signer_not_an_older_inactive_candidate() {
    let (_dir, store) = rig();
    let key_id = "signing:ck-account-machine:1";
    let mut record = api_record();
    record.kind = CredentialKind::SigningKey;
    let change = op(
        "store",
        json!({"id":key_id,"record":record,"audit_op":"put","mode":{"kind":"create"}}),
    );
    store
        .create_read_grant_audited(
            "reserved",
            "model-runner",
            SelectorKind::Audience,
            "cortexkit-runners",
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    assert_eq!(
        store.plan_admin_widening(&change, &[]).effects,
        BTreeSet::from([WideningEffect::Access {
            principal: Principal::new("reserved", "model-runner"),
            id: key_id.into(),
            operation: GrantOperation::AccountToken
        },])
    );
    store
        .create("signing:ck-account-machine:2", &record)
        .unwrap();
    assert!(store.plan_admin_widening(&change, &[]).effects.is_empty());
}

#[test]
fn live_handle_reach_keeps_hash_identity_but_shows_only_its_prefix() {
    let (_dir, store) = rig();
    let hash = crate::store::handle_hash("inert-handle-fixture");
    store.create(CUSTOM, &api_record()).unwrap();
    store
        .put_handle_hash(&hash, CUSTOM, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET state='retired' WHERE credential_id=?1",
                [CUSTOM],
            )
        })
        .unwrap();
    let change = op(
        "store",
        json!({"id":CUSTOM,"record":api_record(),"audit_op":"put","mode":{"kind":"replace_unconditional"}}),
    );
    let plan = store.plan_admin_widening(&change, &[]);
    assert!(plan.effects.contains(&WideningEffect::Access {
        principal: Principal::new("handle", &hash),
        id: CUSTOM.into(),
        operation: GrantOperation::Read
    }));
    let text = plan.summary.unwrap();
    assert!(text.contains(&format!("handle:{} read {CUSTOM}", &hash[..8])));
    assert!(!text.contains(&hash));
}

#[test]
fn live_settings_refs_are_read_sources_even_without_inventory_rows() {
    let (_dir, store) = rig();
    let refs = SettingsRefSet::new("model-runner", 1, &[CUSTOM.into()]).unwrap();
    let live = DeclaredGrantSet::empty().with_settings_refs(Some(refs));
    let change = create(CUSTOM);
    assert!(store.plan_admin_widening(&change, &[]).effects.is_empty());
    assert_eq!(
        store.plan_admin_widening(&change, &[live]).effects,
        BTreeSet::from([reader("model-runner", CUSTOM)])
    );
}

#[test]
fn widening_uses_groups_after_the_default_media_choice() {
    let (_dir, store) = rig();
    grant(
        &store,
        "media-user",
        SelectorKind::Category,
        "media-provider",
    );
    let plain = create(KEY);
    assert_eq!(
        store.plan_admin_widening(&plain, &[]).effects,
        BTreeSet::from([reader("media-user", KEY)])
    );
    store
        .fenced_write(|tx| {
            super::super::federation_store::write_setting_tx(
                tx,
                crate::settings::MEDIA_KEYS_FOR_NEW_KEYS,
                "ask",
            )
        })
        .unwrap();
    assert!(store.plan_admin_widening(&plain, &[]).effects.is_empty());
    let opted_in = op(
        "store_with_media_choice",
        json!({"v":2,"id":KEY,"record":api_record(),"audit_op":"put","mode":{"kind":"create"},"media":true}),
    );
    assert_eq!(
        store.plan_admin_widening(&opted_in, &[]).effects,
        BTreeSet::from([reader("media-user", KEY)])
    );
}

#[test]
fn ssh_allow_strict_subset_is_not_widening() {
    let (_dir, store) = rig();
    let id = "signing:ssh-enrollment";
    let der =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der.as_ref())
    );
    let record = crate::VaultRecord::new_static(
        CredentialKind::SigningKey,
        "operator",
        pem.into_bytes(),
        None,
    );
    store.create(id, &record).unwrap();
    let target = |host: &str| AgentSshTarget {
        host: host.into(),
        user: None,
        port: None,
    };
    let allow = |targets| AdminOpBody::SshKeyAgentAllow {
        v: 2,
        id: id.into(),
        targets,
    };
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    crate::admin_ops::apply(
        &store,
        allow(vec![target("first"), target("second")]),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert!(store
        .plan_admin_widening(&allow(vec![target("first")]), &[])
        .effects
        .is_empty());
    assert_eq!(
        store
            .plan_admin_widening(&allow(vec![target("first"), target("third")]), &[])
            .effects,
        BTreeSet::from([WideningEffect::SshTarget {
            id: id.into(),
            user: None,
            host: "third".into(),
            port: None
        },])
    );
}

#[test]
fn exact_and_category_grants_reach_new_records_but_active_replacement_does_not() {
    let (_dir, store) = rig();
    grant(
        &store,
        "category-user",
        SelectorKind::Category,
        "llm-provider",
    );
    grant(&store, "exact-user", SelectorKind::Exact, KEY);
    let create = create(KEY);
    let plan = store.plan_admin_widening(&create, &[]);
    assert_eq!(
        plan.effects,
        BTreeSet::from([reader("category-user", KEY), reader("exact-user", KEY)])
    );
    store.create(KEY, &api_record()).unwrap();
    let replace = op(
        "store_with_identity_policy",
        json!({"id":KEY,"record":api_record(),"audit_op":"put","clear_identity":false}),
    );
    assert!(store.plan_admin_widening(&replace, &[]).effects.is_empty());
    assert!(store.plan_admin_widening(&create, &[]).effects.is_empty());
    assert!(store
        .plan_admin_widening(&create_for_unread_group(), &[])
        .effects
        .is_empty());
}

fn create_for_unread_group() -> AdminOpBody {
    op(
        "store_with_categories",
        json!({"id":CUSTOM,"record":api_record(),"categories":["unread"]}),
    )
}

#[test]
fn a_replacement_revives_a_retired_key_even_without_a_reader() {
    let (_dir, store) = rig();
    store.create(CUSTOM, &api_record()).unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET state='retired' WHERE credential_id=?1",
                [CUSTOM],
            )
        })
        .unwrap();
    let replace = op(
        "store",
        json!({"id":CUSTOM,"record":api_record(),"audit_op":"put","mode":{"kind":"replace_unconditional"}}),
    );
    assert_eq!(
        store.plan_admin_widening(&replace, &[]).effects,
        BTreeSet::from([WideningEffect::Revive(CUSTOM.into())])
    );
}

#[test]
fn offline_settings_ref_inventory_cannot_mask_a_gain_in_declared_inventory() {
    let (_dir, store) = rig();
    let module = "model-runner";
    store.create(CUSTOM, &api_record()).unwrap();
    store
        .record_declared_grants_seen(
            module,
            Some("digest"),
            None,
            None,
            &declared(module, "llm-provider"),
            0,
        )
        .unwrap();
    store
        .record_settings_refs_seen(&SettingsRefSet::new(module, 1, &[CUSTOM.into()]).unwrap())
        .unwrap();
    assert_eq!(
        store.plan_admin_widening(&add_group(CUSTOM), &[]).effects,
        BTreeSet::from([reader(module, CUSTOM)])
    );
}

#[test]
fn last_seen_rows_cannot_mask_a_live_gain_or_replace_the_live_bind() {
    let (_dir, store) = rig();
    let module = "model-runner";
    store.create(CUSTOM, &api_record()).unwrap();
    store
        .record_declared_grants_seen(
            module,
            Some("digest"),
            None,
            None,
            &declared(module, "unrelated"),
            0,
        )
        .unwrap();
    store
        .record_settings_refs_seen(&SettingsRefSet::new(module, 1, &[CUSTOM.into()]).unwrap())
        .unwrap();
    let change = add_group(CUSTOM);
    assert!(store.plan_admin_widening(&change, &[]).effects.is_empty());
    assert_eq!(
        store
            .plan_admin_widening(&change, &[declared(module, "llm-provider")])
            .effects,
        BTreeSet::from([reader(module, CUSTOM)])
    );
}

#[test]
fn incomplete_inventory_does_not_replace_known_reach_or_approve_a_new_reader() {
    let (_dir, store) = rig();
    let module = "model-runner";
    store.create(CUSTOM, &api_record()).unwrap();
    store
        .record_declared_grants_seen(
            module,
            Some("digest"),
            None,
            None,
            &declared(module, "llm-provider"),
            1,
        )
        .unwrap();
    let change = add_group(CUSTOM);
    let planned = store.plan_admin_widening(&change, &[]);
    let fallback = WideningEffect::Incomplete {
        op: "admin.set_category",
        ids: BTreeSet::from([CUSTOM.into()]),
    };
    assert_eq!(
        planned.effects,
        BTreeSet::from([reader(module, CUSTOM), fallback.clone()])
    );
    assert!(planned
        .summary
        .unwrap()
        .ends_with("(access list incomplete)"));
    grant(
        &store,
        "another-reader",
        SelectorKind::Category,
        "llm-provider",
    );
    let rechecked = store
        .fenced_write(|tx| Ok(store.admin_widening_effects_in_tx(tx, &change, &[])))
        .unwrap();
    assert_eq!(
        &rechecked - &planned.effects,
        BTreeSet::from([reader("another-reader", CUSTOM)])
    );
    assert!(rechecked.contains(&fallback));
}

#[test]
fn giving_a_key_groups_asks_with_the_names_of_the_new_groups_only() {
    let (_dir, store) = rig();
    store.create(CUSTOM, &api_record()).unwrap();
    grant(
        &store,
        "searcher",
        SelectorKind::Category,
        "embedding-provider",
    );
    let set = |mode: &str, groups: &[&str]| {
        op(
            "set_category",
            json!({"credential_id":CUSTOM,"mode":mode,"categories":groups}),
        )
    };
    let question = |change: &AdminOpBody| store.plan_admin_widening(change, &[]).summary;

    assert_eq!(
        question(&set("add", &["embedding-provider"])).as_deref(),
        Some(
            format!(
                "Add {CUSTOM} to the group \"Embedding model keys\". \
                 reserved:searcher can then read it"
            )
            .as_str()
        )
    );
    grant(&store, "second", SelectorKind::Category, "team-search");
    assert_eq!(
        question(&set("add", &["team-search", "embedding-provider"])).as_deref(),
        Some(
            format!(
                "Add {CUSTOM} to the groups \"Embedding model keys\" and \"team-search\". \
                 2 programs can then read it"
            )
            .as_str()
        )
    );
    // No program may use this group, so the change gives nobody anything.
    assert_eq!(question(&set("add", &["web-search"])), None);
    assert_eq!(question(&set("remove", &["embedding-provider"])), None);

    // A question that doesn't fit on the prompt falls back to the general wording.
    let long = "g".repeat(31);
    let names: Vec<String> = (0..6).map(|n| format!("{long}{n}")).collect();
    for name in &names {
        grant(&store, "searcher", SelectorKind::Category, name);
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(
        question(&set("add", &names)).as_deref(),
        Some(format!("Let reserved:searcher read {CUSTOM}").as_str())
    );
}

/// A plugin's pending request that asks for `requested`, and its approval.
fn plugin_approval(store: &EncryptedStore, name: &str, requested: Value) -> AdminOpBody {
    let requested: Option<Vec<crate::enrollment::RequestedGrant>> =
        serde_json::from_value(requested).unwrap();
    let request = store
        .propose_enrollment_with_requested_grants_by(
            None,
            name,
            &"a".repeat(64),
            None,
            requested.as_deref(),
        )
        .unwrap();
    op(
        "enroll_approve",
        json!({"v":2,"request_id":request.request_id,"final_name":name}),
    )
}

fn with_flags(approval: &AdminOpBody, keep_grants: bool, grant_requested: bool) -> AdminOpBody {
    let mut approval = approval.clone();
    let AdminOpBody::EnrollApprove {
        keep_grants: keep,
        grant_requested: requested,
        ..
    } = &mut approval
    else {
        panic!("an approval")
    };
    (*keep, *requested) = (keep_grants, grant_requested);
    approval
}

fn plugin_grant(store: &EncryptedStore, name: &str, selector: &str) {
    store
        .create_read_grant_audited(
            "enrolled",
            name,
            SelectorKind::Exact,
            selector,
            GrantOperation::Sign,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

#[test]
fn approving_a_plugin_names_the_grants_that_it_asked_for_and_those_it_takes_over() {
    let (_dir, store) = rig();
    plugin_grant(&store, "notes-helper", "signing:old");
    plugin_grant(&store, "other-plugin", "signing:other");
    let plain = plugin_approval(
        &store,
        "notes-helper",
        json!([
            {"selector":{"category":"llm-provider"},"operation":"read"},
            {"selector":{"exact":"apikey:one"},"operation":"list"},
        ]),
    );
    let AdminOpBody::EnrollApprove { request_id, .. } = &plain else {
        panic!("an approval")
    };
    let approval = item("Approve enrollment", &[request_id, "notes-helper"], None);
    let grant = |selector_kind, selector: &str, operation| WideningEffect::Grant {
        principal: Principal::new("enrolled", "notes-helper"),
        selector_kind,
        selector: selector.into(),
        operation,
        may_activate: false,
    };
    let requested = [
        grant("category", "llm-provider", "read"),
        grant("exact", "apikey:one", "list"),
    ];
    let kept = [grant("exact", "signing:old", "sign")];
    let start = format!("Approve enrollment {request_id} notes-helper");
    for (keep, grant_requested, grants, more) in [
        (false, false, vec![], ""),
        (
            false,
            true,
            requested.to_vec(),
            ". It can then read the group \"Model provider logins and keys\", list apikey:one",
        ),
        (
            true,
            false,
            kept.to_vec(),
            ". It can then sign with signing:old",
        ),
        (
            true,
            true,
            [&requested[..], &kept[..]].concat(),
            ". It can then read the group \"Model provider logins and keys\", list apikey:one, \
             sign with signing:old",
        ),
    ] {
        let change = with_flags(&plain, keep, grant_requested);
        let plan = store.plan_admin_widening(&change, &[]);
        let mut expected = BTreeSet::from_iter(grants);
        expected.insert(approval.clone());
        assert_eq!(plan.effects, expected);
        assert_eq!(plan.summary, Some(format!("{start}{more}")));
        assert_eq!(
            store
                .fenced_write(|tx| Ok(store.admin_widening_effects_in_tx(tx, &change, &[])))
                .unwrap(),
            expected
        );
    }
}

#[test]
fn a_grant_added_to_the_plugins_name_after_the_question_stops_the_approval() {
    use crate::{admin_approval::ApprovalContext, store::StoreOpError};
    let (_dir, store) = rig();
    store
        .record_safety_raises(crate::settings::SafetySettings::STRICT)
        .unwrap();
    plugin_grant(&store, "notes-helper", "signing:old");
    let change = with_flags(
        &plugin_approval(&store, "notes-helper", Value::Null),
        true,
        false,
    );
    let approve = |effects: &WideningEffects| {
        crate::admin_ops::apply(
            &store,
            change.clone(),
            "operator",
            ApprovalContext::Confirmed { effects, live: &[] },
        )
    };
    let confirmed = store.plan_admin_widening(&change, &[]).effects;
    plugin_grant(&store, "notes-helper", "signing:new");
    assert!(matches!(
        approve(&confirmed),
        Err(StoreOpError::ApprovalStale)
    ));
    approve(&store.plan_admin_widening(&change, &[]).effects).unwrap();
}

#[test]
fn the_question_for_a_plugin_with_many_grants_names_the_first_and_counts_the_rest() {
    let (_dir, store) = rig();
    let name = "notes-helper";
    for n in 0..9 {
        plugin_grant(&store, name, &format!("signing:key-number-{n}"));
    }
    let change = with_flags(&plugin_approval(&store, name, Value::Null), true, false);
    let question = store.plan_admin_widening(&change, &[]).summary.unwrap();
    assert!(question.chars().count() <= 200, "{question}");
    assert!(
        question.ends_with(
            ". It can then sign with signing:key-number-0, sign with signing:key-number-1 and 7 more"
        ),
        "{question}"
    );
}

#[test]
fn sending_a_key_to_another_computer_asks_and_resuming_a_send_does_not() {
    let (_dir, store) = rig();
    let send = op("transfer_send", json!({"credential_id":CUSTOM,"to":MEMBER}));
    assert_eq!(
        store.plan_admin_widening(&send, &[]).summary.as_deref(),
        Some(format!("Give {MEMBER} its own copy of {CUSTOM}").as_str())
    );
    let resume = op("transfer_resume", json!({"transfer_id":"fixture"}));
    assert!(store.plan_admin_widening(&resume, &[]).effects.is_empty());
}

fn provider_set(hosts: &[&str], fusiform: Option<&str>, categories: &[&str]) -> AdminOpBody {
    op(
        "provider_set",
        json!({
            "v":3,"service":"custom-work","categories":categories,"provider_ids":[],"hosts":hosts,
            "auth_header":(!hosts.is_empty()).then_some("authorization"),
            "auth_scheme":(!hosts.is_empty()).then_some("bearer"),"fusiform_provider_id":fusiform
        }),
    )
}

#[test]
fn provider_descriptor_adds_and_clears_widen_but_removing_a_host_or_changing_defaults_does_not() {
    let (_dir, store) = rig();
    let id = crate::fusiform_providers::fusiform_providers()
        .first()
        .unwrap()
        .id
        .as_str();
    let original = provider_set(&["first", "second"], Some(id), &["llm-provider"]);
    crate::admin_ops::apply(
        &store,
        original,
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let add_host = provider_set(&["first", "second", "third"], Some(id), &["llm-provider"]);
    assert!(store.plan_admin_widening(&add_host, &[]).effects.is_empty());
    store.create(CUSTOM, &api_record()).unwrap();
    for (change, fields) in [
        (add_host, vec!["hosts"]),
        (
            provider_set(&["first", "second"], None, &["existing"]),
            vec!["fusiform_provider_id"],
        ),
        (
            provider_set(&[], Some(id), &["existing"]),
            vec!["hosts", "auth_header", "auth_scheme"],
        ),
        (provider_set(&["first"], Some(id), &["existing"]), vec![]),
        (
            provider_set(&["first", "second"], Some(id), &["new-default"]),
            vec![],
        ),
    ] {
        let expected = fields
            .into_iter()
            .map(|field| WideningEffect::Descriptor {
                service: "custom-work".into(),
                field,
            })
            .collect();
        let read = store.plan_admin_widening(&change, &[declared("model-runner", "llm-provider")]);
        assert_eq!(read.effects, expected);
        let offline = store
            .fenced_write(|tx| Ok(store.admin_widening_effects_in_tx(tx, &change, &[])))
            .unwrap();
        assert_eq!(offline, expected);
    }
}

#[test]
fn a_switched_off_or_damaged_key_counts_when_the_hosts_of_its_provider_change() {
    let (_dir, store) = rig();
    store.create(CUSTOM, &api_record()).unwrap();
    crate::admin_ops::apply(
        &store,
        provider_set(&["first"], None, &["llm-provider"]),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    store
        .retire_and_revoke_all_audited(CUSTOM, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    for state in ["retired", "corrupt"] {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET state = ?2 WHERE credential_id = ?1",
                    [CUSTOM, state],
                )
            })
            .unwrap();
        assert_eq!(
            store
                .plan_admin_widening(&provider_set(&["other"], None, &[]), &[])
                .effects,
            BTreeSet::from([WideningEffect::Descriptor {
                service: "custom-work".into(),
                field: "hosts"
            }]),
            "{state}"
        );
        assert_eq!(
            store
                .plan_admin_widening(
                    &op("provider_remove", json!({"service":"custom-work"})),
                    &[]
                )
                .effects,
            BTreeSet::from([WideningEffect::DropDescriptor("custom-work".into())]),
            "{state}"
        );
    }
}

#[test]
fn provider_remove_only_widens_if_registration_projects_a_descriptor_for_a_stored_key() {
    let (_dir, store) = rig();
    let remove = op("provider_remove", json!({"service":"custom-work"}));
    store.create(CUSTOM, &api_record()).unwrap();
    assert!(store.plan_admin_widening(&remove, &[]).effects.is_empty());
    crate::admin_ops::apply(
        &store,
        provider_set(&[], None, &["llm-provider"]),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert!(store.plan_admin_widening(&remove, &[]).effects.is_empty());
    crate::admin_ops::apply(
        &store,
        provider_set(&["first"], None, &["llm-provider"]),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let expected = BTreeSet::from([WideningEffect::DropDescriptor("custom-work".into())]);
    assert_eq!(store.plan_admin_widening(&remove, &[]).effects, expected);
    assert_eq!(
        store
            .fenced_write(|tx| Ok(store.admin_widening_effects_in_tx(tx, &remove, &[])))
            .unwrap(),
        expected
    );
}

#[test]
fn federation_switch_names_old_pairing_grants_without_activating_them_during_planning() {
    let (_dir, store) = rig();
    store.with_raw_conn(|conn| conn.execute(
        "INSERT INTO member_grants (member_id, operation, selector_kind, selector, pairing_id, created_at_ms, source) VALUES (?1,'remote_read','exact',?2,'old-pairing',1,'operator')", [MEMBER, KEY],
    )).unwrap();
    let on = op("federation_gate_set", json!({"v":2,"enabled":true}));
    let off = op("federation_gate_set", json!({"v":2,"enabled":false}));
    let plan = store.plan_admin_widening(&on, &[]);
    assert_eq!(
        plan.effects,
        BTreeSet::from([
            WideningEffect::Switch {
                name: "the federation gate",
                enabled: true
            },
            member_grant(
                MEMBER,
                &MemberGrantSelector::Exact(KEY.into()),
                "remote_read",
                true
            ),
        ])
    );
    assert!(plan
        .summary
        .unwrap()
        .contains(&format!("may activate member:{MEMBER} {KEY} remote_read")));
    assert!(store.plan_admin_widening(&off, &[]).effects.is_empty());
    crate::admin_ops::apply(
        &store,
        on.clone(),
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert!(store.plan_admin_widening(&on, &[]).effects.is_empty());
    assert_eq!(
        store.plan_admin_widening(&off, &[]).effects,
        BTreeSet::from([WideningEffect::Switch {
            name: "the federation gate",
            enabled: false
        },])
    );
}

#[test]
fn secret_put_is_create_only_and_never_uses_material_for_planning() {
    let (_dir, store) = rig();
    let put = op(
        "secret_put",
        json!({"name":"fixture","kind":"agent_api_key","material_b64url":"sentinel"}),
    );
    let plan = store.plan_admin_widening(&put, &[]);
    assert_eq!(
        plan.effects,
        BTreeSet::from([item("Create secret", &["fixture", "agent_api_key"], None)])
    );
    assert!(!plan.summary.unwrap().contains("sentinel"));
    store.with_raw_conn(|conn| conn.execute(
        "INSERT INTO agent_secrets (name,kind,incarnation,state,host,location,record_version,key_id,envelope,created_at_ms) VALUES ('fixture','agent_api_key','00000000000000000000000000000001','corrupt','first','authorization_bearer',1,'test',x'00',1)", [],
    )).unwrap();
    assert!(store.plan_admin_widening(&put, &[]).effects.is_empty());
}

#[test]
fn always_widening_effects_do_not_depend_on_the_identity_a_commit_will_generate() {
    let (_dir, store) = rig();
    let recover = op("transfer_recover", json!({}));
    assert_eq!(
        store.plan_admin_widening(&recover, &[]).effects,
        BTreeSet::from([item(
            "Recover and share the transfer key",
            &[],
            Some(VAULT_TRANSFER_ID)
        )])
    );
    let create = op(
        "grant_create_v2",
        json!({"principal_kind":"reserved","principal_id":"model-runner","selector_kind":"exact","selector":KEY,"operation":"read"}),
    );
    assert_eq!(
        store.plan_admin_widening(&create, &[]).effects,
        BTreeSet::from([WideningEffect::Grant {
            principal: Principal::new("reserved", "model-runner"),
            selector_kind: "exact",
            selector: KEY.into(),
            operation: "read",
            may_activate: false,
        }])
    );
    let mint = op("mint_handle", json!({"id":KEY}));
    assert_eq!(
        store.plan_admin_widening(&mint, &[]).effects,
        BTreeSet::from([item("Mint an access handle for", &[], Some(KEY))])
    );
}

#[test]
fn summary_strips_display_names_and_cuts_49_but_keeps_48_scalars() {
    let principal = Principal::new("enrolled", "other-agent");
    let effects = BTreeSet::from([WideningEffect::Access {
        principal: principal.clone(),
        id: KEY.into(),
        operation: GrantOperation::Read,
    }]);
    let names = BTreeMap::from([(principal.clone(), "Model\u{2028} Runner\u{fe0f}".into())]);
    assert_eq!(
        summary::render(WideningClass::Reach, &effects, &names, 0).unwrap(),
        format!("Let Model Runner (enrolled:other-agent) read {KEY}")
    );
    let names = BTreeMap::from([(principal.clone(), "é".repeat(48))]);
    assert_eq!(
        summary::render(WideningClass::Reach, &effects, &names, 0).unwrap(),
        format!("Let {} (enrolled:other-agent) read {KEY}", "é".repeat(48))
    );
    let names = BTreeMap::from([(principal, "é".repeat(49))]);
    assert_eq!(
        summary::render(WideningClass::Reach, &effects, &names, 0).unwrap(),
        format!("Let {}… (enrolled:other-agent) read {KEY}", "é".repeat(47))
    );
}

#[test]
fn summary_counts_omitted_keys_and_falls_back_when_ids_are_unsafe_or_unfittable() {
    let names = BTreeMap::new();
    let effects = (0..50)
        .map(|i| reader("model-runner", &format!("apikey:example:key-{i:02}")))
        .collect();
    let text = summary::render(WideningClass::Reach, &effects, &names, 0).unwrap();
    assert!(text.chars().count() <= 200);
    assert!(text.contains("Let reserved:model-runner read apikey:example:key-00"));
    assert!(text.ends_with("and 44 more"), "{text}");
    for id in ["key\u{2028}unsafe".into(), "x".repeat(201)] {
        let mut effects = BTreeSet::from([reader("model-runner", &id)]);
        assert_eq!(
            summary::render(WideningClass::Reach, &effects, &names, 0).as_deref(),
            Some("Give 1 program access to 1 key")
        );
        effects.insert(WideningEffect::Incomplete {
            op: "admin.store",
            ids: BTreeSet::from([id]),
        });
        assert_eq!(
            summary::render(WideningClass::Reach, &effects, &names, 0).as_deref(),
            Some("Change key access (access list incomplete)")
        );
    }
}

#[test]
fn the_question_about_this_computers_account_key_names_who_uses_it_and_no_ids() {
    const MACHINE: &str = "signing:ck-account-machine:2";
    let access = |module: &str, id: &str, operation| WideningEffect::Access {
        principal: Principal::new("reserved", module),
        id: id.into(),
        operation,
    };
    let ask = |effects: Vec<WideningEffect>, automations| {
        let effects = effects.into_iter().collect();
        summary::render(
            WideningClass::Reach,
            &effects,
            &BTreeMap::new(),
            automations,
        )
        .unwrap()
    };
    let devices = || access("callosum", MACHINE, GrantOperation::Read);
    let bus = || access("ckbus", MACHINE, GrantOperation::AccountToken);
    assert_eq!(
        ask(vec![devices()], 0),
        "Let Connected Devices use this computer's key for your CortexKit account"
    );
    assert_eq!(
        ask(vec![devices(), bus()], 0),
        "Let Connected Devices and the Message Bus use this computer's key for your CortexKit account"
    );
    // Anything else in the same question is shown exactly.
    for other in [
        access("callosum", MACHINE, GrantOperation::Sign),
        access(
            "callosum",
            "signing:ck-account-machine:3",
            GrantOperation::Read,
        ),
        access(
            "callosum",
            "signing:ck-account-machine:02",
            GrantOperation::Read,
        ),
        access("model-runner", MACHINE, GrantOperation::Read),
        WideningEffect::Access {
            principal: Principal::new("enrolled", "callosum"),
            id: MACHINE.into(),
            operation: GrantOperation::Read,
        },
        WideningEffect::Incomplete {
            op: "admin.store",
            ids: BTreeSet::new(),
        },
    ] {
        let question = ask(vec![bus(), other], 0);
        assert!(question.contains("reserved:ckbus"), "{question}");
        assert!(question.contains(MACHINE), "{question}");
    }
    assert!(ask(vec![devices()], 1).contains(MACHINE));
}
