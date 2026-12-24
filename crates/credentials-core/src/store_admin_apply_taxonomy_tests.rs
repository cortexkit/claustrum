//! Admin apply taxonomy tests for the encrypted store.

use super::*;
use crate::admin_ops::{
    apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
use crate::settings::{MediaKeysForNewKeys, SafetySettings, MEDIA_KEYS_FOR_NEW_KEYS};
use crate::store::taxonomy_tests::{api_record, rig};
use serde_json::json;

#[test]
fn every_deposit_arm_refuses_reserved_or_separator_ids_without_writing() {
    let (_root, store) = rig("invalid-deposit", 86);
    for id in ["category:anything", "apikey:bad|id"] {
        let operations = [
            store_op(id, Some(true), StoreMode::Create),
            AdminOpBody::Store {
                this_computer_only: None,
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                record: Box::new(api_record()),
                audit_op: AdminAuditOp::Put,
                mode: StoreMode::Create,
            },
            AdminOpBody::Store {
                this_computer_only: None,
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                record: Box::new(api_record()),
                audit_op: AdminAuditOp::Put,
                mode: StoreMode::ReplaceUnconditional,
            },
            AdminOpBody::Store {
                this_computer_only: None,
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                record: Box::new(api_record()),
                audit_op: AdminAuditOp::Put,
                mode: StoreMode::ReplaceCas {
                    expected_hash_hex: "00".repeat(32),
                },
            },
            AdminOpBody::StoreWithIdentityPolicy {
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                record: Box::new(api_record()),
                audit_op: AdminAuditOp::Put,
                clear_identity: false,
                keep_granted_scopes: None,
                replace_account: None,
            },
        ];
        for operation in operations {
            let error = apply(
                &store,
                operation,
                "test",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .expect_err("invalid id");
            assert!(matches!(&error, StoreOpError::InvalidCredentialId));
            assert_eq!(error.wire_code(), Some("invalid_credential_id"));
            assert_eq!(error.wire_class(), Some("permanent"));
        }
        assert!(matches!(store.meta(id), Err(StoreOpError::NotFound)));
    }
    assert!(store.read_audit(None).unwrap().is_empty());
}

fn store_op(id: &str, choice: Option<bool>, mode: StoreMode) -> AdminOpBody {
    let record = Box::new(api_record());
    match choice {
        Some(media) => AdminOpBody::StoreWithMediaChoice {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            id: id.into(),
            record,
            audit_op: AdminAuditOp::Put,
            mode,
            media,
        },
        None => AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: id.into(),
            record,
            audit_op: AdminAuditOp::Put,
            mode,
        },
    }
}

#[test]
fn media_default_creates_use_the_recorded_setting_not_the_advisory_copy() {
    let (_root, store) = rig("media-defaults", 86);
    assert_eq!(store.advisory_safety_settings(), SafetySettings::default());
    let reply = apply(
        &store,
        store_op("apikey:openai:auto", Some(false), StoreMode::Create),
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(reply, json!({"stored":true}));
    assert_eq!(
        store.categories("apikey:openai:auto").unwrap(),
        ["llm-provider", "media-provider"]
    );

    for (setting, suffix) in [("ask", "ask"), ("unrecognized", "unknown")] {
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(tx, MEDIA_KEYS_FOR_NEW_KEYS, setting)
            })
            .unwrap();
        assert_eq!(
            store.advisory_safety_settings().media_keys_for_new_keys,
            MediaKeysForNewKeys::Automatic
        );
        for (choice, label, dropped) in [
            (None, "absent", true),
            (Some(false), "no", true),
            (Some(true), "yes", false),
        ] {
            let id = format!("apikey:openai:{suffix}-{label}");
            let reply = apply(
                &store,
                store_op(&id, choice, StoreMode::Create),
                "test",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap();
            let groups = if dropped {
                vec!["llm-provider"]
            } else {
                vec!["llm-provider", "media-provider"]
            };
            assert_eq!(store.categories(&id).unwrap(), groups);
            assert_eq!(
                reply,
                if dropped {
                    json!({"stored":true,"media_dropped":true})
                } else {
                    json!({"stored":true})
                }
            );
        }
    }
    let lowerings = store
        .record_safety_raises(SafetySettings::default())
        .unwrap();
    store.record_safety_lowerings(lowerings).unwrap();
    let id = "apikey:openai:lowered";
    let reply = apply(
        &store,
        store_op(id, Some(false), StoreMode::Create),
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(reply, json!({"stored":true}));
    assert_eq!(
        store.categories(id).unwrap(),
        ["llm-provider", "media-provider"]
    );
}

#[test]
fn media_only_no_stays_empty_until_forced_reclassify() {
    let (_root, store) = rig("media-reclassify", 86);
    store.record_safety_raises(SafetySettings::STRICT).unwrap();
    let id = "apikey:elevenlabs";
    let result = apply(
        &store,
        store_op(id, Some(false), StoreMode::Create),
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(result, json!({"stored":true,"media_dropped":true}));
    assert!(store.meta(id).unwrap().categories.is_empty());
    let ctx = AuditCtx::admin(AuditOp::SetCategory);
    assert_eq!(store.reclassify_audited(false, ctx).unwrap(), 0);
    assert!(store.meta(id).unwrap().categories.is_empty());
    assert_eq!(store.reclassify_audited(true, ctx).unwrap(), 1);
    assert_eq!(store.meta(id).unwrap().categories, ["media-provider"]);
}

#[test]
fn media_settings_read_failure_refuses_default_create_but_not_explicit_groups_or_replace() {
    let (_root, store) = rig("media-read-failure", 86);
    let existing = "apikey:openai:existing";
    apply(
        &store,
        store_op(existing, None, StoreMode::Create),
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    store.record_safety_raises(SafetySettings::STRICT).unwrap();
    store
        .with_raw_conn(|conn| {
            // Only this setting: a replacement also has to read what sync waits for.
            let updated = conn.execute(
                "UPDATE settings SET value = x'ff' WHERE name = ?1",
                [MEDIA_KEYS_FOR_NEW_KEYS],
            )?;
            assert_eq!(updated, 1);
            Ok(())
        })
        .unwrap();
    let audit = store.audit_tip().unwrap();
    let new = "apikey:openai:new";
    for choice in [None, Some(false), Some(true)] {
        let error = apply(
            &store,
            store_op(new, choice, StoreMode::Create),
            "test",
            crate::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap_err();
        assert!(matches!(error, StoreOpError::Store(_)));
        assert!(matches!(store.meta(new), Err(StoreOpError::NotFound)));
        assert_eq!(store.audit_tip().unwrap(), audit);
    }

    assert_eq!(
        apply(
            &store,
            store_op(existing, None, StoreMode::ReplaceUnconditional),
            "test",
            crate::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap(),
        json!({"stored":true})
    );
    assert_eq!(
        store.meta(existing).unwrap().categories,
        ["llm-provider", "media-provider"]
    );
    let explicit = AdminOpBody::StoreWithCategories {
        this_computer_only: None,
        v: ADMIN_OP_SCHEMA_V1,
        id: new.into(),
        record: Box::new(api_record()),
        categories: vec!["media-provider".into()],
    };
    assert_eq!(
        apply(
            &store,
            explicit,
            "test",
            crate::admin_approval::ApprovalContext::Exempt
        )
        .unwrap(),
        json!({"stored":true})
    );
    assert_eq!(store.meta(new).unwrap().categories, ["media-provider"]);
}

#[test]
fn absent_replace_modes_remain_fail_closed_and_only_create_reaches_defaults() {
    let (_root, store) = rig("replace-contract", 87);
    for operation in [
        AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:zai".into(),
            record: Box::new(api_record()),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::ReplaceUnconditional,
        },
        AdminOpBody::StoreWithIdentityPolicy {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:zai".into(),
            record: Box::new(api_record()),
            audit_op: AdminAuditOp::Put,
            clear_identity: false,
            keep_granted_scopes: None,
            replace_account: None,
        },
    ] {
        assert!(matches!(
            apply(
                &store,
                operation,
                "test",
                crate::admin_approval::ApprovalContext::Exempt
            ),
            Err(StoreOpError::NotFound)
        ));
    }
    assert!(store.categories("apikey:zai").unwrap().is_empty());
    apply(
        &store,
        AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:zai".into(),
            record: Box::new(api_record()),
            audit_op: AdminAuditOp::Put,
            mode: StoreMode::Create,
        },
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(
        store.categories("apikey:zai").unwrap(),
        ["llm-provider", "web-search"]
    );
    store
        .set_categories_audited(
            "apikey:zai",
            SetCategoryMode::Set,
            &[],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    apply(
        &store,
        AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "apikey:zai".into(),
            record: Box::new(api_record()),
            audit_op: AdminAuditOp::Overwrite,
            mode: StoreMode::ReplaceUnconditional,
        },
        "test",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert!(
        store.categories("apikey:zai").unwrap().is_empty(),
        "re-login and replacement do not refill an intentionally empty set"
    );
}
