//! The expected-incarnation fence on the row writes behind a phone's changes.

use super::super::taxonomy_tests::{api_record, rig};
use super::*;
use crate::admin_approval::ApprovalContext;
use crate::admin_ops::{apply, apply_fenced, AdminOpBody};
use crate::charge_basis::ChargeBasis;
use crate::federation::NewRemoteRecord;
use crate::record::RecordIdentity;

const ID: &str = "apikey:fence-fixture";
const COPY: &str = "oauth:anthropic:fence-copy";
const HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const ACTOR: &str = "operator_device:fed-phone:11111111111111111111111111111111";

/// Each row op the fence covers, built for `id`.
fn ops(id: &str) -> Vec<AdminOpBody> {
    let id = id.to_owned();
    vec![
        AdminOpBody::Logout {
            v: 1,
            id: id.clone(),
        },
        AdminOpBody::Remove {
            v: 1,
            id: id.clone(),
            items: None,
        },
        AdminOpBody::Reactivate {
            v: 1,
            id: id.clone(),
        },
        AdminOpBody::SetPlan {
            v: 2,
            credential_id: id.clone(),
            plan_tier: Some("pro".into()),
            since_ms: None,
            items: None,
        },
        AdminOpBody::SetChargeBasis {
            v: 3,
            credential_id: id.clone(),
            incarnation: None,
            charge_basis: Some(ChargeBasis::MeteredApi),
            allowance: None,
            items: None,
        },
        AdminOpBody::ClearCondition {
            v: 1,
            credential_id: id.clone(),
        },
        AdminOpBody::SetThisComputerOnly {
            v: 2,
            credential_id: id.clone(),
            this_computer_only: true,
            incarnation: None,
            items: None,
        },
        AdminOpBody::SetThisComputerOnly {
            v: 2,
            credential_id: id,
            this_computer_only: false,
            incarnation: None,
            items: None,
        },
    ]
}

/// A vault holding one retired API key (so reactivate has work to do) and one copy.
fn vault(label: &str, seed: u8) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(label, seed);
    store.create(ID, &api_record()).unwrap();
    store
        .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: COPY.into(),
            home_member: HOME.into(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    (root, store)
}

fn audit_rows(store: &EncryptedStore) -> Vec<(String, Option<String>, String)> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.op, entry.credential_id, entry.actor))
        .collect()
}

/// Desktop's unfenced apply and a fence naming the current incarnation give the same
/// reply and the same audit rows, so the fence adds nothing to an unchanged row.
#[test]
fn a_matching_fence_applies_exactly_what_the_unfenced_desktop_call_applies() {
    for (index, op) in ops(ID).into_iter().enumerate() {
        let seed = 140 + index as u8;
        let (_desktop_root, desktop) = vault(&format!("fence-desktop-{index}"), seed);
        let (_phone_root, phone) = vault(&format!("fence-phone-{index}"), seed);
        let incarnation = phone.credential_incarnation(ID).unwrap();
        let before = audit_rows(&desktop).len();
        assert_eq!(before, audit_rows(&phone).len());
        let unfenced = apply(&desktop, op.clone(), ACTOR, ApprovalContext::Exempt).unwrap();
        let fenced = apply_fenced(
            &phone,
            op.clone(),
            ACTOR,
            ApprovalContext::Exempt,
            IncarnationFence::expect(&incarnation),
        )
        .unwrap();
        assert_eq!(unfenced, fenced, "{}", op.op_name());
        assert_eq!(
            audit_rows(&desktop)[before..],
            audit_rows(&phone)[before..],
            "{}",
            op.op_name()
        );
    }
}

/// A stale incarnation, a copy and an absent id each refuse inside the write's
/// transaction and leave the row and the audit chain as they were.
#[test]
fn a_fence_refuses_a_stale_row_a_copy_and_an_absent_id_without_changing_anything() {
    let (_root, store) = vault("fence-refusals", 150);
    let incarnation = store.credential_incarnation(ID).unwrap();
    let stale = "0".repeat(32);
    assert_ne!(incarnation, stale);
    let snapshot = |store: &EncryptedStore| {
        (
            audit_rows(store),
            store.manage_target(ID).unwrap(),
            store.manage_target(COPY).unwrap(),
        )
    };
    let before = snapshot(&store);
    for op in ops(ID) {
        let name = op.op_name();
        let refused = apply_fenced(
            &store,
            op,
            ACTOR,
            ApprovalContext::Exempt,
            IncarnationFence::expect(&stale),
        )
        .unwrap_err();
        assert!(matches!(refused, StoreOpError::RowChanged), "{name}");
        assert_eq!(refused.wire_code(), Some("row_changed"), "{name}");
        assert_eq!(refused.wire_class(), Some("permanent"), "{name}");
    }
    for op in ops(COPY) {
        let name = op.op_name();
        let refused = apply_fenced(
            &store,
            op,
            ACTOR,
            ApprovalContext::Exempt,
            IncarnationFence::expect(&incarnation),
        )
        .unwrap_err();
        match refused {
            StoreOpError::ManageHomeElsewhere { ref home_member } => {
                assert_eq!(home_member, HOME, "{name}")
            }
            other => panic!("{name}: expected the copy refusal, got {other:?}"),
        }
        assert_eq!(refused.wire_code(), Some("manage_home_elsewhere"));
    }
    for op in ops("apikey:fence-absent") {
        let name = op.op_name();
        let refused = apply_fenced(
            &store,
            op,
            ACTOR,
            ApprovalContext::Exempt,
            IncarnationFence::expect(&incarnation),
        )
        .unwrap_err();
        assert!(matches!(refused, StoreOpError::NotFound), "{name}");
    }
    assert_eq!(snapshot(&store), before);
}

#[test]
fn manage_target_tells_a_row_a_copy_and_an_absent_id_apart() {
    let (_root, store) = vault("fence-target", 151);
    let incarnation = store.credential_incarnation(ID).unwrap();
    assert_eq!(
        store.manage_target(ID).unwrap(),
        ManageTarget::Local { incarnation }
    );
    assert!(matches!(
        store.manage_target(COPY).unwrap(),
        ManageTarget::Copy { home_member, .. } if home_member == HOME
    ));
    assert_eq!(
        store.manage_target("apikey:none").unwrap(),
        ManageTarget::Absent
    );
    assert!(!store.credential_is_synced(ID).unwrap());
}
