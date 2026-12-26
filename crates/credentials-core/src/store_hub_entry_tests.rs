use super::*;
use crate::audit::{AuditCtx, AuditOp};
use crate::federation::{NewRemoteRecord, RemoteHomeState, RemoteWatchRow, VAULT_TRANSFER_ID};
use crate::record::RecordIdentity;
use crate::store::{taxonomy_tests::rig, HubLoginApply, HubLoginApplyMode};
use crate::{CredentialKind, VaultRecord};

const HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const PEER: &str = "fed-computer:fedcba9876543210fedcba9876543210";
const BOX_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOX_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sql(store: &EncryptedStore, statement: &str) {
    store
        .with_raw_conn(|conn| conn.execute_batch(statement))
        .unwrap();
}
#[test]
fn hub_target_commits_binding_and_bytes_before_delivery_and_never_wraps_generation() {
    let (_root, store) = rig("hub-target", 183);
    let recipient = HubLoginRecipient {
        member_id: PEER,
        box_id: BOX_1,
        transfer_public_key: &[2; 32],
        pairing_id: "one",
    };
    let first = store
        .commit_hub_login_target(&recipient, HubLoginKind::Snapshot, |generation| {
            assert_eq!(generation, HubGeneration::FIRST);
            Ok(b"first".to_vec())
        })
        .unwrap();
    assert!(!store
        .mark_hub_login_target_delivered(PEER, first, b"wrong")
        .unwrap());
    assert!(store
        .mark_hub_login_target_delivered(PEER, first, b"first")
        .unwrap());
    assert!(store.mark_hub_login_target_stale(PEER, first).unwrap());
    let recipient = HubLoginRecipient {
        box_id: BOX_2,
        transfer_public_key: &[3; 32],
        pairing_id: "two",
        ..recipient
    };
    sql(&store, "CREATE TRIGGER fail_target BEFORE UPDATE ON hub_login_targets BEGIN SELECT RAISE(ABORT, 'target write failed'); END;");
    assert!(store
        .commit_hub_login_target(&recipient, HubLoginKind::Ended, |_| Ok(b"second".to_vec()))
        .is_err());
    let rows = store.list_hub_login_targets().unwrap();
    assert_eq!(
        (
            rows[0].generation,
            rows[0].box_id.as_str(),
            rows[0].pairing_id.as_str(),
            rows[0].transfer_public_key
        ),
        (first, BOX_1, "one", [2; 32])
    );
    assert_eq!(rows[0].sealed_bytes.as_deref(), Some(&b"first"[..]));
    assert!(rows[0].stale && rows[0].delivered);
    sql(&store, "DROP TRIGGER fail_target;");
    let second = store
        .commit_hub_login_target(&recipient, HubLoginKind::Ended, |_| Ok(b"second".to_vec()))
        .unwrap();
    assert_eq!(second.get(), 2);
    assert!(!store
        .mark_hub_login_target_delivered(PEER, first, b"first")
        .unwrap());
    let rows = store.list_hub_login_targets().unwrap();
    assert_eq!(
        (
            rows[0].generation,
            rows[0].box_id.as_str(),
            rows[0].pairing_id.as_str(),
            rows[0].transfer_public_key,
            rows[0].kind
        ),
        (second, BOX_2, "two", [3; 32], HubLoginKind::Ended)
    );
    assert_eq!(rows[0].sealed_bytes.as_deref(), Some(&b"second"[..]));
    assert!(!rows[0].stale && !rows[0].delivered);
    assert!(store.discard_hub_login_target_bytes(PEER, second).unwrap());
    assert!(store.list_hub_login_targets().unwrap()[0]
        .sealed_bytes
        .is_none());
    sql(
        &store,
        "UPDATE hub_login_targets SET generation = 9223372036854775807;",
    );
    assert!(store
        .commit_hub_login_target(&recipient, HubLoginKind::Ended, |_| panic!(
            "no seal at exhausted generation"
        ))
        .is_err());
    assert_eq!(
        store.list_hub_login_targets().unwrap()[0].generation.get(),
        i64::MAX
    );
}

fn row(id: &str) -> RemoteWatchRow {
    RemoteWatchRow {
        credential_id: id.into(),
        state: RemoteHomeState::Active,
        refresh_adapter: None,
        identity: RecordIdentity {
            account_id: None,
            email: None,
            org_name: None,
            ..Default::default()
        },
        categories: vec![],
        provider_ids: None,
        detected_plan: None,
        home_version: 1,
        condition: None,
        resource: None,
    }
}

#[test]
fn hub_member_applies_restores_and_ends_atomically_with_stored_generation() {
    let (_root, store) = rig("hub-member", 184);
    store
        .set_federation_self_member_audited(PEER, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    let key = VaultRecord::new_static(
        CredentialKind::KemKey,
        "operator",
        crate::kem::generate_key().unwrap().into_bytes(),
        None,
    );
    store
        .create_audited(VAULT_TRANSFER_ID, &key, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    let meta = store.meta(VAULT_TRANSFER_ID).unwrap();
    let moved_from_here = std::collections::BTreeMap::new();
    let earlier_homes = std::collections::BTreeMap::new();
    let mut apply = HubLoginApply {
        moved_from_here: &moved_from_here,
        earlier_homes: &earlier_homes,
        home_member: HOME,
        recipient_member: PEER,
        pairing_id: "pair",
        generation: HubGeneration::FIRST,
        recipient_key_incarnation: meta.incarnation.as_deref().unwrap(),
        recipient_key_record_version: meta.record_version,
    };
    let rows = [row("oauth:auto"), row("oauth:collision")];
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: "oauth:collision".into(),
            home_member: HOME.into(),
            refresh_adapter: None,
            detected_plan: None,
            identity: rows[0].identity.clone(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    let snap = || HubLoginApplyMode::NewSnapshot {
        rows: &rows,
        retained_ids: &[],
    };
    store.set_login_sharing_audited(true, "operator").unwrap();
    let before = store.read_audit(None).unwrap();
    sql(&store, "CREATE TRIGGER fail_apply BEFORE INSERT ON hub_login_homes BEGIN SELECT RAISE(ABORT, 'apply write failed'); END;");
    assert!(store
        .apply_hub_login_audited(&apply, snap(), || true)
        .is_err());
    assert!(store.remote_record("oauth:auto").unwrap().is_none());
    assert!(store.hub_login_home_state(HOME).unwrap().is_none());
    assert_eq!(store.read_audit(None).unwrap(), before);
    sql(&store, "DROP TRIGGER fail_apply;");
    assert!(store
        .apply_hub_login_audited(&apply, snap(), || false)
        .unwrap()
        .is_none());
    apply.recipient_key_record_version += 1;
    assert!(store
        .apply_hub_login_audited(&apply, snap(), || true)
        .unwrap()
        .is_none());
    apply.recipient_key_record_version = meta.record_version;
    store
        .set_federation_self_member_audited(HOME, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    let before = store.read_audit(None).unwrap();
    assert!(
        store
            .apply_hub_login_audited(&apply, snap(), || true)
            .unwrap()
            .is_none(),
        "the decoded recipient is no longer this vault's member id"
    );
    assert!(store.hub_login_home_state(HOME).unwrap().is_none());
    assert!(store.remote_record("oauth:auto").unwrap().is_none());
    assert_eq!(store.read_audit(None).unwrap(), before);
    store
        .set_federation_self_member_audited(PEER, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    assert_eq!(
        store
            .apply_hub_login_audited(&apply, snap(), || true)
            .unwrap()
            .unwrap()
            .inserted,
        1
    );
    assert_eq!(
        store
            .hub_login_home_state(HOME)
            .unwrap()
            .unwrap()
            .skipped_ids,
        ["oauth:collision"]
    );
    assert!(store
        .apply_hub_login_audited(&apply, snap(), || true)
        .unwrap()
        .is_none());
    apply.generation = apply.generation.checked_next().unwrap();
    let before = store.read_audit(None).unwrap();
    assert_eq!(
        store
            .apply_hub_login_audited(&apply, snap(), || true)
            .unwrap()
            .unwrap()
            .inserted,
        0
    );
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert_eq!(
        store
            .hub_login_home_state(HOME)
            .unwrap()
            .unwrap()
            .generation,
        apply.generation
    );

    store.set_login_sharing_audited(false, "operator").unwrap();
    assert!(store.remote_record("oauth:auto").unwrap().is_none());
    assert!(store.hub_login_home_state(HOME).unwrap().unwrap().reapply);
    store.set_login_sharing_audited(true, "operator").unwrap();
    assert!(
        store
            .apply_hub_login_audited(&apply, snap(), || true)
            .unwrap()
            .is_none(),
        "ordinary replay cannot restore"
    );
    assert_eq!(
        store
            .apply_hub_login_audited(
                &apply,
                HubLoginApplyMode::RestoreSnapshot {
                    rows: &rows,
                    retained_ids: &[]
                },
                || true
            )
            .unwrap()
            .unwrap()
            .inserted,
        1
    );
    assert!(!store.hub_login_home_state(HOME).unwrap().unwrap().reapply);
    store.remote_remove_audited("oauth:collision").unwrap();
    let extra = [rows[0].clone(), rows[1].clone(), row("oauth:not-skipped")];
    assert_eq!(
        store
            .apply_hub_login_audited(
                &apply,
                HubLoginApplyMode::FillCollisions { rows: &extra },
                || true
            )
            .unwrap()
            .unwrap()
            .inserted,
        1
    );
    assert!(store.remote_record("oauth:not-skipped").unwrap().is_none());
    assert!(store
        .hub_login_home_state(HOME)
        .unwrap()
        .unwrap()
        .skipped_ids
        .is_empty());
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: "oauth:operator".into(),
            home_member: HOME.into(),
            refresh_adapter: None,
            detected_plan: None,
            identity: rows[0].identity.clone(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();

    apply.generation = apply.generation.checked_next().unwrap();
    sql(&store, "CREATE TRIGGER fail_ended BEFORE UPDATE ON hub_login_homes BEGIN SELECT RAISE(ABORT, 'end write failed'); END;");
    let before = store.read_audit(None).unwrap();
    assert!(store
        .apply_hub_login_audited(&apply, HubLoginApplyMode::Ended, || true)
        .is_err());
    assert!(store.remote_record("oauth:auto").unwrap().is_some());
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert!(
        store
            .hub_login_home_state(HOME)
            .unwrap()
            .unwrap()
            .generation
            < apply.generation
    );
    sql(&store, "DROP TRIGGER fail_ended;");
    assert_eq!(
        store
            .apply_hub_login_audited(&apply, HubLoginApplyMode::Ended, || true)
            .unwrap()
            .unwrap()
            .removed,
        2
    );
    assert!(store.remote_record("oauth:operator").unwrap().is_some());
    store
        .remove_hub_login_home_audited(HOME, Some("new-pair"))
        .unwrap();
    let state = store.hub_login_home_state(HOME).unwrap().unwrap();
    assert_eq!(state.generation, apply.generation);
    assert_eq!(state.pairing_id, None);
    assert!(!state.reapply);
    apply.pairing_id = "new-pair";
    assert!(store
        .apply_hub_login_audited(&apply, snap(), || true)
        .unwrap()
        .is_none());
}
