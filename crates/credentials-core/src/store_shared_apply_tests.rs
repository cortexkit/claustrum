use super::taxonomy_tests::rig;
use super::*;
use crate::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V2};
use rusqlite::{params, Transaction};
use serde_json::json;

fn pending_access(tx: &Transaction<'_>, request_id: &str, enrollment_request_id: Option<&str>) {
    let kind = if enrollment_request_id.is_some() {
        "enroll"
    } else {
        "grant"
    };
    tx.execute(
        "INSERT INTO access_requests
         (request_id, request_key, op_bytes, op_sha256, kind, enrollment_request_id,
          state, requester_actor, created_at_ms, expires_at_ms, card_state)
         VALUES (?1, ?1, X'7B7D', 'op-digest', ?2, ?3, 'pending',
                 'operator_app:alfonso-desktop', 100, 200, 'unfiled')",
        params![request_id, kind, enrollment_request_id],
    )
    .unwrap();
}

fn consume_access(tx: &Transaction<'_>, request_id: &str) {
    assert_eq!(
        tx.execute(
            "UPDATE access_requests SET state = 'approved', card_state = 'closed'
             WHERE request_id = ?1 AND state = 'pending'",
            [request_id],
        )
        .unwrap(),
        1
    );
}

#[test]
fn access_apply_requires_consuming_the_request_before_applying() {
    let (_root, store) = rig("shared-apply-consume-first", 165);
    let request = store
        .propose_enrollment("plugin", &enrollment_secret_hash(&"ad".repeat(32)).unwrap())
        .unwrap();
    let now = now_ms();
    store
        .fenced_write(|tx| {
            pending_access(tx, "enroll-access", Some(&request.request_id));
            pending_access(tx, "grant-access", None);
            let enroll = || {
                store.approve_enrollment_with_requested_grants_tx(
                    tx,
                    ApplyAuthority::AccessRequest("enroll-access"),
                    &request.request_id,
                    "plugin",
                    false,
                    None,
                    false,
                    "approver",
                    now,
                )
            };
            let grant = || {
                store.grant_create_v2_tx(
                    tx,
                    ApplyAuthority::AccessRequest("grant-access"),
                    "reserved",
                    "agent",
                    SelectorKind::Category,
                    "llm-provider",
                    GrantOperation::Read,
                    "approver",
                    now,
                )
            };
            assert!(matches!(enroll(), Err(rusqlite::Error::InvalidQuery)));
            assert!(matches!(grant(), Err(rusqlite::Error::InvalidQuery)));

            consume_access(tx, "enroll-access");
            consume_access(tx, "grant-access");
            assert!(!enroll()?.unwrap().0.is_empty());
            assert_eq!(grant()?.unwrap(), json!({"grant_created": true}));
            Ok(())
        })
        .unwrap();
    assert_eq!(store.list_read_grants().unwrap().len(), 1);
}

#[test]
fn grant_create_v2_tx_refuses_deposit_key_grants_for_both_authorities() {
    let (_root, store) = rig("shared-apply-validate-grant", 165);
    store
        .fenced_write(|tx| {
            pending_access(tx, "grant-access", None);
            consume_access(tx, "grant-access");
            for authority in [
                ApplyAuthority::AdminMac,
                ApplyAuthority::AccessRequest("grant-access"),
            ] {
                let result = store.grant_create_v2_tx(
                    tx,
                    authority,
                    "reserved",
                    "agent",
                    SelectorKind::Exact,
                    crate::agent_secret::DEPOSIT_KEY_ID,
                    GrantOperation::Read,
                    "approver",
                    now_ms(),
                )?;
                assert!(matches!(result, Err(StoreOpError::NotFound)), "{result:?}");
            }
            Ok(())
        })
        .unwrap();
    assert!(store.list_read_grants().unwrap().is_empty());
}

#[test]
fn direct_grant_validation_keeps_principal_before_category() {
    let (_root, store) = rig("shared-apply-validation-order", 165);
    let direct = store.create_read_grant_audited(
        "enrolled",
        "invalid name",
        SelectorKind::Category,
        "invalid category",
        GrantOperation::Read,
        AuditCtx::admin(AuditOp::GrantCreate),
    );
    assert!(matches!(direct, Err(StoreOpError::InvalidPrincipal)));
    let admin = apply(
        &store,
        AdminOpBody::GrantCreateV2 {
            v: ADMIN_OP_SCHEMA_V2,
            principal_kind: "enrolled".into(),
            principal_id: "invalid name".into(),
            selector_kind: SelectorKind::Category,
            selector: "invalid category".into(),
            operation: GrantOperation::Read,
        },
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    );
    assert!(matches!(admin, Err(StoreOpError::InvalidCategoryName)));
    assert!(store.list_read_grants().unwrap().is_empty());
}

#[test]
fn admin_apply_still_creates_a_sign_grant() {
    let (_root, store) = rig("shared-apply-admin-sign", 165);
    let result = apply(
        &store,
        AdminOpBody::GrantCreateV2 {
            v: ADMIN_OP_SCHEMA_V2,
            principal_kind: "reserved".into(),
            principal_id: "agent".into(),
            selector_kind: SelectorKind::Exact,
            selector: "signing:machine:1".into(),
            operation: GrantOperation::Sign,
        },
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    assert_eq!(result, json!({"grant_created": true}));
    let grants = store.list_read_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].operation, GrantOperation::Sign);
    assert_eq!(grants[0].selector, "signing:machine:1");
}

#[test]
fn grant_create_v2_projects_declarations_from_the_apply_transaction() {
    let (_root, store) = rig("shared-apply-declaration-fault", 165);
    let grants = DeclaredGrantSet::from_grants_json(
        "agent",
        r#"[{"selector_kind":"category","selector":"llm-provider","operation":"read"}]"#,
    )
    .unwrap();
    store
        .record_declared_grants_seen("agent", Some("digest"), None, None, &grants, 0)
        .unwrap();
    store
        .fenced_write(|tx| {
            pending_access(tx, "grant-access", None);
            consume_access(tx, "grant-access");
            let grant = |authority| {
                store.grant_create_v2_tx(
                    tx,
                    authority,
                    "reserved",
                    "agent",
                    SelectorKind::Category,
                    "llm-provider",
                    GrantOperation::Read,
                    "approver",
                    now_ms(),
                )
            };
            // Only the apply transaction can see the dropped table until commit.
            tx.execute_batch("SAVEPOINT declaration_fault; DROP TABLE declared_grant_sets")?;
            assert_eq!(
                grant(ApplyAuthority::AccessRequest("grant-access"))?.unwrap(),
                json!({"grant_created": true})
            );
            let created: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM read_grants WHERE principal_id = 'agent')",
                [],
                |row| row.get(0),
            )?;
            assert!(created, "the listing fault did not prevent the insert");
            tx.execute_batch("ROLLBACK TO declaration_fault; RELEASE declaration_fault")?;
            assert_eq!(
                grant(ApplyAuthority::AdminMac)?.unwrap(),
                json!({"grant_created": true, "declared_covers": true})
            );
            assert_eq!(
                grant(ApplyAuthority::AccessRequest("grant-access"))?.unwrap(),
                json!({"grant_created": false, "already_granted": true, "declared_covers": true})
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(store.list_read_grants().unwrap().len(), 1);
}
