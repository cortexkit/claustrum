use super::*;
use crate::audit::{AuditCtx, AuditOp, AuditRecord};
use crate::key::MasterKey;
use crate::store::{
    migrate_through_for_test, payload_hash, taxonomy_tests, GrantOperation, SelectorKind,
    GH_MANIFEST_SCHEMA_VERSION,
};
use rusqlite::types::Value;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TABLES: [&str; 4] = [
    "gh_manifests",
    "gh_manifest_proposals",
    "gh_manifest_activations",
    "gh_manifest_activation_audits",
];

fn rows(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<Vec<Vec<Value>>> {
    let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
    let count = stmt.column_count();
    let rows = stmt
        .query_map([], |row| {
            (0..count)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<_>>()
        })?
        .collect();
    rows
}

fn root_key() -> (VaultRecord, Vec<u8>) {
    use base64::Engine as _;
    use ring::signature::KeyPair as _;
    let der =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der.as_ref())
    );
    (
        VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            pem.into_bytes(),
            None,
        ),
        pair.public_key().as_ref().to_vec(),
    )
}

#[test]
fn policy_root_exact_sign_grants_are_refused_without_writes_but_read_still_works() {
    let (_root, store) = taxonomy_tests::rig("manifest-grant-fence", 182);
    for credential_id in [
        GH_MANIFEST_ROOT_KEY_ID,
        "signing:policy-root:1",
        "signing:policy-root:foo",
    ] {
        for principal_kind in ["reserved", "enrolled"] {
            let before = store
                .with_raw_conn(|conn| {
                    Ok((
                        rows(conn, "read_grants")?,
                        rows(conn, "audit_log")?,
                        conn.total_changes(),
                    ))
                })
                .unwrap();
            assert!(matches!(
                store.create_read_grant_audited(
                    principal_kind,
                    "manifest-consumer",
                    SelectorKind::Exact,
                    credential_id,
                    GrantOperation::Sign,
                    AuditCtx::admin(AuditOp::GrantCreate)
                ),
                Err(StoreOpError::NotFound)
            ));
            let after = store
                .with_raw_conn(|conn| {
                    Ok((
                        rows(conn, "read_grants")?,
                        rows(conn, "audit_log")?,
                        conn.total_changes(),
                    ))
                })
                .unwrap();
            assert_eq!(after, before);
        }
        for operation in [
            GrantOperation::Read,
            GrantOperation::List,
            GrantOperation::Open,
            GrantOperation::Seal,
        ] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "manifest-consumer",
                    SelectorKind::Exact,
                    credential_id,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
    }
    store
        .create_read_grant_audited(
            "reserved",
            "manifest-consumer",
            SelectorKind::Exact,
            "signing:other:1",
            GrantOperation::Sign,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

#[test]
fn logout_refuses_to_retire_the_configured_signing_root() {
    let (_root, store) = taxonomy_tests::rig("protected-root-logout", 227);
    let (record, _) = root_key();
    store
        .put_policy_root_for_tests(
            GH_MANIFEST_ROOT_KEY_ID,
            &record,
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    let before = store.read_audit(None).unwrap().len();
    assert!(matches!(
        store.retire_and_revoke_all_audited(
            GH_MANIFEST_ROOT_KEY_ID,
            AuditCtx::admin(AuditOp::Invalidate),
        ),
        Err(StoreOpError::PolicyRootProtected)
    ));
    assert_eq!(
        store.meta(GH_MANIFEST_ROOT_KEY_ID).unwrap().state,
        RecordState::Active
    );
    assert_eq!(store.read_audit(None).unwrap().len(), before);
}

#[test]
fn policy_root_mutations_are_refused_before_duplicate_or_not_found_checks() {
    use crate::admin_ops::{apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1};
    let (_root, store) = taxonomy_tests::rig("policy-root-mutations", 227);
    let (record, _) = root_key();
    store
        .put_policy_root_for_tests(
            GH_MANIFEST_ROOT_KEY_ID,
            &record,
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    let v = ADMIN_OP_SCHEMA_V1;
    let before = store.read_audit(None).unwrap();
    for credential_id in [
        GH_MANIFEST_ROOT_KEY_ID,
        "signing:policy-root:0",
        "signing:policy-root:foo",
    ] {
        let id = credential_id.to_owned();
        for mode in [
            StoreMode::Create,
            StoreMode::ReplaceUnconditional,
            StoreMode::ReplaceCas {
                expected_hash_hex: hex32(&payload_hash(record.payload.expose())),
            },
        ] {
            let error = apply(
                &store,
                AdminOpBody::Store {
                    this_computer_only: None,
                    items: None,
                    v,
                    id: id.clone(),
                    record: Box::new(record.clone()),
                    audit_op: AdminAuditOp::Put,
                    mode,
                },
                "operator",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap_err();
            assert_eq!(
                error.wire_code(),
                Some("policy_root_protected"),
                "{id}: {error}"
            );
        }
        for op in [
            AdminOpBody::Invalidate { v, id: id.clone() },
            AdminOpBody::Remove { items: None, v, id },
        ] {
            let error = apply(
                &store,
                op,
                "operator",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap_err();
            assert_eq!(
                error.wire_code(),
                Some("policy_root_protected"),
                "{credential_id}: {error}"
            );
        }
    }
    assert_eq!(store.read_audit(None).unwrap().len(), before.len());
    let current = store.get(GH_MANIFEST_ROOT_KEY_ID).unwrap();
    assert_eq!(current.record_version, 1);
    assert_eq!(current.payload.expose(), record.payload.expose());
}

#[test]
fn unselected_legacy_root_keeps_ordinary_mutation_rules() {
    let (_root, store) = taxonomy_tests::rig("policy-root-unselected-legacy", 228);
    let (record, _) = root_key();
    store.create(GH_MANIFEST_ROOT_KEY_ID, &record).unwrap();
    store
        .put_policy_root_for_tests(
            "signing:policy-root:1",
            &record,
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    let configured = store.show_policy_root_admin().unwrap();
    assert!(matches!(
        store.create(GH_MANIFEST_ROOT_KEY_ID, &record),
        Err(StoreOpError::AlreadyExists)
    ));
    let ctx = AuditCtx::admin(AuditOp::Overwrite);
    store
        .overwrite_unconditional_audited(GH_MANIFEST_ROOT_KEY_ID, &record, ctx)
        .unwrap();
    assert!(
        store
            .invalidate_and_revoke_all_audited(
                GH_MANIFEST_ROOT_KEY_ID,
                AuditCtx::admin(AuditOp::Invalidate)
            )
            .unwrap()
            .state_changed
    );
    store
        .remove_audited(GH_MANIFEST_ROOT_KEY_ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(store.show_policy_root_admin().unwrap(), configured);
}

#[test]
fn manifest_migration_preserves_populated_credentials_and_every_historical_audit_byte() {
    let (_root, sqlite) = taxonomy_tests::sqlite("gh-migration", 175);
    migrate_through_for_test(&sqlite, GH_MANIFEST_SCHEMA_VERSION - 1).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([175; 32])).unwrap();
    for id in ["legacy-one", "legacy-two"] {
        store
            .create_audited(
                id,
                &taxonomy_tests::api_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
    }
    store
        .append_audit(&AuditRecord {
            op: AuditOp::Approval,
            credential_id: Some("legacy-one".into()),
            payload_hash: Some(HASH.into()),
            actor: "offline-cli/approver:operator".into(),
            alarm: None,
        })
        .unwrap();
    let before = store
        .with_raw_conn(|conn| Ok((rows(conn, "credentials")?, rows(conn, "audit_log")?)))
        .unwrap();
    assert_eq!(before.0.len(), 2);
    assert_eq!(before.1.len(), 3);
    migrate_through_for_test(&store.store, GH_MANIFEST_SCHEMA_VERSION).unwrap();
    let after = store
        .with_raw_conn(|conn| Ok((rows(conn, "credentials")?, rows(conn, "audit_log")?)))
        .unwrap();
    assert_eq!(
        after, before,
        "sealed credential rows and complete historical audit transcripts stay byte-identical"
    );
    for table in &TABLES {
        assert!(
            store
                .with_raw_conn(|conn| rows(conn, table))
                .unwrap()
                .is_empty(),
            "{table}"
        );
    }
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}
