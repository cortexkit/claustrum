use super::*;
use crate::admin_ops::{apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1};

const ID: &str = "tokenkey:appstoreconnect";
const FIELDS: &[u8] = b"inert field set";
const CACHED_BLOB: &[u8] = b"opaque cache fixture";
const EXP_MS: i64 = 10_000;

fn write(store: &EncryptedStore, replace: bool) -> Result<String, StoreOpError> {
    let (fields, provider, category) = if replace {
        (
            b"replacement field set".as_slice(),
            "replacement",
            "new-category",
        )
    } else {
        (FIELDS, "fixture-provider", "connector")
    };
    store
        .store_token_key_audited(
            ID,
            fields.to_vec(),
            &[provider.into()],
            &[category.into()],
            if replace {
                TokenKeyWriteMode::Replace
            } else {
                TokenKeyWriteMode::Create { media: None }
            },
            "conn-7",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .map(|(incarnation, _, _)| incarnation)
}

fn seed_cached_row(store: &EncryptedStore, incarnation: &str) {
    store.with_raw_conn(|conn| {
        conn.execute(
            "INSERT INTO stored_tokens (credential_id, incarnation, exp_ms, sealed_token) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![ID, incarnation, EXP_MS, CACHED_BLOB],
        )
    }).unwrap();
}

fn cached_row(store: &EncryptedStore) -> Option<(String, i64, Vec<u8>)> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
            "SELECT incarnation, exp_ms, sealed_token FROM stored_tokens WHERE credential_id = ?1",
            [ID],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()
        })
        .unwrap()
}

#[test]
fn token_key_create_and_replace_commit_metadata_and_exactly_one_audit_row_each() {
    let (_root, store) = tmp_store(42);
    assert!(matches!(write(&store, true), Err(StoreOpError::NotFound)));
    let first = write(&store, false).unwrap();
    let record = store.get(ID).unwrap();
    let meta = store.meta(ID).unwrap();
    assert_eq!(meta.incarnation.as_ref(), Some(&first));
    assert_eq!(meta.categories, ["connector"]);
    assert_eq!(meta.provider_ids, ["fixture-provider"]);
    assert_eq!(meta.token_ends_at_ms, None);
    assert_eq!(record.kind, CredentialKind::TokenKey);
    assert!(record.payload.expose() == FIELDS);
    assert!(record.oauth.is_none());
    assert!(record.refresh_adapter.is_none());
    assert!(record.expires_at_ms.is_none());
    assert!(matches!(
        write(&store, false),
        Err(StoreOpError::AlreadyExists)
    ));

    seed_cached_row(&store, &first);
    let second = write(&store, true).unwrap();
    assert_ne!(first, second);
    let meta = store.meta(ID).unwrap();
    assert_eq!(meta.incarnation, Some(second));
    assert_eq!(meta.categories, ["connector"]);
    assert_eq!(meta.provider_ids, ["replacement"]);
    assert_eq!(meta.record_version, 2);
    assert_eq!(meta.state, RecordState::Active);
    assert_eq!(cached_row(&store), None);
    assert!(store.get(ID).unwrap().payload.expose() == b"replacement field set");
    let audit = store.read_audit(None).unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit[0].seq < audit[1].seq);
    for (entry, op) in audit.iter().zip(["put", "overwrite"]) {
        assert_eq!(entry.op, op);
        assert_eq!(entry.credential_id.as_deref(), Some(ID));
        assert_eq!(entry.actor, "conn-7");
    }
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn token_key_audit_failure_rolls_back_record_metadata_and_old_cache() {
    let (_root, store) = tmp_store(42);
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_test_audit BEFORE INSERT ON audit_log
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
            )
        })
        .unwrap();
    assert!(write(&store, false)
        .unwrap_err()
        .to_string()
        .contains("fixture audit failure"));
    assert!(matches!(store.meta(ID), Err(StoreOpError::NotFound)));
    assert!(store.read_audit(None).unwrap().is_empty());

    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER reject_test_audit"))
        .unwrap();
    let incarnation = write(&store, false).unwrap();
    seed_cached_row(&store, &incarnation);
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_test_audit BEFORE INSERT ON audit_log
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
            )
        })
        .unwrap();
    assert!(write(&store, true)
        .unwrap_err()
        .to_string()
        .contains("fixture audit failure"));
    let meta = store.meta(ID).unwrap();
    assert_eq!(meta.incarnation.as_ref(), Some(&incarnation));
    assert_eq!(meta.record_version, 1);
    assert_eq!(meta.categories, ["connector"]);
    assert_eq!(meta.provider_ids, ["fixture-provider"]);
    assert_eq!(
        cached_row(&store),
        Some((incarnation, EXP_MS, CACHED_BLOB.to_vec()))
    );
    assert_eq!(store.read_audit(None).unwrap().len(), 1);
}

#[test]
fn token_key_record_and_stored_token_row_survive_file_copy_and_rotation_only_drops_cache() {
    let (root, source) = tmp_store(42);
    let incarnation = write(&source, false).unwrap();
    seed_cached_row(&source, &incarnation);
    source
        .with_raw_conn(|conn| conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"))
        .unwrap();
    drop(source);
    let restored_path = root.join("restored.db");
    std::fs::copy(root.join("store.db"), &restored_path).unwrap();
    let mut restored = store_at(&restored_path, 42);

    let record = restored.get(ID).unwrap();
    assert_eq!(record.kind, CredentialKind::TokenKey);
    assert!(record.payload.expose() == FIELDS);
    assert_eq!(restored.credential_incarnation(ID).unwrap(), incarnation);
    assert_eq!(
        cached_row(&restored),
        Some((incarnation.clone(), EXP_MS, CACHED_BLOB.to_vec()))
    );

    restored
        .rotate_master_key_with_report(MasterKey::from_bytes([43; MASTER_KEY_LEN]))
        .unwrap();
    assert_eq!(cached_row(&restored), None);
    drop(restored);
    let reopened = store_at(&restored_path, 43);
    assert!(reopened.get(ID).unwrap().payload.expose() == FIELDS);
    assert_eq!(reopened.credential_incarnation(ID).unwrap(), incarnation);
    assert_eq!(cached_row(&reopened), None);
    assert_eq!(reopened.verify_audit_chain().unwrap(), None);
}

#[test]
fn token_key_cache_is_removed_on_inactivation_or_delete() {
    for sql in [
        "UPDATE credentials SET state = 'needs_reauth' WHERE credential_id = ?1",
        "DELETE FROM credentials WHERE credential_id = ?1",
    ] {
        let (_root, store) = tmp_store(42);
        let incarnation = write(&store, false).unwrap();
        seed_cached_row(&store, &incarnation);
        store.fenced_write(|tx| tx.execute(sql, [ID])).unwrap();
        assert_eq!(cached_row(&store), None);
    }
}

#[test]
fn token_key_admin_store_rejects_reserved_kind_and_ids() {
    let (_root, store) = tmp_store(42);
    for (id, kind) in [
        ("opaque:fixture", CredentialKind::TokenKey),
        (ID, CredentialKind::ApiKey),
    ] {
        for (audit_op, mode) in [
            (AdminAuditOp::Put, StoreMode::Create),
            (AdminAuditOp::Import, StoreMode::Create),
            (AdminAuditOp::Import, StoreMode::ReplaceUnconditional),
            (
                AdminAuditOp::Overwrite,
                StoreMode::ReplaceCas {
                    expected_hash_hex: "00".repeat(32),
                },
            ),
        ] {
            let record = Box::new(VaultRecord::new_static(
                kind,
                "fixture",
                FIELDS.to_vec(),
                None,
            ));
            let error = apply(
                &store,
                AdminOpBody::Store {
                    this_computer_only: None,
                    items: None,
                    v: ADMIN_OP_SCHEMA_V1,
                    id: id.into(),
                    record,
                    audit_op,
                    mode,
                },
                "test",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap_err();
            assert_eq!(error.wire_code(), Some("kind_mismatch"));
            assert_eq!(error.wire_class(), Some("permanent"));
            assert!(matches!(store.meta(id), Err(StoreOpError::NotFound)));
        }
    }
    assert!(store.read_audit(None).unwrap().is_empty());
}

#[test]
fn token_key_create_and_replace_leave_preexisting_mismatched_record_alone() {
    let (_root, store) = tmp_store(42);
    let legacy = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", FIELDS.to_vec(), None);
    store
        .fenced_write_or_refuse(|tx| {
            store.insert_prepared_record_in_tx(tx, ID, &legacy, 0, Some(&[]))
        })
        .unwrap();
    let incarnation = store.credential_incarnation(ID).unwrap();
    assert!(matches!(
        write(&store, false),
        Err(StoreOpError::AlreadyExists)
    ));
    assert!(matches!(write(&store, true), Err(StoreOpError::NotFound)));
    assert_eq!(store.credential_incarnation(ID).unwrap(), incarnation);
    assert_eq!(store.get(ID).unwrap().kind, CredentialKind::ApiKey);
    let inventory = store.connector_inventory().unwrap();
    let [entry] = inventory.local.as_slice() else {
        panic!("the legacy key should still be listed");
    };
    assert_eq!(
        (entry.record.id.as_str(), entry.record.kind),
        (ID, "api_key")
    );
    assert!(store.read_audit(None).unwrap().is_empty());
}
