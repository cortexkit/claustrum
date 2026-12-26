use claustrum_daemon::test_access::admin_surface::{AdminOutcome, AdminSurface};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    admin_approval::ApprovalContext,
    admin_auth::{AdminMacKey, TranscriptParts},
    admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V2, FEDERATION_REQUIRES_DAEMON},
    admin_widening::WideningClass,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    enrollment::decode_lower_hex_32,
    key::MasterKey,
    store::{EncryptedStore, StoreOpError},
    test_support::TestTempDir,
};
use serde_json::json;
use subc_protocol::Principal;

#[path = "federation/support.rs"]
mod support;

#[test]
fn phone_admin_bodies_require_the_daemon_and_offline_apply_does_not_write() {
    let root = TestTempDir::new(format!("phone-admin-offline-{}", std::process::id()));
    let path = root.join("store.db");
    let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([7; 32])).unwrap();
    let before = (std::fs::read(&path).unwrap(), store.audit_tip().unwrap());

    let v = ADMIN_OP_SCHEMA_V2;
    let request_id = "00112233445566778899aabbccddeeff";
    for (op, wire) in [
        (
            AdminOpBody::RecoveryPasskeyPhoneRequest { v },
            json!({"op":"recovery.passkey_phone_request","v":2}),
        ),
        (
            AdminOpBody::RecoveryPasskeyPhoneStatus {
                v,
                request_id: request_id.into(),
            },
            json!({"op":"recovery.passkey_phone_status","v":2,"request_id":request_id}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&op).unwrap(), wire);
        assert_eq!(op.op_name(), wire["op"]);
        assert!(op.has_valid_schema_version());
        assert_eq!(op.required_schema_version(), v);
        assert!(op.requires_daemon());
        assert_eq!(op.widening_class(), WideningClass::Never);
        assert_eq!(op.lock_id(), None);

        let op = serde_json::from_value(wire).unwrap();
        let error = apply(&store, op, "offline-cli", ApprovalContext::Offline).unwrap_err();
        assert!(
            matches!(error, StoreOpError::Encode(message) if message.starts_with(FEDERATION_REQUIRES_DAEMON))
        );
        assert_eq!(
            (std::fs::read(&path).unwrap(), store.audit_tip().unwrap()),
            before
        );
    }
}

#[tokio::test]
async fn probe_without_phone_requests_refuses_both_admin_operations() {
    let data_dir = support::temp_root("phone-admin-probe");
    let fixture = support::HomeStore::open(&data_dir);
    let key = MasterKey::from_bytes([42; 32]);
    let vault_id = credentials_core::vault_id_for(&data_dir).unwrap();
    let admin = AdminSurface::new(
        fixture.engine,
        AdminMacKey::derive(&key),
        vault_id,
        key.key_id(),
    );
    let channel = 7;
    let epoch = 1;
    let principal = Some(&Principal::Direct);
    admin.record_bind_at(channel, epoch, Principal::Direct, "");

    for (name, body) in [
        (
            "recovery.passkey_phone_request",
            json!({"op":"recovery.passkey_phone_request", "v":2}),
        ),
        (
            "recovery.passkey_phone_status",
            json!({"op":"recovery.passkey_phone_status", "v":2,
            "request_id":"00112233445566778899aabbccddeeff"}),
        ),
    ] {
        let AdminOutcome::Challenge { nonce_hex, .. } =
            admin.challenge_as(channel, epoch, principal)
        else {
            panic!("expected a challenge on the direct bind");
        };
        let nonce = decode_lower_hex_32(&nonce_hex).unwrap();
        let bytes = serde_json::to_vec(&body).unwrap();
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &vault_id,
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: &bytes,
        });
        let tag_hex = tag.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let AdminOutcome::Refused(reason) = admin
            .execute_as(channel, epoch, principal, &bytes, &tag_hex)
            .await
        else {
            panic!("the probe has no phone request state");
        };
        assert_eq!(
            reason,
            format!("internal: {name} has no federation admin path")
        );
    }
}
