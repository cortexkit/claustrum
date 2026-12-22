use super::*;
use crate::test_support::key_deposit_aad;
use crate::tests::{federation_fixture_support, phone_attestation_bind, sc_hex, SC_FP};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{agent_secret::DEPOSIT_KEY_ID, kem, test_support::TestTempDir};
use federation_fixture_support::SharedCallosumStandIn;

pub(super) struct Phone {
    _stand: SharedCallosumStandIn,
    _root: TestTempDir,
    member: String,
    pem: String,
    vault_pub: Vec<u8>,
}

pub(super) async fn bind_phone(rig: &Rig) {
    phone_attestation_bind(
        &rig.surface,
        &rig.admin,
        &rig.routes,
        CHANNEL,
        EPOCH,
        Some(json!("production")),
    )
    .await;
}

impl Phone {
    pub(super) async fn register(rig: &Rig) -> Self {
        let root = federation_fixture_support::temp_root("connect-label-phone");
        let stand = SharedCallosumStandIn::start(&root).await;
        let client = crate::federation::OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("connect-label-phone"),
        );
        assert!(rig.admin.home().attach_outbound(client));
        stand.set_pairing(&format!("fed-phone:{SC_FP}"), Some("key-deposit-fixture"));
        rig.store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        rig.store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();

        let vault_pem = kem::pem_from_scalar(&[29; 32]);
        let (vault_pub, _) = kem::public_half(&vault_pem).unwrap();
        rig.store
            .create(
                DEPOSIT_KEY_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "fixture",
                    vault_pem.into_bytes(),
                    None,
                ),
            )
            .unwrap();
        bind_phone(rig).await;
        let keys = capture(rig, "secret.deposit_keys", json!({})).await;
        let keys = &keys["reply"]["body"]["result"];
        let member = keys["member_id"].as_str().unwrap().to_owned();
        assert_eq!(keys["keys"][0]["pub"], sc_hex(&vault_pub));

        let pem = kem::pem_from_scalar(&[19; 32]);
        let (deposit_pub, _) = kem::public_half(&pem).unwrap();
        let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
        let registration = capture(
            rig,
            "secret.phone_keys_register",
            json!({
                "deposit_pub":sc_hex(&deposit_pub),
                "approval_pub":sc_hex(signer.verifying_key().to_encoded_point(false).as_bytes()),
            }),
        )
        .await;
        assert_eq!(
            registration["reply"]["body"]["result"],
            json!({"status":"stored"})
        );
        Self {
            _stand: stand,
            _root: root,
            member,
            pem,
            vault_pub,
        }
    }

    pub(super) async fn deposit(
        &self,
        rig: &Rig,
        serial: u8,
        label: Option<&str>,
        key: &str,
    ) -> Value {
        let mut params = json!({
            "deposit_id":format!("01ARZ3NDEKTSV4RRFFQ69G5FA{serial}"),
            "member_id":self.member, "provider":PROVIDER, "connect_ref":REFERENCE,
        });
        if let Some(label) = label {
            params["label"] = json!(label);
        }
        let aad = key_deposit_aad(&params);
        let plaintext = serde_json::to_vec(&json!({"key":key})).unwrap();
        let (enc, ciphertext) = kem::seal_auth_with_ephemeral_ikm(
            &self.pem,
            &self.vault_pub,
            &plaintext,
            b"ck-key-deposit/v1",
            aad.as_bytes(),
            [40 + serial; 32],
        )
        .unwrap();
        params["enc_b64url"] = json!(URL_SAFE_NO_PAD.encode(enc));
        params["ciphertext_b64url"] = json!(URL_SAFE_NO_PAD.encode(ciphertext));
        bind_phone(rig).await;
        capture(rig, "key.deposit", params).await
    }
}

fn assert_exists(call: &Value) {
    assert_eq!(
        call["reply"]["body"]["result"],
        json!({"error":{"code":"exists", "class":"permanent"}})
    );
}

fn key_identity(rig: &Rig, id: &str) -> (String, u64) {
    (
        rig.store.credential_incarnation(id).unwrap(),
        rig.store.meta(id).unwrap().record_version,
    )
}

pub(super) fn pin_reply_incarnation(mut call: Value) -> Value {
    call["reply"]["body"]["result"]["incarnation"] = json!("00000000000000000000000000000002");
    call
}

pub(super) async fn record() -> Vec<Value> {
    let rig = sample_rig(1).await;
    let flow = approve_second(&rig);
    let mut steps = Vec::from(key_session(&rig, KEY_ID, None, DEFAULT_KEY).await);
    let phone = Phone::register(&rig).await;
    let described = capture(&rig, "connect.describe", json!({"providers":[PROVIDER]})).await;
    assert_connected(&described);
    steps.push(described);
    let pending = status(&rig, &flow).await;
    assert_status(&pending, false);
    steps.push(pending.clone());

    let default = key_identity(&rig, KEY_ID);
    let no_label = phone.deposit(&rig, 1, None, SECOND_KEY).await;
    assert_exists(&no_label);
    assert_eq!(key_identity(&rig, KEY_ID), default);
    assert_eq!(binding(&rig), None);
    steps.push(no_label);
    let unchanged = status(&rig, &flow).await;
    assert_eq!(unchanged, pending);
    steps.push(unchanged);

    let labelled = phone.deposit(&rig, 2, Some("work"), SECOND_KEY).await;
    let second_key = key_identity(&rig, SECOND);
    assert_eq!(
        labelled["reply"]["body"]["result"],
        json!({"id":SECOND, "incarnation":second_key.0})
    );
    assert_second_key_bound(&rig);
    let pin = binding(&rig);
    steps.push(pin_reply_incarnation(labelled.clone()));
    let granted = status(&rig, &flow).await;
    assert_status(&granted, true);
    steps.push(granted.clone());

    let audit = rig.store.audit_tip().unwrap();
    bind_phone(&rig).await;
    let replayed = capture(&rig, "key.deposit", labelled["params"].clone()).await;
    assert_eq!(replayed, labelled);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert_eq!(binding(&rig), pin);
    steps.push(pin_reply_incarnation(replayed));

    let taken = phone.deposit(&rig, 3, Some("work"), THIRD_KEY).await;
    assert_eq!(
        taken["reply"]["body"]["result"],
        json!({"error":{"code":"connect_ref_bound", "class":"permanent"}})
    );
    assert_eq!(key_identity(&rig, SECOND), second_key);
    assert_eq!(binding(&rig), pin);
    steps.push(taken);
    let unchanged = status(&rig, &flow).await;
    assert_eq!(unchanged, granted);
    steps.push(unchanged);
    steps
}
