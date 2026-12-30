//! Local replacement of the Message Bus hub's TLS identity.
use super::*;
use credentials_core::store::StoreOpError;
use read_surface::{ErrorBody, ReadError};
use subc_protocol::Principal;

pub(crate) const CAPABILITY: &str = "bus-hub-tls-rotate/v1";

#[cfg(test)]
tokio::task_local! {
    static REPLACEMENT_PEM: String;
}

#[derive(Deserialize)]
struct Request {
    #[serde(deserialize_with = "object_params")]
    params: Params,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    expected_public_key: String,
}

fn object_params<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Params, D::Error> {
    use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

    struct ObjectParams;
    impl<'de> Visitor<'de> for ObjectParams {
        type Value = Params;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a parameter object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Params, A::Error> {
            Params::deserialize(MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(ObjectParams)
}

fn expected_key(body: &[u8]) -> Option<[u8; 32]> {
    let request: Request = serde_json::from_slice(body).ok()?;
    decode_key(&request.params.expected_public_key)
}

fn decode_key(hex: &str) -> Option<[u8; 32]> {
    if !credentials_core::federation::is_lower_hex_sha256(hex) {
        return None;
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

pub(crate) async fn serve(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    store: &Arc<credentials_core::store::EncryptedStore>,
    caller: &federation::RouteCaller,
    body: Box<[u8]>,
) -> Result<(), ModuleError> {
    let federation::RouteCaller::Principal(caller) = caller else {
        return send_route_result(writer, header, uniform_not_found()).await;
    };
    if !matches!(caller.as_ref(), Some(Principal::Reserved { module_id }) if module_id == "ckbus") {
        return send_route_result(writer, header, uniform_not_found()).await;
    }

    // Scoped `credential.sign` does not use the handle fetch limiter.
    let store = Arc::clone(store);
    #[cfg(test)]
    let test_key = REPLACEMENT_PEM.try_with(Clone::clone).ok();
    let result = blocking_task(move || {
        let expected = || expected_key(&body);
        #[cfg(test)]
        if let Some(pem) = test_key {
            return store.rotate_bus_hub_tls_with_test_key(expected, &pem);
        }
        store.rotate_bus_hub_tls(expected)
    })
    .await?;
    let body = match result {
        Ok(Some(key)) => wrap_result(key),
        Ok(None) => {
            return invalid_params(
                writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "expected only expected_public_key (64 lowercase hexadecimal digits)",
            )
            .await;
        }
        Err(error) => {
            let code = match error {
                StoreOpError::NotSigningKey => ReadError::KindNotSignable,
                StoreOpError::Store(_) | StoreOpError::DatabaseDamaged(_) => ReadError::StoreError,
                StoreOpError::GrantRevocationsPending => ReadError::GrantRevocationsPending,
                _ => read_surface::map_store_error(&error),
            };
            wrap_result(json!({"error": ErrorBody { code, class: code.class() }}))
        }
    };
    send_route_result(writer, header, body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{routed_reply, scoped_rig_with_db};
    use crate::OP_BUS_HUB_TLS_ROTATE as OP;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use credentials_core::audit::AuditCtx;
    use credentials_core::{
        audit::AuditOp,
        record::{CredentialKind, VaultRecord},
        signing::{public_key_ed25519, TLS_SERVER_CERTIFICATE_VERIFY_CONTEXT},
        store::{EncryptedStore, GrantOperation, SelectorKind},
    };

    const ID: &str = "signing:bus-hub-tls:1";
    const CHANNEL: u16 = 153;

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<admin_surface::AdminSurface>,
        store: Arc<EncryptedStore>,
    }

    impl Rig {
        fn new(record: &VaultRecord) -> Self {
            let (surface, admin, store, _, root) = scoped_rig_with_db(47);
            store.retain_fixture_root(root);
            store
                .create_audited(ID, record, AuditCtx::admin(AuditOp::Put))
                .unwrap();
            let rig = Self {
                surface,
                admin,
                store,
            };
            rig.bind(reserved("ckbus"));
            rig.grant(GrantOperation::Read);
            rig
        }

        fn bind(&self, principal: Principal) {
            self.admin.record_bind(CHANNEL, principal);
        }

        fn grant(&self, operation: GrantOperation) {
            self.store
                .create_read_grant_audited(
                    "reserved",
                    "ckbus",
                    SelectorKind::Exact,
                    ID,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }

        async fn request(&self, method: &str, params: serde_json::Value) -> (FrameType, Vec<u8>) {
            routed_reply(&self.surface, &self.admin, CHANNEL, method, params).await
        }

        async fn response(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
            let (frame, body) = self.request(method, params).await;
            assert_eq!(frame, FrameType::Response);
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["result"].clone()
        }
    }

    fn reserved(module_id: &str) -> Principal {
        Principal::Reserved {
            module_id: module_id.into(),
        }
    }

    fn fixed_pem(seed: u8) -> String {
        // RFC 8410 PKCS#8 private-key header followed by the synthetic seed.
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&[seed; 32]);
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            STANDARD.encode(der)
        )
    }

    fn record(pem: &str) -> VaultRecord {
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            pem.as_bytes().to_vec(),
            None,
        );
        record.audit_each_signature = true;
        record.operator_sign = true;
        record
    }

    fn params(expected_public_key: &str) -> serde_json::Value {
        json!({"expected_public_key": expected_public_key})
    }

    fn verify(public_key: &str, payload: &[u8], signature_b64: &str) -> bool {
        let public_key = decode_key(public_key).unwrap();
        let signature = STANDARD.decode(signature_b64).unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
            .verify(payload, &signature)
            .is_ok()
    }

    #[test]
    fn bus_hub_tls_rotate_catalogue_declares_a_mutation() {
        use crate::tests::federation_fixture_support::{catalogue_kind, OpKind};

        assert!(matches!(catalogue_kind(OP), Some(OpKind::Mutate)));
    }

    #[test]
    fn bus_hub_tls_rotate_requires_one_lowercase_public_key_member() {
        let hex = "af".repeat(32);
        let request = |params| json!({"method": OP, "params": params}).to_string();
        assert_eq!(
            expected_key(request(params(&hex)).as_bytes()),
            Some([0xaf; 32])
        );
        for invalid in [
            request(json!([hex])),
            request(json!({})),
            request(json!({"expected_public_key": null})),
            request(params(&hex.to_ascii_uppercase())),
            request(params(&hex[..63])),
            request(params(&(hex.clone() + "f"))),
            request(params(&("g".to_string() + &hex[..63]))),
            format!(
                r#"{{"method":"{OP}","params":{{"expected_public_key":"{hex}","expected_public_key":"{hex}"}}}}"#
            ),
        ] {
            assert!(expected_key(invalid.as_bytes()).is_none(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn bus_hub_tls_rotate_refuses_revoked_and_direct_callers_before_params() {
        let pem = fixed_pem(0x24);
        let rig = Rig::new(&record(&pem));
        rig.grant(GrantOperation::Sign);
        let not_found = json!({"error":{"code":"not_found","class":"permanent"}});
        rig.admin.record_connector_bind(
            CHANNEL,
            1,
            Principal::Direct,
            "",
            Some("alfonso-desktop".into()),
            None,
            None,
            None,
        );
        assert_eq!(rig.response(OP, json!(null)).await, not_found);

        rig.bind(reserved("ckbus"));
        rig.store
            .revoke_read_grant_audited(
                "reserved",
                "ckbus",
                SelectorKind::Exact,
                ID,
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();
        let audit = rig.store.read_audit(None).unwrap();
        assert_eq!(rig.response(OP, json!(null)).await, not_found);
        assert_eq!(
            rig.response(
                OP,
                params(&public_key_ed25519(&pem).unwrap().public_key_hex)
            )
            .await,
            not_found
        );
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
        assert_eq!(rig.store.get(ID).unwrap().record_version, 1);
    }

    /// A key that the person switched off must not come back as a new, usable one.
    #[tokio::test]
    async fn bus_hub_tls_rotate_leaves_a_retired_key_alone() {
        let pem = fixed_pem(0x24);
        let rig = Rig::new(&record(&pem));
        rig.grant(GrantOperation::Sign);
        rig.store
            .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
            .unwrap();
        let version = rig.store.meta(ID).unwrap().record_version;
        let audit = rig.store.read_audit(None).unwrap();
        assert_eq!(
            rig.response(
                OP,
                params(&public_key_ed25519(&pem).unwrap().public_key_hex)
            )
            .await["error"]["code"],
            "needs_reauth"
        );
        assert_eq!(rig.store.meta(ID).unwrap().record_version, version);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    }

    #[tokio::test]
    async fn bus_hub_tls_rotate_random_keys_and_retry_through_dispatch() {
        let old_pem = fixed_pem(0x24);
        let old = public_key_ed25519(&old_pem).unwrap();
        let rig = Rig::new(&record(&old_pem));
        rig.grant(GrantOperation::Sign);
        let grants = rig.store.list_read_grants().unwrap();
        let incarnation = rig.store.consumer_credential_incarnation(ID).unwrap();
        let audit = rig.store.read_audit(None).unwrap();
        let mut writes = rig.store.subscribe_writes();

        let expectation = params(&old.public_key_hex);
        let (first, retry) = tokio::join!(
            rig.response(OP, expectation.clone()),
            rig.response(OP, expectation.clone()),
        );
        let first_key = first["public_key"].as_str().unwrap();
        assert_ne!(first_key, old.public_key_hex);
        assert_eq!(first, retry);
        assert_eq!(first["record_version"], 2);
        assert!(writes.has_changed().unwrap());
        writes.borrow_and_update();
        let audit_after = rig.store.read_audit(None).unwrap();
        assert_eq!(audit_after.len(), audit.len() + 1);
        let event = audit_after.last().unwrap();
        assert_eq!(event.op, AuditOp::Overwrite.as_str());
        assert_eq!(event.credential_id.as_deref(), Some(ID));
        assert_eq!(event.actor, "reserved:ckbus");

        assert_eq!(rig.response(OP, expectation).await, first);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit_after);
        assert!(!writes.has_changed().unwrap());
        assert_eq!(rig.store.list_read_grants().unwrap(), grants);
        assert_eq!(
            rig.store.consumer_credential_incarnation(ID).unwrap(),
            incarnation
        );
        let stored = rig.store.get(ID).unwrap();
        assert!(stored.audit_each_signature && stored.operator_sign);
        assert_eq!(stored.source, "operator");
        assert_eq!(stored.record_version, 2);
        assert!(stored.payload.expose() != old_pem.as_bytes());

        let published = rig
            .response(OP_PUBLIC_KEY, json!({"credential_id":ID}))
            .await;
        assert_eq!(published["public_key_hex"], first["public_key"]);
        assert_eq!(published["key_id"], first["key_id"]);
        let mut transcript = vec![0x20; 64];
        transcript.extend_from_slice(TLS_SERVER_CERTIFICATE_VERIFY_CONTEXT);
        transcript.extend_from_slice(&[0x8a; 32]);
        let signed = rig
            .response(
                OP_SIGN,
                json!({"credential_id":ID,"payload_b64": STANDARD.encode(&transcript)}),
            )
            .await;
        assert_eq!(signed["key_id"], first["key_id"]);
        let signature = signed["signature_b64"].as_str().unwrap();
        assert!(verify(first_key, &transcript, signature));
        assert!(!verify(&old.public_key_hex, &transcript, signature));

        let second = rig.response(OP, params(first_key)).await;
        let second_key = second["public_key"].as_str().unwrap();
        assert_ne!(second_key, first_key);
        assert_ne!(second_key, old.public_key_hex);
        assert_eq!(second["record_version"], 3);
    }

    #[tokio::test]
    async fn bus_hub_tls_rotate_samples_match_live_dispatch() {
        use sha2::{Digest, Sha256};

        let old_pem = fixed_pem(0x24);
        let replacement = fixed_pem(0x65);
        let old = public_key_ed25519(&old_pem).unwrap();
        let next = public_key_ed25519(&replacement).unwrap();
        let rig = Rig::new(&record(&old_pem));
        let allowed = json!({"result": {
            "public_key": next.public_key_hex, "key_id": next.key_id, "record_version": 2
        }});
        let not_found = uniform_not_found();
        let mut cases = Vec::new();
        REPLACEMENT_PEM.scope(replacement, async {
            for (name, principal, has_sign, request, frame, reply) in [
                ("without_sign_grant", "ckbus", false, params(&old.public_key_hex), FrameType::Response, not_found.clone()),
                ("rotated", "ckbus", true, params(&old.public_key_hex), FrameType::Response, allowed.clone()),
                ("retried", "ckbus", true, params(&old.public_key_hex), FrameType::Response, allowed.clone()),
                ("unknown_member", "ckbus", true, json!({"expected_public_key": next.public_key_hex, "extra": true}), FrameType::Error, json!({"code": "invalid_params"})),
                ("another_module", "callosum", false, params(&next.public_key_hex), FrameType::Response, not_found.clone()),
            ] {
                if name == "rotated" {
                    rig.grant(GrantOperation::Sign);
                }
                rig.bind(reserved(principal));
                let before = rig.store.get(ID).unwrap();
                let audit = rig.store.read_audit(None).unwrap();
                let (ty, body) = rig.request(OP, request.clone()).await;
                let reply_utf8 = String::from_utf8(body).unwrap();
                let actual: serde_json::Value = serde_json::from_str(&reply_utf8).unwrap();
                assert_eq!(ty, frame, "{name}");
                if ty == FrameType::Error {
                    assert_eq!(actual["code"], reply["code"], "{name}");
                    assert!(actual.get("class").is_none());
                } else {
                    assert_eq!(actual, reply, "{name}");
                }
                if name != "rotated" {
                    let after = rig.store.get(ID).unwrap();
                    assert_eq!(after.record_version, before.record_version, "{name}");
                    assert!(after.payload.expose() == before.payload.expose(), "{name}");
                    assert_eq!(rig.store.read_audit(None).unwrap(), audit, "{name}");
                }
                cases.push(json!({
                    "name": name,
                    "principal": format!("reserved:{principal}"),
                    "has_exact_sign_grant": has_sign,
                    "request_utf8": serde_json::to_string(&json!({"method": OP, "params": request})).unwrap(),
                    "reply_frame": format!("{ty:?}"),
                    "reply_utf8": reply_utf8,
                }));
            }
        }).await;

        let path = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../credentials-module"
        ))
        .join("tests/fixtures/bus-hub-tls-rotate-v1");
        let contents = serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n";
        let sums = format!(
            "{:x}  README.md\n{:x}  cases.json\n",
            Sha256::digest(std::fs::read(path.join("README.md")).unwrap()),
            Sha256::digest(&contents)
        );
        if std::env::var("CK_EMIT_BUS_HUB_TLS_ROTATE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path.join("cases.json"), &contents).unwrap();
            std::fs::write(path.join("SHA256SUMS"), &sums).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(path.join("cases.json")).unwrap(),
                contents
            );
            assert_eq!(
                std::fs::read_to_string(path.join("SHA256SUMS")).unwrap(),
                sums
            );
        }
    }
}
