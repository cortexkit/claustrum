use std::{collections::BTreeMap, fs};

use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use credentials_core::{admin_ops::ADMIN_OP_SCHEMA_V2, recovery::passkey_phone::Envelope};
use federation_fixture_support::Ledger;
use sha2::{Digest, Sha256};

use crate::recovery_passkey_phone::PhoneRequests;

mod wire {
    include!("../../recovery_passkey_phone_wire.rs");
}

#[derive(Default)]
struct Samples(BTreeMap<String, Vec<u8>>);

impl Samples {
    fn bytes(&mut self, name: &str, bytes: Vec<u8>) {
        assert!(self.0.insert(format!("{name}.json"), bytes).is_none());
    }

    fn value(&mut self, name: &str, value: &Value) {
        self.bytes(name, serde_json::to_vec(value).unwrap());
    }

    fn refusal(&mut self, reply: (FrameType, Vec<u8>, Value), code: &str, class: &str) {
        self.bytes(&format!("seal.{code}"), reply.1.clone());
        refused(reply, code, class);
    }

    fn compare_or_emit(
        mut self,
        dir: &std::path::Path,
        emit_var: &str,
        check_pinned_success: impl FnOnce(&[u8]),
    ) {
        let emit = std::env::var(emit_var).as_deref() == Ok("1");
        if !emit {
            let pinned = fs::read(dir.join("seal.success.json")).unwrap();
            check_pinned_success(&pinned);
            // The live sealer uses a fresh nonce. Check the original file's bytes
            // against SHA256SUMS after comparing the contents of both files.
            *self.0.get_mut("seal.success.json").unwrap() = pinned;
        }
        let compare_or_emit = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if emit {
                fs::write(&path, bytes).unwrap();
            } else {
                let pinned = fs::read(&path).unwrap_or_else(|err| panic!("read {name}: {err}"));
                assert!(pinned == bytes, "fixture bytes changed: {name}");
            }
        };
        for (name, bytes) in &self.0 {
            if emit || name != "seal.success.json" {
                compare_or_emit(name, bytes);
            }
        }
        compare_or_emit("SHA256SUMS", wire::checksums(&self.0).as_bytes());
    }
}

/// File through the real admin handler and capture what the Cingulate stand-in received.
async fn file_sample_card(phone: &PhoneRig, key_id: &str) -> (Value, Value, Card) {
    let rig = &phone.rig;
    assert!(rig
        .admin
        .attach_phone_requests(rig.routes.phone_requests().clone()));
    let roster = json!({
        "devices": [{"class": "phone", "pairing_id": "phone-passkey-pair", "fingerprint": SC_FP}],
        "self": {"static_public_key_hex": "ab".repeat(32)},
    });
    phone.stand.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::Ok(roster.clone()),
    );
    let live_card_id = format!("card-{}", std::process::id());
    let filed = json!({"elicitation_id": live_card_id});
    phone
        .stand
        .answer(TARGET_MODULE, "consent.request", Reply::Ok(filed.clone()));

    rig.bind_desktop().await;
    let admin = json!({"op":"recovery.passkey_phone_request", "v": ADMIN_OP_SCHEMA_V2});
    let params = rig.signed_admin_params(&admin).await;
    let old = BROKER_ACTION_TEST_CLOCK_MS.replace(Some(NOW));
    let response = rig.request(OP_ADMIN_OP, params).await;
    BROKER_ACTION_TEST_CLOCK_MS.set(old);
    assert_eq!(response.header.ty, FrameType::Response);
    let response: Value = serde_json::from_slice(&response.body).unwrap();
    let filings: Vec<_> = phone
        .stand
        .ledger()
        .into_iter()
        .filter_map(|row| match row {
            Ledger::Request {
                target,
                method,
                params,
            } if target == "cingulate" && method == "consent.request" => Some(params),
            _ => None,
        })
        .collect();
    let [filing]: [Value; 1] = filings.try_into().expect("one real filing");
    let encoded = filing["vault_recovery_passkey"]["statement_b64url"]
        .as_str()
        .unwrap();
    assert_eq!(
        filing,
        json!({"kind":"vault_recovery_passkey", "vault_recovery_passkey":{"statement_b64url":encoded}})
    );
    let statement = Statement::decode(encoded).unwrap();
    let computer = federation::decode_self_member(&roster);
    assert_eq!(
        computer,
        federation::Lookup::Found(statement.computer.clone())
    );
    assert_eq!(statement.issued_at_ms, NOW as u64);
    assert_eq!(statement.expires_at_ms, NOW as u64 + 600_000);
    assert_eq!(statement.recovery_key_id, key_id);
    assert_eq!(
        response,
        json!({"result":{
            "request_id":statement.request_id, "recovery_key_id":key_id, "expires_at_ms":statement.expires_at_ms,
        }})
    );
    assert_eq!(
        rig.routes.phone_requests().status(&statement.request_id),
        Ok(Status::Pending)
    );
    phone.bind(Some(json!("production"))).await;

    let bytes = wire::b64(&json!(encoded));
    (
        filing,
        filed,
        Card {
            statement,
            bytes,
            params: Value::Null,
            id: live_card_id,
        },
    )
}

#[tokio::test]
async fn phone_passkey_file_header_uses_the_statement_bound_input() {
    let phone = PhoneRig::new().await;
    let card = phone.card(phone.install_key(RecoveryChange::Created, [42; 32]));
    let params = phone.sign(&card, card.params.clone(), NOW, |_| {});
    let (ty, _, result) = phone.send(params, NOW).await;
    assert_eq!(ty, FrameType::Response);
    let file = PasskeyFile::from_bytes(wire::b64(&result["file_b64url"])).unwrap();
    let raw_input: [u8; 32] = BASE64_URL_SAFE_NO_PAD
        .decode(&card.statement.prf_input_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let expected = evaluated_prf_input(&card.statement.computer, &raw_input);
    assert_eq!(
        file.prf_input(),
        &expected,
        "phone file must store the evaluated PRF input"
    );
    assert_ne!(file.prf_input(), &raw_input);
}

#[tokio::test]
async fn phone_passkey_samples_match_the_live_handlers() {
    let mut samples = Samples::default();
    let mut phone = PhoneRig::new().await;
    let desktop = wire::desktop_vector();
    let inputs = &desktop["inputs"];
    let recovery: [u8; 32] = wire::unhex(&inputs["recovery_key_hex"]).try_into().unwrap();
    let fixed_input = wire::unhex(&inputs["prf_input_hex"]).try_into().unwrap();
    let prf = Secret::new(wire::unhex(&inputs["prf_output_hex"]).try_into().unwrap());
    let credential = wire::unhex(&inputs["credential_id_hex"]);
    // Keep the live and recorded statements' PRF inputs equal. Normalizing the
    // transport keys below must not change the input that the vault sealed into the file.
    let id = wire::unhex(&json!(wire::REQUEST_ID)).try_into().unwrap();
    Arc::get_mut(&mut phone.rig.routes).unwrap().4 =
        Arc::new(PhoneRequests::new(std::time::Instant::now, move || {
            Ok((id, fixed_input))
        }));
    let key_id = phone.install_key(RecoveryChange::Created, recovery);
    let (mut filing, mut filed, card) = file_sample_card(&phone, &key_id).await;
    assert_eq!(card.statement.prf_input_b64url, sc_b64(&fixed_input));
    let evaluated_input = evaluated_prf_input(&card.statement.computer, &fixed_input);
    let live_payload = seal_payload_for_test(
        &wire::b64(&json!(card.statement.kem_public_b64url)),
        &statement_sha256(&card.bytes),
        credential.clone(),
        &wire::NONCE,
        &prf,
    )
    .unwrap();
    let live_params = phone.sign(
        &card,
        seal_params(
            &credential,
            live_payload.kem_ciphertext(),
            live_payload.sealed_prf(),
        ),
        NOW,
        |_| {},
    );

    let (ty, bytes, _) =
        seal_with_duplicate(&mut samples, &phone, live_params.clone(), &card).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(phone.status(&card), Status::Sealed);
    let success: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &success["result"];
    assert_eq!(result.as_object().unwrap().len(), 3);
    assert_eq!(result["recovery_key_id"], key_id);
    assert_eq!(
        result["file_name"],
        format!(
            "cortexkit-recovery-{}-{}.ckrec",
            &key_id[..8],
            wire::hex(&Sha256::digest(&credential)[..4])
        )
    );
    let check_file = |result: &Value| {
        let file = PasskeyFile::from_bytes(wire::b64(&result["file_b64url"])).unwrap();
        assert_eq!(file.prf_input(), &evaluated_input);
        assert_eq!(file.credential_id(), credential);
        assert!(
            file.open(&prf).unwrap().expose() == &recovery,
            "phone file opened to a different recovery key"
        );
    };
    check_file(result);
    let [audit]: [AuditEntry; 1] = phone.exports().try_into().expect("one passkey export");
    assert_eq!(audit.actor, format!("fed-phone:{SC_FP}"));
    assert_eq!(audit.payload_hash.as_deref(), Some(key_id.as_str()));
    assert_eq!(phone.rig.store.verify_audit_chain().unwrap(), None);

    samples.value("seal.success", &success);
    samples.value("seal.audit", &json!({
        "op": audit.op, "actor": audit.actor, "credential_id": audit.credential_id,
        "payload_hash": audit.payload_hash, "alarm": audit.alarm, "alarm_reason": audit.alarm_reason,
    }));

    let kem = wire::kem_vector(&wire::SEED, &wire::M);
    let statement = Statement::new(
        wire::REQUEST_ID,
        &card.statement.computer,
        &key_id,
        &fixed_input,
        kem.public.as_slice().try_into().unwrap(),
        NOW,
    )
    .unwrap()
    .encode()
    .unwrap();
    filing["vault_recovery_passkey"]["statement_b64url"] = json!(sc_b64(&statement));
    assert_eq!(filed["elicitation_id"], card.id);
    filed["elicitation_id"] = json!(wire::ELICITATION_ID);
    samples.value("card.filing", &filing);
    samples.value("card.filed", &filed);
    let salt = statement_sha256(&statement);
    samples.bytes("statement", statement);
    let transport = wire::transport_key(kem.shared.expose(), &salt);
    let aad = [salt.as_slice(), credential.as_slice()].concat();
    let sealed = XChaCha20Poly1305::new(transport.expose().into())
        .encrypt(
            XNonce::from_slice(&wire::NONCE),
            Payload {
                msg: prf.expose(),
                aad: &aad,
            },
        )
        .unwrap();
    let sealed_prf = [wire::NONCE.as_slice(), sealed.as_slice()].concat();
    let mut params = seal_params(&credential, &kem.ciphertext, &sealed_prf);
    let decoded = SealParams::parse(&params).unwrap();
    let mut envelope: Value =
        serde_json::from_slice(&wire::b64(&live_params["envelope_b64url"])).unwrap();
    envelope["statement_sha256"] = json!(wire::hex(&salt));
    envelope["payload_sha256"] = json!(wire::hex(&decoded.payload.sha256()));
    let envelope = serde_json::to_vec(&envelope).unwrap();
    let sig: Signature = wire::signer().sign(&envelope);
    params["envelope_b64url"] = json!(sc_b64(&envelope));
    params["signature_b64url"] = json!(sc_b64(sig.to_der().as_bytes()));
    // Round-trip the signed bytes through the production canonical envelope decoder.
    let approval_pub = phone.signer.verifying_key().to_encoded_point(false);
    let params_decoded = SealParams::parse(&params).unwrap();
    Envelope::verify_for_replay(&params_decoded, approval_pub.as_bytes(), SC_FP)
        .unwrap()
        .check_payload(&params_decoded.payload)
        .unwrap();
    samples.bytes("envelope", envelope);
    samples.value("seal.request", &json!({"method": SEAL, "params": params}));
    samples.value("transport-vector", &json!({
        "seed_hex": wire::hex(&wire::SEED), "m_hex": wire::hex(&wire::M),
        "expanded_decapsulation_key_hex": wire::hex(&kem.expanded), "encapsulation_key_hex": wire::hex(&kem.public),
        "ciphertext_hex": wire::hex(&kem.ciphertext), "shared_secret_hex": wire::hex(kem.shared.expose()),
        "hkdf_salt_hex": wire::hex(&salt), "credential_id_hex": wire::hex(&credential),
        "transport_key_hex": wire::hex(transport.expose()), "nonce_hex": wire::hex(&wire::NONCE),
        "evaluated_prf_input_hex": wire::hex(&evaluated_input),
        "aad_hex": wire::hex(&aad), "sealed_prf_hex": wire::hex(&sealed), "prf_output_hex": wire::hex(prf.expose()),
    }));

    capture_phone_refusals(&mut samples).await;
    samples.compare_or_emit(
        &wire::fixtures(),
        "CK_EMIT_RECOVERY_PASSKEY_PHONE_FIXTURES",
        |pinned| {
            let mut pinned: Value = serde_json::from_slice(pinned).unwrap();
            check_file(&pinned["result"]);
            pinned["result"]["file_b64url"] = result["file_b64url"].clone();
            assert_eq!(pinned, success);
        },
    );
}

fn seal_params(credential: &[u8], ciphertext: &[u8], sealed_prf: &[u8]) -> Value {
    json!({
        "envelope_b64url": "AA", "signature_b64url": "AA",
        "credential_id_b64url": sc_b64(credential), "kem_ciphertext_b64url": sc_b64(ciphertext),
        "sealed_prf_b64url": sc_b64(sealed_prf),
    })
}

async fn seal_with_duplicate(
    samples: &mut Samples,
    phone: &PhoneRig,
    params: Value,
    card: &Card,
) -> (FrameType, Vec<u8>, Value) {
    let routes = Arc::clone(&phone.rig.routes);
    let requests = routes.phone_requests();
    wait_for_signal(requests.wake().notified()).await; // The filed card.
    let (held, holding) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let lock = Arc::clone(&routes);
    let locked = tokio::task::spawn_blocking(move || {
        let _guard = lock.recovery_change_lock().lock().unwrap();
        held.send(()).unwrap();
        let _ = released.blocking_recv();
    });
    wait_for_signal(holding).await.unwrap();
    let duplicate = async {
        wait_for_signal(requests.wake().notified()).await; // The original seal claimed the card.
        assert_eq!(phone.status(card), Status::Sealing);
        samples.refusal(
            phone.send(params.clone(), NOW).await,
            "request_in_progress",
            "transient",
        );
        release.send(()).unwrap();
    };
    let (success, ()) = tokio::join!(phone.send(params.clone(), NOW), duplicate);
    locked.await.unwrap();
    assert_eq!(
        phone
            .send(params, NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1)
            .await
            .1,
        success.1
    );
    success
}

async fn capture_phone_refusals(samples: &mut Samples) {
    let phone = PhoneRig::new().await;
    let card = phone.card(phone.install_key(RecoveryChange::Created, [42; 32]));
    let valid = phone.sign(&card, card.params.clone(), NOW, |_| {});
    let invalid = json!({"handle": null});

    phone.bind(None).await;
    samples.refusal(
        phone.send(invalid.clone(), NOW).await,
        "phone_not_attested",
        "permanent",
    );
    phone.bind(Some(json!("production"))).await;
    let (ty, bytes, body) = phone.send(invalid, NOW).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(body["code"], "invalid_params");
    assert_eq!(phone.send(json!({}), NOW).await.1, bytes);
    samples.bytes("seal.invalid_params", bytes);

    phone.stand.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::Permanent("fed_not_exposed".into()),
    );
    samples.refusal(
        phone.send(valid.clone(), NOW).await,
        "pairing_unavailable",
        "transient",
    );
    phone.stand.forget_answers();

    let store = &phone.rig.store;
    store
        .set_secret_home_audited(
            Some(PHONE_TEST_HOME),
            AuditCtx::admin(AuditOp::SecretHomeSet),
        )
        .unwrap();
    phone.pair(None);
    samples.refusal(
        phone.send(valid.clone(), NOW).await,
        "phone_not_registered",
        "permanent",
    );
    phone.pair(Some("phone-passkey-pair"));
    let incomplete = phone.send(valid.clone(), NOW).await;
    if incomplete.2["error"].get("remedy_member").is_none() {
        samples.refusal(incomplete, "remote_setup_incomplete", "permanent");
    } else {
        panic!("a vault without a self id must not name a remedy member");
    }
    store
        .set_federation_self_member_audited(
            PHONE_TEST_HOME,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    capture_role_refusal(
        samples,
        &phone,
        &valid,
        "remote_setup_incomplete",
        PHONE_TEST_HOME,
    )
    .await;
    store
        .set_federation_self_member_audited(SC_MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    capture_role_refusal(
        samples,
        &phone,
        &valid,
        "secret_home_elsewhere",
        PHONE_TEST_HOME,
    )
    .await;
    store
        .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    phone.pair(Some("replaced-pairing"));
    refused(
        phone.send(valid.clone(), NOW).await,
        "phone_not_registered",
        "permanent",
    );
    phone.pair(Some("phone-passkey-pair"));

    let mut bad_signature = valid.clone();
    bad_signature["signature_b64url"] = json!("AA");
    samples.refusal(
        phone.send(bad_signature, NOW).await,
        "approval_invalid",
        "permanent",
    );
    let unknown = phone.sign(&card, card.params.clone(), NOW, |envelope| {
        envelope["request_id"] = json!(wire::REQUEST_ID);
    });
    samples.refusal(
        phone.send(unknown, NOW).await,
        "request_unknown",
        "permanent",
    );
    let mut tampered = card.params.clone();
    let mut sealed_prf = wire::b64(&tampered["sealed_prf_b64url"]);
    sealed_prf[0] ^= 1;
    tampered["sealed_prf_b64url"] = json!(sc_b64(&sealed_prf));
    let signed = phone.sign(&card, tampered, NOW, |_| {});
    samples.refusal(
        phone.send(signed, NOW).await,
        "transport_invalid",
        "permanent",
    );
    assert_eq!(phone.status(&card), Status::Failed("transport_invalid"));

    // A paired route with its mapping gate off keeps the generic route refusal.
    store
        .set_secret_phone_mapping_audited(false, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    let frame = phone.rig.request(SEAL, valid).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap(),
        uniform_not_found()
    );
    samples.bytes("seal.not_found", frame.body);
    assert!(phone.exports().is_empty());

    type Fault = (&'static str, &'static str, fn(&PhoneRig));
    let faults: [Fault; 5] = [
        ("recovery_change_unfinished", "transient", |phone| {
            phone
                .rig
                .store
                .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([43; 32]))
                .unwrap();
        }),
        ("no_recovery_key", "permanent", |phone| {
            phone
                .rig
                .db()
                .execute("DELETE FROM vault_secrets", [])
                .unwrap();
        }),
        ("recovery_key_changed", "permanent", |phone| {
            phone.install_key(RecoveryChange::Replaced, [43; 32]);
        }),
        ("recovery_key_unreadable", "permanent", |phone| {
            assert_eq!(
                overwrite_confirmed_recovery_envelope_for_test(&phone.rig.db(), &[0]).unwrap(),
                1
            );
        }),
        ("store_error", "transient", |phone| {
            phone.rig.db().execute_batch("CREATE TRIGGER reject_export BEFORE INSERT ON audit_log BEGIN SELECT RAISE(FAIL, 'test audit refusal'); END").unwrap();
        }),
    ];
    for (code, class, fault) in faults {
        let phone = PhoneRig::new().await;
        let card = phone.card(phone.install_key(RecoveryChange::Created, [42; 32]));
        fault(&phone);
        let params = phone.sign(&card, card.params.clone(), NOW, |_| {});
        samples.refusal(phone.send(params, NOW).await, code, class);
        assert_eq!(phone.status(&card), Status::Failed(code));
        assert!(phone.exports().is_empty());
    }
}

async fn capture_role_refusal(
    samples: &mut Samples,
    phone: &PhoneRig,
    params: &Value,
    code: &str,
    remedy: &str,
) {
    let (ty, bytes, result) = phone.send(params.clone(), NOW).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        result,
        json!({"error":{"code":code, "class":"permanent", "remedy_member":remedy}})
    );
    let suffix = if code == "remote_setup_incomplete" {
        ".with_remedy"
    } else {
        ""
    };
    samples.bytes(&format!("seal.{code}{suffix}"), bytes);
}
