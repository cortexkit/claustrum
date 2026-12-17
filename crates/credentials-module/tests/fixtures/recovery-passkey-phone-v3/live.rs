use credentials_core::store::SECRET_HOME_SELF;

fn p256_signature(key: &SigningKey, bytes: &[u8]) -> Vec<u8> {
    let signature: Signature = key.sign(bytes);
    signature.to_der().as_bytes().to_vec()
}

fn desktop_params(
    mut params: Value,
    fingerprint: &str,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Value {
    let mut envelope: Value =
        serde_json::from_slice(&wire::b64(&params["envelope_b64url"])).unwrap();
    envelope["device_fingerprint"] = json!(fingerprint);
    let envelope = serde_json::to_vec(&envelope).unwrap();
    params["envelope_b64url"] = json!(sc_b64(&envelope));
    params["signature_b64url"] = json!(sc_b64(&sign(&envelope)));
    params
}

async fn desktop_key_op(phone: &PhoneRig, method: &str, params: Value, state: &str) {
    let (kind, _, result) = unpack(phone.rig.request(method, params).await);
    assert_eq!(kind, FrameType::Response);
    assert_eq!(result, json!({"state":state}), "{method}");
}

async fn register_desktop_key(phone: &PhoneRig, key: &[u8]) {
    phone.stand.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::Ok(json!({"devices":[],"self_app": {
            "approval_key_fingerprint": wire::hex(&Sha256::digest(key)),
            "approval_key_source":"self", "fleet_records":true, "fleet_since_ms":10,
        }})),
    );
    phone.stand.answer(
        TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Ok(json!({"peers":[]})),
    );
    desktop_key_op(
        phone,
        "fleet.desktop_key_register",
        json!({"public_key_b64url":sc_b64(key)}),
        "registered",
    )
    .await;
}

#[tokio::test]
async fn recovery_passkey_local_desktop_samples_match_the_live_handlers() {
    let mut phone = PhoneRig::new().await;
    let signer = wire::local_desktop_signer();
    let public = signer.verifying_key().to_encoded_point(false);
    let fingerprint = wire::hex(&Sha256::digest(public.as_bytes()));
    let desktop = wire::desktop_vector();
    let inputs = &desktop["inputs"];
    let recovery: [u8; 32] = wire::unhex(&inputs["recovery_key_hex"]).try_into().unwrap();
    let input = wire::unhex(&inputs["prf_input_hex"]).try_into().unwrap();
    let prf = Secret::new(wire::unhex(&inputs["prf_output_hex"]).try_into().unwrap());
    let credential = wire::unhex(&inputs["credential_id_hex"]);
    let id = wire::unhex(&json!(wire::REQUEST_ID)).try_into().unwrap();
    Arc::get_mut(&mut phone.rig.routes).unwrap().4 =
        Arc::new(PhoneRequests::new(std::time::Instant::now, move || {
            Ok((id, input))
        }));
    let key_id = phone.install_key(RecoveryChange::Created, recovery);
    let (_, _, card) = file_sample_card(&phone, &key_id).await;
    let payload = seal_payload_for_test(
        &wire::b64(&json!(card.statement.kem_public_b64url)),
        &statement_sha256(&card.bytes),
        credential.clone(),
        &wire::NONCE,
        &prf,
    )
    .unwrap();
    let paired = phone.sign(
        &card,
        seal_params(&credential, payload.kem_ciphertext(), payload.sealed_prf()),
        NOW,
        |_| {},
    );
    let valid = desktop_params(paired.clone(), &fingerprint, |bytes| {
        p256_signature(&signer, bytes)
    });
    let wrong_key = desktop_params(paired.clone(), &fingerprint, |bytes| {
        p256_signature(&phone.signer, bytes)
    });
    // Even with the phone's valid signature, its paired route rejects the
    // envelope because the fingerprint names the local desktop key.
    refused(
        phone.send(wrong_key.clone(), NOW).await,
        "approval_invalid",
        "permanent",
    );

    let mut samples = Samples::default();
    phone.rig.bind_desktop().await;
    samples.refusal(
        phone.send(valid.clone(), NOW).await,
        "phone_not_registered",
        "permanent",
    );
    register_desktop_key(&phone, public.as_bytes()).await;
    phone
        .rig
        .bind(1, subc_protocol::Principal::Direct, None, None)
        .await;
    let (kind, bytes, _) = phone.send(valid.clone(), NOW).await;
    assert_operator_carrier_required(kind, &bytes, SEAL);
    phone.rig.bind_desktop().await;
    let mut bearer = valid.clone();
    bearer["handle"] = Value::Null;
    let (kind, _, body) = phone.send(bearer, NOW).await;
    assert_eq!(kind, FrameType::Error);
    assert_eq!(body["code"], "invalid_params");

    let truncated = desktop_params(paired, &fingerprint[..32], |bytes| {
        p256_signature(&signer, bytes)
    });
    refused(
        phone.send(truncated, NOW).await,
        "approval_invalid",
        "permanent",
    );
    let wrong_reply = phone.send(wrong_key, NOW).await;
    assert_eq!(
        wrong_reply.2["error"]["code"], "approval_invalid",
        "a different key signed the envelope"
    );
    samples.refusal(wrong_reply, "approval_invalid", "permanent");
    assert_eq!(phone.status(&card), Status::Pending);
    assert!(phone.exports().is_empty());

    let (kind, response, result) = phone.send(valid.clone(), NOW).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(result["recovery_key_id"], key_id);
    assert_eq!(phone.status(&card), Status::Sealed);
    assert_eq!(
        phone
            .send(valid.clone(), NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1)
            .await
            .1,
        response
    );
    desktop_key_op(&phone, "fleet.desktop_key_remove", json!({}), "none").await;
    refused(
        phone.send(valid, NOW).await,
        "phone_not_registered",
        "permanent",
    );
    let [audit]: [AuditEntry; 1] = phone.exports().try_into().expect("one passkey export");
    assert_eq!(audit.actor, "operator_app:alfonso-desktop");
    assert_eq!(audit.payload_hash.as_deref(), Some(key_id.as_str()));
    assert_eq!(phone.rig.store.verify_audit_chain().unwrap(), None);

    let check_file = |result: &Value| {
        let file = PasskeyFile::from_bytes(wire::b64(&result["file_b64url"])).unwrap();
        assert_eq!(
            file.prf_input(),
            &evaluated_prf_input(&card.statement.computer, &input)
        );
        assert_eq!(file.credential_id(), credential);
        assert!(
            file.open(&prf).unwrap().expose() == &recovery,
            "local file opened to a different recovery key"
        );
    };
    check_file(&result);
    samples.bytes("seal.success", response);
    samples.value("seal.audit", &json!({
        "op": audit.op, "actor": audit.actor, "credential_id": audit.credential_id,
        "payload_hash": audit.payload_hash, "alarm": audit.alarm, "alarm_reason": audit.alarm_reason,
    }));

    // Keep v2's normalized statement and transport when recording the local
    // request. Re-sign the envelope with the local fingerprint and key.
    let request: Value =
        serde_json::from_slice(&fs::read(wire::fixtures().join("seal.request.json")).unwrap())
            .unwrap();
    let params = desktop_params(request["params"].clone(), &fingerprint, |bytes| {
        p256_signature(&signer, bytes)
    });
    samples.bytes("envelope", wire::b64(&params["envelope_b64url"]));
    samples.value("seal.request", &json!({"method": SEAL, "params": params}));
    samples.compare_or_emit(
        &wire::local_desktop_fixtures(),
        "CK_EMIT_RECOVERY_PASSKEY_LOCAL_DESKTOP_FIXTURES",
        |pinned| {
            let mut pinned: Value = serde_json::from_slice(pinned).unwrap();
            check_file(&pinned["result"]);
            pinned["result"]["file_b64url"] = result["file_b64url"].clone();
            assert_eq!(pinned, json!({"result":result}));
        },
    );
}

#[tokio::test]
async fn recovery_passkey_local_desktop_rsa_seal_requires_single_or_home_role() {
    let phone = PhoneRig::new().await;
    let public = include_bytes!("../app-approval-rsa/public-key.spki");
    let key = ring::signature::RsaKeyPair::from_pkcs8(include_bytes!(
        "../app-approval-rsa/synthetic-signing-key.pkcs8"
    ))
    .unwrap();
    phone.rig.bind_desktop().await;
    register_desktop_key(&phone, public).await;

    let card = phone.card(phone.install_key(RecoveryChange::Created, [42; 32]));
    let paired = phone.sign(&card, card.params.clone(), NOW, |_| {});
    let fingerprint = wire::hex(&Sha256::digest(public));
    let params = desktop_params(paired, &fingerprint, |bytes| {
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            bytes,
            &mut signature,
        )
        .unwrap();
        signature
    });
    let store = &phone.rig.store;
    let set_home = |home| {
        store
            .set_secret_home_audited(Some(home), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
    };
    set_home(PHONE_TEST_HOME);
    refused(
        phone.send(params.clone(), NOW).await,
        "remote_setup_incomplete",
        "permanent",
    );
    store
        .set_federation_self_member_audited(SC_MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let (kind, _, result) = phone.send(params.clone(), NOW).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(
        result,
        json!({"error":{
            "code":"secret_home_elsewhere", "class":"permanent", "remedy_member":PHONE_TEST_HOME,
        }})
    );
    assert_eq!(phone.status(&card), Status::Pending);
    assert!(phone.exports().is_empty());

    set_home(SECRET_HOME_SELF);
    let (kind, _, result) = phone.send(params, NOW).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(result["recovery_key_id"], card.statement.recovery_key_id);
    let file = PasskeyFile::from_bytes(wire::b64(&result["file_b64url"])).unwrap();
    assert!(file.open(&Secret::new(PRF_OUTPUT)).unwrap().expose() == &[42; 32]);
    assert_eq!(phone.status(&card), Status::Sealed);
    assert_eq!(phone.exports().len(), 1);
}
