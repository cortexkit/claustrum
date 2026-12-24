use credentials_core::recovery::passkey_phone::envelope_bytes;

const PAIRING: &str = "phone-passkey-pair";

/// The row that Connected Devices lists for a paired Android phone. It names the approval
/// key whose own certificates proved the phone.
fn android_row(pairing: &str, approval_key: &SigningKey) -> Value {
    let public = approval_key.verifying_key().to_encoded_point(false);
    json!({
        "class": "phone", "fingerprint": SC_FP, "pairing_id": pairing,
        "attested_by": "android_key",
        "approval_key_fingerprint": wire::hex(&Sha256::digest(public.as_bytes())),
    })
}

fn signature(key: &SigningKey, bytes: &[u8]) -> String {
    let signature: Signature = key.sign(bytes);
    sc_b64(signature.to_der().as_bytes())
}

#[tokio::test]
async fn recovery_passkey_android_samples_match_the_live_handlers() {
    let signer = wire::android_signer();
    let roster = |pairing: &str, key: &SigningKey| json!({"devices": [android_row(pairing, key)]});
    let proven = roster(PAIRING, &signer);
    // The vault stores the key only because the row proves it.
    let mut phone = PhoneRig::registered(signer.clone(), Some(proven.clone())).await;

    let desktop = wire::desktop_vector();
    let inputs = &desktop["inputs"];
    let recovery: [u8; 32] = wire::unhex(&inputs["recovery_key_hex"]).try_into().unwrap();
    let input = wire::unhex(&inputs["prf_input_hex"]).try_into().unwrap();
    let prf = PrfOutput::new(wire::unhex(&inputs["prf_output_hex"]).try_into().unwrap());
    let credential = wire::unhex(&inputs["credential_id_hex"]);
    let id = wire::unhex(&json!(wire::REQUEST_ID)).try_into().unwrap();
    Arc::get_mut(&mut phone.rig.routes).unwrap().4 =
        Arc::new(PhoneRequests::new(std::time::Instant::now, move || {
            Ok((id, input))
        }));
    let key_id = phone.install_key(RecoveryChange::Created, recovery);
    let (_, _, card) = file_sample_card_for(&phone, &key_id, android_row(PAIRING, &signer)).await;

    let answer = seal_answer(&card.bytes, &credential, prf.expose()).unwrap();
    let envelope = envelope_bytes(&card.bytes, &answer, SC_FP, NOW as u64).unwrap();
    let mut valid = seal_params(&credential, answer.kem_ciphertext(), answer.sealed_prf());
    valid["envelope_b64url"] = json!(sc_b64(&envelope));
    valid["signature_b64url"] = json!(signature(&signer, &envelope));

    // The same valid request is refused while the row is wrong, and the card stays open.
    let mut samples = Samples::default();
    let unproven = roster(PAIRING, &wire::signer());
    let paired_again = roster("phone-passkey-pair-2", &signer);
    for (row, code) in [
        (&unproven, "approval_key_unproven"),
        (&paired_again, "phone_not_registered"),
    ] {
        phone.answer_roster(row.clone());
        samples.refusal(phone.send(valid.clone(), NOW).await, code, "permanent");
        assert_eq!(phone.status(&card), Status::Pending);
        assert!(phone.exports().is_empty());
    }

    phone.answer_roster(proven.clone());
    let (kind, response, result) = phone.send(valid.clone(), NOW).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(result["recovery_key_id"], key_id);
    assert_eq!(phone.status(&card), Status::Sealed);
    assert_eq!(phone.send(valid, NOW).await.1, response);
    let [audit]: [AuditEntry; 1] = phone.exports().try_into().expect("one passkey export");
    assert_eq!(audit.actor, format!("fed-phone:{SC_FP}"));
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
            "Android file opened to a different recovery key"
        );
    };
    check_file(&result);
    samples.bytes("seal.success", response);
    samples.value("seal.audit", &json!({
        "op": audit.op, "actor": audit.actor, "credential_id": audit.credential_id,
        "payload_hash": audit.payload_hash, "alarm": audit.alarm, "alarm_reason": audit.alarm_reason,
    }));
    samples.value(
        "paired-devices",
        &json!({
            "sealed": proven, "approval_key_unproven": unproven, "phone_not_registered": paired_again,
        }),
    );

    // Record the request over v2's normalized statement and transport, signed by this
    // phone's key.
    let request: Value =
        serde_json::from_slice(&fs::read(wire::fixtures().join("seal.request.json")).unwrap())
            .unwrap();
    let statement = fs::read(wire::fixtures().join("statement.json")).unwrap();
    let mut params = request["params"].clone();
    let payload = SealParams::parse(&params).unwrap().payload;
    let envelope = envelope_bytes(&statement, &payload, SC_FP, NOW as u64).unwrap();
    params["envelope_b64url"] = json!(sc_b64(&envelope));
    params["signature_b64url"] = json!(signature(&signer, &envelope));
    samples.bytes("envelope", envelope);
    samples.value("seal.request", &json!({"method": SEAL, "params": params}));
    samples.compare_or_emit(
        &wire::android_fixtures(),
        "CK_EMIT_RECOVERY_PASSKEY_ANDROID_FIXTURES",
        |pinned| {
            let mut pinned: Value = serde_json::from_slice(pinned).unwrap();
            check_file(&pinned["result"]);
            pinned["result"]["file_b64url"] = result["file_b64url"].clone();
            assert_eq!(pinned, json!({"result":result}));
        },
    );
}
