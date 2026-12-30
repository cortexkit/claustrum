use super::*;
use serde_json::Value;

macro_rules! example {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../credentials-module/tests/fixtures/cingulate/vault-recovery-transfer-statements-v1/",
            $name,
        ))).unwrap()
    };
}

fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap()
}

fn time(row: &Value, key: &str) -> u64 {
    row[key].as_u64().unwrap()
}

fn recorded_statement(cases: &[Value], name: &str) -> Statement {
    let row = cases.iter().find(|row| row["name"] == name).unwrap();
    decode_card_statement(text(row, "statement_b64url")).unwrap()
}

#[test]
fn cards_preserve_recorded_bytes_checksums_and_display_ids() {
    let samples = example!("statements.json");
    let cases = samples["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for row in cases {
        let facts = &row["facts"];
        let sender: Endpoint = serde_json::from_value(facts["sender"].clone()).unwrap();
        let receiver: Endpoint = serde_json::from_value(facts["receiver"].clone()).unwrap();
        let binding = CardBinding {
            request_id: text(facts, "request_id"),
            sender: &sender,
            receiver: &receiver,
            fleet_id: text(facts, "fleet_id"),
            recovery_key_id: text(facts, "recovery_key_id"),
            receive_key_sha256: text(facts, "receive_key_sha256"),
            request_sha256: text(facts, "request_sha256"),
        };
        let encoded = text(row, "statement_b64url");
        let original = decode_card_statement(encoded).unwrap();
        let issue = time(facts, "issued_at_ms");
        let end = time(facts, "expires_at_ms");
        let built = binding.build(issue, end).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(built.bytes()), encoded);
        assert_eq!(built.bytes(), original.bytes());
        assert_eq!(original.sha256(), text(row, "sha256"));
        let (a, b) = transfer_card(&original).unwrap().short_ids();
        assert_eq!(a, text(facts, "sender_display_id"));
        assert_eq!(b, text(facts, "receiver_display_id"));
        assert_eq!(
            offer_display_ids(&sender.computer, &receiver.computer),
            Some((a.as_str(), b.as_str()))
        );
        binding.check(&original, issue, end).unwrap();

        let mut renamed = sender.clone();
        renamed.name = "Z9".into();
        let wrong_names = CardBinding {
            sender: &renamed,
            ..binding
        };
        let wrong_card = wrong_names.build(issue, end).unwrap();
        binding.check(&wrong_card, issue, end).unwrap_err();
        // The card is still a full hour long, but ends after the signed hour.
        binding
            .check(&binding.build(issue + 1, end + 1).unwrap(), issue, end)
            .unwrap_err();
    }
}

#[test]
fn recorded_name_cleaning_is_the_library_rule() {
    let samples = example!("names.json");
    let cases = samples["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for row in cases {
        assert_eq!(
            clean_computer_name(text(row, "before")).as_deref(),
            row["after"].as_str(),
            "{}",
            row["name"]
        );
    }
}

#[test]
fn recorded_approvals_verify_with_exact_bytes_and_the_right_signer() {
    let statements = example!("statements.json");
    let statements = statements["cases"].as_array().unwrap();
    let envelopes = example!("envelopes.json");
    let cases = envelopes["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for row in cases {
        let statement = recorded_statement(statements, text(row, "statement"));
        let public_key = URL_SAFE_NO_PAD
            .decode(text(row, "public_key_b64url"))
            .unwrap();
        let fingerprint = text(row, "device_fingerprint");
        let envelope = text(row, "envelope_b64url");
        let expected_signature = text(row, "signature_b64url");
        let issued = time(row, "issued_at_ms");
        let signer = || match text(row, "name") {
            "phone" => ApprovalSigner::Phone {
                route_fingerprint: fingerprint,
                public_key: &public_key,
            },
            "local-desktop" => ApprovalSigner::LocalDesktop {
                public_key: &public_key,
            },
            _ => panic!("unknown recorded signer"),
        };
        let verified_key_id = verify_approval(
            &statement,
            envelope,
            expected_signature,
            signer(),
            issued - 120_000,
        )
        .unwrap();
        if matches!(signer(), ApprovalSigner::LocalDesktop { .. }) {
            assert_eq!(verified_key_id, fingerprint);
            assert_eq!(
                URL_SAFE_NO_PAD.decode(expected_signature).unwrap().len(),
                72
            );
            assert_eq!(
                verify_approval(
                    &statement,
                    envelope,
                    &URL_SAFE_NO_PAD.encode([0; 73]),
                    signer(),
                    issued
                ),
                Err(ContractError::Invalid)
            );
        } else {
            assert_ne!(verified_key_id, fingerprint);
        }
        assert_eq!(
            sha256(&URL_SAFE_NO_PAD.decode(envelope).unwrap()),
            text(row, "sha256")
        );
        assert!(verify_approval(
            &statement,
            envelope,
            expected_signature,
            signer(),
            issued - 120_001
        )
        .is_err());
        let wrong_signer = match signer() {
            ApprovalSigner::Phone { .. } => ApprovalSigner::LocalDesktop {
                public_key: &public_key,
            },
            ApprovalSigner::LocalDesktop { .. } => ApprovalSigner::Phone {
                route_fingerprint: fingerprint,
                public_key: &public_key,
            },
        };
        assert!(verify_approval(
            &statement,
            envelope,
            expected_signature,
            wrong_signer,
            issued
        )
        .is_err());
        let mut tampered = URL_SAFE_NO_PAD.decode(expected_signature).unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_approval(
                &statement,
                envelope,
                &URL_SAFE_NO_PAD.encode(tampered),
                signer(),
                issued
            ),
            Err(ContractError::Signature)
        );
    }
}

#[test]
fn partners_pin_thirteen_statement_and_eleven_envelope_refusals() {
    let statements = example!("statements.json");
    let statements = statements["cases"].as_array().unwrap();
    let cases = example!("refusals.json");
    let rejected_statements = cases["cases"]["statements"].as_array().unwrap();
    let rejected_envelopes = cases["cases"]["envelopes"].as_array().unwrap();
    assert_eq!(rejected_statements.len(), 13);
    assert_eq!(rejected_envelopes.len(), 11);
    for row in rejected_statements {
        let error = decode_card_statement(text(row, "statement_b64url")).unwrap_err();
        assert_eq!(error.name(), text(row, "error"), "{}", row["name"]);
        if row["name"] == "same-machine-id" {
            assert_eq!(
                error,
                StatementError::RecoveryTransfer("receiver.machine_id")
            );
        }
    }
    for row in rejected_envelopes {
        let statement = recorded_statement(statements, text(row, "statement"));
        let error = decode_approval_envelope(text(row, "envelope_b64url"), &statement).unwrap_err();
        assert_eq!(error.name(), text(row, "error"), "{}", row["name"]);
    }
}

#[test]
fn a_desktop_yes_is_signed_only_while_its_card_counts() {
    let samples = example!("statements.json");
    let row = &samples["cases"].as_array().unwrap()[0];
    let statement = decode_card_statement(text(row, "statement_b64url")).unwrap();
    let (issue, end) = (
        time(&row["facts"], "issued_at_ms"),
        time(&row["facts"], "expires_at_ms"),
    );
    let key = DesktopTransferKey::from_scalar_for_test(&[7; 32]);
    for at in [issue, end - 1] {
        assert!(key.sign_allow(&statement, at).is_ok());
    }
    for at in [issue - 1, end] {
        assert!(key.sign_allow(&statement, at).is_err());
    }
}
