use super::*;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use serde_json::{json, Value};

macro_rules! fixture {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../credentials-module/tests/fixtures/",
            $name,
        )))
        .unwrap()
    };
}

fn vectors() -> Value {
    fixture!("recovery-transfer-v1/peer-wire.json")
}

fn clocks() -> Value {
    fixture!("recovery-transfer-v1/clocks.json")
}

fn endpoint(value: &Value) -> Endpoint {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
fn paired_devices_v9_independently_pins_the_computer_id() {
    let vectors = fixture!("callosum/paired-devices-v9/cases.json");
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "empty")
        .unwrap();
    let key = case["reply"]["self"]["static_public_key_hex"]
        .as_str()
        .unwrap();
    let key = std::array::from_fn(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap());
    let computer = computer_id(&key);
    assert_eq!(computer, "fed-computer:300c9c9603b92a4b39ed3958bf924011");
    let unrelated = "fed-computer:00000000000000000000000000000000";
    let collision = "fed-computer:000000000000000000000000bf924011";
    assert_eq!(
        offer_display_ids(&computer, unrelated),
        Some(("bf924011", "00000000"))
    );
    assert_eq!(
        offer_display_ids(&computer, collision),
        Some((
            "300c9c9603b92a4b39ed3958bf924011",
            "000000000000000000000000bf924011"
        ))
    );
}

#[test]
fn each_endpoint_identity_must_be_distinct() {
    let vectors = vectors();
    let offer = &vectors["replies"][0];
    let sender = endpoint(&offer["sender"]);
    let receiver = endpoint(&offer["receiver"]);
    assert!(distinct_computers(&sender, &receiver));
    for member in ["machine_id", "computer"] {
        let mut bad = offer.clone();
        bad["receiver"][member] = bad["sender"][member].clone();
        assert!(!distinct_computers(&sender, &endpoint(&bad["receiver"])));
        assert!(PeerReply::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut dirty = offer.clone();
    dirty["sender"]["name"] = json!("X\u{00ad}1");
    assert!(PeerReply::decode(&serde_json::to_vec(&dirty).unwrap()).is_err());
    dirty["sender"]["name"] = offer["receiver"]["name"].clone();
    assert!(PeerReply::decode(&serde_json::to_vec(&dirty).unwrap()).is_err());
}

#[test]
fn peer_decoders_reject_positional_struct_equivalents() {
    fn positional(object: &Value, fields: &[&str]) -> Value {
        Value::Array(
            fields
                .iter()
                .map(|&field| object.get(field).unwrap().clone())
                .collect(),
        )
    }

    let data = vectors();
    let mutation = &data["mutations"][0]["wire"];
    assert!(SignedMutation::decode(&serde_json::to_vec(mutation).unwrap()).is_ok());
    let mut accepted = Vec::new();
    let positional_mutation = positional(mutation, &["body_b64url", "signature_b64url"]);
    if SignedMutation::decode(&serde_json::to_vec(&positional_mutation).unwrap()).is_ok() {
        accepted.push("mutation wrapper");
    }

    let replies = data["replies"].as_array().unwrap();
    for (label, original, member, fields) in [
        (
            "offer sender",
            &replies[0],
            "sender",
            &["computer", "machine_id", "name"][..],
        ),
        (
            "receipt answer_at",
            replies
                .iter()
                .find(|row| row["state"] == "waiting")
                .unwrap(),
            "answer_at",
            &["phone", "local_desktop"][..],
        ),
        (
            "sealed context",
            replies.iter().find(|row| row["kind"] == "sealed").unwrap(),
            "context",
            &[
                "v",
                "process_id",
                "request_id",
                "request_sha256",
                "statement_sha256",
                "card_id",
                "sender",
                "receiver",
                "fleet_id",
                "recovery_key_id",
                "nonce",
                "issued_at_ms",
                "expires_at_ms",
            ][..],
        ),
        (
            "refusal error",
            replies
                .iter()
                .find(|row| row["error"]["code"] == "transfer_receiver_busy")
                .unwrap(),
            "error",
            &["code", "class", "retry_at_ms"][..],
        ),
    ] {
        assert!(PeerReply::decode(&serde_json::to_vec(original).unwrap()).is_ok());
        let mut bad = original.clone();
        bad[member] = positional(&original[member], fields);
        if PeerReply::decode(&serde_json::to_vec(&bad).unwrap()).is_ok() {
            accepted.push(label);
        }
    }
    let refusal = replies.iter().find(|row| row["error"].is_object()).unwrap();
    assert!(PeerReply::decode(&serde_json::to_vec(refusal).unwrap()).is_ok());
    let positional_refusal = positional(refusal, &["error"]);
    if PeerReply::decode(&serde_json::to_vec(&positional_refusal).unwrap()).is_ok() {
        accepted.push("refusal wrapper");
    }

    let query = &data["collect"][0];
    assert!(CollectRequest::decode(&serde_json::to_vec(query).unwrap()).is_ok());
    let positional_query = positional(query, &["action", "recovery_key_id"]);
    if CollectRequest::decode(&serde_json::to_vec(&positional_query).unwrap()).is_ok() {
        accepted.push("collect query");
    }
    assert!(accepted.is_empty(), "accepted positional {accepted:?}");
}

#[test]
fn a_bracket_in_a_string_is_not_a_positional_object() {
    let data = vectors();
    let mut offer = data["replies"][0].clone();
    offer["sender"]["name"] = json!("X1\"[\\]");
    let encoded = serde_json::to_vec(&offer).unwrap();
    assert!(PeerReply::decode(&encoded).is_ok());

    let mut poll = data["collect"][2].clone();
    poll["card_id"] = json!("X1\\[\"]");
    let encoded = serde_json::to_vec(&poll).unwrap();
    assert!(CollectRequest::decode(&encoded).is_ok());
}

#[test]
fn all_peer_replies_and_queries_round_trip_with_closed_shapes() {
    let data = vectors();
    let replies = data["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 34);
    for expected in replies {
        let input = serde_json::to_vec(expected).unwrap();
        let decoded = PeerReply::decode(&input).unwrap();
        assert_eq!(&serde_json::to_value(&decoded).unwrap(), expected);
        if expected["kind"] == "sealed" {
            let PeerReply::Kind(kind) = decoded else {
                panic!("expected a tagged reply")
            };
            let ReplyKind::Sealed(sealed) = *kind else {
                panic!("expected a seal")
            };
            assert_eq!(
                sha256(&sealed.signing_input().unwrap()),
                data["sealed_signing_input_sha256"]
            );
            assert_eq!(
                sha256(&sealed.context.aad().unwrap()),
                data["delivery_context_sha256"]
            );
        }
    }
    for expected in data["collect"].as_array().unwrap() {
        let input = serde_json::to_vec(expected).unwrap();
        let decoded = CollectRequest::decode(&input).unwrap();
        assert_eq!(&serde_json::to_value(decoded).unwrap(), expected);
    }
    for input in data["malformed"]["collect"].as_array().unwrap() {
        assert!(CollectRequest::decode(input.as_str().unwrap().as_bytes()).is_err());
    }
    for input in data["malformed"]["reply"].as_array().unwrap() {
        assert!(PeerReply::decode(input.as_str().unwrap().as_bytes()).is_err());
    }
    for input in data["malformed"]["mutation"].as_array().unwrap() {
        assert!(SignedMutation::decode(input.as_str().unwrap().as_bytes()).is_err());
    }
    for error in replies.iter().filter(|value| value["error"].is_object()) {
        let mut bad = error.clone();
        bad["error"]["class"] = if error["error"]["class"] == "permanent" {
            json!("transient")
        } else {
            json!("permanent")
        };
        assert!(PeerReply::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = error.clone();
        if let Some(fields) = bad["error"].as_object_mut() {
            if fields.remove("retry_at_ms").is_none() {
                fields.insert("retry_at_ms".into(), json!(30));
            }
        }
        assert!(PeerReply::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}

fn isolated_fleet_key() -> (String, [u8; 32]) {
    use base64::engine::general_purpose::STANDARD;
    let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der.as_ref())
    );
    (pem, pair.public_key().as_ref().try_into().unwrap())
}

#[test]
fn each_mutation_signs_the_exact_canonical_body_with_its_own_domain() {
    let data = vectors();
    let (pem, key) = isolated_fleet_key();
    let cases = data["mutations"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let mut signatures = Vec::new();
    for row in cases {
        let action = row["action"].as_str().unwrap();
        let fixture_wire = serde_json::to_vec(&row["wire"]).unwrap();
        let decoded = SignedMutation::decode(&fixture_wire).unwrap();
        assert_eq!(serde_json::to_value(decoded.body()).unwrap(), row["body"]);
        let bytes = decoded.body().canonical_bytes().unwrap();
        assert_eq!(sha256(&bytes), row["canonical_sha256"]);
        assert_eq!(URL_SAFE_NO_PAD.encode(&bytes), row["wire"]["body_b64url"]);
        let domain = format!("ck-vault-recovery-{action}/v1\0");
        assert_eq!(
            sha256(&[domain.as_bytes(), &bytes].concat()),
            row["signing_input_sha256"]
        );
        if action == "start" {
            assert_eq!(decoded.start_sha256().unwrap(), row["canonical_sha256"]);
        } else {
            assert!(decoded.start_sha256().is_none());
        }

        let mut body = decoded.body().clone();
        body.receiver_key_id = crate::signing::key_id_for_public(&key);
        let wire = body.sign(&pem).unwrap();
        let raw_signature = URL_SAFE_NO_PAD.decode(&wire.signature_b64url).unwrap();
        let canonical = body.canonical_bytes().unwrap();
        let verifier = UnparsedPublicKey::new(&ED25519, &key);
        verifier
            .verify(&[domain.as_bytes(), &canonical].concat(), &raw_signature)
            .unwrap();
        assert!(verifier.verify(&canonical, &raw_signature).is_err());
        let encoded = serde_json::to_vec(&wire).unwrap();
        SignedMutation::decode(&encoded)
            .unwrap()
            .verify(&key)
            .unwrap();
        let mut changed = body.clone();
        changed.receiver.name = "X3".into();
        let altered = SignedMutation {
            body_b64url: URL_SAFE_NO_PAD.encode(changed.canonical_bytes().unwrap()),
            ..wire.clone()
        };
        assert_eq!(
            SignedMutation::decode(&serde_json::to_vec(&altered).unwrap())
                .unwrap()
                .verify(&key),
            Err(ContractError::Signature)
        );
        signatures.push(wire);
    }
    let mut wrong_purpose = signatures[2].clone();
    wrong_purpose.signature_b64url = signatures[1].signature_b64url.clone();
    assert_eq!(
        SignedMutation::decode(&serde_json::to_vec(&wrong_purpose).unwrap())
            .unwrap()
            .verify(&key),
        Err(ContractError::Signature)
    );
}

#[test]
fn signed_body_and_binary_members_reject_noncanonical_representations() {
    let data = vectors();
    let start = &data["mutations"][0];
    let wire: SignedMutation = serde_json::from_value(start["wire"].clone()).unwrap();
    let valid = SignedMutation::decode(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert_eq!(valid.body().receive_key().unwrap().ml_kem_768, [0x21; 1184]);
    assert_eq!(valid.body().receive_key().unwrap().x25519, [0x21; 32]);
    let original = String::from_utf8(valid.body().canonical_bytes().unwrap()).unwrap();
    for changed in [
        format!(" {original}"),
        original.replace("\"action\":", "\"action\":\"start\",\"action\":"),
        original[..original.len() - 1].to_owned(),
    ] {
        let changed = SignedMutation {
            body_b64url: URL_SAFE_NO_PAD.encode(changed),
            ..wire.clone()
        };
        assert!(SignedMutation::decode(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
    for (field, bad) in [
        ("request_id", json!("AB".repeat(16))),
        ("process_id", json!("01".repeat(15))),
        (
            "receive_key_b64url",
            json!(URL_SAFE_NO_PAD.encode([0; 1215])),
        ),
        (
            "receive_key_b64url",
            json!(URL_SAFE_NO_PAD.encode([0; 1217])),
        ),
        (
            "receive_key_b64url",
            json!(format!(
                "{}=",
                start["body"]["receive_key_b64url"].as_str().unwrap()
            )),
        ),
        ("request_sha256", Value::Null),
        ("request_sha256", json!("aa".repeat(32))),
        ("extra", json!(true)),
    ] {
        let mut body = start["body"].clone();
        body[field] = bad;
        let changed = SignedMutation {
            body_b64url: URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&body).unwrap()),
            ..wire.clone()
        };
        assert!(
            SignedMutation::decode(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "invalid {field}"
        );
    }
    assert!(decode_fixed::<1>("AA").is_ok());
    assert!(decode_fixed::<1>("AB").is_err(), "nonzero trailing bits");
    assert!(decode_fixed::<1>("AA==").is_err(), "padding");
    assert!(decode_fixed::<1>("+A").is_err(), "non-URL alphabet");
}

#[test]
fn sealed_signature_covers_the_canonical_context_and_both_binary_fields() {
    let data = vectors();
    let row = data["replies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == "sealed")
        .unwrap();
    let reply = PeerReply::decode(&serde_json::to_vec(row).unwrap()).unwrap();
    let PeerReply::Kind(kind) = reply else {
        panic!("expected a tagged reply")
    };
    let ReplyKind::Sealed(mut sealed) = *kind else {
        panic!("expected a seal")
    };
    let (pem, key) = isolated_fleet_key();
    sealed.sign(&pem).unwrap();
    sealed.verify(&key).unwrap();
    let mut changed = sealed.clone();
    changed.context.nonce = "fe".repeat(16);
    assert_eq!(changed.verify(&key), Err(ContractError::Signature));
    changed = sealed.clone();
    changed.encapsulation_b64url = URL_SAFE_NO_PAD.encode([1; 1120]);
    assert_eq!(changed.verify(&key), Err(ContractError::Signature));
    changed = sealed;
    changed.ciphertext_b64url = URL_SAFE_NO_PAD.encode([1; 72]);
    assert_eq!(changed.verify(&key), Err(ContractError::Signature));
}

#[test]
fn wire_time_and_size_thresholds_have_inclusive_bounds() {
    let clocks = clocks();
    for row in clocks["validity"].as_array().unwrap() {
        let issue = row["issue"].as_u64().unwrap();
        let end = row["end"].as_u64().unwrap();
        assert_eq!(
            transfer_span(issue, end).is_some(),
            row["accepted"].as_bool().unwrap()
        );
    }
    for row in clocks["skew"].as_array().unwrap() {
        let now = row["now"].as_u64().unwrap();
        let issue = row["issue"].as_u64().unwrap();
        assert_eq!(
            within_transfer_skew(now, issue),
            row["accepted"].as_bool().unwrap()
        );
        assert_eq!(
            not_too_far_ahead(now, issue),
            issue <= now || row["accepted"].as_bool().unwrap()
        );
    }
    assert!(wire_time(9_007_199_254_740_991));
    assert!(!wire_time(9_007_199_254_740_992));
    assert_eq!(transfer_span(u64::MAX - 1, u64::MAX), None);
    assert!(!within_transfer_skew(0, u64::MAX));
    assert!(valid_card_id(&"é".repeat(64)));
    assert!(!valid_card_id(&format!("{}0", "é".repeat(64))));
    let data = vectors();
    let mut row = data["replies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == "sealed")
        .unwrap()
        .clone();
    let issue = row["context"]["issued_at_ms"].as_u64().unwrap();
    for sample in clocks["seal"].as_array().unwrap() {
        row["context"]["expires_at_ms"] = json!(issue + sample["span_ms"].as_u64().unwrap());
        assert_eq!(
            PeerReply::decode(&serde_json::to_vec(&row).unwrap()).is_ok(),
            sample["accepted"].as_bool().unwrap()
        );
    }
}

#[test]
fn statement_times_are_compared_to_signed_times_not_the_receiver_clock() {
    for row in clocks()["statement"].as_array().unwrap() {
        let card = &row["statement"];
        let sender = endpoint(&card["sender"]);
        let receiver = endpoint(&card["receiver"]);
        let read = |key: &str| card[key].as_str().unwrap();
        let binding = CardBinding {
            request_id: read("request_id"),
            sender: &sender,
            receiver: &receiver,
            fleet_id: read("fleet_id"),
            recovery_key_id: read("recovery_key_id"),
            receive_key_sha256: read("receive_key_sha256"),
            request_sha256: read("request_sha256"),
        };
        let statement = Statement::decode(serde_jcs::to_vec(card).unwrap()).unwrap();
        assert_eq!(
            binding
                .build(
                    card["issued_at_ms"].as_u64().unwrap(),
                    card["expires_at_ms"].as_u64().unwrap()
                )
                .unwrap()
                .bytes(),
            statement.bytes()
        );
        assert_eq!(
            binding
                .check(
                    &statement,
                    row["signed_issue"].as_u64().unwrap(),
                    row["signed_end"].as_u64().unwrap()
                )
                .is_ok(),
            row["accepted"].as_bool().unwrap()
        );
    }
}
