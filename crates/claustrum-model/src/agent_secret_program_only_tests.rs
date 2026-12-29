use super::*;
use serde_json::json;

#[test]
fn explicit_empty_scope_has_no_legacy_input_form() {
    let scope = SecretScope::ProgramsOnly;
    let canonical = r#"{"rules":[]}"#;
    assert_eq!(scope.kind(), "agent_api_key");
    assert_eq!(scope.scope_json().unwrap().as_deref(), Some(canonical));
    assert_eq!(scope.use_fields(), json!({"rules": []}));

    let decode =
        |location, raw| SecretScope::from_columns("agent_api_key", None, None, location, None, raw);
    assert_eq!(decode(None, Some(canonical)), Ok(scope));
    for raw in [None, Some("[]"), Some("{}"), Some(r#"{"rules": []}"#)] {
        assert_eq!(decode(None, raw), Err(ValidationError::InvalidParams));
    }
    assert_eq!(
        decode(Some("authorization_bearer"), Some(canonical)),
        Err(ValidationError::InvalidParams)
    );

    for location in [None, Some("authorization_bearer")] {
        for fields in [
            json!({}),
            json!({"rules": []}),
            json!({"programs_only": true}),
        ] {
            assert_eq!(
                SecretScope::from_input("agent_api_key", &fields, location),
                Err(ValidationError::InvalidParams)
            );
        }
    }
}

#[test]
fn program_only_aad_and_sealed_body_are_known_answers() {
    let scope = SecretScope::ProgramsOnly;
    let material = SecretMaterial::ApiKey(Secret::new(b"key".to_vec()));
    let aad = deposit_aad(
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "fed-computer:00000000000000000000000000000000",
        "ProgramExample",
        &scope,
    )
    .unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(&aad), concat!(
        "1800000000000000636b2d7365637265742d6465706f7369742d6161642f7632",
        "1a00000000000000303141525a334e44454b54535634525246465136394735464156",
        "2d000000000000006665642d636f6d70757465723a3030303030303030303030303030303030303030303030303030303030303030",
        "0e0000000000000050726f6772616d4578616d706c65",
        "0d000000000000006167656e745f6170695f6b6579010000000000000030",
    ));
    assert_eq!(
        hex(sealed_body(&scope, &material).unwrap().expose()),
        concat!(
            "1800000000000000636b2d7365637265742d7365616c65642d626f64792f7632",
            "0d000000000000006167656e745f6170695f6b6579010000000000000030",
            "03000000000000006b6579",
        )
    );
}

#[test]
fn program_input_key_is_one_to_1024_utf8_bytes_without_controls() {
    let scope = SecretScope::ProgramsOnly;
    let material = |value: &[u8]| SecretMaterial::ApiKey(Secret::new(value.to_vec()));
    for value in ["x".to_owned(), "é".repeat(512)] {
        assert_eq!(validate_program_input_key(value.as_bytes()), Ok(()));
        assert!(sealed_body(&scope, &material(value.as_bytes())).is_ok());
    }
    assert_eq!(
        validate_program_input_key(format!("{}x", "é".repeat(512)).as_bytes()),
        Err(ValidationError::LimitExceeded)
    );
    for value in [
        b"".as_slice(),
        b"\xFF",
        b"a\0b",
        b"a\nb",
        b"a\rb",
        b"a\tb",
        "a\u{85}b".as_bytes(),
    ] {
        assert_eq!(
            validate_program_input_key(value),
            Err(ValidationError::InvalidParams)
        );
        assert!(matches!(
            sealed_body(&scope, &material(value)),
            Err(ValidationError::InvalidParams)
        ));
    }
}

#[test]
fn program_only_keys_have_no_website_or_automation_destination() {
    let scope = SecretScope::ProgramsOnly;
    let target = UseTarget::ApiKey {
        scheme: "https".into(),
        host: "host".into(),
        port: 443,
        path: "/".into(),
        query: None,
    };
    assert!(!target.matches(&scope));
    assert!(!scope.is_basic_auth());
    assert_eq!(scope.for_automation(None), None);
    for sender in [
        SecretSender::Aft,
        SecretSender::Basal,
        SecretSender::Cerebellum,
    ] {
        assert!(!sender.admits(&scope));
    }
}
