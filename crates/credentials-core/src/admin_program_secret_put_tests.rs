use super::{AdminOpBody, SecretPutBody};
use crate::agent_secret::{deposit_plaintext, SecretMaterial, SecretScope, ValidationError};
use crate::secret::Secret;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

const V4: &str = include_str!("../tests/fixtures/program_secret_put/v4.json");
const V4_LOCAL: &str =
    include_str!("../tests/fixtures/program_secret_put/v4-this-computer-only.json");
const OLDER_REFUSAL: &str =
    include_str!("../tests/fixtures/program_secret_put/older-vault-refusal.txt");

#[test]
fn website_put_retains_recorded_v2_and_v3_bytes() {
    for (input, expected) in [
        (
            r#"{"op":"admin.secret_put","v":2,"kind":"agent_api_key","name":"website-fixture","host":"x.test","location":"authorization_bearer","material_b64url":""}"#,
            r#"{"op":"admin.secret_put","v":2,"kind":"agent_api_key","name":"website-fixture","host":"x.test","path_prefix":null,"location":"authorization_bearer","origin":null,"material_b64url":""}"#,
        ),
        (
            r#"{"op":"admin.secret_put","v":3,"kind":"agent_api_key","name":"website-fixture","host":"x.test","location":"authorization_bearer","material_b64url":"","this_computer_only":true}"#,
            r#"{"op":"admin.secret_put","v":3,"kind":"agent_api_key","name":"website-fixture","host":"x.test","path_prefix":null,"location":"authorization_bearer","origin":null,"material_b64url":"","this_computer_only":true}"#,
        ),
    ] {
        let body: AdminOpBody = serde_json::from_str(input).unwrap();
        assert_eq!(serde_json::to_string(&body).unwrap(), expected);
    }
}

#[test]
fn program_secret_put_matches_v4_recorded_requests() {
    for (sample, name, marked) in [
        (V4, "program-fixture", None),
        (V4_LOCAL, "program-local-fixture", Some(true)),
    ] {
        let value: Value = serde_json::from_str(sample).unwrap();
        let op = AdminOpBody::SecretPut(SecretPutBody::programs_only(
            name.into(),
            value["material_b64url"].as_str().unwrap().into(),
            marked,
        ));
        assert_eq!(op.to_bytes().unwrap(), sample.trim_end().as_bytes());
        let received: AdminOpBody = serde_json::from_str(sample).unwrap();
        assert!(received.has_valid_schema_version());
        received.validate_before_approval().unwrap();
        let AdminOpBody::SecretPut(body) = received else {
            panic!("expected a put")
        };
        assert_eq!(body.this_computer_only(), marked);
        let (scope, material) = body.scope_and_material().unwrap();
        assert_eq!(scope, SecretScope::ProgramsOnly);
        let SecretMaterial::ApiKey(material) = material else {
            panic!("expected an API key")
        };
        assert!(material.expose() == b"sample-token");
        let preview = op.approval_preview().unwrap();
        let preview = serde_json::to_value(preview).unwrap();
        assert_eq!(preview["body"]["material_b64url"], "");
        assert_eq!(preview["body"]["programs_only"], true);
    }
}

#[test]
fn program_secret_put_refuses_wrong_version_and_any_scope_member() {
    let sample: Value = serde_json::from_str(V4).unwrap();
    let refused = |value: Value| {
        let op: AdminOpBody = serde_json::from_value(value).unwrap();
        assert!(op
            .validate_secret_put_form()
            .unwrap_err()
            .to_string()
            .contains("invalid_params:"));
    };
    for version in [2, 3] {
        for marker in [Value::Bool(true), Value::Null] {
            let mut value = sample.clone();
            value["v"] = version.into();
            value["programs_only"] = marker;
            refused(value);
        }
    }
    for member in [
        "host",
        "path_prefix",
        "port",
        "location",
        "origin",
        "rules",
        "origins",
        "program",
        "use",
        "targets",
    ] {
        for field in [Value::Null, json!({"invalid_type": true})] {
            let mut value = sample.clone();
            value[member] = field;
            refused(value);
        }
    }
    for marker in [Value::Bool(false), Value::Null, json!("true")] {
        let mut value = sample.clone();
        value["programs_only"] = marker;
        refused(value);
    }
    let mut unmarked = sample.clone();
    unmarked.as_object_mut().unwrap().remove("programs_only");
    refused(unmarked.clone());
    unmarked["v"] = 2.into();
    let missing_website: AdminOpBody = serde_json::from_value(unmarked).unwrap();
    missing_website.validate_secret_put_form().unwrap();
    assert!(matches!(
        missing_website.validate_before_approval(),
        Err(crate::store::StoreOpError::InvalidCredentialId)
    ));
    for kind in ["site_login", "local_program"] {
        let mut value = sample.clone();
        value["kind"] = kind.into();
        refused(value);
    }
}

#[test]
fn program_secret_put_requires_a_utf8_line() {
    let decode = |key| {
        let material = deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(key)));
        SecretPutBody::programs_only(
            "program-fixture".into(),
            URL_SAFE_NO_PAD.encode(material.expose()),
            None,
        )
        .scope_and_material()
        .map(|_| ())
    };
    assert_eq!(decode("é".repeat(512).into_bytes()), Ok(()));
    assert_eq!(
        decode(vec![b'x'; 1025]),
        Err(ValidationError::LimitExceeded)
    );
    assert_eq!(
        decode(b"sample\ntoken".to_vec()),
        Err(ValidationError::InvalidParams)
    );
    assert_eq!(decode(vec![0xff]), Err(ValidationError::InvalidParams));
}

#[test]
fn program_secret_put_records_older_version_refusal_before_apply() {
    #[derive(serde::Deserialize)]
    struct PreviousVersionFields {
        v: u32,
        this_computer_only: Option<bool>,
    }
    // The old decoder ignored extra members. The old version gate admitted v3
    // unconditionally, and v2 only when the local-only mark was absent.
    let previous_admission = |bytes: &str| {
        let fields: PreviousVersionFields = serde_json::from_str(bytes).unwrap();
        if fields.v == 3 || (fields.v == 2 && fields.this_computer_only.is_none()) {
            Ok(())
        } else {
            Err(format!("unsupported admin op schema version/variant pairing {} (admin.secret_put accepts v2 and v3; this_computer_only requires v3)", fields.v))
        }
    };

    assert!(previous_admission(r#"{"v":2}"#).is_ok());
    assert!(previous_admission(r#"{"v":3,"this_computer_only":true}"#).is_ok());
    for sample in [V4, V4_LOCAL] {
        let refusal = previous_admission(sample)
            .map(|()| panic!("old vault reached apply for a v4 request"))
            .unwrap_err();
        assert_eq!(refusal, OLDER_REFUSAL.trim_end());
    }
}
