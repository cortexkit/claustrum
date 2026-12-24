//! Signed flow statements for a stored credential or a connection on an install card.

use super::{
    sorted_flow_methods, validate_name, FlowIdentity, ValidationError, MAX_SECRET_JSON_INTEGER,
};
use serde_json::json;

pub const FLOW_CREDENTIAL_STATEMENT_TAG: &[u8] = b"ck-secret-flow-credential-statement/v1";
pub const FLOW_CONNECT_STATEMENT_TAG: &[u8] = b"ck-secret-flow-connect-statement/v1";
pub const FLOW_CREDENTIAL_STATEMENT_FLEET_TAG: &[u8] = b"ck-secret-flow-credential-statement/v2";
pub const FLOW_CONNECT_STATEMENT_FLEET_TAG: &[u8] = b"ck-secret-flow-connect-statement/v2";

/// Selector requests reserve the credential and connect tags as flow ids.
/// Name-form requests keep their existing tag checks.
pub fn validate_credential_flow_id(
    flow_id: &str,
    has_selector: bool,
) -> Result<(), ValidationError> {
    if has_selector
        && [
            FLOW_CREDENTIAL_STATEMENT_TAG,
            FLOW_CONNECT_STATEMENT_TAG,
            FLOW_CREDENTIAL_STATEMENT_FLEET_TAG,
            FLOW_CONNECT_STATEMENT_FLEET_TAG,
        ]
        .contains(&flow_id.as_bytes())
    {
        return Err(ValidationError::InvalidParams);
    }
    Ok(())
}

/// The entry resolved by the vault, or a provider and card awaiting a connection.
#[derive(Clone, Copy)]
pub enum FlowCredentialSelector<'a> {
    Credential {
        id: &'a str,
        incarnation: &'a str,
        fleet: bool,
    },
    Connect {
        provider: &'a str,
        connect_ref: &'a str,
        fleet: bool,
    },
}

/// The HTTPS target on port 443, checked by the caller against the provider catalog.
#[derive(Clone, Copy)]
pub struct CredentialFlowUse<'a> {
    pub host: &'a str,
    pub location: &'a str,
    pub methods: &'a [String],
    pub path_prefix: &'a str,
}

/// Encode the local, version-duration approval for a validated selector request.
/// The material fingerprint belongs to the stored request, not the signed card.
pub fn credential_flow_approval_statement(
    request_id: &str,
    member_id: &str,
    flow: &FlowIdentity,
    name: &str,
    selector: FlowCredentialSelector<'_>,
    scope: CredentialFlowUse<'_>,
    expires_at_ms: i64,
) -> Result<Vec<u8>, ValidationError> {
    use ValidationError::InvalidParams;

    flow.validate()?;
    validate_credential_flow_id(&flow.flow_id, true)?;
    if super::flow_id_is_v1_statement_tag(&flow.flow_id) {
        return Err(InvalidParams);
    }
    validate_name(name)?;
    let methods = sorted_flow_methods(scope.methods)?;
    if !(0..=MAX_SECRET_JSON_INTEGER as i64).contains(&expires_at_ms) {
        return Err(InvalidParams);
    }

    let (tag, key, subject, fleet) = match selector {
        FlowCredentialSelector::Credential {
            id,
            incarnation,
            fleet,
        } => (
            if fleet {
                FLOW_CREDENTIAL_STATEMENT_FLEET_TAG
            } else {
                FLOW_CREDENTIAL_STATEMENT_TAG
            },
            "credential",
            json!({"id": id, "incarnation": incarnation, "name": name}),
            fleet,
        ),
        FlowCredentialSelector::Connect {
            provider,
            connect_ref,
            fleet,
        } => (
            if fleet {
                FLOW_CONNECT_STATEMENT_FLEET_TAG
            } else {
                FLOW_CONNECT_STATEMENT_TAG
            },
            "connect",
            json!({"connect_ref": connect_ref, "name": name, "provider": provider}),
            fleet,
        ),
    };
    let tag = std::str::from_utf8(tag).map_err(|_| InvalidParams)?;
    let mut statement = json!({
        "durations": ["version"],
        "flow": flow,
        "member_id": member_id,
        "request_expires_at_ms": expires_at_ms,
        "request_id": request_id,
        "use": {
            "host": scope.host,
            "location": scope.location,
            "methods": methods,
            "path_prefix": scope.path_prefix,
        },
        "v": tag,
    });
    statement[key] = subject;
    if fleet {
        statement["mode"] = json!("fleet");
    }
    // The keys are fixed ASCII and the only numbers are exact integers, so sorted
    // keys and serde_json's compact string escaping produce RFC 8785 bytes.
    statement.sort_all_objects();
    serde_json::to_vec(&statement).map_err(|_| InvalidParams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_secret::{flow_approval_statement_for_asker, SecretRule, SecretScope};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
    const REQUEST_ID: &str = "01HF7YAT000000000000000001";
    const INCARNATION: &str = "00000000000000000000000000000149";
    const EXPIRY: i64 = 1_700_086_400_000;
    const HOST: &str = "api.appstoreconnect.apple.com";
    const LOCATION: &str = "authorization_bearer";
    const PREFIX: &str = "/v1/apps";
    const CRED: FlowCredentialSelector<'_> = FlowCredentialSelector::Credential {
        id: "tokenkey:appstoreconnect:release",
        incarnation: INCARNATION,
        fleet: false,
    };
    const CONNECT: FlowCredentialSelector<'_> = FlowCredentialSelector::Connect {
        provider: "appstoreconnect",
        connect_ref: "card:crash.1",
        fleet: false,
    };

    fn flow(flow_id: &str) -> FlowIdentity {
        FlowIdentity {
            flow_id: flow_id.into(),
            version: 7,
            code_hash: "0123456789abcdef".repeat(4),
            install_id: r"install\A".into(),
        }
    }

    fn scope(methods: &[String]) -> CredentialFlowUse<'_> {
        CredentialFlowUse {
            host: HOST,
            location: LOCATION,
            methods,
            path_prefix: PREFIX,
        }
    }

    #[test]
    fn credential_and_connect_statements_match_independent_jcs_vectors() {
        // The vectors hex-encode hand-written compact JSON, not the encoder's output.
        let corpus: Value = serde_json::from_str(include_str!(
            "../../credentials-core/tests/vectors/secret-flow-credential-v1.json"
        ))
        .unwrap();
        let vectors = corpus["vectors"].as_array().unwrap();
        let cases = [
            ("cred", REQUEST_ID, CRED, &["POST", "GET"][..]),
            (
                "connect",
                "01HF7YAT000000000000000002",
                CONNECT,
                &["POST", "GET", "DELETE"][..],
            ),
        ];
        assert_eq!(vectors.len(), cases.len());
        for (case, request_id, selector, methods) in cases {
            let methods: Vec<_> = methods.iter().map(|m| (*m).to_owned()).collect();
            let bytes = credential_flow_approval_statement(
                request_id,
                MEMBER,
                &flow(r#"crash "watcher""#),
                "crash-key",
                selector,
                scope(&methods),
                EXPIRY,
            )
            .unwrap();
            let vector = vectors
                .iter()
                .find(|vector| vector["case"] == case)
                .unwrap();
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hex, vector["statement_jcs_hex"].as_str().unwrap(), "{case}");
            assert_eq!(
                format!("{:x}", Sha256::digest(bytes)),
                vector["statement_sha256"].as_str().unwrap(),
                "{case}"
            );
        }
    }

    #[test]
    fn credential_statement_tags_are_reserved_only_for_selector_requests() {
        let methods = ["GET".into()];
        let legacy = SecretScope::ApiKey {
            host: HOST.into(),
            path_prefix: Some(PREFIX.into()),
            location: LOCATION.into(),
        };
        let extended = SecretScope::ApiKeyRules {
            rules: vec![SecretRule {
                port: None,
                host: HOST.into(),
                path_prefix: Some(PREFIX.into()),
            }],
            location: LOCATION.into(),
        };
        for tag in [
            "ck-secret-flow-credential-statement/v1",
            "ck-secret-flow-connect-statement/v1",
            "ck-secret-flow-credential-statement/v2",
            "ck-secret-flow-connect-statement/v2",
        ] {
            let flow = flow(tag);
            let err = ValidationError::InvalidParams;
            assert_eq!(validate_credential_flow_id(tag, true), Err(err));
            assert_eq!(validate_credential_flow_id(tag, false), Ok(()));
            for selector in [CRED, CONNECT] {
                assert_eq!(
                    credential_flow_approval_statement(
                        REQUEST_ID,
                        MEMBER,
                        &flow,
                        "crash-key",
                        selector,
                        scope(&methods),
                        EXPIRY
                    ),
                    Err(err)
                );
            }
            for (scope, asker, version) in [
                (&legacy, "", "ck-secret-flow-statement/v1"),
                (
                    &legacy,
                    "fed-computer:11111111111111111111111111111111",
                    "ck-secret-flow-statement/v2",
                ),
                (&extended, "", "ck-secret-flow-statement/v3"),
            ] {
                let statement = flow_approval_statement_for_asker(
                    REQUEST_ID,
                    MEMBER,
                    INCARNATION,
                    "crash-key",
                    &flow,
                    scope,
                    Some(&methods),
                    EXPIRY,
                    asker,
                )
                .unwrap();
                assert_eq!(statement["v"], version);
                assert_eq!(statement["flow"]["flow_id"], tag);
            }
        }
        assert_eq!(validate_credential_flow_id("ordinary-flow", true), Ok(()));
    }

    #[test]
    fn credential_statement_expiry_stays_in_the_exact_json_integer_range() {
        let build = |expiry| {
            credential_flow_approval_statement(
                REQUEST_ID,
                MEMBER,
                &flow("crash-watcher"),
                "crash-key",
                CRED,
                scope(&["GET".into()]),
                expiry,
            )
        };
        let max = MAX_SECRET_JSON_INTEGER as i64;
        for expiry in [0, max] {
            let statement: Value = serde_json::from_slice(&build(expiry).unwrap()).unwrap();
            assert_eq!(statement["request_expires_at_ms"], expiry);
        }
        for expiry in [-1, max + 1] {
            assert_eq!(build(expiry), Err(ValidationError::InvalidParams));
        }
    }
}
