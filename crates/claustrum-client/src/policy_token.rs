use crate::*;
use serde::Deserialize;
use serde_json::value::RawValue;

#[cfg(feature = "transport")]
const POLICY_TOKEN_OP: &str = "credential.policy_token";

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PolicyTokenRequest<'a> {
    pub identity: &'a str,
    pub service: &'a str,
    pub kind: &'a str,
    pub resource: &'a str,
    pub policy_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_digest: Option<&'a str>,
}

#[cfg(test)]
#[test]
fn policy_token_request_serializes_action_fields_only_when_set() {
    let request = PolicyTokenRequest {
        identity: "github_app:agent",
        service: "github",
        kind: "github.issues.read",
        resource: "org/r",
        policy_version: 1,
        action: None,
        action_digest: None,
    };
    let mut expected = json!({
        "identity": "github_app:agent",
        "service": "github",
        "kind": "github.issues.read",
        "resource": "org/r",
        "policy_version": 1,
    });
    assert_eq!(serde_json::to_value(request).unwrap(), expected);

    expected["action"] = json!("github.issues.read");
    expected["action_digest"] = json!("fixture-digest");
    assert_eq!(
        serde_json::to_value(PolicyTokenRequest {
            action: Some("github.issues.read"),
            action_digest: Some("fixture-digest"),
            ..request
        })
        .unwrap(),
        expected
    );
}

#[derive(Debug)]
pub struct PolicyToken {
    pub token: Secret<String>,
    pub expires_at_ms: i64,
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
}

pub(super) fn invalid_policy_reply() -> CredentialResolverError {
    CredentialResolverError::new(
        CredentialErrorClass::InvalidResponse,
        "invalid policy reply",
    )
}

#[derive(Deserialize)]
struct PolicyReply<'a> {
    #[serde(borrow)]
    result: &'a RawValue,
}

#[derive(Deserialize)]
struct MaybeRefusal<'a> {
    #[serde(borrow)]
    error: Option<PolicyRefusal<'a>>,
}

#[derive(Deserialize)]
struct PolicyRefusal<'a> {
    code: &'a str,
    class: &'a str,
    #[serde(default)]
    reason: Option<serde_json::Value>,
    #[serde(default)]
    missing: Option<serde_json::Value>,
}

pub(super) fn policy_result(bytes: &[u8]) -> Result<&RawValue, CredentialResolverError> {
    let reply: PolicyReply<'_> =
        serde_json::from_slice(bytes).map_err(|_| invalid_policy_reply())?;
    let result = reply.result;
    if !result.get().starts_with('{') {
        return Err(invalid_policy_reply());
    }
    let refusal: MaybeRefusal<'_> =
        serde_json::from_str(result.get()).map_err(|_| invalid_policy_reply())?;
    if let Some(error) = refusal.error {
        let class = match error.class {
            "permanent" => CredentialErrorClass::Permanent,
            "transient" => CredentialErrorClass::Transient,
            "auth_required" => CredentialErrorClass::AuthRequired,
            _ => return Err(invalid_policy_reply()),
        };
        // Like `retry_after_ms` on installation tokens, a malformed optional hint is
        // absent rather than a reason to turn a refusal into an invalid reply.
        let missing = error.missing.as_ref().and_then(|value| {
            value
                .as_array()?
                .iter()
                .map(|entry| entry.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        });
        // A policy not_found can mean the caller or vault role was refused, not
        // that a credential is absent. Keep the producer's code and class intact.
        return Err(CredentialResolverError {
            class,
            code: error.code.to_owned(),
            refusal: None,
            safe_message: "vault refused the policy operation".to_owned(),
            retry_after_ms: None,
            reason: error
                .reason
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            missing,
            established_route_dead: false,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        });
    }
    Ok(result)
}

/// Decodes a narrowed token reply. The input bytes hold the token; keep them private.
pub fn decode_policy_token_reply(bytes: &[u8]) -> Result<PolicyToken, CredentialResolverError> {
    #[derive(Deserialize)]
    struct WireToken<'a> {
        token: &'a str,
        expires_at_ms: i64,
        repositories: Vec<String>,
        permissions: BTreeMap<String, String>,
    }
    let reply: WireToken<'_> =
        serde_json::from_str(policy_result(bytes)?.get()).map_err(|_| invalid_policy_reply())?;
    if reply.token.is_empty() || reply.expires_at_ms < 0 {
        return Err(invalid_policy_reply());
    }
    Ok(PolicyToken {
        token: Secret::new(reply.token.to_owned()),
        expires_at_ms: reply.expires_at_ms,
        repositories: reply.repositories,
        permissions: reply.permissions,
    })
}

#[cfg(feature = "transport")]
impl ClaustrumCredentialResolver {
    /// Requests one policy-narrowed token. Does not retry or fall back to a broad token.
    pub async fn policy_token(
        &self,
        request: PolicyTokenRequest<'_>,
    ) -> Result<PolicyToken, CredentialResolverError> {
        let reply = self.policy_request(POLICY_TOKEN_OP, request).await?;
        decode_policy_token_reply(reply.expose())
    }

    async fn policy_request(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<Secret<Vec<u8>>, CredentialResolverError> {
        let target = self
            .live_target
            .as_ref()
            .ok_or_else(CredentialResolverError::unavailable)?;
        let bytes = serde_json::to_vec(&json!({ "method": method, "params": params }))
            .map_err(|_| invalid_policy_reply())?;
        target.sensitive_request(Secret::new(bytes), method).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_token_refusal_passes_reason_and_missing_and_tolerates_unknown_reason() {
        let cases = [
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants",
                    "reason":"permission_not_granted","missing":["actions:write","issues:write"]}),
                Some("permission_not_granted"),
                Some(vec!["actions:write", "issues:write"]),
            ),
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants",
                    "reason":"repository_not_accessible"}),
                Some("repository_not_accessible"),
                None,
            ),
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants"}),
                None,
                None,
            ),
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants",
                    "reason":"a_future_reason","missing":["contents:read"]}),
                Some("a_future_reason"),
                Some(vec!["contents:read"]),
            ),
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants",
                    "reason":42,"missing":"actions:write"}),
                None,
                None,
            ),
            (
                json!({"code":"policy_token_scope_unavailable","class":"permanent","mode":"grants",
                    "reason":"permission_not_granted","missing":["actions:write",1]}),
                Some("permission_not_granted"),
                None,
            ),
        ];
        for (error, expected_reason, expected_missing) in cases {
            let bytes = serde_json::to_vec(&json!({"result":{"error":error}})).unwrap();
            let decoded = decode_policy_token_reply(&bytes).unwrap_err();
            assert_eq!(decoded.code(), "policy_token_scope_unavailable");
            assert_eq!(decoded.class, CredentialErrorClass::Permanent);
            assert_eq!(decoded.reason(), expected_reason, "{error}");
            let expected_missing: Option<Vec<String>> =
                expected_missing.map(|items| items.into_iter().map(str::to_owned).collect());
            assert_eq!(decoded.missing(), expected_missing.as_deref(), "{error}");
        }
    }

    #[test]
    fn policy_token_decodes_the_recorded_scope_reason_samples() {
        use sha2::{Digest, Sha256};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../credentials-module/tests/vectors/policy-token-scope-reason-v1");
        let pinned = std::fs::read(dir.join("cases.json")).unwrap();
        let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        assert_eq!(
            sums,
            format!("{:x}  cases.json\n", Sha256::digest(&pinned)),
            "policy-token-scope-reason-v1 checksum"
        );
        let document: serde_json::Value = serde_json::from_slice(&pinned).unwrap();
        let cases = document["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let bytes = serde_json::to_vec(&case["body"]).unwrap();
            let error = decode_policy_token_reply(&bytes).unwrap_err();
            let recorded = &case["body"]["result"]["error"];
            assert_eq!(error.class, CredentialErrorClass::Permanent, "{case}");
            assert_eq!(error.code(), recorded["code"].as_str().unwrap(), "{case}");
            assert_eq!(
                error.reason(),
                recorded["reason"].as_str(),
                "reason for {}",
                case["name"]
            );
            let expected_missing: Option<Vec<String>> =
                recorded["missing"].as_array().map(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().unwrap().to_owned())
                        .collect()
                });
            assert_eq!(error.missing(), expected_missing.as_deref(), "{case}");
            assert_eq!(error.retry_after_ms(), None);
        }
    }
}
