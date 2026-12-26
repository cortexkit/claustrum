use crate::*;
use serde::Deserialize;
use serde_json::value::RawValue;

#[cfg(feature = "transport")]
const INSTALLATION_TOKEN_OP: &str = "credential.installation_token";

/// A short-lived GitHub App installation token narrowed to the requested repository.
#[derive(Debug)]
pub struct InstallationToken {
    pub token: Secret<String>,
    pub expires_at_ms: i64,
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
}

fn invalid_installation_token_reply() -> CredentialResolverError {
    CredentialResolverError::new(
        CredentialErrorClass::InvalidResponse,
        "invalid installation token reply",
    )
}

#[derive(Deserialize)]
struct InstallationTokenReply<'a> {
    #[serde(borrow)]
    result: &'a RawValue,
}

#[derive(Deserialize)]
struct MaybeRefusal<'a> {
    #[serde(borrow)]
    error: Option<InstallationTokenRefusal<'a>>,
}

#[derive(Deserialize)]
struct InstallationTokenRefusal<'a> {
    code: &'a str,
    class: &'a str,
    #[serde(default)]
    retry_after_ms: Option<serde_json::Value>,
}

fn installation_token_result(bytes: &[u8]) -> Result<&RawValue, CredentialResolverError> {
    let reply: InstallationTokenReply<'_> =
        serde_json::from_slice(bytes).map_err(|_| invalid_installation_token_reply())?;
    let result = reply.result;
    if !result.get().starts_with('{') {
        return Err(invalid_installation_token_reply());
    }
    let refusal: MaybeRefusal<'_> =
        serde_json::from_str(result.get()).map_err(|_| invalid_installation_token_reply())?;
    if let Some(error) = refusal.error {
        let class = match error.class {
            "permanent" => CredentialErrorClass::Permanent,
            "transient" => CredentialErrorClass::Transient,
            "auth_required" => CredentialErrorClass::AuthRequired,
            _ => return Err(invalid_installation_token_reply()),
        };
        // This operation's not_found also covers caller and grant admission, so keep
        // the producer's permanent class rather than reclassifying it as absent.
        // A missing, negative or non-integer backoff hint is absent, never invalid.
        let retry_after_ms = error
            .retry_after_ms
            .as_ref()
            .and_then(serde_json::Value::as_u64);
        return Err(CredentialResolverError {
            class,
            code: error.code.to_owned(),
            refusal: None,
            safe_message: "vault refused the installation token operation".to_owned(),
            retry_after_ms,
            reason: None,
            missing: None,
            established_route_dead: false,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        });
    }
    Ok(result)
}

/// Decodes a `credential.installation_token` Response frame body.
///
/// The token is moved into a zeroizing, Debug-redacted secret. The input byte buffer
/// remains caller-owned and should receive the same secrecy treatment.
pub fn decode_installation_token_reply(
    bytes: &[u8],
) -> Result<InstallationToken, CredentialResolverError> {
    #[derive(Deserialize)]
    struct WireToken<'a> {
        token: &'a str,
        expires_at_ms: i64,
        repositories: Vec<String>,
        permissions: BTreeMap<String, String>,
    }

    let reply: WireToken<'_> = serde_json::from_str(installation_token_result(bytes)?.get())
        .map_err(|_| invalid_installation_token_reply())?;
    if reply.token.is_empty() || reply.expires_at_ms < 0 {
        return Err(invalid_installation_token_reply());
    }
    Ok(InstallationToken {
        token: Secret::new(reply.token.to_owned()),
        expires_at_ms: reply.expires_at_ms,
        repositories: reply.repositories,
        permissions: reply.permissions,
    })
}

#[cfg(feature = "transport")]
impl ClaustrumCredentialResolver {
    /// Mints one repository-scoped token on the caller's attested route.
    ///
    /// Minting is single-shot: the client never retries it or falls back to a broad
    /// credential read. The vault restricts this operation to `reserved:entorhinal`.
    pub async fn installation_token(
        &self,
        installation_id: u64,
        repository: &str,
    ) -> Result<InstallationToken, CredentialResolverError> {
        #[derive(serde::Serialize)]
        struct Params<'a> {
            installation_id: u64,
            repository: &'a str,
        }

        let target = self
            .live_target
            .as_ref()
            .ok_or_else(CredentialResolverError::unavailable)?;
        let bytes = serde_json::to_vec(&json!({
            "method": INSTALLATION_TOKEN_OP,
            "params": Params { installation_id, repository },
        }))
        .map_err(|_| invalid_installation_token_reply())?;
        let reply = target
            .sensitive_request(Secret::new(bytes), INSTALLATION_TOKEN_OP)
            .await?;
        decode_installation_token_reply(reply.expose())
    }
}
