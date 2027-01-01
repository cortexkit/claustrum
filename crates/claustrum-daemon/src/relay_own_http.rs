//! Account permits and relay routes. Responses containing bearers are never diagnostics.

use super::decision::{Credential, MachineKey, Reason, RelayStatus};
use crate::account_token_mint::{
    mint, AccountTokenError, AccountTokenResult, VerifiedMachineKey, RELAY_TOKEN_AUDIENCE,
};
use credentials_core::{
    engine::RefreshEngine,
    http::MAX_RESPONSE_BODY_BYTES,
    refresh_adapters::{BoundedHttpResponse, HttpTransport},
    secret::{SecretBytes, SecretString},
    store::{AuthEventPrincipal, RelayCredentialIds, RelaySource},
    valid_ulid,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, time::Duration};

const RELAY_ORIGIN: &str = "https://hooks.cortexkit.io";
const ACCOUNT_KEYS: &str = "https://account.cortexkit.io/v1/machine/keys";
const CHALLENGE: &str = "https://account.cortexkit.io/v1/machine/relay-credential/challenge";
const AUTHORIZE: &str = "https://account.cortexkit.io/v1/machine/relay-credential/authorize";
const ACCOUNT_AUDIENCE: &str = "cortexkit-account";
const CALL_TIME: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    Retry(Option<u64>),
    Refused,
    Removed,
    Missing,
    Limit,
    Off,
}

impl Failure {
    pub(super) fn reason(self) -> Reason {
        match self {
            Self::Retry(_) => Reason::Unreachable,
            Self::Removed => Reason::NoAccount,
            Self::Limit => Reason::Limit,
            Self::Off => Reason::Waiting,
            Self::Refused | Self::Missing => Reason::Refused,
        }
    }
}

fn refusal(status: u16, code: Option<&str>, retry: Option<u64>, account: bool) -> Failure {
    match (status, code) {
        (401 | 403, Some("machine_revoked" | "machine_not_found" | "account_deleted"))
            if account =>
        {
            Failure::Removed
        }
        (409, Some("source_disconnected")) if !account => Failure::Off,
        (409, Some("credential_limit")) if !account => Failure::Limit,
        (404, Some("not_found")) if !account => Failure::Missing,
        (0 | 429 | 500..=599, _) => Failure::Retry(retry),
        _ => Failure::Refused,
    }
}

fn exchange_failure(error: AccountTokenError) -> Failure {
    refusal(error.status, Some(error.code), error.retry_after_ms, true)
}

pub(super) struct Session<'a> {
    http: &'a dyn HttpTransport,
    engine: &'a RefreshEngine,
    signer: &'a VerifiedMachineKey,
    relay: AccountTokenResult,
    account: Option<AccountTokenResult>,
    clock: Option<i64>,
}

impl<'a> Session<'a> {
    pub(super) async fn open(
        http: &'a dyn HttpTransport,
        engine: &'a RefreshEngine,
        signer: &'a VerifiedMachineKey,
        clock: Option<i64>,
    ) -> Result<Self, Failure> {
        let relay = exchange(http, engine, signer, RELAY_TOKEN_AUDIENCE, clock).await?;
        Ok(Self {
            http,
            engine,
            signer,
            relay,
            account: None,
            clock,
        })
    }

    async fn account(&mut self) -> Result<&AccountTokenResult, Failure> {
        if self.account.is_none() {
            self.account = Some(
                exchange(
                    self.http,
                    self.engine,
                    self.signer,
                    ACCOUNT_AUDIENCE,
                    self.clock,
                )
                .await?,
            );
        }
        self.account.as_ref().ok_or(Failure::Retry(None))
    }

    pub(super) async fn status(&self, source: RelaySource) -> Result<RelayStatus, Failure> {
        let url = route(source, "status");
        let value: WireStatus =
            call(self.http, &self.relay, &url, Request::Get, 200, false).await?;
        value.checked(source)
    }

    pub(super) async fn keys(&mut self) -> Result<Vec<MachineKey>, Failure> {
        let http = self.http;
        let token = self.account().await?;
        let value: WireKeys = call(http, token, ACCOUNT_KEYS, Request::Get, 200, true).await?;
        let mut ids = BTreeSet::new();
        value
            .keys
            .into_iter()
            .map(|key| {
                if !valid_ulid(&key.key_id)
                    || !ids.insert(key.key_id.clone())
                    || key.revoked_at_ms.is_some_and(|time| time < 0)
                {
                    return Err(Failure::Retry(None));
                }
                Ok(MachineKey {
                    id: key.key_id,
                    revoked_ms: key.revoked_at_ms,
                })
            })
            .collect()
    }

    pub(super) async fn permit(
        &mut self,
        source: RelaySource,
        request_id: &str,
    ) -> Result<SecretString, Failure> {
        let http = self.http;
        let signer = self.signer;
        let token = self.account().await?;
        let fields = json!({"key_id": signer.key_id, "source": source, "request_id": request_id});
        let WireChallenge { challenge, .. } =
            call(http, token, CHALLENGE, Request::Post(fields), 200, true).await?;
        let transcript = permit_transcript(
            &signer.account,
            &signer.key_id,
            source,
            request_id,
            &challenge,
        )?;
        let pem = std::str::from_utf8(signer.pem.expose()).map_err(|_| Failure::Refused)?;
        credentials_core::signing::validate_signing_input(
            &signer.credential_id,
            transcript.expose().as_bytes(),
        )
        .map_err(|_| Failure::Refused)?;
        let sig = credentials_core::signing::prepare_ed25519(pem, transcript.expose().as_bytes())
            .map_err(|_| Failure::Refused)?
            .sign();
        let raw = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            sig.signature_b64,
        )
        .map_err(|_| Failure::Refused)?;
        let sig_hex = crate::relay_own::hex(&raw);
        let WirePermit { permit } = call(
            http,
            token,
            AUTHORIZE,
            Request::Post(json!({
                "key_id": signer.key_id, "source": source, "request_id": request_id,
                "challenge": challenge.expose(), "sig_hex": sig_hex,
            })),
            200,
            true,
        )
        .await?;
        if permit.expose().is_empty() {
            return Err(Failure::Retry(None));
        }
        Ok(permit)
    }

    pub(super) async fn create(
        &self,
        source: RelaySource,
        request_id: &str,
        permit: &SecretString,
    ) -> Result<Minted, Failure> {
        let url = route(source, "credentials");
        let WireMint {
            id,
            credential,
            created_at,
        } = call(
            self.http,
            &self.relay,
            &url,
            Request::Post(json!({"permit":permit.expose(),"request_id":request_id})),
            201,
            false,
        )
        .await?;
        let ids = RelayCredentialIds::parse(credential.expose().as_bytes())
            .ok_or(Failure::Retry(None))?;
        if ids.account != self.signer.account
            || ids.credential_id != id
            || time_ms(&created_at).is_none()
        {
            return Err(Failure::Retry(None));
        }
        Ok(Minted { id, credential })
    }

    pub(super) async fn revoke(&self, source: RelaySource, id: &str) -> Result<(), Failure> {
        if !valid_ulid(id) {
            return Err(Failure::Refused);
        }
        let url = route(source, &format!("credentials/{id}"));
        let WireRevoked { revoked } =
            call(self.http, &self.relay, &url, Request::Delete, 200, false).await?;
        if revoked {
            Ok(())
        } else {
            Err(Failure::Retry(None))
        }
    }
}

pub(super) struct Minted {
    pub id: String,
    pub credential: SecretString,
}

async fn exchange(
    http: &dyn HttpTransport,
    engine: &RefreshEngine,
    key: &VerifiedMachineKey,
    audience: &str,
    clock: Option<i64>,
) -> Result<AccountTokenResult, Failure> {
    tokio::time::timeout(
        CALL_TIME + CALL_TIME,
        mint(
            http,
            key,
            audience,
            engine,
            AuthEventPrincipal::Direct,
            clock,
        ),
    )
    .await
    .map_err(|_| Failure::Retry(None))?
    .map_err(exchange_failure)
}

fn route(source: RelaySource, path: &str) -> String {
    format!("{RELAY_ORIGIN}/v1/relay/{}/{path}", source.as_str())
}

enum Request {
    Get,
    Post(Value),
    Delete,
}

async fn call<T: DeserializeOwned>(
    http: &dyn HttpTransport,
    token: &AccountTokenResult,
    url: &str,
    request: Request,
    expected: u16,
    account: bool,
) -> Result<T, Failure> {
    let bearer = SecretString::new(format!("Bearer {}", token.jwt.expose()));
    let headers = [("Authorization", bearer.expose().as_str())];
    let BoundedHttpResponse {
        body,
        status,
        retry_after_ms,
        ..
    } = tokio::time::timeout(CALL_TIME, async {
        match request {
            Request::Get => {
                http.get_bounded(url, &headers, MAX_RESPONSE_BODY_BYTES)
                    .await
            }
            Request::Post(value) => {
                http.post_bounded(
                    url,
                    &headers,
                    "application/json",
                    serde_json::to_vec(&value).expect("JSON Value"),
                    MAX_RESPONSE_BODY_BYTES,
                )
                .await
            }
            Request::Delete => {
                http.delete_bounded(url, &headers, MAX_RESPONSE_BODY_BYTES)
                    .await
            }
        }
    })
    .await
    .map_err(|_| Failure::Retry(None))?
    .map_err(|_| Failure::Retry(None))?;
    let body = body.map(SecretBytes::new);
    let parsed = body.as_ref().map(|body| body.expose().as_slice());
    if status != expected {
        let error = parsed.and_then(|body| serde_json::from_slice::<WireError>(body).ok());
        let retry = retry_after_ms.or_else(|| error.as_ref()?.retry_after_s?.checked_mul(1000));
        return Err(refusal(
            status,
            error.as_ref().map(|wire| wire.error.as_str()),
            retry,
            account,
        ));
    }
    parsed
        .and_then(|body| serde_json::from_slice(body).ok())
        .ok_or(Failure::Retry(None))
}

fn permit_transcript(
    account: &str,
    key_id: &str,
    source: RelaySource,
    request_id: &str,
    challenge: &SecretString,
) -> Result<SecretString, Failure> {
    let Some((payload, mac)) = challenge.expose().split_once('.') else {
        return Err(Failure::Retry(None));
    };
    let segment = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if !valid_ulid(account)
        || !valid_ulid(key_id)
        || !valid_ulid(request_id)
        || !segment(payload)
        || !segment(mac)
    {
        return Err(Failure::Retry(None));
    }
    Ok(SecretString::new(format!("cortexkit-relay-credential-mint|v1|account.cortexkit.io|{account}|{key_id}|{}|{request_id}|{}", source.as_str(), challenge.expose())))
}

fn time_ms(value: &str) -> Option<i64> {
    let time = chrono::DateTime::parse_from_rfc3339(value).ok()?;
    (time.timestamp_millis() >= 0).then(|| time.timestamp_millis())
}

#[derive(Deserialize)]
struct WireStatus {
    source: RelaySource,
    #[serde(default)]
    disconnected: bool,
    credentials: Vec<WireCredential>,
    installations: Vec<serde_json::Map<String, Value>>,
    slots: Option<Vec<serde_json::Map<String, Value>>>,
}

impl WireStatus {
    fn checked(self, source: RelaySource) -> Result<RelayStatus, Failure> {
        if source != self.source {
            return Err(Failure::Retry(None));
        }
        let connected = match source {
            RelaySource::Github => !self.installations.is_empty(),
            RelaySource::GithubApps => !self.slots.ok_or(Failure::Retry(None))?.is_empty(),
        };
        let mut ids = BTreeSet::new();
        let credentials = self
            .credentials
            .into_iter()
            .map(|row| {
                if !valid_ulid(&row.id)
                    || !ids.insert(row.id.clone())
                    || row
                        .parent_key_id
                        .as_deref()
                        .is_some_and(|id| !valid_ulid(id))
                    || row.request_id.as_deref().is_some_and(|id| !valid_ulid(id))
                {
                    return Err(Failure::Retry(None));
                }
                let created_ms = time_ms(&row.created_at).ok_or(Failure::Retry(None))?;
                Ok(Credential {
                    id: row.id,
                    parent_key_id: row.parent_key_id,
                    request_id: row.request_id,
                    created_ms,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(RelayStatus {
            disconnected: self.disconnected,
            connected,
            credentials,
        })
    }
}

#[derive(Deserialize)]
struct WireCredential {
    id: String,
    created_at: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    parent_key_id: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct WireKeys {
    keys: Vec<WireKey>,
}

#[derive(Deserialize)]
struct WireKey {
    key_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    revoked_at_ms: Option<i64>,
}

#[derive(Deserialize)]
struct WireChallenge {
    challenge: SecretString,
    #[serde(rename = "expires_at_ms")]
    _expires_at_ms: i64,
}

#[derive(Deserialize)]
struct WirePermit {
    permit: SecretString,
}

#[derive(Deserialize)]
struct WireMint {
    id: String,
    credential: SecretString,
    created_at: String,
}

#[derive(Deserialize)]
struct WireRevoked {
    revoked: bool,
}

#[derive(Deserialize)]
struct WireError {
    error: String,
    retry_after_s: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_own_permit_transcript_matches_account_contract_bytes() {
        let transcript = permit_transcript(
            "01J00000000000000000000001",
            "01J00000000000000000000002",
            RelaySource::GithubApps,
            "01J00000000000000000000003",
            &SecretString::new("sealed-payload.mac_bytes".into()),
        )
        .unwrap();
        assert_eq!(transcript.expose().as_bytes(),
            b"cortexkit-relay-credential-mint|v1|account.cortexkit.io|01J00000000000000000000001|01J00000000000000000000002|github-apps|01J00000000000000000000003|sealed-payload.mac_bytes");
    }

    #[test]
    fn relay_own_account_revocations_are_distinct_from_relay_and_unclear_refusals() {
        assert_eq!(
            refusal(401, Some("machine_revoked"), None, true),
            Failure::Removed
        );
        assert_eq!(
            refusal(403, Some("account_deleted"), None, true),
            Failure::Removed
        );
        assert_eq!(
            refusal(401, Some("machine_revoked"), None, false),
            Failure::Refused
        );
        assert_eq!(
            refusal(401, Some("unauthorized"), None, true),
            Failure::Refused
        );
        assert_eq!(
            refusal(503, Some("account_deleted"), Some(30_000), true),
            Failure::Retry(Some(30_000))
        );
    }

    #[test]
    fn relay_own_status_rejects_missing_or_non_ulid_parent_as_a_whole() {
        let body = |parent: Option<Value>| {
            let mut item = json!({"id":"01J00000000000000000000001","request_id":null,"created_at":"2027-01-01T12:00:00.001Z"});
            if let Some(parent) = parent {
                item["parent_key_id"] = parent;
            }
            json!({"source":"github","credentials":[item],"installations":[]})
        };
        assert!(serde_json::from_value::<WireStatus>(body(None)).is_err());
        let decode = |parent| {
            serde_json::from_value::<WireStatus>(body(Some(parent)))
                .unwrap()
                .checked(RelaySource::Github)
        };
        assert!(decode(Value::Null).is_ok());
        assert!(decode(json!("01J00000000000000000000002")).is_ok());
        assert!(decode(json!("a".repeat(64))).is_err());
        let mut other = body(Some(Value::Null));
        other["slots"] = json!([]);
        assert!(
            serde_json::from_value::<WireStatus>(other)
                .unwrap()
                .checked(RelaySource::GithubApps)
                .is_err(),
            "a status of the other source"
        );
    }

    #[test]
    fn relay_own_reads_the_accounts_recorded_disconnect_status_and_mint_refusal() {
        let mut observed = Vec::new();
        for line in include_str!(
            "../../credentials-module/tests/fixtures/relay-own-key-v1/relay-disconnect.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            let bytes = row["body"].as_str().unwrap().as_bytes();
            match row["name"].as_str().unwrap() {
                name @ ("status-disconnected"
                | "status-reconnected"
                | "apps-status-disconnected") => {
                    let source = if name.starts_with("apps-") {
                        RelaySource::GithubApps
                    } else {
                        RelaySource::Github
                    };
                    let value = serde_json::from_slice::<WireStatus>(bytes)
                        .unwrap()
                        .checked(source)
                        .unwrap();
                    observed.push(value.disconnected);
                }
                "mint-disconnected" => {
                    let wire: WireError = serde_json::from_slice(bytes).unwrap();
                    assert_eq!(refusal(409, Some(&wire.error), None, false), Failure::Off);
                }
                _ => {}
            }
        }
        assert_eq!(observed, [true, false, true]);
    }
}
