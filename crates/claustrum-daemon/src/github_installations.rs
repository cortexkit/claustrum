//! Account-bound repository browsing and single-repository clone tokens.

use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

use credentials_core::{
    http::MAX_RESPONSE_BODY_BYTES,
    refresh_adapters::{github_app::narrowed_installation_permissions_match, BoundedHttpResponse},
    secret::{SecretBytes, SecretString},
    store::{DeclaredGrantSet, InstallationTokenRelease, CORTEXKIT_GITHUB_RELAY_ORIGIN},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

use crate::{
    account_token_mint::RelayTokenError,
    admin_surface::AdminSurface,
    operator_admission::{admitted_bind, OperatorBind},
    read_surface::ErrorClass,
    ModuleError, RouteEpochs,
};

pub(crate) const INSTALLATIONS: &str = "github.installations";
pub(crate) const REPOSITORIES: &str = "github.installation_repositories";
pub(crate) const TOKEN: &str = "credential.installation_token";
const MAX_REPOSITORIES_PER_PAGE: usize = 100;
// GitHub allows up to 39 bytes for the owner and 100 for the repository name.
const MAX_GITHUB_REPOSITORY_BYTES: usize = 140;

pub(crate) fn is_picker_op(method: &str) -> bool {
    matches!(method, INSTALLATIONS | REPOSITORIES)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepositoriesParams {
    installation_id: NonZeroU64,
    #[serde(default, deserialize_with = "present_cursor")]
    cursor: Option<String>,
}

fn present_cursor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenParams {
    installation_id: NonZeroU64,
    repository: String,
}

fn is_repository(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    value.len() <= MAX_GITHUB_REPOSITORY_BYTES
        && !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Deserialize, Serialize)]
struct InstallationsReply {
    installations: Vec<Installation>,
}

#[derive(Deserialize, Serialize)]
struct Installation {
    installation_id: NonZeroU64,
    account_login: String,
    account_type: AccountType,
    contents_read: bool,
}

#[derive(Deserialize, Serialize)]
enum AccountType {
    User,
    Organization,
}

#[derive(Deserialize, Serialize)]
struct RepositoriesReply {
    repositories: Vec<Repository>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Repository {
    full_name: String,
    private: bool,
    default_branch: String,
}

#[derive(Deserialize, Serialize)]
struct TokenReply {
    token: SecretString,
    expires_at_ms: i64,
    repositories: Vec<String>,
    #[serde(deserialize_with = "strict_permissions")]
    permissions: BTreeMap<String, String>,
}

fn strict_permissions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct UniquePermissions;
    impl<'de> serde::de::Visitor<'de> for UniquePermissions {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique permission names and string levels")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut permissions = BTreeMap::new();
            while let Some((name, level)) = map.next_entry()? {
                if permissions.insert(name, level).is_some() {
                    return Err(serde::de::Error::custom("duplicate permission"));
                }
            }
            Ok(permissions)
        }
    }
    deserializer.deserialize_map(UniquePermissions)
}

#[derive(Serialize)]
struct Refusal {
    code: &'static str,
    class: ErrorClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'static str>,
}

impl Refusal {
    fn new(code: &'static str, class: ErrorClass) -> Self {
        Self {
            code,
            class,
            retry_after_ms: None,
            message: None,
        }
    }

    fn unavailable() -> Self {
        Self::new("github_unavailable", ErrorClass::Transient)
    }

    fn not_found() -> Self {
        Self::new("not_found", ErrorClass::Permanent)
    }

    fn sign_in() -> Self {
        Self::new("account_sign_in_required", ErrorClass::AuthRequired)
    }

    fn store_error() -> Self {
        Self::new("store_error", ErrorClass::Transient)
    }
}

#[derive(Deserialize)]
struct RelayError {
    error: String,
    retry_after_s: Option<u64>,
}

fn relay_refusal(status: u16, body: Option<&[u8]>, retry_after_ms: Option<u64>) -> Refusal {
    use ErrorClass::{AuthRequired, Permanent, Transient};

    let reply: Option<RelayError> = body.and_then(|body| serde_json::from_slice(body).ok());
    let mut refusal = match reply.as_ref().map(|reply| reply.error.as_str()) {
        Some("installation_not_bound") => Refusal::new("installation_not_bound", Permanent),
        Some("repository_not_in_installation") => {
            Refusal::new("repository_not_in_installation", Permanent)
        }
        Some("permission_not_accepted") => Refusal::new("permission_not_accepted", Permanent),
        Some("installation_suspended") => Refusal::new("installation_suspended", Permanent),
        Some("account_inactive") => Refusal::new("account_inactive", Permanent),
        Some("unauthorized" | "auth_failed") => Refusal::sign_in(),
        Some("step_up_required") => Refusal::new("step_up_required", AuthRequired),
        Some("rate_limited") => Refusal::new("rate_limited", Transient),
        Some("invalid_request") => {
            tracing::warn!(
                target: "ck_claustrum::github_installations",
                code = "invalid_request",
                status,
                "GitHub relay refused the vault's request"
            );
            Refusal::new("invalid_request", Permanent)
        }
        Some("not_found") => Refusal {
            message: Some("GitHub repository access isn't turned on yet"),
            ..Refusal::unavailable()
        },
        Some(
            "github_unavailable"
            | "account_status_unavailable"
            | "internal"
            | "relay_capacity"
            | "relay_security_unavailable"
            | "exchange_disabled",
        ) => Refusal::unavailable(),
        _ => match status {
            429 => Refusal::new("rate_limited", Transient),
            400..=499 => Refusal::new("invalid_request", Permanent),
            _ => Refusal::unavailable(),
        },
    };
    if matches!(refusal.class, Transient) {
        refusal.retry_after_ms = retry_after_ms.or_else(|| reply?.retry_after_s?.checked_mul(1000));
    }
    refusal
}

fn worker_refusal(error: RelayTokenError) -> Refusal {
    match error {
        RelayTokenError::NoMachineKey => Refusal::sign_in(),
        RelayTokenError::Exchange(error) if error.code == "account_not_active" => {
            Refusal::new("account_inactive", ErrorClass::Permanent)
        }
        RelayTokenError::Exchange(error) if matches!(error.class, ErrorClass::AuthRequired) => {
            Refusal::sign_in()
        }
        RelayTokenError::Exchange(error) => Refusal {
            retry_after_ms: error.retry_after_ms,
            ..if error.code == "rate_limited" {
                Refusal::new("rate_limited", ErrorClass::Transient)
            } else {
                Refusal::unavailable()
            }
        },
        RelayTokenError::MintFailed => Refusal::unavailable(),
    }
}

enum Request<'a> {
    Installations,
    Repositories(RepositoriesParams),
    Token(&'a TokenParams),
}

impl Request<'_> {
    fn url(&self) -> reqwest::Url {
        let mut url =
            reqwest::Url::parse(CORTEXKIT_GITHUB_RELAY_ORIGIN).expect("fixed GitHub relay origin");
        {
            let mut path = url.path_segments_mut().expect("HTTPS origin");
            path.extend(["v1", "github", "installations"]);
            match self {
                Self::Installations => {}
                Self::Repositories(params) => {
                    path.extend([params.installation_id.to_string().as_str(), "repositories"]);
                }
                Self::Token(params) => {
                    path.extend([params.installation_id.to_string().as_str(), "token"]);
                }
            }
        }
        if let Self::Repositories(RepositoriesParams {
            cursor: Some(cursor),
            ..
        }) = self
        {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        url
    }

    fn accepted_status(&self, status: u16) -> bool {
        status == 200 || (matches!(self, Self::Token(_)) && status == 201)
    }
}

#[derive(Serialize)]
struct NarrowToken<'a> {
    repository: &'a str,
}

async fn relay_exchange(
    admin: &AdminSurface,
    request: Request<'_>,
) -> Result<SecretBytes, Refusal> {
    let (engine, relay) = admin.github_relay();
    let exchange = async {
        let http = relay.http().map_err(|_| Refusal::unavailable())?;
        let worker = relay
            .relay_worker_token(engine, http.as_ref())
            .await
            .map_err(worker_refusal)?;
        let authorization = SecretString::new(format!("Bearer {}", worker.jwt.expose()));
        let headers = [("Authorization", authorization.expose().as_str())];
        let url = request.url();
        let response = match &request {
            Request::Token(params) => {
                let body = serde_json::to_vec(&NarrowToken {
                    repository: &params.repository,
                })
                .map_err(|_| Refusal::unavailable())?;
                http.post_bounded(
                    url.as_str(),
                    &headers,
                    "application/json",
                    body,
                    MAX_RESPONSE_BODY_BYTES,
                )
                .await
            }
            _ => {
                http.get_bounded(url.as_str(), &headers, MAX_RESPONSE_BODY_BYTES)
                    .await
            }
        };
        let BoundedHttpResponse {
            status,
            body,
            retry_after_ms,
            ..
        } = response.map_err(|_| Refusal::unavailable())?;
        let body = body.map(SecretBytes::new);
        if request.accepted_status(status) {
            body.ok_or_else(Refusal::unavailable)
        } else {
            Err(relay_refusal(
                status,
                body.as_ref().map(|body| body.expose().as_slice()),
                retry_after_ms,
            ))
        }
    };
    tokio::time::timeout(relay.budget, exchange)
        .await
        .unwrap_or_else(|_| Err(Refusal::unavailable()))
}

fn decode_list<T: serde::de::DeserializeOwned>(body: SecretBytes) -> Result<T, Refusal> {
    serde_json::from_slice(body.expose()).map_err(|_| Refusal::unavailable())
}

fn decode_repository_page(body: SecretBytes) -> Result<RepositoriesReply, Refusal> {
    let page: RepositoriesReply = decode_list(body)?;
    if page.repositories.len() > MAX_REPOSITORIES_PER_PAGE {
        return Err(Refusal::unavailable());
    }
    Ok(page)
}

fn scope_mismatch(params: &TokenParams) -> Refusal {
    tracing::warn!(
        target: "ck_claustrum::github_installations",
        code = "scope_mismatch",
        installation_id = params.installation_id.get(),
        repository = %params.repository,
        "GitHub relay returned an unusable clone token",
    );
    Refusal::new("scope_mismatch", ErrorClass::Permanent)
}

fn checked_token(body: SecretBytes, params: &TokenParams) -> Result<TokenReply, Refusal> {
    let reply: TokenReply =
        serde_json::from_slice(body.expose()).map_err(|_| scope_mismatch(params))?;
    let expected_permissions = BTreeMap::from([("contents".to_owned(), "read".to_owned())]);
    if reply.repositories.as_slice() != std::slice::from_ref(&params.repository)
        || !narrowed_installation_permissions_match(&reply.permissions, &expected_permissions)
        || reply.token.expose().is_empty()
        || reply.expires_at_ms <= chrono::Utc::now().timestamp_millis()
    {
        return Err(scope_mismatch(params));
    }
    Ok(reply)
}

#[derive(Serialize)]
struct RouteResult<T> {
    result: T,
}

#[derive(Serialize)]
struct ErrorResult {
    error: Refusal,
}

fn reply_frame<T: Serialize>(
    header: EnvelopeHeader,
    reply: Result<T, Refusal>,
) -> Result<Frame, ModuleError> {
    match reply {
        Ok(result) => crate::route_result_frame(header, RouteResult { result }),
        Err(error) => crate::route_result_frame(
            header,
            RouteResult {
                result: ErrorResult { error },
            },
        ),
    }
}

async fn invalid_params(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
) -> Result<(), ModuleError> {
    crate::invalid_params(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        "invalid GitHub installation parameters",
    )
    .await
}

pub(crate) async fn serve_picker(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admin: &AdminSurface,
    method: &str,
    params: Value,
    bind: Option<&OperatorBind>,
    routes: &RouteEpochs,
) -> Result<(), ModuleError> {
    if admitted_bind(bind, &routes.0, header, &params).is_none() {
        return crate::send_live_operator_carrier_required(writer, header, routes).await;
    }
    let response = match method {
        INSTALLATIONS if params.as_object().is_some_and(|params| params.is_empty()) => {
            let reply = relay_exchange(admin, Request::Installations)
                .await
                .and_then(decode_list::<InstallationsReply>);
            reply_frame(header, reply)?
        }
        REPOSITORIES => {
            let Ok(params) = serde_json::from_value::<RepositoriesParams>(params) else {
                return invalid_params(writer, header).await;
            };
            let reply = relay_exchange(admin, Request::Repositories(params))
                .await
                .and_then(decode_repository_page);
            reply_frame(header, reply)?
        }
        _ => return invalid_params(writer, header).await,
    };
    crate::send_live_operator_frame(writer, header, routes, response).await
}

async fn mint_token(
    admin: &AdminSurface,
    params: TokenParams,
    declared: &DeclaredGrantSet,
) -> Result<TokenReply, Refusal> {
    let (engine, _) = admin.github_relay();
    let deadline = crate::grant_revoke_wait::Deadline::current();
    let map_store = |error| match error {
        credentials_core::store::StoreOpError::GrantRevocationsPending => {
            Refusal::new(crate::grant_revoke_wait::PENDING, ErrorClass::Transient)
        }
        _ => Refusal::store_error(),
    };
    let record = deadline
        .recheck(
            engine.store().grant_revoke_barrier(),
            || async {
                let store = Arc::clone(engine.store());
                let declared_for_prepare = declared.clone();
                tokio::task::spawn_blocking(move || {
                    store.prepare_installation_token(&declared_for_prepare)
                })
                .await
                .map_err(|_| Refusal::store_error())?
                .map_err(map_store)
            },
            |reply| matches!(reply, Err(error) if error.code == crate::grant_revoke_wait::PENDING),
        )
        .await?
        .ok_or_else(Refusal::not_found)?;
    let body = relay_exchange(admin, Request::Token(&params)).await?;
    let token = checked_token(body, &params)?;

    let record = Arc::new(record);
    let expires_at_ms = token.expires_at_ms;
    let installation_id = params.installation_id.get();
    let release = deadline.recheck(engine.store().grant_revoke_barrier(), || {
        let store = Arc::clone(engine.store());
        let declared_for_release = declared.clone();
        let repository = params.repository.clone();
        let record = Arc::clone(&record);
        async move { tokio::task::spawn_blocking(move || store.release_installation_token(
            &record,
            &declared_for_release,
            installation_id,
            &repository,
            expires_at_ms,
        )).await.map_err(|_| Refusal::store_error())?.map_err(map_store) }
    }, |result| matches!(result, Err(error) if error.code == crate::grant_revoke_wait::PENDING)).await?;
    match release {
        InstallationTokenRelease::Released => Ok(token),
        InstallationTokenRelease::NotFound => Err(Refusal::not_found()),
        InstallationTokenRelease::Expired => Err(scope_mismatch(&params)),
    }
}

pub(crate) async fn serve_token(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admin: &AdminSurface,
    principal: Option<&Principal>,
    declared: &DeclaredGrantSet,
    params: Value,
) -> Result<(), ModuleError> {
    if !matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "entorhinal") {
        return crate::send_route_result(writer, header, crate::uniform_not_found()).await;
    }
    let Ok(params) = serde_json::from_value::<TokenParams>(params) else {
        return invalid_params(writer, header).await;
    };
    if !is_repository(&params.repository) {
        return invalid_params(writer, header).await;
    }
    let reply = mint_token(admin, params, declared).await;
    // Serialize the secret straight into the response frame, never through an
    // intermediate JSON value that could render the bearer in Debug.
    crate::send(writer, reply_frame(header, reply)?).await
}

#[cfg(test)]
#[test]
fn repository_name_accepts_140_bytes_and_refuses_141() {
    let owner = "a".repeat(39);
    assert!(is_repository(&format!("{owner}/{}", "b".repeat(100))));
    assert!(!is_repository(&format!("{owner}/{}", "b".repeat(101))));
    for invalid in [
        "no-slash",
        "extra/slash/here",
        "owner/repo|other",
        "owner/..",
        "owner/\n",
    ] {
        assert!(!is_repository(invalid));
    }
}
