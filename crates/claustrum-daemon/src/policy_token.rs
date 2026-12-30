//! Partner-only GitHub App reads. The policy token cache shares minting, never authorization.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use credentials_core::{
    refresh_adapters::{
        github_app::{
            list_installation_repositories, mint_narrowed_installation_token,
            GithubInstallationRepositories, GithubInstallationRepositoriesError,
            GithubNarrowedInstallationError, GithubScopeUnavailableReason,
        },
        HttpTransport,
    },
    secret::SecretString,
    store::{
        EncryptedStore, PolicyTokenCandidate, PolicyTokenError, PolicyTokenFailure,
        PolicyTokenHandoff, PolicyTokenPlan, PolicyTokenRecord, PolicyTokenRecordKey,
        PolicyTokenRequest,
    },
    ReqwestTransport,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::{mpsc, watch};

use crate::{
    read_surface::{ErrorClass, ReadError},
    ModuleError,
};

pub(crate) const OP_POLICY_TOKEN: &str = "credential.policy_token";
pub(crate) const OP_INSTALLATION_REPOSITORIES: &str = "credential.installation_repositories";
const MIN_POLICY_TOKEN_CACHE_TTL_MS: i64 = 5 * 60 * 1_000 + 1;
const POLICY_TOKEN_MINT_TIME_LIMIT: Duration = Duration::from_secs(30);

#[derive(PartialEq, Eq, Hash)]
struct Key {
    identity: String,
    record: PolicyTokenRecordKey,
    repositories: Vec<String>,
    permissions: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct Token {
    token: SecretString,
    expires_at_ms: i64,
    repositories: Vec<String>,
    permissions: BTreeMap<String, String>,
}

impl Token {
    fn cacheable(&self, now: i64) -> bool {
        self.expires_at_ms.saturating_sub(now) >= MIN_POLICY_TOKEN_CACHE_TTL_MS
    }
}

#[derive(Clone, Serialize)]
struct Refusal {
    code: &'static str,
    class: ErrorClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing: Option<Vec<String>>,
}

impl Refusal {
    const GITHUB_UNAVAILABLE: Self = Self::transient("github_unavailable");
    const STORE_ERROR: Self = Self::transient("store_error");

    const fn permanent(code: &'static str) -> Self {
        Self {
            code,
            class: ErrorClass::Permanent,
            mode: None,
            reason: None,
            missing: None,
        }
    }

    const fn transient(code: &'static str) -> Self {
        Self {
            code,
            class: ErrorClass::Transient,
            mode: None,
            reason: None,
            missing: None,
        }
    }

    fn read(code: &'static str, error: ReadError) -> Self {
        Self {
            code,
            class: error.class(),
            mode: None,
            reason: None,
            missing: None,
        }
    }

    fn scope_unavailable(reason: Option<GithubScopeUnavailableReason>) -> Self {
        let mut refusal = Self::permanent("policy_token_scope_unavailable");
        match reason {
            Some(GithubScopeUnavailableReason::RepositoryNotAccessible) => {
                refusal.reason = Some("repository_not_accessible");
            }
            Some(GithubScopeUnavailableReason::PermissionNotGranted { missing })
                if !missing.is_empty() =>
            {
                refusal.reason = Some("permission_not_granted");
                refusal.missing = Some(missing);
            }
            _ => {}
        }
        refusal
    }

    fn in_mode(mut self, mode: Option<&'static str>) -> Self {
        self.mode = mode;
        self
    }
}

impl From<PolicyTokenError> for Refusal {
    fn from(error: PolicyTokenError) -> Self {
        use PolicyTokenError::*;
        match error {
            NotFound => Self::read("not_found", ReadError::NotFound),
            GrantRevocationsPending => Self::transient("grant_revocations_pending"),
            StoreError => Self::STORE_ERROR,
            // Only prepare can produce this; its caller sends a transport error.
            InvalidParams => Self::permanent("invalid_params"),
            ActionDigestUnsupported => Self::permanent("action_digest_unsupported"),
            ActionRequired => Self::permanent("action_required"),
            GrantNotInEffect => Self::permanent("grant_not_in_effect"),
            GrantPaused => Self::transient("grant_paused"),
            ScopeUnavailable => Self::permanent("policy_token_scope_unavailable"),
            NotInstalled => Self::permanent("not_installed"),
            NeedsReauth => Self::read("needs_reauth", ReadError::NeedsReauth),
            Corrupt => Self::read("corrupt", ReadError::Corrupt),
            VaultLocked => Self::read("vault_locked", ReadError::VaultLocked),
            InstallationUnusable => Self::permanent("installation_unusable"),
            Expired => Self::GITHUB_UNAVAILABLE,
        }
    }
}

impl From<GithubNarrowedInstallationError> for Refusal {
    fn from(error: GithubNarrowedInstallationError) -> Self {
        use GithubNarrowedInstallationError::*;
        match error {
            GithubUnavailable => Self::GITHUB_UNAVAILABLE,
            ScopeUnavailable(reason) => Self::scope_unavailable(reason),
            ScopeMismatch => Self::permanent("policy_token_scope_mismatch"),
            InstallationUnusable => Self::permanent("installation_unusable"),
            InstallationSuspended => Self::permanent("installation_suspended"),
        }
    }
}

impl From<PolicyTokenFailure> for Refusal {
    fn from(failure: PolicyTokenFailure) -> Self {
        Self::from(failure.error).in_mode(failure.mode)
    }
}

impl From<GithubInstallationRepositoriesError> for Refusal {
    fn from(error: GithubInstallationRepositoriesError) -> Self {
        match error {
            GithubInstallationRepositoriesError::Mint(error) => error.into(),
            GithubInstallationRepositoriesError::TooMany => Self::permanent("too_many"),
            GithubInstallationRepositoriesError::ListingChanged => {
                Self::transient("listing_changed")
            }
        }
    }
}

type Mint = Result<Arc<Token>, Refusal>;
type Flight = watch::Receiver<Option<Mint>>;
#[cfg(test)]
type TestClock = Arc<dyn Fn() -> i64 + Send + Sync>;
#[cfg(test)]
type HandoffHook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Entry {
    cached: Option<Arc<Token>>,
    flight: Weak<Flight>,
}

#[derive(Default)]
pub(crate) struct PolicyTokens {
    entries: Mutex<HashMap<Arc<Key>, Entry>>,
    live_http: OnceLock<Result<Arc<dyn HttpTransport>, Refusal>>,
    /// What GitHub last said about each App's installation, for the permission cards.
    pub(crate) installations: crate::manifest_propose::groups::InstallationReads,
    #[cfg(test)]
    pub(crate) http: Mutex<Option<Arc<dyn HttpTransport>>>,
    #[cfg(test)]
    pub(crate) clock: Mutex<Option<TestClock>>,
    #[cfg(test)]
    pub(crate) joined: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    #[cfg(test)]
    pub(crate) before_handoff: Mutex<Option<HandoffHook>>,
    #[cfg(test)]
    pub(crate) after_handoff: Mutex<Option<HandoffHook>>,
}

impl PolicyTokens {
    pub(crate) fn drop_credentials(&self, ids: &[String]) {
        if !ids.is_empty() {
            self.entries
                .lock()
                .unwrap()
                .retain(|key, _| !ids.contains(&key.identity));
        }
    }

    /// The connection to GitHub, for a caller with its own refusal codes.
    pub(crate) fn github_http(&self) -> Option<Arc<dyn HttpTransport>> {
        self.http().ok()
    }

    fn http(&self) -> Result<Arc<dyn HttpTransport>, Refusal> {
        #[cfg(test)]
        if let Some(http) = self.http.lock().unwrap().clone() {
            return Ok(http);
        }
        self.live_http
            .get_or_init(|| {
                let http = ReqwestTransport::new().map_err(|_| Refusal::GITHUB_UNAVAILABLE)?;
                Ok(Arc::new(http))
            })
            .clone()
    }

    fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(clock) = self.clock.lock().unwrap().clone() {
            return clock();
        }
        crate::read_surface::now_ms()
    }

    /// Keep a completed mint available while recipients finish their release checks.
    /// A refused recipient neither publishes a cached token nor cuts other waiters off.
    async fn candidate(
        self: &Arc<Self>,
        store: Arc<EncryptedStore>,
        key: Arc<Key>,
        record: PolicyTokenRecord,
    ) -> Result<(Arc<Token>, Option<Arc<Flight>>), Refusal> {
        let flight = {
            let now = self.now();
            let mut entries = self.entries.lock().unwrap();
            entries.retain(|_, entry| {
                if entry
                    .cached
                    .as_ref()
                    .is_some_and(|token| !token.cacheable(now))
                {
                    entry.cached = None;
                }
                entry.cached.is_some() || entry.flight.strong_count() != 0
            });
            let entry = entries.entry(Arc::clone(&key)).or_default();
            if let Some(token) = &entry.cached {
                return Ok((Arc::clone(token), None));
            }
            if let Some(flight) = entry.flight.upgrade() {
                #[cfg(test)]
                if let Some(signal) = self.joined.lock().unwrap().take() {
                    let _ = signal.send(());
                }
                flight
            } else {
                let (publish, flight) = watch::channel(None);
                let flight = Arc::new(flight);
                entry.flight = Arc::downgrade(&flight);
                let keep_alive = Arc::clone(&flight);
                let cache = Arc::clone(self);
                tokio::spawn(async move {
                    let deadline = tokio::time::Instant::now() + POLICY_TOKEN_MINT_TIME_LIMIT;
                    let minted =
                        tokio::time::timeout_at(deadline, cache.mint(store, key, record)).await;
                    let minted = if tokio::time::Instant::now() >= deadline {
                        Err(Refusal::GITHUB_UNAVAILABLE)
                    } else {
                        minted.unwrap_or(Err(Refusal::GITHUB_UNAVAILABLE))
                    };
                    publish.send_replace(Some(minted));
                    drop(keep_alive);
                });
                flight
            }
        };
        let mut result = Flight::clone(&flight);
        let token = result
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Refusal::GITHUB_UNAVAILABLE)?
            .clone()
            .ok_or(Refusal::GITHUB_UNAVAILABLE)??;
        Ok((token, Some(flight)))
    }

    async fn mint(
        &self,
        store: Arc<EncryptedStore>,
        key: Arc<Key>,
        record: PolicyTokenRecord,
    ) -> Mint {
        let id = Arc::clone(&key);
        let material = tokio::task::spawn_blocking(move || {
            store.open_policy_token_material(&id.identity, record)
        })
        .await
        .map_err(|_| Refusal::STORE_ERROR)??;
        let http = self.http()?;
        let token = mint_narrowed_installation_token(
            &key.identity,
            &material,
            &key.repositories,
            &key.permissions,
            http.as_ref(),
        )
        .await?;
        Ok(Arc::new(Token {
            token: token.access_token,
            expires_at_ms: token.expires_at_ms,
            repositories: token.repositories,
            permissions: token.permissions,
        }))
    }

    async fn issue(
        self: &Arc<Self>,
        store: &Arc<EncryptedStore>,
        module_id: Arc<str>,
        request: Arc<PolicyTokenRequest>,
        plan: PolicyTokenPlan,
    ) -> Result<Arc<Token>, Refusal> {
        let deadline = crate::grant_revoke_wait::Deadline::current();
        let PolicyTokenPlan {
            mut record,
            repositories,
            permissions,
        } = plan;
        for retry in [false, true] {
            let key = Arc::new(Key {
                identity: request.identity.clone(),
                record: record.key.clone(),
                repositories: repositories.clone(),
                permissions: permissions.clone(),
            });
            let (token, flight) = match self
                .candidate(Arc::clone(store), Arc::clone(&key), record)
                .await
            {
                Ok(candidate) => candidate,
                Err(error) => {
                    let store = Arc::clone(store);
                    let module_id = Arc::clone(&module_id);
                    let request = Arc::clone(&request);
                    let cache = Arc::clone(self);
                    // Reuse the read-only gates without recording first use or
                    // following a replacement for a caller whose grant was revoked.
                    let current = tokio::task::spawn_blocking(move || {
                        store.prepare_policy_token(&module_id, Some(&request), || cache.now())
                    })
                    .await;
                    match current {
                        Ok(Ok(current))
                            if !retry
                                && current.record.key != key.record
                                && current.repositories == key.repositories
                                && current.permissions == key.permissions =>
                        {
                            record = current.record;
                            continue;
                        }
                        Ok(Err(failure))
                            if matches!(
                                failure.error,
                                PolicyTokenError::GrantPaused | PolicyTokenError::GrantNotInEffect
                            ) =>
                        {
                            return Err(failure.into());
                        }
                        Ok(Err(failure))
                            if failure.mode.is_none()
                                && matches!(
                                    failure.error,
                                    PolicyTokenError::StoreError
                                        | PolicyTokenError::GrantRevocationsPending
                                ) =>
                        {
                            return Err(failure.into())
                        }
                        _ => return Err(error.in_mode(Some("grants"))),
                    }
                }
            };
            #[cfg(test)]
            if let Some(probe) = self.before_handoff.lock().unwrap().take() {
                probe();
            }
            let decision = deadline.recheck(store.grant_revoke_barrier(), || async {
                let store = Arc::clone(store);
                let module_id = Arc::clone(&module_id);
                let request = Arc::clone(&request);
                let key = Arc::clone(&key);
                let cache = Arc::clone(self);
                let expires_at_ms = token.expires_at_ms;
                tokio::task::spawn_blocking(move || {
                    store.handoff_policy_token(
                        &module_id,
                        &request,
                        PolicyTokenCandidate {
                            record_key: &key.record,
                            expires_at_ms,
                            repositories: &key.repositories,
                            permissions: &key.permissions,
                        },
                        || cache.now(),
                    )
                })
                .await
                .map_err(|_| Refusal::STORE_ERROR.in_mode(Some("grants")))?
                .map_err(Refusal::from)
            }, |result| matches!(result, Err(error) if error.code == crate::grant_revoke_wait::PENDING)).await?;
            match decision {
                PolicyTokenHandoff::Released => {
                    #[cfg(test)]
                    if let Some(probe) = self.after_handoff.lock().unwrap().take() {
                        probe();
                    }
                    if let Some(flight) = flight.filter(|_| token.cacheable(self.now())) {
                        let mut entries = self.entries.lock().unwrap();
                        if let Some(entry) = entries
                            .get_mut(&key)
                            .filter(|entry| entry.flight.ptr_eq(&Arc::downgrade(&flight)))
                        {
                            entry.cached = Some(Arc::clone(&token));
                        }
                    }
                    return Ok(token);
                }
                PolicyTokenHandoff::RecordChanged(current) => {
                    self.entries.lock().unwrap().remove(&key);
                    if retry {
                        break;
                    }
                    record = current;
                }
            }
        }
        Err(Refusal::GITHUB_UNAVAILABLE.in_mode(Some("grants")))
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationRepositoriesParams {
    credential_id: String,
}

pub(crate) async fn serve_installation_repositories(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    store: &Arc<EncryptedStore>,
    cache: &PolicyTokens,
    module_id: &str,
    params: &Value,
) -> Result<(), ModuleError> {
    let request = params
        .is_object()
        .then(|| serde_json::from_value::<InstallationRepositoriesParams>(params.clone()).ok())
        .flatten();
    let prepared = crate::grant_revoke_wait::Deadline::current()
        .recheck(
            store.grant_revoke_barrier(),
            || async {
                let store = Arc::clone(store);
                let module_id = module_id.to_owned();
                let request = request.clone();
                tokio::task::spawn_blocking(move || {
                    let record = store.prepare_installation_repositories(
                        &module_id,
                        request
                            .as_ref()
                            .map(|request| request.credential_id.as_str()),
                    )?;
                    let identity = request
                        .ok_or(PolicyTokenError::InvalidParams)?
                        .credential_id;
                    let key = record.key.clone();
                    let material = store.open_policy_token_material(&identity, record)?;
                    Ok((identity, key, material))
                })
                .await
                .unwrap_or(Err(PolicyTokenError::StoreError))
            },
            |reply| matches!(reply, Err(PolicyTokenError::GrantRevocationsPending)),
        )
        .await;
    let result: Result<GithubInstallationRepositories, Refusal> = match prepared {
        Ok((identity, key, material)) => {
            async {
                let http = cache.http()?;
                let listing = tokio::time::timeout(
                    POLICY_TOKEN_MINT_TIME_LIMIT,
                    list_installation_repositories(&identity, &material, http.as_ref()),
                )
                .await
                .map_err(|_| Refusal::GITHUB_UNAVAILABLE)??;
                let current = crate::grant_revoke_wait::Deadline::current().recheck(store.grant_revoke_barrier(), || {
                    let store = Arc::clone(store);
                    let module_id = module_id.to_owned();
                    let identity = identity.clone();
                    let key = key.clone();
                    async move {
                        tokio::task::spawn_blocking(move || store.handoff_installation_repositories(&module_id, &identity, &key))
                            .await.map_err(|_| Refusal::STORE_ERROR)?.map_err(Refusal::from)
                    }
                }, |result| matches!(result, Err(error) if error.code == crate::grant_revoke_wait::PENDING)).await?;
                if !current {
                    return Err(Refusal::GITHUB_UNAVAILABLE);
                }
                Ok(listing)
            }
            .await
        }
        Err(PolicyTokenError::InvalidParams) => {
            return crate::invalid_params(
                writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "invalid credential.installation_repositories parameters",
            )
            .await;
        }
        Err(error) => Err(error.into()),
    };
    let body = match result {
        Ok(listing) => json!(listing),
        Err(error) => json!({"error":error}),
    };
    crate::send_route_result(writer, header, crate::wrap_result(body)).await
}

pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    store: &Arc<EncryptedStore>,
    cache: &Arc<PolicyTokens>,
    module_id: &str,
    params: &Value,
) -> Result<(), ModuleError> {
    let module_id: Arc<str> = module_id.into();
    let params = params.clone();
    let prepared = crate::grant_revoke_wait::Deadline::current().recheck(store.grant_revoke_barrier(), || async {
        let store = Arc::clone(store);
        let module_id = Arc::clone(&module_id);
        let cache = Arc::clone(cache);
        let params = params.clone();
        tokio::task::spawn_blocking(move || {
            let request = params
                .is_object()
                .then(|| serde_json::from_value(params).ok())
                .flatten();
            let plan =
                store.prepare_policy_token(&module_id, request.as_ref(), || cache.now())?;
            let request = request.ok_or(PolicyTokenFailure {
                error: PolicyTokenError::InvalidParams,
                mode: None,
            })?;
            Ok((request, plan))
        })
        .await
        .unwrap_or(Err(PolicyTokenFailure {
            error: PolicyTokenError::StoreError,
            mode: None,
        }))
    }, |reply| matches!(reply, Err(failure) if failure.error == PolicyTokenError::GrantRevocationsPending)).await;
    let result = match prepared {
        Ok((request, plan)) => cache.issue(store, module_id, Arc::new(request), plan).await,
        Err(PolicyTokenFailure {
            error: PolicyTokenError::InvalidParams,
            ..
        }) => {
            return crate::invalid_params(
                writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "invalid credential.policy_token parameters",
            )
            .await;
        }
        Err(error) => Err(error.into()),
    };
    let body = match result {
        Ok(token) => {
            let mut result = json!(token.as_ref());
            result["mode"] = json!("grants");
            result
        }
        Err(error) => json!({"error":error}),
    };
    crate::send_route_result(writer, header, crate::wrap_result(body)).await
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use credentials_core::{
        refresh_adapters::github_app::GithubScopeUnavailableReason,
        store::{PolicyTokenError, PolicyTokenFailure},
    };

    #[test]
    fn scope_unavailable_other_causes_never_carry_reason_or_missing() {
        // Both non-mint causes of `PolicyTokenError::ScopeUnavailable` (a kind with no
        // token permissions in `grants_plan`, and a scope change caught in `handoff_grants`)
        // reach the wire through `From<PolicyTokenFailure>`.
        for mode in [Some("grants"), None] {
            let refusal: Refusal = PolicyTokenFailure {
                error: PolicyTokenError::ScopeUnavailable,
                mode,
            }
            .into();
            let mut expected = json!({"code":"policy_token_scope_unavailable","class":"permanent"});
            if let Some(mode) = mode {
                expected["mode"] = json!(mode);
            }
            assert_eq!(json!({"error":refusal}), json!({"error":expected}));
        }

        for mint_error in [
            GithubNarrowedInstallationError::ScopeUnavailable(None),
            GithubNarrowedInstallationError::ScopeUnavailable(Some(
                GithubScopeUnavailableReason::PermissionNotGranted {
                    missing: Vec::new(),
                },
            )),
            GithubNarrowedInstallationError::ScopeMismatch,
            GithubNarrowedInstallationError::GithubUnavailable,
            GithubNarrowedInstallationError::InstallationUnusable,
        ] {
            let refusal = Refusal::from(mint_error).in_mode(Some("grants"));
            let value = serde_json::to_value(&refusal).unwrap();
            assert!(value.get("reason").is_none(), "{value}");
            assert!(value.get("missing").is_none(), "{value}");
        }

        // Non-scope refusals never gain either member.
        for refusal in [
            Refusal::GITHUB_UNAVAILABLE,
            Refusal::STORE_ERROR,
            Refusal::from(PolicyTokenError::GrantNotInEffect),
            Refusal::from(GithubNarrowedInstallationError::ScopeMismatch),
        ] {
            let value = serde_json::to_value(refusal).unwrap();
            assert!(value.get("reason").is_none(), "{value}");
            assert!(value.get("missing").is_none(), "{value}");
        }
    }
}
