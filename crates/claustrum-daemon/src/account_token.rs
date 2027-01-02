//! Grant-gated reads of machine enrollment and audience-scoped account tokens.

use super::{ErrorClass, ReadError, ReadSurface, ScopedGrantCheck};
use crate::account_token_mint::{
    candidate, machine_state_path, mint, observe_refusal, verify_machine_key, AccountTokenError,
    AccountTokenResult, CandidateError, Mint,
};
#[cfg(test)]
use crate::account_token_mint::{decode, worker_transcript, Machine, RELAY_TOKEN_AUDIENCE};
#[cfg(test)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::{
    refresh_adapters::HttpTransport,
    store::{
        account_token_audience_admits, AuthEventPrincipal, GrantOperation,
        ACCOUNT_IDENTITY_AUDIENCE, BACKUP_AUDIENCE, BACKUP_ENABLE_AUDIENCE, BACKUP_READ_AUDIENCE,
        RESTORE_AUDIENCE,
    },
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::{json, Value};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
#[cfg(test)]
use subc_protocol::Principal;
use tokio::sync::{watch, Mutex};

#[path = "account_token_confirmed.rs"]
pub(crate) mod confirmed;
#[path = "account_warnings.rs"]
pub(crate) mod warnings;

fn backup_caller_admitted(
    caller: &crate::federation::ingress::ScopedCaller,
    params: &AccountTokenParams,
) -> bool {
    params.enrollment_token.is_none()
        && matches!(caller.as_ref(), Some(subc_protocol::Principal::Reserved { module_id })
            if account_token_audience_admits(&params.audience, "reserved", module_id))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountTokenParams {
    pub audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ttl_ms: Option<u64>,
    /// Only for the token that turns on the backup: [`crate::desktop_confirm::AskedOver`],
    /// kept as it came, because a malformed one doesn't refuse the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_over: Option<serde_json::Value>,
}

/// The vault itself, when no consumer asked for the token.
const DAEMON_PRINCIPAL: &str = "direct";

type Flight = watch::Receiver<Option<Mint>>;
#[derive(Default)]
struct Entry {
    cached: Option<AccountTokenResult>,
    flight: Option<Flight>,
}

impl Entry {
    fn token(&self, now: i64, minimum: u64) -> Option<AccountTokenResult> {
        self.cached
            .as_ref()
            .filter(|token| token.expires_at_ms.saturating_sub(now) as i128 > minimum as i128)
            .cloned()
    }
}

#[derive(Default)]
struct TokenCache {
    identity: String,
    deletion: Option<AccountTokenError>,
    entries: HashMap<String, Entry>,
}

pub(super) struct AccountTokens {
    cache: Arc<Mutex<TokenCache>>,
    confirmation: Mutex<()>,
    machine_path: Option<PathBuf>,
    transport: Option<Arc<dyn HttpTransport>>,
    clock: Option<i64>,
    /// What the background reader of the account's warnings found open.
    warnings: warnings::Shown,
    #[cfg(test)]
    signer_opens: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    flight_joined: tokio::sync::Notify,
}

impl AccountTokens {
    pub(super) fn new() -> Self {
        Self {
            cache: Arc::default(),
            confirmation: Mutex::default(),
            machine_path: None,
            transport: None,
            clock: None,
            warnings: warnings::Shown::default(),
            #[cfg(test)]
            signer_opens: 0.into(),
            #[cfg(test)]
            flight_joined: tokio::sync::Notify::new(),
        }
    }
    fn now(&self) -> i64 {
        if let Some(now) = self.clock {
            return now;
        }
        super::now_ms()
    }
    pub(crate) fn path(&self) -> Option<PathBuf> {
        self.machine_path
            .clone()
            .or_else(|| machine_state_path(cfg!(windows), |name| std::env::var_os(name)))
    }

    #[cfg(test)]
    pub(crate) fn set_path_for_test(&mut self, path: PathBuf) {
        self.machine_path = Some(path);
    }
}

async fn wait_for_flight(mut flight: Flight) -> Mint {
    loop {
        if let Some(outcome) = flight.borrow().clone() {
            return outcome;
        }
        flight
            .changed()
            .await
            .map_err(|_| AccountTokenError::network())?;
    }
}

pub(crate) fn grant_error(code: ReadError) -> AccountTokenError {
    match code {
        ReadError::StoreError => AccountTokenError::new("store_error", code.class()),
        ReadError::GrantRevocationsPending => {
            AccountTokenError::new(crate::grant_revoke_wait::PENDING, code.class())
        }
        _ => AccountTokenError::new("not_found", ErrorClass::Permanent),
    }
}

impl ReadSurface {
    /// The account in the local sign-in, verified against the live vault selection.
    pub(crate) fn verified_local_account(&self) -> Result<String, CandidateError> {
        let path = self
            .account_tokens
            .path()
            .ok_or(CandidateError::NoMachineKey)?;
        candidate(&self.engine, &path)
            .and_then(|key| verify_machine_key(&self.engine, key))
            .map(|key| key.account)
    }

    pub async fn account_identity(
        self: &Arc<Self>,
        caller: &crate::federation::ingress::ScopedCaller,
    ) -> Result<String, ReadError> {
        let surface = Arc::clone(self);
        let caller = caller.clone();
        tokio::task::spawn_blocking(move || {
            surface.authorize_scoped_as(
                &caller,
                None,
                ACCOUNT_IDENTITY_AUDIENCE,
                GrantOperation::AccountIdentity,
                ScopedGrantCheck::Use,
            )?;
            surface
                .verified_local_account()
                .map_err(|error| match error {
                    CandidateError::NoMachineKey | CandidateError::Unusable => {
                        ReadError::AccountLoginRequired
                    }
                    CandidateError::Store => ReadError::StoreError,
                })
        })
        .await
        .map_err(|_| ReadError::StoreError)?
    }

    pub async fn account_token(
        self: &Arc<Self>,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &AccountTokenParams,
    ) -> Mint {
        let deadline = crate::grant_revoke_wait::Deadline::current();
        deadline.recheck(self.store().grant_revoke_barrier(), || self.account_token_attempt(caller, params, deadline), |result| {
            matches!(result, Err(error) if error.code == crate::grant_revoke_wait::PENDING)
        }).await
    }

    async fn account_token_handoff(
        self: &Arc<Self>,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &AccountTokenParams,
        outcome: Mint,
        deadline: crate::grant_revoke_wait::Deadline,
    ) -> Mint {
        if outcome.is_ok() && self.store().grant_revoke_barrier().is_armed() {
            deadline
                .recheck(
                    self.store().grant_revoke_barrier(),
                    || {
                        let surface = Arc::clone(self);
                        let caller = caller.clone();
                        let audience = params.audience.clone();
                        let token = params.enrollment_token.clone();
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let authorization = surface.authorize_scoped_as(
                                    &caller,
                                    token.as_deref(),
                                    &audience,
                                    GrantOperation::AccountToken,
                                    ScopedGrantCheck::Use,
                                )?;
                                let (kind, id) = authorization.principal;
                                let _ = surface.store().record_scoped_first_use(
                                    &audience,
                                    kind,
                                    Some(&id),
                                    GrantOperation::AccountToken,
                                );
                                Ok(())
                            })
                            .await
                            .map_err(|_| ReadError::StoreError)?
                        }
                    },
                    |result| matches!(result, Err(ReadError::GrantRevocationsPending)),
                )
                .await
                .map_err(grant_error)?;
        }
        outcome
    }

    async fn account_token_attempt(
        self: &Arc<Self>,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &AccountTokenParams,
        deadline: crate::grant_revoke_wait::Deadline,
    ) -> Mint {
        // The confirmed audience must never reach the ordinary worker-token cache.
        if params.audience == BACKUP_ENABLE_AUDIENCE
            || (matches!(
                params.audience.as_str(),
                BACKUP_READ_AUDIENCE | RESTORE_AUDIENCE | BACKUP_AUDIENCE
            ) && !backup_caller_admitted(caller, params))
        {
            return Err(AccountTokenError::new("not_found", ErrorClass::Permanent));
        }
        let scoped_caller = caller.clone();
        let audience = params.audience.clone();
        let enrollment_token = params.enrollment_token.clone();
        let minimum = params.min_ttl_ms.unwrap_or(0).max(60_000);
        let outcome = self
            .shared_exchange(&params.audience, minimum, move |surface| {
                surface
                    .authorize_scoped_as(
                        &scoped_caller,
                        enrollment_token.as_deref(),
                        &audience,
                        GrantOperation::AccountToken,
                        ScopedGrantCheck::Use,
                    )
                    .map(|authorization| authorization.principal)
                    .map_err(grant_error)
            })
            .await;
        self.account_token_handoff(caller, params, outcome, deadline)
            .await
    }

    /// Serve `audience` from the cache with at least `minimum_ms` left, or exchange the
    /// machine key for a new token. `admit` runs before the cache is looked at and names
    /// the principal that a refusal is recorded for.
    async fn shared_exchange(
        self: &Arc<Self>,
        audience: &str,
        minimum_ms: u64,
        admit: impl FnOnce(&Self) -> Result<(&'static str, String), AccountTokenError> + Send + 'static,
    ) -> Mint {
        let config = &self.account_tokens;
        // Queue preflights ahead of exchange completion, so requests already
        // checking the same key can share even a failed exchange. Release the
        // guard before waiting on HTTP or on another request's result.
        let mut cache = config.cache.lock().await;
        let surface = Arc::clone(self);
        let (kind, id, candidate) = tokio::task::spawn_blocking(move || {
            let (kind, id) = admit(&surface)?;
            let path = surface
                .account_tokens
                .path()
                .ok_or_else(AccountTokenError::login)?;
            let key = candidate(&surface.engine, &path)?;
            Ok::<_, AccountTokenError>((kind, id, key))
        })
        .await
        .map_err(|_| AccountTokenError::network())??;
        if cache.identity == candidate.identity {
            // Deletion applies to the signer, even for an audience with a live token.
            if let Some(error) = &cache.deletion {
                return Err(error.clone());
            }
            if let Some(entry) = cache.entries.get(audience) {
                if let Some(token) = entry.token(config.now(), minimum_ms) {
                    return Ok(token);
                }
                if let Some(flight) = entry.flight.clone() {
                    drop(cache);
                    #[cfg(test)]
                    config.flight_joined.notify_one();
                    return wait_for_flight(flight).await;
                }
            }
        }
        let identity = candidate.identity.clone();
        let surface = Arc::clone(self);
        let signer = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            surface
                .account_tokens
                .signer_opens
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            verify_machine_key(&surface.engine, candidate).map_err(AccountTokenError::from)
        })
        .await
        .map_err(|_| AccountTokenError::network())??;

        let flight = {
            let (sender, receiver) = watch::channel(None);
            if cache.identity != identity {
                *cache = TokenCache {
                    identity: identity.clone(),
                    ..TokenCache::default()
                };
            }
            let entry = cache.entries.entry(audience.to_owned()).or_default();
            entry.flight = Some(receiver.clone());
            let audience = audience.to_owned();
            let engine = Arc::clone(&self.engine);
            let cache = Arc::clone(&config.cache);
            let transport = config.transport.clone();
            let clock = config.clock;
            // Detached from the request so cancellation cannot strand waiters or
            // start a second mint while the first is still spending its challenge.
            tokio::spawn(async move {
                let principal = match kind {
                    "reserved" => AuthEventPrincipal::Reserved(&id),
                    DAEMON_PRINCIPAL => AuthEventPrincipal::Direct,
                    _ => AuthEventPrincipal::Enrolled(&id),
                };
                let outcome = match transport {
                    Some(http) => {
                        mint(http.as_ref(), &signer, &audience, &engine, principal, clock).await
                    }
                    None => match credentials_core::http::ReqwestTransport::new() {
                        Ok(http) => {
                            mint(&http, &signer, &audience, &engine, principal, clock).await
                        }
                        Err(_) => {
                            let error = AccountTokenError::network();
                            observe_refusal(&engine, &audience, principal, 0, error.code).await;
                            Err(error)
                        }
                    },
                };
                let mut cache = cache.lock().await;
                // A re-login can replace the identity while an older exchange is
                // in flight; its result belongs only to the original waiters.
                if cache.identity == identity {
                    if let Err(error) = &outcome {
                        if error.code == "account_deleted"
                            && error.class == ErrorClass::AuthRequired
                        {
                            cache.deletion = Some(error.clone());
                        }
                    }
                    if let Some(entry) = cache.entries.get_mut(&audience) {
                        if let Ok(token) = &outcome {
                            entry.cached = Some(token.clone());
                        }
                        entry.flight = None;
                    }
                }
                sender.send_replace(Some(outcome));
            });
            receiver
        };
        drop(cache);
        wait_for_flight(flight).await
    }
}

#[cfg(test)]
#[path = "account_token_tests.rs"]
mod tests;
