//! Daemon-only GitHub App operations. The admin surface authenticates the exact
//! request before reaching any code here.

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::{
    agent_policy::{valid_app_slug, valid_github_app_agent},
    engine::RefreshEngine,
    http::ReqwestTransport,
    refresh_adapters::{
        github_app::{check_github_app, GithubAppAdapter, GithubAppCheck},
        BoundedHttpResponse, HttpResponse, HttpTransport,
    },
    secret::{SecretBytes, SecretString},
    store::{
        GitHubAppCreation, GitHubAppInstallMaterial, GitHubAppRelay, GitHubAppRelayError,
        StoreOpError, WebhookRotation,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::time::{timeout_at, Instant};

use super::{store_err, AdminOutcome, ROUTE_ADMIN_ACTOR};
use crate::account_token_mint::{
    canonical_id, mint_relay_token, AccountTokenResult, RelayTokenError,
};
use crate::{
    federation::{management_surface, OutboundClient, OutboundError, RouteCall},
    manifest_identity::{
        decode_identity_reply, GithubIdentity, IdentityRefusal, IdentityReply, IdentitySnapshot,
    },
};

const RELAY_OPEN_URL: &str = "https://hooks.cortexkit.io/v1/relay/github-apps/slots";
const RELAY_WEBHOOK_BASE: &str = "https://hooks.cortexkit.io/v1/github/apps";
const MAX_RELAY_REPLY_BYTES: usize = 8 * 1024;
const GITHUB_MANIFEST_BASE: &str = "https://api.github.com/app-manifests";
const GITHUB_APPS_BASE: &str = "https://github.com/apps";
const MAX_MANIFEST_CODE_BYTES: usize = 128;
const MAX_CONVERSION_REPLY_BYTES: usize = 64 * 1024;
const GITHUB_HOOK_URL: &str = "https://api.github.com/app/hook/config";
const MAX_HOOK_REPLY_BYTES: usize = 8 * 1024;
const GITHUB_USERS_BASE: &str = "https://api.github.com/users";

pub(crate) struct GitHubAppAdmin {
    pub(crate) budget: Duration,
    pub(crate) agent_app_writes: crate::agent_move_writes::AgentAppWrites,
    transport: Option<Arc<dyn HttpTransport>>,
    live_http: OnceLock<Result<Arc<dyn HttpTransport>, RelayFailure>>,
    machine_path: Option<PathBuf>,
    clock: Option<i64>,
}

impl Default for GitHubAppAdmin {
    fn default() -> Self {
        Self {
            budget: crate::federation::ADMIN_OP_BUDGET,
            agent_app_writes: Default::default(),
            transport: None,
            live_http: OnceLock::new(),
            machine_path: None,
            clock: None,
        }
    }
}

impl GitHubAppAdmin {
    pub(crate) fn http(&self) -> Result<Arc<dyn HttpTransport>, RelayFailure> {
        match &self.transport {
            Some(transport) => Ok(Arc::clone(transport)),
            // The shared transport does not follow redirects or forward the code,
            // bearer or secret to another destination.
            None => self
                .live_http
                .get_or_init(|| {
                    ReqwestTransport::new()
                        .map(|http| Arc::new(http) as Arc<dyn HttpTransport>)
                        .map_err(|_| RelayFailure::Unavailable)
                })
                .clone(),
        }
    }

    pub(crate) async fn relay_worker_token(
        &self,
        engine: &Arc<RefreshEngine>,
        http: &dyn HttpTransport,
    ) -> Result<AccountTokenResult, RelayTokenError> {
        mint_relay_token(engine, http, self.machine_path.clone(), self.clock).await
    }

    /// Check serving admission within the same deadline as the operation's
    /// lock waits, token mint and HTTP work.
    async fn admit(&self, engine: &RefreshEngine) -> Result<Instant, AdminOutcome> {
        let deadline = Instant::now() + self.budget;
        let store = Arc::clone(engine.store());
        let role = timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || store.check_github_app_operator_role()),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| RelayFailure::Unavailable.refusal())?;
        match role {
            Ok(()) => Ok(deadline),
            Err(
                error @ (StoreOpError::SecretHomeElsewhere { .. }
                | StoreOpError::SecretRemoteSetupIncomplete { .. }),
            ) => Err(store_err(error)),
            Err(_) => Err(RelayFailure::Unavailable.refusal()),
        }
    }

    pub(super) async fn relay_slot_open(&self, engine: &Arc<RefreshEngine>) -> AdminOutcome {
        let deadline = match self.admit(engine).await {
            Ok(deadline) => deadline,
            Err(refusal) => return refusal,
        };
        let reply = match timeout_at(deadline, self.request_slot(engine, deadline)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(failure)) => return failure.refusal(),
            Err(_) => return RelayFailure::Unavailable.refusal(),
        };

        // There is no local slot record to roll back. If audit fails, don't hand
        // out the URL; the pending slot will expire at the relay.
        let store = Arc::clone(engine.store());
        let slot = reply.slot.clone();
        if !matches!(
            tokio::task::spawn_blocking(
                move || store.audit_github_app_relay_slot_open(&slot, ROUTE_ADMIN_ACTOR)
            )
            .await,
            Ok(Ok(_))
        ) {
            return AdminOutcome::Refused(
                "audit_write_failed/permanent: could not record the confirmed relay slot".into(),
            );
        }
        AdminOutcome::Ok(serde_json::json!(reply))
    }

    async fn request_slot(
        &self,
        engine: &Arc<RefreshEngine>,
        deadline: Instant,
    ) -> Result<SlotOpenReply, RelayFailure> {
        let http = self.http()?;
        let authorization = self
            .relay_authorization(engine, http.as_ref(), deadline)
            .await?;
        let reply = http
            .post_bounded(
                RELAY_OPEN_URL,
                &[("Authorization", authorization.expose().as_str())],
                "application/json",
                Vec::new(),
                MAX_RELAY_REPLY_BYTES,
            )
            .await
            .map_err(|_| RelayFailure::Unavailable)?;
        confirmed_slot(reply)
    }

    async fn relay_authorization(
        &self,
        engine: &Arc<RefreshEngine>,
        http: &dyn HttpTransport,
        deadline: Instant,
    ) -> Result<SecretString, RelayFailure> {
        if Instant::now() >= deadline {
            return Err(RelayFailure::Unavailable);
        }
        let token = self
            .relay_worker_token(engine, http)
            .await
            .map_err(|error| match error {
                RelayTokenError::NoMachineKey => RelayFailure::UnavailableForAccount,
                RelayTokenError::MintFailed | RelayTokenError::Exchange(_) => {
                    RelayFailure::Unavailable
                }
            })?;
        if Instant::now() >= deadline {
            return Err(RelayFailure::Unavailable);
        }
        Ok(SecretString::new(format!("Bearer {}", token.jwt.expose())))
    }

    pub(super) async fn create_complete(
        &self,
        engine: &Arc<RefreshEngine>,
        code: SecretString,
        agent: &str,
        slot: Option<&str>,
    ) -> AdminOutcome {
        if !valid_github_app_agent(agent) {
            return refusal(
                "agent_invalid/permanent: expected agent_ followed by 8 or 16 lowercase hex digits",
            );
        }
        if !valid_manifest_code(code.expose()) || slot.is_some_and(|slot| !valid_relay_slot(slot)) {
            return refusal("invalid_params/permanent: invalid GitHub manifest code or relay slot");
        }
        let deadline = match self.admit(engine).await {
            Ok(deadline) => deadline,
            Err(refusal) => return refusal,
        };
        let write = match self.agent_app_writes.begin_create(agent) {
            Ok(write) => write,
            Err(cut) => {
                return refusal(&format!(
                    "invalid_state/permanent: GitHub App is frozen for move {cut}"
                ))
            }
        };
        let store = Arc::clone(engine.store());
        let agent_owned = agent.to_owned();
        match timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || store.github_app_creation_check(&agent_owned)),
        )
        .await
        {
            Ok(Ok(Ok(true))) => {
                return refusal(
                    "github_app_agent_exists/permanent: this Fonso already has a GitHub App",
                )
            }
            Ok(Ok(Ok(false))) => {}
            Ok(Ok(Err(error))) if move_refusal(&error).is_some() => return move_refusal(&error).expect("move refusal"),
            _ => return refusal(
                "relay_unavailable/transient: could not check whether the Fonso already has a GitHub App before conversion",
            ),
        }
        let Ok(http) = self.http() else {
            return refusal(CONVERSION_UNKNOWN);
        };
        if Instant::now() >= deadline {
            return refusal(CONVERSION_UNKNOWN);
        }
        // The grammar allows only ASCII unreserved characters, so the code is
        // already encoded as one URL segment.
        let url = SecretString::new(format!(
            "{GITHUB_MANIFEST_BASE}/{}/conversions",
            code.expose()
        ));
        let response = timeout_at(
            deadline,
            http.post_bounded(
                url.expose(),
                &[
                    ("Accept", "application/vnd.github+json"),
                    ("User-Agent", "cortexkit-claustrum"),
                ],
                "application/json",
                Vec::new(),
                MAX_CONVERSION_REPLY_BYTES,
            ),
        )
        .await;
        drop(url);
        drop(code);
        let Ok(Ok(response)) = response else {
            return refusal(CONVERSION_UNKNOWN);
        };
        let body = response.body.map(SecretBytes::new);
        match response.status {
            200..=299 => {}
            429 => return refusal(CONVERSION_UNKNOWN),
            403 if response.forbidden_rate_limited => return refusal(CONVERSION_UNKNOWN),
            400..=499 => {
                return refusal(
                    "github_app_code_invalid/permanent: GitHub refused the manifest code",
                )
            }
            _ => return refusal(CONVERSION_UNKNOWN),
        }
        let Some(body) = body else {
            return unsaved(None, None, "reply_invalid");
        };
        let app = match read_conversion(body.expose(), slot.is_some()) {
            Ok(app) => app,
            Err(outcome) => return outcome,
        };
        drop(body);
        self.commit_conversion(engine, http.as_ref(), deadline, (agent, write), slot, app)
            .await
    }

    pub(super) async fn install_check(
        &self,
        engine: &RefreshEngine,
        outbound: Option<&OutboundClient>,
        agent: &str,
    ) -> AdminOutcome {
        if !valid_github_app_agent(agent) {
            return refusal(
                "agent_invalid/permanent: expected agent_ followed by 8 or 16 lowercase hex digits",
            );
        }
        let deadline = match self.admit(engine).await {
            Ok(deadline) => deadline,
            Err(error) => return error,
        };
        let check = self.check_installation(engine, outbound, agent, deadline);
        match timeout_at(deadline, check).await {
            Ok(outcome) => outcome,
            Err(_) => AdminOutcome::Ok(json!({"status": "retry"})),
        }
    }

    async fn check_installation(
        &self,
        engine: &RefreshEngine,
        outbound: Option<&OutboundClient>,
        agent: &str,
        deadline: Instant,
    ) -> AdminOutcome {
        let store = Arc::clone(engine.store());
        let agent_id = agent.to_owned();
        let id = match tokio::task::spawn_blocking(move || store.github_app_for_agent(&agent_id))
            .await
        {
            Ok(Ok(app)) => app.id,
            Ok(Err(error)) => return store_err(error),
            Err(_) => return RelayFailure::Unavailable.refusal(),
        };
        let lock = engine.acquire_admin_lock(&id).await;
        let agent_id = agent.to_owned();
        let (lock, app) = match app_store_task(engine, lock, move |store| {
            store.github_app_install_material(&id, &agent_id)
        })
        .await
        {
            Ok((lock, Ok(app))) => (lock, app),
            Ok((_, Err(error))) => return store_err(error),
            Err(_) => return RelayFailure::Unavailable.refusal(),
        };
        let Ok(http) = self.http() else {
            return AdminOutcome::Ok(json!({"status": "retry"}));
        };
        let installation_id = match check_github_app(&app.id, &app.oauth, http.as_ref()).await {
            Ok(GithubAppCheck::Ok {
                installation_id, ..
            }) if installation_id > 0 => Some(installation_id),
            Ok(GithubAppCheck::NotInstalled) => {
                return AdminOutcome::Ok(json!({"status": "pending"}))
            }
            Ok(GithubAppCheck::SeveralInstallations(_)) => {
                // Installation is confirmed, but the vault cannot guess which account to bind.
                None
            }
            Ok(GithubAppCheck::Mismatch { .. }) => {
                return refusal(
                    "github_app_install_mismatch/permanent: GitHub reported a different App slug",
                );
            }
            _ => return AdminOutcome::Ok(json!({"status": "retry"})),
        };
        let agent_id = agent.to_owned();
        let (_lock, app) = match app_store_task(engine, lock, move |store| {
            store.publish_github_app_installation(&app, &agent_id, ROUTE_ADMIN_ACTOR)?;
            Ok::<_, StoreOpError>(app)
        })
        .await
        {
            Ok((lock, Ok(app))) => (lock, app),
            Ok((_, Err(error))) => return store_err(error),
            Err(_) => return RelayFailure::Unavailable.refusal(),
        };

        // Publication is already committed. An identity failure must not undo it.
        let identity_error = match installation_id {
            Some(id) => match timeout_at(
                deadline,
                record_app_identity(http.as_ref(), outbound, &app, agent, id, deadline),
            )
            .await
            {
                Ok(result) => result.err(),
                Err(_) => Some("identity_unavailable"),
            },
            None => Some("multiple_installations"),
        };
        AdminOutcome::Ok(json!({"status": "installed", "identity_error": identity_error}))
    }

    async fn commit_conversion(
        &self,
        engine: &Arc<RefreshEngine>,
        http: &dyn HttpTransport,
        deadline: Instant,
        agent: (&str, crate::agent_move_writes::AppWrite),
        slot: Option<&str>,
        app: Conversion,
    ) -> AdminOutcome {
        let id = format!("github_app:{}", app.slug);
        let slug = app.slug.clone();
        let app_id = app.id;
        let unsaved = |cause| unsaved(Some(&slug), Some(app_id), cause);
        // GitHub will not return the key again. Acquire an immediately available
        // lock even at the deadline and finish the local write once locked.
        let Ok(lock) = timeout_at(deadline, engine.acquire_admin_lock(&id)).await else {
            return unsaved("busy");
        };
        let (agent, write) = agent;
        let agent = agent.to_owned();
        let relay_slot = slot.map(str::to_owned);
        let Ok((_lock, (app, stored))) = app_store_task(engine, lock, move |store| {
            let _write = write;
            let stored = store.create_github_app_audited(
                GitHubAppCreation {
                    slug: &app.slug,
                    app_id: app.id,
                    agent: &agent,
                    pem: &app.pem,
                    client_id: &app.client_id,
                    relay: relay_slot.as_deref().zip(app.webhook_secret.as_ref()),
                },
                ROUTE_ADMIN_ACTOR,
            );
            (app, stored)
        })
        .await
        else {
            return unsaved("store_failed");
        };
        if let Err(error) = stored {
            return unsaved(match error {
                StoreOpError::AlreadyExists => "github_app_exists",
                StoreOpError::Encode(message)
                    if message.starts_with("github_app_agent_exists:") =>
                {
                    "github_app_agent_exists"
                }
                _ => "store_failed",
            });
        }

        let app_id = app.id.to_string();
        let mut result = json!({
            "outcome": "created",
            "slug": app.slug,
            "app_id": app_id,
            "install_url": format!("{GITHUB_APPS_BASE}/{}/installations/new", app.slug),
            "policy_token_granted": true,
        });
        if let Some((slot, secret)) = slot.zip(app.webhook_secret.as_ref()) {
            let put = self.put_relay_slot(engine, http, deadline, slot, &app_id, secret);
            if let Err(failure) = timeout_at(deadline, put)
                .await
                .unwrap_or(Err(RelayFailure::Unavailable))
            {
                result["outcome"] = json!("relay_registration_failed");
                result["cause"] = json!(failure.code());
            }
        }
        AdminOutcome::Ok(result)
    }

    async fn put_relay_slot(
        &self,
        engine: &Arc<RefreshEngine>,
        http: &dyn HttpTransport,
        deadline: Instant,
        slot: &str,
        app_id: &str,
        secret: &SecretString,
    ) -> Result<(), RelayFailure> {
        let authorization = self.relay_authorization(engine, http, deadline).await?;
        // The validated slot consists only of URL-unreserved characters.
        let url = format!("{RELAY_OPEN_URL}/{slot}");
        let body = serde_json::to_vec(&RelayPut {
            app_id,
            webhook_secret: secret.expose(),
        })
        .expect("string fields always serialize");
        let reply = http
            .put_bounded(
                &url,
                &[("Authorization", authorization.expose().as_str())],
                "application/json",
                body,
                MAX_RELAY_REPLY_BYTES,
            )
            .await
            .map_err(|_| RelayFailure::Unavailable)?;
        confirmed_put(reply)
    }

    async fn locked_relay(
        &self,
        engine: &RefreshEngine,
        slug: &str,
        rotating: bool,
    ) -> Result<(Instant, tokio::sync::OwnedMutexGuard<()>, GitHubAppRelay), AdminOutcome> {
        if !valid_app_slug(slug) {
            return Err(refusal("invalid_params/permanent: invalid GitHub App slug"));
        }
        let deadline = self.admit(engine).await?;
        let lock = timeout_at(
            deadline,
            engine.acquire_admin_lock(&format!("github_app:{slug}")),
        )
        .await
        .map_err(|_| RelayFailure::Unavailable.refusal())?;
        if Instant::now() >= deadline {
            return Err(RelayFailure::Unavailable.refusal());
        }
        let slug = slug.to_owned();
        let (lock, relay) = app_store_task(engine, lock, move |store| {
            if rotating {
                store
                    .github_app_rotation_check(&slug)
                    .map_err(GitHubAppRelayError::Store)?;
            }
            store.github_app_relay(&slug)
        })
        .await
        .map_err(|_| RelayFailure::Unavailable.refusal())?;
        let relay = relay.map_err(|reason| match reason {
            GitHubAppRelayError::NotFound => refusal("not_found/permanent: GitHub App not found"),
            GitHubAppRelayError::Inactive => {
                refusal("github_app_inactive/permanent: GitHub App is not active")
            }
            GitHubAppRelayError::NoRelay => {
                refusal("github_app_no_relay/permanent: GitHub App has no managed relay slot")
            }
            GitHubAppRelayError::Store(error) => {
                move_refusal(&error).unwrap_or_else(|| RelayFailure::Unavailable.refusal())
            }
        })?;
        if !valid_relay_slot(&relay.slot) {
            return Err(RelayFailure::ReplyInvalid.refusal());
        }
        Ok((deadline, lock, relay))
    }

    pub(super) async fn relay_retry(
        &self,
        engine: &Arc<RefreshEngine>,
        slug: &str,
    ) -> AdminOutcome {
        let (deadline, lock, relay) = match self.locked_relay(engine, slug, false).await {
            Ok(state) => state,
            Err(refused) => return refused,
        };
        if relay.pending().is_some() {
            return refusal(
                "github_app_rotation_pending/permanent: resume the pending webhook rotation first",
            );
        }
        if let Err(failure) = self
            .put_stored_secret(engine, deadline, &relay, relay.current())
            .await
        {
            return failure.refusal();
        }
        if !matches!(
            app_store_task(engine, lock, move |store| store
                .audit_github_app_relay_retry(&relay, ROUTE_ADMIN_ACTOR))
            .await,
            Ok((_, Ok(())))
        ) {
            return refusal(
                "audit_write_failed/permanent: could not record the confirmed relay retry",
            );
        }
        AdminOutcome::Ok(json!({"slug": slug}))
    }

    pub(super) async fn webhook_rotate(
        &self,
        engine: &Arc<RefreshEngine>,
        slug: &str,
    ) -> AdminOutcome {
        let (deadline, mut lock, mut relay) = match self.locked_relay(engine, slug, true).await {
            Ok(state) => state,
            Err(refused) => return refused,
        };
        if Instant::now() >= deadline {
            return RelayFailure::Unavailable.refusal();
        }
        // An unconfirmed candidate may already be in use at the relay if the reply
        // or the local confirmation was lost. Always send the same secret again.
        let repeated_put = relay.pending().is_some() && !relay.pending_put_confirmed();
        if relay.pending().is_none() {
            let mut bytes = [0; 32];
            if SystemRandom::new().fill(&mut bytes).is_err() {
                return refusal(HOOK_UPDATE_FAILED);
            }
            let hex = b"0123456789abcdef";
            let secret = SecretString::new(
                bytes
                    .into_iter()
                    .flat_map(|byte| {
                        [
                            hex[(byte >> 4) as usize] as char,
                            hex[(byte & 15) as usize] as char,
                        ]
                    })
                    .collect(),
            );
            let state =
                match rotate_relay(engine, lock, relay, WebhookRotation::Stage(secret)).await {
                    Ok(state) => state,
                    Err(refusal) => return refusal,
                };
            (lock, relay) = state;
        }
        if !relay.pending_put_confirmed() {
            let Some(pending) = relay.pending() else {
                return refusal(HOOK_UPDATE_FAILED);
            };
            if let Err(failure) = self
                .put_stored_secret(engine, deadline, &relay, pending)
                .await
            {
                return failure.refusal();
            }
            let state = match rotate_relay(engine, lock, relay, WebhookRotation::ConfirmPut).await {
                Ok(state) => state,
                Err(refusal) => return refusal,
            };
            (lock, relay) = state;
        }
        let Some((lock, relay)) = self.patch_github_hook(engine, deadline, lock, relay).await
        else {
            return refusal(HOOK_UPDATE_FAILED);
        };
        if let Err(refusal) = rotate_relay(engine, lock, relay, WebhookRotation::Promote).await {
            return refusal;
        }
        AdminOutcome::Ok(json!({"slug": slug, "repeated_put": repeated_put}))
    }

    async fn put_stored_secret(
        &self,
        engine: &Arc<RefreshEngine>,
        deadline: Instant,
        relay: &GitHubAppRelay,
        secret: &SecretString,
    ) -> Result<(), RelayFailure> {
        let http = self.http()?;
        timeout_at(
            deadline,
            self.put_relay_slot(
                engine,
                http.as_ref(),
                deadline,
                &relay.slot,
                &relay.app_id,
                secret,
            ),
        )
        .await
        .unwrap_or(Err(RelayFailure::Unavailable))
    }

    async fn patch_github_hook(
        &self,
        engine: &RefreshEngine,
        deadline: Instant,
        lock: AppLock,
        relay: GitHubAppRelay,
    ) -> Option<(AppLock, GitHubAppRelay)> {
        if Instant::now() >= deadline {
            return None;
        }
        let clock = self.clock;
        let (lock, (relay, jwt)) = timeout_at(
            deadline,
            app_store_task(engine, lock, move |store| {
                let jwt = store.github_app_relay_oauth(&relay).ok().and_then(|oauth| {
                    let now = clock.map(|ms| ms / 1000).unwrap_or_else(|| {
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i64
                    });
                    GithubAppAdapter::build_app_jwt(&oauth, now)
                        .ok()
                        .map(SecretString::new)
                });
                (relay, jwt)
            }),
        )
        .await
        .ok()?
        .ok()?;
        let jwt = jwt?;
        let pending = relay.pending()?;
        let http = self.http().ok()?;
        let bearer = SecretString::new(format!("Bearer {}", jwt.expose()));
        let body = serde_json::to_vec(&HookPatch { secret: pending })
            .expect("a string field always serializes");
        if Instant::now() >= deadline {
            return None;
        }
        let reply = timeout_at(
            deadline,
            http.patch(
                GITHUB_HOOK_URL,
                &[
                    ("Authorization", bearer.expose()),
                    ("Accept", "application/vnd.github+json"),
                    ("User-Agent", "cortexkit-claustrum"),
                ],
                "application/json",
                body,
            ),
        )
        .await;
        reply
            .is_ok_and(|result| result.is_ok_and(confirmed_hook_patch))
            .then_some((lock, relay))
    }
}

type AppLock = tokio::sync::OwnedMutexGuard<()>;

async fn record_app_identity(
    http: &dyn HttpTransport,
    outbound: Option<&OutboundClient>,
    app: &GitHubAppInstallMaterial,
    agent: &str,
    installation_id: u64,
    deadline: Instant,
) -> Result<(), &'static str> {
    let outbound = outbound.ok_or("identity_unavailable")?;
    let bot = http
        .get(
            &format!("{GITHUB_USERS_BASE}/{}%5Bbot%5D", app.slug),
            &[
                ("Accept", "application/vnd.github+json"),
                ("User-Agent", "cortexkit-claustrum"),
            ],
        )
        .await
        .map_err(|_| "bot_user_unavailable")?;
    if bot.status != 200 {
        return Err("bot_user_unavailable");
    }
    let user: Value = serde_json::from_slice(&bot.body).map_err(|_| "bot_user_unavailable")?;
    let bot_id = user["id"]
        .as_u64()
        .filter(|id| *id != 0)
        .ok_or("bot_user_unavailable")?;
    let app_id = i64::try_from(app.app_id).map_err(|_| "identity_unavailable")?;
    let installation_id = i64::try_from(installation_id).map_err(|_| "identity_unavailable")?;
    let identity = GithubIdentity::App {
        app_id,
        app_slug: app.slug.clone(),
        installation_id: Some(installation_id),
        client_id: app.oauth.client_id.clone(),
        credential_ref: app.id.clone(),
        coauthor_line: format!(
            "{}[bot] <{bot_id}+{}[bot]@users.noreply.github.com>",
            app.slug, app.slug
        ),
    };
    record_entorhinal_identity(outbound, agent, app_id, &identity, deadline).await
}

/// Skip an unchanged identity and never replace another GitHub identity.
/// Entorhinal also checks for conflicts if the identity changes after our read.
async fn record_entorhinal_identity(
    outbound: &OutboundClient,
    agent: &str,
    app_id: i64,
    identity: &GithubIdentity,
    deadline: Instant,
) -> Result<(), &'static str> {
    let current = call_entorhinal_identity(
        outbound,
        "agent.github_identity",
        json!({"agent_id": agent}),
        deadline,
    )
    .await
    .map_err(identity_route_error)?;
    match decode_identity_reply(current).map_err(|_| "identity_unavailable")? {
        IdentityReply::Success(IdentitySnapshot {
            github_identity: Some(current),
            ..
        }) => {
            if &current == identity {
                return Ok(());
            }
            if !matches!(current, GithubIdentity::App { app_id: current_id, .. } if current_id == app_id)
            {
                return Err("github_identity_conflict");
            }
        }
        IdentityReply::Success(_) => {}
        IdentityReply::Refused(
            IdentityRefusal::Gone { .. } | IdentityRefusal::UnknownAgent { .. },
        ) => return Err("gone"),
        IdentityReply::Refused(_) => return Err("identity_unavailable"),
    }
    let request_key =
        credentials_core::oauth_login::generate_state().map_err(|_| "identity_unavailable")?;
    let reply = call_entorhinal_identity(
        outbound,
        "agent.set_github_identity",
        json!({
            "agent_id": agent, "github_identity": identity, "request_key": request_key,
        }),
        deadline,
    )
    .await;
    confirm_entorhinal_identity_write(reply, Some(identity))
}

async fn call_entorhinal_identity(
    outbound: &OutboundClient,
    method: &str,
    params: Value,
    deadline: Instant,
) -> Result<Value, OutboundError> {
    outbound
        .call(
            "entorhinal-github-identity",
            RouteCall {
                target: management_surface("entorhinal"),
                prelude: None,
                request: json!({"method": method, "params": params}),
            },
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
}

// Entorhinal may add reply members later; a write it confirmed stays confirmed.
#[derive(Deserialize)]
struct IdentityWriteReply {
    #[serde(rename = "changed")]
    _changed: bool,
    #[serde(rename = "generation")]
    _generation: i64,
    github_identity: GithubIdentity,
    #[serde(rename = "incarnation")]
    _incarnation: String,
}

fn confirm_entorhinal_identity_write(
    reply: Result<Value, OutboundError>,
    expected: Option<&GithubIdentity>,
) -> Result<(), &'static str> {
    // OutboundClient unwraps a Response's result. Only an Error on Entorhinal's
    // route is a ModuleRefused; an Error on the control channel does not say
    // whether Entorhinal processed the write.
    let result = reply.map_err(|error| match error {
        OutboundError::ModuleRefused { code, .. } => identity_refusal_code(&code),
        _ => "identity_unavailable",
    })?;
    let result: IdentityWriteReply =
        serde_json::from_value(result).map_err(|_| "identity_unavailable")?;
    (Some(&result.github_identity) == expected)
        .then_some(())
        .ok_or("identity_unavailable")
}

fn identity_route_error(error: OutboundError) -> &'static str {
    match error {
        OutboundError::Refused { code, .. } | OutboundError::ModuleRefused { code, .. } => {
            identity_refusal_code(&code)
        }
        OutboundError::Unavailable(_) => "identity_unavailable",
    }
}

fn identity_refusal_code(code: &str) -> &'static str {
    match code {
        "gone" | "unknown_agent" => "gone",
        "github_identity_conflict" => "github_identity_conflict",
        "caller_forbidden" => "caller_forbidden",
        _ => "identity_unavailable",
    }
}

async fn app_store_task<T: Send + 'static>(
    engine: &RefreshEngine,
    lock: AppLock,
    action: impl FnOnce(&credentials_core::store::EncryptedStore) -> T + Send + 'static,
) -> Result<(AppLock, T), tokio::task::JoinError> {
    let store = Arc::clone(engine.store());
    // Retain the App lock on the worker until the store operation has finished,
    // even if the caller no longer waits for the result.
    tokio::task::spawn_blocking(move || (lock, action(&store))).await
}

async fn rotate_relay(
    engine: &RefreshEngine,
    lock: AppLock,
    mut relay: GitHubAppRelay,
    rotation: WebhookRotation,
) -> Result<(AppLock, GitHubAppRelay), AdminOutcome> {
    let (lock, (relay, result)) = app_store_task(engine, lock, move |store| {
        let result =
            store.rotate_github_app_webhook_audited(&mut relay, rotation, ROUTE_ADMIN_ACTOR);
        (relay, result)
    })
    .await
    .map_err(|_| refusal(HOOK_UPDATE_FAILED))?;
    result.map_err(|error| move_refusal(&error).unwrap_or_else(|| refusal(HOOK_UPDATE_FAILED)))?;
    Ok((lock, relay))
}

fn move_refusal(error: &StoreOpError) -> Option<AdminOutcome> {
    let StoreOpError::Encode(message) = error else {
        return None;
    };
    let (code, detail) = message.split_once(':')?;
    matches!(code, "invalid_state" | "agent_held_elsewhere")
        .then(|| refusal(&format!("{code}/permanent:{detail}")))
}

#[derive(Serialize)]
struct HookPatch<'a> {
    secret: &'a SecretString,
}

fn confirmed_hook_patch(reply: HttpResponse) -> bool {
    let body = SecretBytes::new(reply.body);
    (200..=299).contains(&reply.status) && body.expose().len() <= MAX_HOOK_REPLY_BYTES
}

const HOOK_UPDATE_FAILED: &str =
    "github_app_hook_update_failed/transient: could not finish updating the GitHub App webhook; rerun rotation to resume";

const CONVERSION_UNKNOWN: &str =
    "github_app_conversion_unknown/permanent: GitHub App conversion could not be confirmed";

fn refusal(message: &str) -> AdminOutcome {
    AdminOutcome::Refused(message.into())
}

fn valid_manifest_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_MANIFEST_CODE_BYTES
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ConversionFields {
    id: Option<Value>,
    slug: Option<Value>,
    pem: Option<Value>,
    client_id: Option<Value>,
    webhook_secret: Option<Value>,
}

struct Conversion {
    id: u64,
    slug: String,
    pem: SecretString,
    client_id: String,
    webhook_secret: Option<SecretString>,
}

fn read_conversion(body: &[u8], needs_relay: bool) -> Result<Conversion, AdminOutcome> {
    if body.len() > MAX_CONVERSION_REPLY_BYTES
        || body
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            != Some(b'{')
    {
        return Err(unsaved(None, None, "reply_invalid"));
    }
    let fields: ConversionFields =
        serde_json::from_slice(body).map_err(|_| unsaved(None, None, "reply_invalid"))?;
    let id = fields.id.and_then(|id| id.as_u64()).filter(|id| *id > 0);
    let slug = nonempty_string(fields.slug).filter(|slug| valid_app_slug(slug));
    let pem = nonempty_string(fields.pem).map(SecretString::new);
    let client_id = nonempty_string(fields.client_id);
    let webhook_secret = nonempty_string(fields.webhook_secret)
        .map(SecretString::new)
        .filter(|_| needs_relay);
    match (id, slug, pem, client_id) {
        (Some(id), Some(slug), Some(pem), Some(client_id))
            if (!needs_relay || webhook_secret.is_some())
                && GithubAppAdapter::valid_private_key_pem(pem.expose()) =>
        {
            Ok(Conversion {
                id,
                slug,
                pem,
                client_id,
                webhook_secret,
            })
        }
        (id, slug, _, _) => Err(unsaved(slug.as_deref(), id, "reply_invalid")),
    }
}

fn nonempty_string(value: Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(value)) if !value.is_empty() => Some(value),
        _ => None,
    }
}

fn unsaved(slug: Option<&str>, id: Option<u64>, cause: &str) -> AdminOutcome {
    let mut result = json!({"outcome": "github_app_unsaved", "cause": cause});
    if let Some(slug) = slug {
        result["slug"] = json!(slug);
    }
    if let Some(id) = id {
        result["app_id"] = json!(id.to_string());
    }
    AdminOutcome::Ok(result)
}

#[derive(Serialize)]
struct RelayPut<'a> {
    app_id: &'a str,
    webhook_secret: &'a str,
}

fn confirmed_put(response: BoundedHttpResponse) -> Result<(), RelayFailure> {
    let body = response.body.map(SecretBytes::new);
    match response.status {
        200 if body.is_some() => Ok(()),
        200..=299 => Err(RelayFailure::ReplyInvalid),
        401 | 403 => Err(RelayFailure::UnavailableForAccount),
        404 => Err(RelayFailure::SlotExpired),
        409 => Err(RelayFailure::AppMismatch),
        300..=399 | 429 | 500..=599 => Err(RelayFailure::Unavailable),
        400..=499 => Err(RelayFailure::RequestRefused),
        _ => Err(RelayFailure::ReplyInvalid),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayFailure {
    UnavailableForAccount,
    SlotLimit,
    Unavailable,
    RequestRefused,
    ReplyInvalid,
    SlotExpired,
    AppMismatch,
}

impl RelayFailure {
    fn code(self) -> &'static str {
        match self {
            Self::UnavailableForAccount => "relay_unavailable_for_account",
            Self::SlotLimit => "relay_slot_limit",
            Self::Unavailable => "relay_unavailable",
            Self::RequestRefused => "relay_request_refused",
            Self::ReplyInvalid => "relay_reply_invalid",
            Self::SlotExpired => "relay_slot_expired",
            Self::AppMismatch => "relay_app_mismatch",
        }
    }

    fn refusal(self) -> AdminOutcome {
        let message = match self {
            Self::UnavailableForAccount => {
                "relay_unavailable_for_account/permanent: the relay is unavailable for this account"
            }
            Self::SlotLimit => "relay_slot_limit/permanent: the account's relay slots are full",
            Self::Unavailable => "relay_unavailable/transient: could not open a relay slot",
            Self::RequestRefused => {
                "relay_request_refused/permanent: the relay refused the request"
            }
            Self::ReplyInvalid => {
                "relay_reply_invalid/permanent: the relay did not return a valid slot"
            }
            Self::SlotExpired => "relay_slot_expired/permanent: the relay slot expired",
            Self::AppMismatch => {
                "relay_app_mismatch/permanent: the relay slot belongs to another App"
            }
        };
        AdminOutcome::Refused(message.into())
    }
}

#[derive(Deserialize, Serialize)]
struct SlotOpenReply {
    slot: String,
    webhook_url: String,
    expires_at: String,
}

fn confirmed_slot(reply: BoundedHttpResponse) -> Result<SlotOpenReply, RelayFailure> {
    match reply.status {
        201 => {}
        401 | 403 | 404 => return Err(RelayFailure::UnavailableForAccount),
        409 => return Err(RelayFailure::SlotLimit),
        300..=399 | 429 | 500..=599 => return Err(RelayFailure::Unavailable),
        400..=499 => return Err(RelayFailure::RequestRefused),
        _ => return Err(RelayFailure::ReplyInvalid),
    }
    let body = reply.body.ok_or(RelayFailure::ReplyInvalid)?;
    let slot: SlotOpenReply =
        serde_json::from_slice(&body).map_err(|_| RelayFailure::ReplyInvalid)?;
    if !valid_relay_slot(&slot.slot)
        || slot.webhook_url != format!("{RELAY_WEBHOOK_BASE}/{}/webhook", slot.slot)
        || chrono::DateTime::parse_from_rfc3339(&slot.expires_at).is_err()
    {
        return Err(RelayFailure::ReplyInvalid);
    }
    Ok(slot)
}

pub(super) fn valid_relay_slot(slot: &str) -> bool {
    slot.split_once('.').is_some_and(|(id, tag)| {
        canonical_id(id) && tag.len() == 22 && URL_SAFE_NO_PAD.decode(tag).is_ok()
    })
}

#[cfg(test)]
#[path = "github_app_admin_tests.rs"]
mod tests;
