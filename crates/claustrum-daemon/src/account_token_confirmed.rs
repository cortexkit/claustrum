//! Request-owned exchange for the token that can turn on account backup.

use super::{backup_caller_admitted, grant_error, AccountTokenParams, ReadError, ReadSurface};
use crate::read_surface::ScopedGrantCheck;
use crate::{
    account_token_mint::{
        candidate, mint, observe_refusal, redeem_challenge, request_challenge, verify_machine_key,
        AccountTokenError, AccountTokenResult, VerifiedMachineKey,
    },
    admin_surface::AdminSurface,
    desktop_confirm::{confirm_asked_over, AskedOver},
    error_class::ErrorClass,
    federation::{ingress::ScopedCaller, OutboundClient},
    manage_phone::{read_computer_names, sanitized, Fill, Sentence},
    ModuleError, RouteEpochs, OP_ACCOUNT_TOKEN,
};
use credentials_core::{
    audit::{AuditOp, AuditRecord},
    engine::RefreshEngine,
    http::ReqwestTransport,
    refresh_adapters::HttpTransport,
    store::{
        AuthEventPrincipal, GrantOperation, BACKUP_AUDIENCE, BACKUP_ENABLE_AUDIENCE,
        BACKUP_READ_AUDIENCE, RESTORE_AUDIENCE,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader, Frame};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

const ACCOUNT_PROFILE_URL: &str = "https://account.cortexkit.io/v1/machine/account";
const PROFILE_AUDIENCE: &str = "cortexkit-account";
// THRESHOLD: a display name must not hold up an otherwise authorized backup approval.
const ACCOUNT_NAME_LOOKUP_LIMIT: Duration = Duration::from_secs(5);

type RequestKey = (u16, u32, u64);
type CancellationMap = HashMap<RequestKey, watch::Sender<bool>>;

#[derive(Clone, Default)]
pub(crate) struct Requests(Arc<Mutex<CancellationMap>>);

impl Requests {
    /// Track prompt-capable route requests before spawning. A duplicate request cannot
    /// take over an outstanding prompt's correlation.
    pub(crate) fn track_route(&self, request: &mut crate::RouteRequest) -> bool {
        if !request.body.as_ref().is_ok_and(|body| {
            is_request(&body.method, &body.params)
                || matches!(
                    body.method.as_str(),
                    crate::approver_key::SIGN
                        | crate::approver_key::TRANSFER_ALLOW
                        | crate::OP_ADMIN_OP
                        | crate::module_secret::SET_ASIDE
                )
                || (body.method == crate::OP_OPERATOR_OP
                    && body.params["op"] == "admin.secret_edit")
        }) {
            return true;
        }
        // The terminal admin body stays opaque until authenticated.
        request.pending_confirmation = self.register(request.header);
        request.pending_confirmation.is_some()
    }

    /// Register on ingress before spawning, so a following Cancel or Goodbye can
    /// reach a request that hasn't been polled yet.
    pub(crate) fn register(&self, header: EnvelopeHeader) -> Option<Pending> {
        let key = (header.channel, header.epoch, header.corr);
        let mut requests = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let std::collections::hash_map::Entry::Vacant(slot) = requests.entry(key) else {
            return None;
        };
        let (sender, cancelled) = watch::channel(false);
        slot.insert(sender);
        Some(Pending {
            requests: self.clone(),
            key,
            cancelled,
        })
    }

    pub(crate) fn cancel(&self, header: EnvelopeHeader) {
        let requests = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sender) = requests.get(&(header.channel, header.epoch, header.corr)) {
            sender.send_replace(true);
        }
    }

    pub(crate) fn close(&self, channel: u16, epoch: u32) {
        let requests = self.0.lock().unwrap_or_else(|p| p.into_inner());
        for (&(ch, ep, _), sender) in requests.iter() {
            if (ch, ep) == (channel, epoch) {
                sender.send_replace(true);
            }
        }
    }
}

pub(crate) struct Pending {
    requests: Requests,
    key: RequestKey,
    cancelled: watch::Receiver<bool>,
}

impl Pending {
    /// Let a blocking operation observe cancellation without keeping the pending request alive.
    pub(crate) fn cancellation(&self) -> watch::Receiver<bool> {
        self.cancelled.clone()
    }

    /// Resolves once the caller has cancelled the request or closed its route.
    pub(crate) async fn cancelled(&mut self) {
        // `wait_for` returns a lock guard, which must not be held any longer.
        drop(self.cancelled.wait_for(|cancelled| *cancelled).await);
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.requests
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
    }
}

fn is_request(method: &str, params: &Value) -> bool {
    method == OP_ACCOUNT_TOKEN
        && params.get("audience").and_then(Value::as_str) == Some(BACKUP_ENABLE_AUDIENCE)
}

pub(crate) fn is_backup_request(method: &str, params: &Value) -> bool {
    method == OP_ACCOUNT_TOKEN
        && matches!(
            params.get("audience").and_then(Value::as_str),
            Some(
                BACKUP_ENABLE_AUDIENCE | BACKUP_READ_AUDIENCE | RESTORE_AUDIENCE | BACKUP_AUDIENCE
            )
        )
}

pub(crate) fn serve<'a>(
    header: EnvelopeHeader,
    writer: &'a mpsc::Sender<Frame>,
    surface: &'a Arc<ReadSurface>,
    admin: &'a AdminSurface,
    caller: &'a ScopedCaller,
    routes: &'a RouteEpochs,
    request: (AccountTokenParams, Pending),
) -> Pin<Box<dyn Future<Output = Result<(), ModuleError>> + Send + 'a>> {
    Box::pin(async move {
        let (params, mut pending) = request;
        let outcome = tokio::select! {
            biased;
            // Dropping operator.confirm withdraws the prompt through its control
            // client. The exchange is not detached, so this also drops pending HTTP.
            () = pending.cancelled() => None,
            result = confirm_and_mint(surface, admin, caller, &params, header) => Some(result),
        };
        // The caller may use the correlation again as soon as it has the last frame, so
        // stop tracking this request first.
        drop(pending);
        let last = match outcome {
            // The daemon keeps one of the route's request slots taken until it sees a
            // last frame, so a cancelled call needs one too. A closed route gets none.
            None => crate::cancelled_watch_frame(header)?,
            Some(Ok(token)) => crate::route_result_frame(header, crate::wrap_result(token))?,
            Some(Err(refusal)) => crate::route_result_frame(header, crate::wrap_result(refusal))?,
        };
        crate::send_live_operator_frame(writer, header, routes, last).await
    })
}

fn not_found() -> AccountTokenError {
    AccountTokenError::new("not_found", ErrorClass::Permanent)
}

fn store_error() -> AccountTokenError {
    AccountTokenError::new("store_error", ErrorClass::Transient)
}

/// The caller's module id while it holds the grant. A gated grant waits for pending
/// removals like every other one, until this request's deadline.
async fn authorize(
    surface: &Arc<ReadSurface>,
    caller: &ScopedCaller,
) -> Result<String, AccountTokenError> {
    crate::grant_revoke_wait::Deadline::current()
        .recheck(
            surface.store().grant_revoke_barrier(),
            || {
                let surface = Arc::clone(surface);
                let caller = caller.clone();
                async move {
                    tokio::task::spawn_blocking(move || {
                        surface
                            .authorize_scoped_as(
                                &caller,
                                None,
                                BACKUP_ENABLE_AUDIENCE,
                                GrantOperation::AccountToken,
                                ScopedGrantCheck::Use,
                            )
                            .map(|auth| auth.principal.1)
                    })
                    .await
                    .map_err(|_| ReadError::StoreError)?
                }
            },
            |result| matches!(result, Err(ReadError::GrantRevocationsPending)),
        )
        .await
        .map_err(grant_error)
}

async fn confirm_and_mint(
    surface: &Arc<ReadSurface>,
    admin: &AdminSurface,
    caller: &ScopedCaller,
    params: &AccountTokenParams,
    header: EnvelopeHeader,
) -> Result<AccountTokenResult, Value> {
    if !backup_caller_admitted(caller, params) {
        return Err(json!({"error":not_found()}));
    }
    let wire = |error| json!({"error":error});
    let module_id = authorize(surface, caller).await.map_err(wire)?;

    let config = &surface.account_tokens;
    // Neither the prompt nor its token can be shared. Dropping the route future
    // releases this guard even if the person has not answered yet.
    let _guard = config.confirmation.try_lock().map_err(|_| {
        wire(AccountTokenError::new(
            "confirmation_in_progress",
            ErrorClass::Transient,
        ))
    })?;
    let path = config
        .path()
        .ok_or_else(|| wire(AccountTokenError::login()))?;
    let engine = &surface.engine;
    let read = Arc::clone(engine);
    let signer = tokio::task::spawn_blocking(move || {
        candidate(&read, &path).and_then(|key| verify_machine_key(&read, key))
    })
    .await
    .map_err(|_| wire(AccountTokenError::network()))?
    .map_err(|error| wire(error.into()))?;

    let production;
    let http = match config.transport.as_deref() {
        Some(http) => http,
        None => {
            production = ReqwestTransport::new().map_err(|_| wire(AccountTokenError::network()))?;
            &production
        }
    };
    let principal = AuthEventPrincipal::Reserved(&module_id);
    let audience = BACKUP_ENABLE_AUDIENCE;
    let clock = config.clock;
    let challenge = exchange_result(
        engine,
        principal,
        request_challenge(http, &signer, audience).await,
    )
    .await
    .map_err(wire)?;

    let summary = prompt_summary(
        http,
        &signer,
        engine,
        principal,
        clock,
        admin.home().outbound(),
    )
    .await;
    let request = OperatorConfirmRequest::new(summary, header.channel, header.epoch);
    // A wrong one only loses the terminal; the question is then asked as without it.
    let asked_over = params
        .asked_over
        .as_ref()
        .and_then(|value| AskedOver::deserialize(value).ok());
    confirm_asked_over(
        admin.desktop_confirmation(),
        request,
        asked_over,
        OP_ACCOUNT_TOKEN,
    )
    .await
    .map_err(|refusal| refusal.body())?;

    authorize(surface, caller).await.map_err(wire)?;

    let first = redeem_challenge(http, &signer, audience, challenge, clock).await;
    let renew = matches!(first, Err((409, _)));
    let first = exchange_result(engine, principal, first).await;
    let token = if renew {
        // The confirmation belongs to the call, not to the expired challenge.
        let fresh = exchange_result(
            engine,
            principal,
            request_challenge(http, &signer, audience).await,
        )
        .await
        .map_err(wire)?;
        exchange_result(
            engine,
            principal,
            redeem_challenge(http, &signer, audience, fresh, clock).await,
        )
        .await
        .map_err(wire)?
    } else {
        first.map_err(wire)?
    };

    let store = Arc::clone(engine.store());
    tokio::task::spawn_blocking(move || {
        store.append_audit(&AuditRecord {
            op: AuditOp::AccountBackupEnableToken,
            credential_id: Some(audience.into()),
            payload_hash: None,
            actor: format!("reserved:{module_id}"),
            alarm: None,
        })
    })
    .await
    .map_err(|_| wire(store_error()))?
    .map_err(|_| wire(store_error()))?;
    Ok(token)
}

async fn exchange_result<T>(
    engine: &RefreshEngine,
    principal: AuthEventPrincipal<'_>,
    result: Result<T, (u16, AccountTokenError)>,
) -> Result<T, AccountTokenError> {
    if let Err((status, error)) = &result {
        observe_refusal(
            engine,
            BACKUP_ENABLE_AUDIENCE,
            principal,
            *status,
            error.code,
        )
        .await;
    }
    result.map_err(|(_, error)| error)
}

pub(super) async fn prompt_summary(
    http: &dyn HttpTransport,
    signer: &VerifiedMachineKey,
    engine: &RefreshEngine,
    principal: AuthEventPrincipal<'_>,
    clock: Option<i64>,
    outbound: Option<&OutboundClient>,
) -> String {
    let deadline = Instant::now() + ACCOUNT_NAME_LOOKUP_LIMIT;
    let (computers, profile) = tokio::join!(
        read_computer_names(outbound, deadline),
        tokio::time::timeout_at(
            deadline,
            account_name(http, signer, engine, principal, clock)
        ),
    );
    sentence(
        computers.own_name().unwrap_or(&signer.label),
        profile.ok().flatten().as_deref(),
    )
}

async fn account_name(
    http: &dyn HttpTransport,
    signer: &VerifiedMachineKey,
    engine: &RefreshEngine,
    principal: AuthEventPrincipal<'_>,
    clock: Option<i64>,
) -> Option<String> {
    // This token belongs to the vault's lookup, independently of the caller's
    // grants. Keep it out of the caller's reply and the shared worker cache.
    let token = mint(http, signer, PROFILE_AUDIENCE, engine, principal, clock)
        .await
        .ok()?;
    let bearer = format!("Bearer {}", token.jwt.expose());
    let profile = http
        .get(ACCOUNT_PROFILE_URL, &[("Authorization", &bearer)])
        .await
        .ok()?;
    (profile.status == 200)
        .then(|| profile_label(&profile.body, &signer.account))
        .flatten()
}

#[derive(Deserialize)]
struct AccountProfile {
    account_id: String,
    #[serde(rename = "created_at_ms")]
    _created_at_ms: i64,
    methods: Vec<ProfileMethod>,
}

#[derive(Deserialize)]
struct ProfileMethod {
    kind: String,
    label: String,
}

fn profile_label(body: &[u8], account: &str) -> Option<String> {
    let profile: AccountProfile = serde_json::from_slice(body).ok()?;
    if profile.account_id != account {
        return None;
    }
    let method = ["email", "google", "apple", "github"]
        .into_iter()
        .find_map(|kind| {
            profile
                .methods
                .iter()
                .find(|method| method.kind == kind && method.label.contains('@'))
        })?;
    sanitized(&method.label)
}

pub(crate) fn sentence(computer: &str, account_name: Option<&str>) -> String {
    let computer = sanitized(computer);
    let mut sentence = Sentence::default()
        .words("Turn on backup of ")
        .name(
            Fill::Computer,
            computer.as_deref().unwrap_or("the enrolled computer"),
        )
        .words(" for your CortexKit account");
    if let Some(name) = account_name.and_then(sanitized) {
        sentence = sentence.words(" ").name(Fill::Holder, &name);
    }
    sentence.words(".").fit()
}
