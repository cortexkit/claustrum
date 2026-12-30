//! Route-owned sign-in sessions. The registry owns the listener and phase changes;
//! workers carry only a generation key and an abort receiver.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::Duration;

use credentials_core::admin_ops::{AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V2};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::catalog::{
    api_key_provider, api_key_provider_for_credential, login_provider, new_sign_in_offered,
    sign_in_warning, AccountIdFormat, ApiKeyProvider, CredentialCategory, DeviceKind, ExchangeWire,
    KeyValidation, LoginProvider, API_KEY_PROVIDERS, LOGIN_PROVIDERS, PROVIDER_CATALOG,
};
use credentials_core::device_flow::{
    DeviceClock, DeviceFlowError, DeviceTokens, SystemDeviceClock,
};
use credentials_core::gateway::{
    gateway_login_vendors, normalize_gateway_base_url, normalize_gateway_header_name,
    sort_gateway_headers, GatewayAuth, GatewayHeader, GatewaySettings, GatewaySettingsRule,
    GATEWAY_KINDS,
};
use credentials_core::google_login::{self as google_login, GoogleLoginProvider};
use credentials_core::granted_scopes::{self, MoreAccess};
use credentials_core::http::REQUEST_TIMEOUT;
use credentials_core::oauth_login::{
    generate_pkce, generate_state, login_id_is_valid, Callback, LoginError,
};
use credentials_core::own_client::{
    Error as OwnClientError, Provider as OwnClientProvider, SignIn as OwnClientSignIn,
};
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::refresh_adapters::{mcp, HttpTransport};
use credentials_core::secret::SecretString;
use credentials_core::settings::MediaKeysForNewKeys;
use credentials_core::shared_copy::SharedCopy;
use credentials_core::store::{
    flow_entries::{valid_connect_ref, FlowPinCarryPlan},
    AccountChange, EncryptedStore, RecordMeta, ReplacementLoginBlock, StoreOpError,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Flags, Frame, FrameType, Priority};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::admin_surface::{apply_unlocked_with_deposit_identity, AdminApplyError, AdminSurface};
use crate::app_causes;
use crate::desktop_confirm::confirm_flow_pin_carry;
use crate::login_shared::browser_page;
use crate::login_shared::{
    self, CallbackInput, DepositError, LoginWirePlan, McpTarget, ValidationOutcome,
};
use crate::operator_admission::{
    replacement_login_refusal, store_refusal, while_live, OperatorBind,
};
use crate::token_key_create;
use crate::{
    route_result_frame, send_live_operator_carrier_required, uniform_not_found, wrap_result,
    ModuleError, RouteEpochs, RouteRequest,
};
use credentials_core::admin_approval::{ApprovalContext, ApprovalGuard};

// THRESHOLD: starting, live and committing work all spend the same vault slots.
const MAX_ACTIVE_LOGINS: usize = 4;
// THRESHOLD: retained events do not spend a slot but still reserve their ids.
const MAX_LOGIN_TERMINALS: usize = 4;
// THRESHOLD: a held authorization cannot reserve a slot indefinitely.
const LOGIN_START_LIMIT: Duration = Duration::from_secs(300);
const SESSION_LIFETIME: Duration = Duration::from_secs(300);

type Route = (u16, u32);
type AbortRx = watch::Receiver<()>;
enum WatchOutcome {
    SessionEvent(Value),
    Cancelled,
}

type WatchRx = oneshot::Receiver<WatchOutcome>;

#[derive(Clone, Copy)]
pub(crate) enum Method {
    Start,
    Complete,
    Cancel,
    Watch,
    GatewayCreate,
    ApiKeyCreate,
    TokenKeyCreate,
}

impl Method {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "login.start" => Self::Start,
            "login.complete" => Self::Complete,
            "login.cancel" => Self::Cancel,
            "login.watch" => Self::Watch,
            "gateway.create" => Self::GatewayCreate,
            "apikey.create" => Self::ApiKeyCreate,
            "key.create" => Self::TokenKeyCreate,
            _ => return None,
        })
    }

    fn is_key_create(self) -> bool {
        matches!(
            self,
            Self::GatewayCreate | Self::ApiKeyCreate | Self::TokenKeyCreate
        )
    }
}

enum Refusal {
    InvalidParams,
    Exists,
    /// The id is a copy of a login that lives on another of the person's computers.
    SharedCopy(Box<SharedCopy>),
    ConnectRefBound,
    IdInUse,
    McpDiscovery(mcp::DiscoveryError),
    McpClientDocumentChanged,
    RegistrationRefused,
    ProviderUnknown,
    ProviderUnsupported,
    UseKeyCreate,
    SessionUnknown,
    SessionClosed,
    SessionLimit,
    PortBusy,
    ProviderError,
    StartFailed,
    ReplacementLoginBlocked(ReplacementLoginBlock),
    CallbackInvalid,
    Retired,
    NotFound,
    StatementOutdated,
    SyncUpdateNeeded,
    SyncConflictUnresolved,
    ProviderRequired,
    ScopeNotAllowed(OwnClientProvider),
}

impl Refusal {
    fn body(self) -> Value {
        let (code, class, message) = match self {
            Self::InvalidParams => (
                "invalid_params",
                "permanent",
                "The login parameters are invalid.",
            ),
            Self::Exists => (
                "exists",
                "permanent",
                "A credential already exists for this id.",
            ),
            Self::SharedCopy(copy) => {
                return wrap_result(crate::operator_admission::shared_copy_refusal(&copy))
            }
            Self::ConnectRefBound => (
                "connect_ref_bound",
                "permanent",
                "This connection already has a key.",
            ),
            Self::IdInUse => (
                "id_in_use",
                "permanent",
                "This id belongs to a different credential. Give a different id.",
            ),
            Self::McpDiscovery(error) => {
                return wrap_result(json!({"error": {
                    "code": error.code(),
                    "class": if error == mcp::DiscoveryError::Unavailable { "transient" } else { "permanent" },
                    "message": error.to_string(),
                }}))
            }
            Self::McpClientDocumentChanged => (
                "mcp_client_document_changed",
                "permanent",
                "The CortexKit client document changed unexpectedly.",
            ),
            Self::RegistrationRefused => (
                "registration_refused",
                "permanent",
                credentials_core::oauth_login::REGISTRATION_REFUSED_MESSAGE,
            ),
            Self::ProviderUnknown => (
                "login_provider_unknown",
                "permanent",
                "The login provider is unknown.",
            ),
            Self::ProviderUnsupported => (
                "login_provider_unsupported",
                "permanent",
                "The provider does not support desktop login.",
            ),
            Self::UseKeyCreate => (
                "use_key_create",
                "permanent",
                "Use key.create to save this provider's fields.",
            ),
            Self::SessionUnknown => (
                "login_session_unknown",
                "permanent",
                "The login session is unknown.",
            ),
            Self::SessionClosed => (
                "login_session_closed",
                "permanent",
                "The login session no longer accepts input.",
            ),
            Self::SessionLimit => (
                "login_session_limit",
                "transient",
                "Too many login sessions are active.",
            ),
            Self::PortBusy => (
                "login_port_busy",
                "transient",
                "The local login port is unavailable.",
            ),
            Self::ProviderError => (
                "provider_error",
                "transient",
                "The provider could not start device login.",
            ),
            Self::StartFailed => (
                "login_start_failed",
                "transient",
                "The vault could not start login.",
            ),
            Self::ReplacementLoginBlocked(block) => {
                return wrap_result(replacement_login_refusal(block))
            }
            Self::CallbackInvalid => (
                "callback_invalid",
                "permanent",
                "The login callback is invalid.",
            ),
            Self::ProviderRequired => (
                "provider_required",
                "permanent",
                "The vault cannot tell which provider signs in to this id; name the provider.",
            ),
            Self::ScopeNotAllowed(provider) => (
                "scope_not_allowed",
                "permanent",
                match provider {
                    OwnClientProvider::Workspace => {
                        "Request at most 64 allowed Google Workspace scopes."
                    }
                    OwnClientProvider::Slack => "Request at most 64 allowed Slack scopes.",
                },
            ),
            Self::Retired | Self::NotFound => return uniform_not_found(),
            Self::SyncConflictUnresolved => {
                return wrap_result(
                    json!({"error":{"code":"sync_conflict_unresolved","class":"permanent"}}),
                )
            }
            Self::SyncUpdateNeeded => (
                "sync_update_needed",
                "permanent",
                credentials_core::agent_secret::SYNC_UPDATE_NEEDED_MESSAGE,
            ),
            Self::StatementOutdated => (
                "statement_outdated",
                "permanent",
                credentials_core::agent_secret::STATEMENT_OUTDATED_MESSAGE,
            ),
        };
        wrap_result(json!({"error": {"code": code, "class": class, "message": message}}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartParams {
    /// Omitted to sign in again to an existing record: the vault then derives the
    /// provider from `id` (see [`provider_for_record`]).
    provider: Option<String>,
    id: Option<String>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    resource: Option<String>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    replace: Option<bool>,
    /// A person said that another account may take the place of the saved one.
    #[serde(default, deserialize_with = "token_key_create::present")]
    replace_account: Option<bool>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    items: Option<Vec<credentials_core::store::SyncResolveCandidate>>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    connect_ref: Option<String>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    media: Option<bool>,
    device: Option<bool>,
    account_id: Option<String>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    client_secret: Option<SecretString>,
    #[serde(default, deserialize_with = "token_key_create::present")]
    scopes: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionParams {
    session: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteParams {
    session: String,
    callback: Option<SecretString>,
    key: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayCreateParams {
    vendor: String,
    name: String,
    base_url: String,
    auth: Value,
    headers: std::collections::BTreeMap<String, String>,
    key: SecretString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayAuthParams {
    header: String,
    scheme: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKeyCreateParams {
    name: String,
    key: SecretString,
    #[serde(default, deserialize_with = "token_key_create::present")]
    media: Option<bool>,
}

struct Target {
    id: String,
    replace: bool,
    items: Option<Vec<credentials_core::store::SyncResolveCandidate>>,
    connect_ref: Option<String>,
    media: Option<bool>,
    /// Save only a sign-in that still has every scope the stored one was granted.
    keep_granted_scopes: bool,
    replace_account: bool,
    actor: &'static str,
}

enum Selection {
    Key(&'static ApiKeyProvider, Option<String>),
    Device(&'static LoginProvider, DeviceKind),
    Browser(
        &'static LoginProvider,
        Option<McpInput>,
        Option<OwnClientInput>,
    ),
}

struct McpInput {
    resource: mcp::Resource,
    /// Scopes to add to the existing sign-in; an ordinary sign-in names none.
    more_scopes: Option<Vec<String>>,
}

struct OwnClientInput {
    provider: OwnClientProvider,
    client: Option<(String, SecretString)>,
    scopes: Vec<String>,
}

impl StartParams {
    fn resolve(
        self,
        actor: &'static str,
        sessions: &LoginSessions,
    ) -> Result<(Target, Selection), Refusal> {
        let provider = self.provider.as_deref().ok_or(Refusal::InvalidParams)?;
        let mut more_scopes = None;
        let own_client = if let Some(provider) = OwnClientProvider::parse(provider) {
            let client = match (self.client_id, self.client_secret) {
                (Some(id), Some(secret))
                    if !id.trim().is_empty() && !secret.expose().trim().is_empty() =>
                {
                    Some((id, secret))
                }
                (None, None) => None,
                _ => return Err(Refusal::InvalidParams),
            };
            let scopes = self.scopes.unwrap_or_default();
            provider
                .requested_scopes(&scopes, &[])
                .map_err(|_| Refusal::ScopeNotAllowed(provider))?;
            Some(OwnClientInput {
                provider,
                client,
                scopes,
            })
        } else {
            if self.client_id.is_some() || self.client_secret.is_some() {
                return Err(Refusal::InvalidParams);
            }
            if let Some(scopes) = self.scopes {
                // Hosted MCP profiles request a fixed scope, and a first sign-in has
                // nothing to add to.
                if provider != mcp::GENERIC_ADAPTER_NAME
                    || self.replace != Some(true)
                    || !granted_scopes::valid_request(&scopes)
                {
                    return Err(Refusal::InvalidParams);
                }
                more_scopes = Some(scopes);
            }
            None
        };
        let wire = login_provider(provider);
        let resource = match (provider, self.resource) {
            (mcp::GENERIC_ADAPTER_NAME, Some(resource)) => {
                Some(mcp::Resource::parse(resource).map_err(Refusal::McpDiscovery)?)
            }
            (mcp::GENERIC_ADAPTER_NAME, None) | (_, Some(_)) => return Err(Refusal::InvalidParams),
            (_, None) => None,
        };
        let keep_granted_scopes = more_scopes.is_some();
        let google_id = GoogleLoginProvider::parse(provider).map(GoogleLoginProvider::default_id);
        let key = sessions.key_row(provider);
        let proprietary = proprietary(provider);
        let default = wire
            .map(|p| p.default_id)
            .or(google_id)
            .or(key.map(|p| p.default_id));
        let device = self.device.unwrap_or(false);
        let id = self
            .id
            .or_else(|| resource.as_ref().map(mcp::default_id))
            .or_else(|| default.map(str::to_owned));
        if proprietary {
            return Err(Refusal::ProviderUnsupported);
        }
        let id = id.ok_or(Refusal::ProviderUnknown)?;
        let selection = if let Some(row) =
            key.filter(|_| wire.is_none() && google_id.is_none() || id.starts_with("apikey:"))
        {
            // An `apikey:` id must also pass the naming rule that `key.create` and the
            // CLI key prompt apply, so a desktop-supplied id cannot be stored when
            // those paths would refuse it.
            if !login_shared::labelled_login_id_is_valid(row.default_id, &id)
                || id
                    .strip_prefix("apikey:")
                    .is_some_and(|name| login_shared::api_key_id(name).is_err())
                || device
                || login_shared::check_account_id(row, self.account_id.as_deref()).is_err()
            {
                return Err(Refusal::InvalidParams);
            }
            Selection::Key(row, self.account_id)
        } else {
            if self.connect_ref.is_some() || self.media.is_some() {
                return Err(Refusal::InvalidParams);
            }
            let default = default.ok_or(Refusal::ProviderUnknown)?;
            // Browser and device ids take the same label rule as key ids, checked here
            // before any provider call, session or audit row.
            if !login_shared::labelled_login_id_is_valid(default, &id)
                || self.account_id.is_some()
                || (own_client.is_some() && device)
                || (resource.is_some()
                    && credentials_core::store::validate_deposit_credential_id(&id).is_err())
            {
                return Err(Refusal::InvalidParams);
            }
            let wire = wire.ok_or(Refusal::ProviderUnsupported)?;
            if login_shared::uses_device_login(wire, device) {
                Selection::Device(wire, wire.device.ok_or(Refusal::InvalidParams)?)
            } else {
                let mcp = resource.map(|resource| McpInput {
                    resource,
                    more_scopes,
                });
                Selection::Browser(wire, mcp, own_client)
            }
        };
        if self.items.as_deref().is_some_and(|items| {
            self.replace != Some(true)
                || !matches!(selection, Selection::Key(..))
                || !credentials_core::store::valid_sync_items(items)
        }) {
            return Err(Refusal::InvalidParams);
        }
        // Keys are pasted, not signed in to, so there is no account to compare.
        let replace_account = self.replace_account == Some(true);
        if replace_account
            && (self.replace != Some(true) || matches!(selection, Selection::Key(..)))
        {
            return Err(Refusal::InvalidParams);
        }
        Ok((
            Target {
                id,
                replace: self.replace.ok_or(Refusal::InvalidParams)?,
                items: self.items,
                connect_ref: self.connect_ref,
                media: self.media,
                keep_granted_scopes,
                replace_account,
                actor,
            },
            selection,
        ))
    }
}

#[derive(Clone)]
struct SessionKey {
    id: String,
    // A timed-out worker must not be able to change a later session that redraws its id.
    generation: Arc<()>,
    route: Route,
}

struct Entry {
    generation: Arc<()>,
    route: Route,
    phase: Phase,
    watcher: Option<(u64, oneshot::Sender<WatchOutcome>)>,
}

enum Phase {
    Starting(watch::Sender<()>),
    Live(Box<Live>),
    Committing { route_closed: bool },
    Terminal(Value),
}

struct Live {
    abort: watch::Sender<()>,
    target: Target,
    input: Option<InputMode>,
    /// When the session ends as `expired`. `None` while a device session polls: the
    /// provider's code ends that, and the poll itself keeps the time. The poll also
    /// redeems an approval, which may go on after the code has ended.
    deadline: Option<Instant>,
    /// The person has approved the device in time. If the login still isn't there at the
    /// deadline, the provider was slow and the person wasn't late.
    approved: bool,
    listener: Option<TcpListener>,
}

impl Live {
    /// Why the session is over by now, or `None` while its time still runs.
    fn too_late(&self, now: Instant) -> Option<&'static str> {
        let reason = if self.approved {
            "provider_error"
        } else {
            "expired"
        };
        let over = self.deadline.is_some_and(|deadline| now >= deadline);
        over.then_some(reason)
    }
}

struct Browser {
    wire: LoginProvider,
    plan: LoginWirePlan,
    state: String,
    verifier: SecretString,
    challenge: String,
    own_client: Option<OwnClientSignIn>,
    /// Set for Gemini CLI and Antigravity, whose exchange uses the client secret
    /// instead of the PKCE verifier above.
    google: Option<GoogleLoginProvider>,
}

enum InputMode {
    Key(&'static ApiKeyProvider, Option<String>),
    Device,
    Browser(Box<Browser>),
}

enum ClaimedInput {
    /// The accepted code, and the server the callback says it came from.
    Browser(Box<Browser>, SecretString, Option<String>),
    Key(&'static ApiKeyProvider, Option<String>, SecretString),
    Device(
        &'static LoginProvider,
        DeviceKind,
        DeviceTokens,
        Arc<dyn HttpTransport>,
    ),
    Denied,
}

struct Claimed {
    session: SessionKey,
    abort: AbortRx,
    deadline: Instant,
    input: ClaimedInput,
}

#[derive(Default)]
struct Registry {
    entries: HashMap<String, Entry>,
    terminal_order: HashMap<Route, VecDeque<String>>,
    active: usize,
    closing: bool,
}

#[derive(Default)]
pub(crate) struct LoginSessions {
    registry: Mutex<Registry>,
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    hooks: TestHooks,
}

impl LoginSessions {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn close(&self, route: Route) {
        self.registry().close(route);
    }

    pub(crate) fn begin_shutdown(&self) {
        self.registry().closing = true;
    }

    pub(crate) fn cancel_watch(&self, header: EnvelopeHeader) {
        self.registry()
            .cancel_watch((header.channel, header.epoch), header.corr);
    }

    fn clock(&self) -> &(dyn DeviceClock + Send) {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        if let Some(clock) = &self.hooks.clock {
            return clock.as_ref();
        }
        &SystemDeviceClock
    }

    fn draw(&self) -> Result<[u8; 16], Refusal> {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        if let Some(draw) = &self.hooks.entropy {
            return draw().ok_or(Refusal::StartFailed);
        }
        let mut bytes = [0; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Refusal::StartFailed)?;
        Ok(bytes)
    }

    fn key_row(&self, provider: &str) -> Option<&'static ApiKeyProvider> {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        if let Some(row) = self.hooks.key_row.filter(|row| row.key == provider) {
            return Some(row);
        }
        api_key_provider(provider)
    }

    fn transport(&self) -> Result<Arc<dyn HttpTransport>, Refusal> {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        if let Some(http) = &self.hooks.transport {
            return Ok(Arc::clone(http));
        }
        credentials_core::http::ReqwestTransport::new()
            .map(|http| Arc::new(http) as Arc<dyn HttpTransport>)
            .map_err(|_| Refusal::StartFailed)
    }

    fn bind(&self, redirect: &str) -> Option<TcpListener> {
        let addr: std::net::SocketAddr =
            login_shared::loopback_bind_addr(redirect)?.parse().ok()?;
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        let addr = {
            if self.hooks.fail_listener {
                return None;
            }
            self.hooks
                .listener_port
                .map_or(addr, |port| std::net::SocketAddr::new(addr.ip(), port))
        };
        let listener = std::net::TcpListener::bind(addr).ok()?;
        listener.set_nonblocking(true).ok()?;
        TcpListener::from_std(listener).ok()
    }
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
type DepositHook = dyn Fn(&EncryptedStore) + Send + Sync;

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
#[derive(Default)]
struct TestHooks {
    clock: Option<Arc<dyn DeviceClock + Send>>,
    entropy: Option<Arc<dyn Fn() -> Option<[u8; 16]> + Send + Sync>>,
    transport: Option<Arc<dyn HttpTransport>>,
    listener_port: Option<u16>,
    fail_listener: bool,
    browser_wire: Option<LoginProvider>,
    key_row: Option<&'static ApiKeyProvider>,
    lock_waiting: Option<Arc<dyn Fn() + Send + Sync>>,
    deposited: Option<Arc<DepositHook>>,
    finished: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn failure(reason: &'static str) -> Value {
    json!({"event": "failed", "reason": reason})
}

impl Registry {
    fn reserve(
        &mut self,
        route: Route,
        mut draw: impl FnMut() -> Result<[u8; 16], Refusal>,
    ) -> Result<(SessionKey, AbortRx), Refusal> {
        if self.closing {
            return Err(Refusal::Retired);
        }
        if self.active == MAX_ACTIVE_LOGINS {
            return Err(Refusal::SessionLimit);
        }
        loop {
            let id: String = draw()?.iter().map(|b| format!("{b:02x}")).collect();
            let std::collections::hash_map::Entry::Vacant(slot) = self.entries.entry(id.clone())
            else {
                continue;
            };
            let generation = Arc::new(());
            let (abort, rx) = watch::channel(());
            slot.insert(Entry {
                generation: Arc::clone(&generation),
                route,
                phase: Phase::Starting(abort),
                watcher: None,
            });
            self.active += 1;
            return Ok((
                SessionKey {
                    id,
                    generation,
                    route,
                },
                rx,
            ));
        }
    }

    fn entry(&mut self, key: &SessionKey) -> Option<&mut Entry> {
        self.entries
            .get_mut(&key.id)
            .filter(|entry| Arc::ptr_eq(&entry.generation, &key.generation))
    }

    fn release_start(&mut self, key: &SessionKey) {
        if self
            .entry(key)
            .is_some_and(|entry| matches!(entry.phase, Phase::Starting(_)))
        {
            self.entries.remove(&key.id);
            self.active -= 1;
        }
    }

    fn publish(
        &mut self,
        key: &SessionKey,
        target: Target,
        input: InputMode,
        deadline: Option<Instant>,
        listener: Option<TcpListener>,
    ) -> Option<()> {
        let entry = self.entry(key)?;
        let Phase::Starting(abort) = &entry.phase else {
            return None;
        };
        entry.phase = Phase::Live(Box::new(Live {
            abort: abort.clone(),
            target,
            input: Some(input),
            deadline,
            approved: false,
            listener,
        }));
        Some(())
    }

    fn owned(&mut self, route: Route, id: &str) -> Result<&mut Entry, Refusal> {
        self.entries
            .get_mut(id)
            .filter(|entry| {
                entry.route == route
                    && !matches!(
                        entry.phase,
                        Phase::Starting(_) | Phase::Committing { route_closed: true }
                    )
            })
            .ok_or(Refusal::SessionUnknown)
    }

    fn watch(&mut self, route: Route, id: &str, corr: u64) -> Result<Watch, Refusal> {
        let entry = self.owned(route, id)?;
        if let Phase::Terminal(terminal) = &entry.phase {
            return Ok(Watch::Terminal(terminal.clone()));
        }
        let (send, receive) = oneshot::channel();
        entry.watcher = Some((corr, send));
        Ok(Watch::Waiting(receive))
    }

    fn cancel_watch(&mut self, route: Route, corr: u64) {
        for entry in self
            .entries
            .values_mut()
            .filter(|entry| entry.route == route)
        {
            if let Some((_, watcher)) = entry.watcher.take_if(|(active, _)| *active == corr) {
                let _ = watcher.send(WatchOutcome::Cancelled);
            }
        }
    }

    fn cancel(&mut self, route: Route, id: &str, now: Instant) -> Result<(), Refusal> {
        let entry = self.owned(route, id)?;
        if let Phase::Live(live) = &entry.phase {
            let reason = live.too_late(now).unwrap_or("cancelled");
            self.terminal(id, failure(reason));
        }
        Ok(())
    }

    fn close(&mut self, route: Route) {
        self.terminal_order.remove(&route);
        self.entries.retain(|_, entry| {
            if entry.route != route {
                return true;
            }
            if let Phase::Committing { route_closed } = &mut entry.phase {
                *route_closed = true;
                entry.watcher = None;
                return true;
            }
            if !matches!(entry.phase, Phase::Terminal(_)) {
                self.active -= 1;
            }
            if matches!(entry.phase, Phase::Live(_)) {
                if let Some((_, watcher)) = entry.watcher.take() {
                    let _ = watcher.send(WatchOutcome::SessionEvent(failure("cancelled")));
                }
            }
            false
        });
    }

    fn terminal(&mut self, id: &str, terminal: Value) {
        let Some(entry) = self.entries.get_mut(id) else {
            return;
        };
        let route = entry.route;
        self.active -= 1;
        if matches!(entry.phase, Phase::Committing { route_closed: true }) {
            self.entries.remove(id);
            return;
        }
        // Drop the listener and abort the workers before making the outcome visible.
        entry.phase = Phase::Terminal(terminal.clone());
        if let Some((_, watch)) = entry.watcher.take() {
            let _ = watch.send(WatchOutcome::SessionEvent(terminal));
        }
        let order = self.terminal_order.entry(route).or_default();
        order.push_back(id.to_owned());
        if order.len() > MAX_LOGIN_TERMINALS {
            if let Some(oldest) = order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    fn fail_live(&mut self, key: &SessionKey, event: Value, now: Instant) {
        if let Some(Entry {
            phase: Phase::Live(live),
            ..
        }) = self.entry(key)
        {
            let event = live.too_late(now).map_or(event, failure);
            self.terminal(&key.id, event);
        }
    }

    fn claim_input(
        &mut self,
        route: Route,
        id: &str,
        callback: Option<&str>,
        key: Option<SecretString>,
        now: Instant,
    ) -> Result<Claimed, Refusal> {
        let entry = self.owned(route, id)?;
        let Phase::Live(live) = &mut entry.phase else {
            return Err(Refusal::SessionClosed);
        };
        // A device session, the only one without a time here, takes no input.
        let Some(deadline) = live.deadline else {
            return Err(Refusal::InvalidParams);
        };
        if now >= deadline {
            self.terminal(id, failure("expired"));
            return Err(Refusal::SessionClosed);
        }
        let input = match (&live.input, callback, key) {
            (None, _, _) => return Err(Refusal::SessionClosed),
            (Some(InputMode::Browser(browser)), Some(text), None) => {
                match login_shared::classify_callback(text, &browser.state) {
                    CallbackInput::Code(callback) => {
                        let Some(InputMode::Browser(browser)) = live.input.take() else {
                            return Err(Refusal::SessionClosed);
                        };
                        ClaimedInput::Browser(browser, callback.code.into(), callback.iss)
                    }
                    CallbackInput::Denied => {
                        live.input = None;
                        ClaimedInput::Denied
                    }
                    CallbackInput::Invalid(_) => return Err(Refusal::CallbackInvalid),
                }
            }
            (Some(InputMode::Key(_, _)), None, Some(secret)) => {
                let Some(InputMode::Key(row, account)) = live.input.take() else {
                    return Err(Refusal::SessionClosed);
                };
                ClaimedInput::Key(row, account, secret)
            }
            _ => return Err(Refusal::InvalidParams),
        };
        Ok(Claimed {
            session: SessionKey {
                id: id.into(),
                generation: Arc::clone(&entry.generation),
                route,
            },
            abort: live.abort.subscribe(),
            deadline,
            input,
        })
    }

    /// The device was approved: give the work that is left until the commit its deadline.
    fn device_approved(&mut self, key: &SessionKey, deadline: Instant) {
        if let Some(Entry {
            phase: Phase::Live(live),
            ..
        }) = self.entry(key)
        {
            live.deadline = Some(deadline);
            live.approved = true;
        }
    }

    fn claim_commit(&mut self, key: &SessionKey, now: Instant) -> Option<Target> {
        let entry = self.entry(key)?;
        let Phase::Live(live) = &entry.phase else {
            return None;
        };
        if let Some(reason) = live.too_late(now) {
            self.terminal(&key.id, failure(reason));
            return None;
        }
        let Phase::Live(live) = std::mem::replace(
            &mut entry.phase,
            Phase::Committing {
                route_closed: false,
            },
        ) else {
            return None;
        };
        Some(live.target)
    }

    fn finish_commit(&mut self, key: &SessionKey, terminal: Value) {
        if self
            .entry(key)
            .is_some_and(|entry| matches!(entry.phase, Phase::Committing { .. }))
        {
            self.terminal(&key.id, terminal);
        }
    }
}

/// The end of a session that signed in to another account than the saved one. The person is
/// asked with `message`, and an app can build a question of its own from `detail`.
fn account_changed(change: &AccountChange) -> Value {
    let mut event = failure("account_changed");
    event["message"] = json!(change.text());
    let mut detail = json!({"difference": change.difference.as_str()});
    for (member, name) in [("saved_name", &change.saved), ("new_name", &change.new)] {
        if let Some(name) = name {
            detail[member] = json!(name);
        }
    }
    event["detail"] = detail;
    event["causes"] = app_causes::account_changed(change.difference);
    event
}

/// The end of a session whose save failed. If the login arrived meanwhile as a copy from
/// another computer, the event also says where it lives.
fn store_failure(store: &EncryptedStore, id: &str) -> Value {
    let mut event = failure("store_error");
    if let Ok(Some(copy)) = store.shared_copy(id) {
        event["message"] = json!(copy.refusal());
        event["detail"] = crate::operator_admission::shared_copy_detail(&copy);
    }
    event
}

enum Watch {
    Waiting(WatchRx),
    Terminal(Value),
}

struct StartReservation {
    routes: Arc<RouteEpochs>,
    key: SessionKey,
}

pub(crate) struct CloseLogins(pub(crate) Arc<RouteEpochs>);

impl Drop for CloseLogins {
    fn drop(&mut self) {
        self.0.close_login_routes();
    }
}

impl Drop for StartReservation {
    fn drop(&mut self) {
        self.routes.3.registry().release_start(&self.key);
    }
}

pub(crate) fn serve(
    method: Method,
    request: RouteRequest,
    writer: mpsc::Sender<Frame>,
    admin: Arc<AdminSurface>,
    routes: Arc<RouteEpochs>,
) {
    let header = request.header;
    let route = (header.channel, header.epoch);
    let Ok(body) = request.body else { return };
    let Some(bind) = admin.capture_operator_bind(header.channel, header.epoch) else {
        tokio::spawn(async move {
            let _ = send_live_operator_carrier_required(&writer, header, &routes).await;
        });
        return;
    };
    // Key creation has a closed parameter schema, so an enrollment token is an
    // invalid parameter there. Only the captured desktop bind can give authority.
    let admission_params = if method.is_key_create() {
        &Value::Null
    } else {
        &body.params
    };
    if !bind.admits(
        header.channel,
        header.epoch,
        admission_params,
        |channel, epoch| routes.matches(channel, epoch),
    ) {
        tokio::spawn(send_reply(writer, routes, header, uniform_not_found()));
        return;
    }
    let sessions = &routes.3;
    let reply = match method {
        Method::GatewayCreate | Method::ApiKeyCreate => {
            tokio::spawn(async move {
                let result = create_key(method, body.params, &admin, &routes, bind).await;
                send_reply(writer, routes, header, result).await
            });
            return;
        }
        Method::TokenKeyCreate => {
            tokio::spawn(async move {
                let result =
                    token_key_create::create(body.params, &admin, &routes, bind, route).await;
                send_reply(writer, routes, header, result).await
            });
            return;
        }
        Method::Start => {
            tokio::spawn(async move {
                let result = start(body.params, &admin, &routes, bind, route).await;
                send_reply(
                    writer,
                    routes,
                    header,
                    result.map(wrap_result).unwrap_or_else(Refusal::body),
                )
                .await
            });
            return;
        }
        Method::Complete => decode::<CompleteParams>(body.params).and_then(|params| {
            let claimed = bind
                .while_live(&routes.0, || {
                    sessions.registry().claim_input(
                        route,
                        &params.session,
                        params.callback.as_ref().map(|text| text.expose().as_str()),
                        params.key,
                        sessions.clock().now(),
                    )
                })
                .ok_or(Refusal::Retired)??;
            tokio::spawn(complete_claimed(
                Arc::clone(&routes),
                Arc::clone(&admin),
                claimed,
            ));
            Ok(json!({}))
        }),
        Method::Cancel => decode::<SessionParams>(body.params).and_then(|params| {
            bind.while_live(&routes.0, || {
                sessions
                    .registry()
                    .cancel(route, &params.session, sessions.clock().now())
            })
            .ok_or(Refusal::Retired)??;
            Ok(json!({}))
        }),
        Method::Watch => {
            match decode::<SessionParams>(body.params).and_then(|params| {
                bind.while_live(&routes.0, || {
                    sessions
                        .registry()
                        .watch(route, &params.session, header.corr)
                })
                .ok_or(Refusal::Retired)?
            }) {
                Ok(watch) => {
                    tokio::spawn(serve_watch(writer, routes, header, watch));
                    return;
                }
                Err(error) => Err(error),
            }
        }
    };
    tokio::spawn(send_reply(
        writer,
        routes,
        header,
        reply.map(wrap_result).unwrap_or_else(Refusal::body),
    ));
}

fn decode<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, Refusal> {
    // A JSON array can deserialize as a serde struct; these wire methods take objects.
    if !params.is_object() {
        return Err(Refusal::InvalidParams);
    }
    serde_json::from_value(params).map_err(|_| Refusal::InvalidParams)
}

enum KeySettings {
    Gateway {
        provider_id: String,
        settings: GatewaySettings,
    },
    RegisteredDefaults {
        media: Option<bool>,
    },
}

struct KeyCreate {
    id: String,
    key: SecretString,
    settings: KeySettings,
}

impl KeyCreate {
    fn gateway(params: Value) -> Result<Self, Value> {
        let params: GatewayCreateParams = decode(params).map_err(|_| invalid_key_params())?;
        let auth: GatewayAuthParams = decode(params.auth).map_err(|_| invalid_key_params())?;
        // The validator splits a provider id at its first marker. Do not let a
        // caller put that marker inside the vendor and move the name boundary.
        if params.vendor.contains("-gw-") {
            return Err(gateway_refusal(GatewaySettingsRule::ProviderId));
        }
        let provider_id = format!("{}-gw-{}", params.vendor, params.name);
        let mut headers: Vec<_> = params
            .headers
            .into_iter()
            .map(|(name, value)| GatewayHeader::normalized(&name, &value))
            .collect();
        sort_gateway_headers(&mut headers);
        let settings = GatewaySettings {
            base_url: normalize_gateway_base_url(&params.base_url),
            auth: GatewayAuth {
                header: normalize_gateway_header_name(&auth.header),
                scheme: auth.scheme,
            },
            headers,
        };
        Ok(Self {
            id: format!("apikey:{provider_id}"),
            key: params.key,
            settings: KeySettings::Gateway {
                provider_id,
                settings,
            },
        })
    }

    fn named(params: Value) -> Result<Self, Value> {
        let params: ApiKeyCreateParams = decode(params).map_err(|_| invalid_key_params())?;
        let id = login_shared::api_key_id(&params.name).map_err(|message| {
            json!({"error":{"code":"invalid_name", "class":"permanent", "message":message}})
        })?;
        if params
            .name
            .split(':')
            .next()
            .is_some_and(|service| service.contains("-gw-"))
        {
            return Err(json!({"error":{"code":"gateway_name", "class":"permanent"}}));
        }
        if let Some(provider) = api_key_provider_for_credential(&id) {
            return Err(json!({"error":{
                "code":"catalog_provider", "class":"permanent", "login_id":provider.default_id,
            }}));
        }
        Ok(Self {
            id,
            key: params.key,
            settings: KeySettings::RegisteredDefaults {
                media: params.media,
            },
        })
    }

    fn store(self, store: &EncryptedStore, actor: &str) -> Result<Value, StoreOpError> {
        let record = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "login",
            self.key.expose().trim().as_bytes().to_vec(),
            None,
        );
        let ctx = AuditCtx::route_admin(AuditOp::Put, actor);
        let (incarnation, media_dropped) = match self.settings {
            KeySettings::Gateway {
                provider_id,
                settings,
            } => (
                store.gateway_create_audited(
                    &self.id,
                    &record,
                    &settings,
                    &[provider_id],
                    ctx,
                    ApprovalGuard::EXEMPT,
                )?,
                false,
            ),
            KeySettings::RegisteredDefaults { media } => store
                .create_with_registered_defaults_audited(
                    &self.id,
                    &record,
                    ctx,
                    media,
                    ApprovalGuard::EXEMPT,
                )?,
        };
        Ok(key_created_reply(&self.id, &incarnation, media_dropped))
    }
}

pub(crate) fn key_created_reply(id: &str, incarnation: &str, media_dropped: bool) -> Value {
    let mut reply = json!({"id": id, "incarnation": incarnation});
    if media_dropped {
        reply["media_dropped"] = json!(true);
    }
    reply
}

fn invalid_key_params() -> Value {
    json!({"error":{
        "code":"invalid_params", "class":"permanent", "message":"The key creation parameters are invalid.",
    }})
}

fn gateway_refusal(rule: GatewaySettingsRule) -> Value {
    json!({"error":{"code":"invalid_gateway_settings", "class":"permanent", "rule":rule.as_str()}})
}

async fn create_key(
    method: Method,
    params: Value,
    admin: &AdminSurface,
    routes: &RouteEpochs,
    bind: OperatorBind,
) -> Value {
    let request = match method {
        Method::GatewayCreate => KeyCreate::gateway(params),
        Method::ApiKeyCreate => KeyCreate::named(params),
        _ => Err(invalid_key_params()),
    };
    let request = match request {
        Ok(request) => request,
        Err(reply) => return wrap_result(reply),
    };
    if request.key.expose().trim().is_empty() {
        return wrap_result(json!({"error":{
            "code":"empty_key", "class":"permanent", "message":"Enter the API key.",
        }}));
    }
    let engine = admin.login_engine();
    let guard = engine.acquire_admin_lock(&request.id).await;
    let store = Arc::clone(engine.store());
    let actor = bind.actor();
    let worker = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let id = request.id.clone();
            request
                .store(&store, actor)
                .map_err(|error| store.name_shared_copy(&id, error))
        })
    });
    let Some(worker) = worker else {
        return uniform_not_found();
    };
    let mut reply = match worker.await {
        Ok(Ok(reply)) => reply,
        Ok(Err(StoreOpError::InvalidGatewaySettings { rule })) => gateway_refusal(rule),
        Ok(Err(error)) => store_refusal(&error),
        Err(_) => json!({"error":{"code":"store_error", "class":"transient"}}),
    };
    if matches!(method, Method::GatewayCreate) {
        crate::catalog_copy::note_created_gateway(admin.home().outbound(), &mut reply).await;
    }
    wrap_result(reply)
}

/// The record that this vault holds under `id`, or `None` when the id is free. Nobody can
/// sign in here to a login that lives on another computer, so that is refused before the
/// person is asked for anything.
fn held_login(store: &EncryptedStore, id: &str) -> Result<Option<RecordMeta>, Refusal> {
    match store.meta(id) {
        Ok(meta) => Ok(Some(meta)),
        Err(StoreOpError::NotFound) => match store.shared_copy(id) {
            Ok(None) => Ok(None),
            Ok(Some(copy)) => Err(Refusal::SharedCopy(Box::new(copy))),
            Err(_) => Err(Refusal::StartFailed),
        },
        Err(_) => Err(Refusal::StartFailed),
    }
}

/// The provider for `login.start` without one: signing in again to the existing
/// record `id`. Only a replacing start may omit the provider, and the record must
/// exist. The provider is the key of the one catalog entry, among login and API-key
/// entries, that `id` belongs to; no match or several matches cannot be resolved.
async fn provider_for_record(
    params: &StartParams,
    admin: &Arc<AdminSurface>,
) -> Result<String, Refusal> {
    let (Some(id), Some(true)) = (params.id.clone(), params.replace) else {
        return Err(Refusal::InvalidParams);
    };
    let store = Arc::clone(admin.login_engine().store());
    let lookup = id.clone();
    match tokio::task::spawn_blocking(move || held_login(&store, &lookup)).await {
        Ok(Ok(Some(_))) => {}
        Ok(Ok(None)) => return Err(Refusal::NotFound),
        Ok(Err(refusal)) => return Err(refusal),
        Err(_) => return Err(Refusal::StartFailed),
    }
    let mut keys = LOGIN_PROVIDERS
        .iter()
        .filter(|entry| login_id_is_valid(entry.default_id, &id))
        .map(|entry| entry.key)
        .chain(
            API_KEY_PROVIDERS
                .iter()
                .filter(|entry| login_id_is_valid(entry.default_id, &id))
                .map(|entry| entry.key),
        );
    match (keys.next(), keys.next()) {
        (Some(key), None) => Ok(key.to_owned()),
        _ => Err(Refusal::ProviderRequired),
    }
}

/// Whether the provider has a sign-in of its own kind, which only `ck auth login` can do.
fn proprietary(provider: &str) -> bool {
    matches!(provider, "cursor" | "devin" | "snowflake" | "digitalocean")
}

/// The `provider` with which `login.start` offers a new sign-in under `id`, for a login that
/// `refresh_adapter` renewed. `None` if an app can't start one.
pub(crate) fn provider_to_start(id: &str, refresh_adapter: &str) -> Option<&'static str> {
    let provider = credentials_core::health::sign_in_provider(id, refresh_adapter)?;
    let startable = !proprietary(provider.key)
        && new_sign_in_offered(provider.default_id)
        && login_shared::labelled_login_id_is_valid(provider.default_id, id);
    startable.then_some(provider.key)
}

#[cfg(test)]
pub(crate) fn providers() -> Value {
    providers_with_media_choice(MediaKeysForNewKeys::Automatic)
}

pub(crate) async fn providers_for_store(store: Arc<EncryptedStore>) -> Value {
    let setting = tokio::task::spawn_blocking(move || {
        store.advisory_safety_settings().media_keys_for_new_keys
    })
    .await
    .unwrap_or(MediaKeysForNewKeys::Ask);
    providers_with_media_choice(setting)
}

pub(crate) fn advertise_media_choice(
    mut row: Value,
    categories: &[CredentialCategory],
    setting: MediaKeysForNewKeys,
) -> Value {
    if setting == MediaKeysForNewKeys::Ask
        && categories.contains(&CredentialCategory::MediaProvider)
    {
        row["media_choice"] = json!(true);
    }
    row
}

/// The `login.providers` reply, sorted by id. Token-key entries use `key.create`;
/// the other entries can start with their own provider key and default id.
///
/// Each login or API-key entry is probed with `resolve`, so the list cannot offer
/// an entry the start would refuse. An entry is listed only when the probe selects that
/// entry itself in its own kind of session (a key session for an API-key entry, a
/// browser or device login for a login entry); a provider key both tables share must
/// not list one table's entry because the other table's resolved.
pub(crate) fn providers_with_media_choice(setting: MediaKeysForNewKeys) -> Value {
    let sessions = LoginSessions::default();
    let probe = |provider: &str, id: &str, account_id: Option<String>| {
        StartParams {
            provider: Some(provider.to_owned()),
            id: Some(id.to_owned()),
            resource: None,
            replace: Some(false),
            replace_account: None,
            items: None,
            connect_ref: None,
            media: None,
            device: None,
            account_id,
            client_id: None,
            client_secret: None,
            scopes: None,
        }
        .resolve("catalog", &sessions)
        .ok()
        .map(|(_, selection)| selection)
    };
    let mut rows = Vec::new();
    // The tables are `const`s, so an entry's address is not a stable identity across
    // crates; an entry is its key with its default id.
    for entry in LOGIN_PROVIDERS
        .iter()
        .filter(|entry| new_sign_in_offered(entry.default_id))
    {
        let own = (entry.key, entry.default_id);
        let resource_required = matches!(entry.exchange, ExchangeWire::GenericMcp);
        let mode = match probe(entry.key, entry.default_id, None) {
            _ if resource_required => "browser",
            Some(Selection::Browser(wire, None, _)) if (wire.key, wire.default_id) == own => {
                "browser"
            }
            Some(Selection::Device(wire, _)) if (wire.key, wire.default_id) == own => "device",
            _ => continue,
        };
        let mut row = json!({
            "id": entry.default_id,
            "provider": entry.key,
            "display_name": entry.connector_display_name.unwrap_or(entry.key),
            "mode": mode,
            "device_option": mode == "browser" && entry.device.is_some(),
            "account_id": "none",
        });
        if resource_required {
            row["resource_required"] = json!(true);
        }
        if entry.own_client {
            row["client"] = json!("own");
        }
        if let Some(warning) = sign_in_warning(entry.default_id) {
            row["warning"] = json!(warning);
        }
        rows.push(row);
    }
    for entry in API_KEY_PROVIDERS {
        // The probe supplies an account id the prompt accepts; resolve refuses a
        // prompted entry without one.
        let account_id = entry.account_id_prompt.map(|prompt| match prompt.format {
            AccountIdFormat::LowerHex32 => "0".repeat(32),
        });
        let required = account_id.is_some();
        match probe(entry.key, entry.default_id, account_id) {
            Some(Selection::Key(row, _))
                if (row.key, row.default_id) == (entry.key, entry.default_id) => {}
            _ => continue,
        }
        let mut row = json!({
                "id": entry.default_id,
                "provider": entry.key,
                "display_name": entry.display_name,
                "mode": "key",
                "device_option": false,
                "account_id": if required { "required" } else { "none" },
        });
        if let Some(page) = entry.key_page() {
            row["key_url"] = json!(page);
        }
        if let Some(note) = entry.note() {
            row["note"] = json!(note);
        }
        rows.push(advertise_media_choice(row, entry.categories, setting));
    }
    rows.extend(token_key_create::provider_rows(setting));
    rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    json!({
        "providers": rows,
        "gateway": {"kinds": GATEWAY_KINDS, "vendors": gateway_login_vendors()},
    })
}

/// The sample sets published before plan warnings keep their bytes: this takes the
/// `warning`, `key_url` and `note` members out of a live list, and puts Gemini CLI's row back while
/// the list leaves it out. The live list has its own tests and the newer `login-warning-v1` sample.
#[cfg(test)]
pub(crate) fn as_published_before_plan_warnings(rows: &mut Vec<Value>) {
    let mut warned = 0;
    for row in rows.iter_mut() {
        warned += usize::from(row.as_object_mut().unwrap().remove("warning").is_some());
        row.as_object_mut().unwrap().remove("key_url");
        row.as_object_mut().unwrap().remove("note");
    }
    assert!(warned > 0, "a live list carries plan warnings");
    if !new_sign_in_offered("oauth:google") {
        rows.push(json!({
            "id": "oauth:google", "provider": "google", "display_name": "Gemini",
            "mode": "browser", "device_option": false, "account_id": "none",
        }));
    }
    rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
}

fn mcp_start_refusal(error: mcp::GenericLoginError) -> Refusal {
    match error {
        mcp::GenericLoginError::Discovery(error) => Refusal::McpDiscovery(error),
        mcp::GenericLoginError::Registration(LoginError::RegistrationRefused(_)) => {
            Refusal::RegistrationRefused
        }
        mcp::GenericLoginError::Registration(_) | mcp::GenericLoginError::DocumentUnavailable => {
            Refusal::StartFailed
        }
        mcp::GenericLoginError::DocumentChanged { received_sha256 } => {
            tracing::warn!(target: "ck_claustrum::login_daemon", %received_sha256, "MCP client document changed unexpectedly");
            Refusal::McpClientDocumentChanged
        }
    }
}

async fn start(
    params: Value,
    admin: &Arc<AdminSurface>,
    routes: &Arc<RouteEpochs>,
    bind: OperatorBind,
    route: Route,
) -> Result<Value, Refusal> {
    let sessions = &routes.3;
    let mut params = decode::<StartParams>(params)?;
    if params.resource.is_some()
        && params
            .provider
            .as_deref()
            .is_some_and(|p| p != mcp::GENERIC_ADAPTER_NAME)
    {
        return Err(Refusal::InvalidParams);
    }
    if token_key_create::uses_key_create(params.provider.as_deref(), params.id.as_deref()) {
        return Err(Refusal::UseKeyCreate);
    }
    if params.replace.is_none()
        || params
            .connect_ref
            .as_deref()
            .is_some_and(|reference| params.replace == Some(true) || !valid_connect_ref(reference))
    {
        return Err(Refusal::InvalidParams);
    }
    let by_id = params.provider.is_none();
    if by_id {
        params.provider = Some(provider_for_record(&params, admin).await?);
    }
    let (target, selection) =
        params
            .resolve(bind.actor(), sessions)
            .map_err(|refusal| match refusal {
                // An id whose only catalog entry the daemon cannot sign in to still needs
                // the caller to name a provider it can.
                Refusal::ProviderUnknown | Refusal::ProviderUnsupported if by_id => {
                    Refusal::ProviderRequired
                }
                refusal => refusal,
            })?;
    let store = Arc::clone(admin.login_engine().store());
    if matches!(selection, Selection::Browser(..) | Selection::Device(..)) {
        let store = Arc::clone(&store);
        tokio::task::spawn_blocking(move || store.check_provider_sign_in_start())
            .await
            .map_err(|_| Refusal::StartFailed)?
            .map_err(|error| match error {
                StoreOpError::ReplacementLoginBlocked(block) => {
                    Refusal::ReplacementLoginBlocked(block)
                }
                _ => Refusal::StartFailed,
            })?;
    }
    if let Some(reference) = target.connect_ref.clone() {
        let store = Arc::clone(&store);
        let id = target.id.clone();
        let bound = tokio::task::spawn_blocking(move || {
            store.login_key_connect_ref_bound(PROVIDER_CATALOG, &id, &reference)
        })
        .await
        .map_err(|_| Refusal::StartFailed)?
        .map_err(|_| Refusal::StartFailed)?;
        if bound {
            return Err(Refusal::ConnectRefBound);
        }
    }
    let (key, mut abort) = bind
        .while_live(&routes.0, || {
            sessions.registry().reserve(route, || sessions.draw())
        })
        .ok_or(Refusal::Retired)??;
    let reservation = StartReservation {
        routes: Arc::clone(routes),
        key,
    };
    let key = &reservation.key;

    let id = target.id.clone();
    let resource = match &selection {
        Selection::Browser(_, Some(mcp), _) => Some(mcp.resource.as_str()),
        _ => None,
    };
    let existing = tokio::select! {
        biased;
        _ = abort.changed() => return Err(Refusal::Retired),
        result = tokio::task::spawn_blocking({ let store = Arc::clone(&store); move || held_login(&store, &id) }) => {
            let held = result.map_err(|_| Refusal::StartFailed)??;
            if resource.is_some()
                && held.as_ref().is_some_and(|meta| meta.resource.as_deref() != resource)
            {
                return Err(Refusal::IdInUse);
            }
            held
        }
    };
    if existing.is_some() && !target.replace {
        return Err(Refusal::Exists);
    }

    match selection {
        Selection::Key(row, account) => {
            if target.replace {
                let id = target.id.clone();
                let items = target.items.clone();
                tokio::select! {
                    biased;
                    _ = abort.changed() => return Err(Refusal::Retired),
                    result = tokio::task::spawn_blocking(move || store.check_credential_sync_change(&id, items.as_deref())) => {
                        result.map_err(|_| Refusal::StartFailed)?.map_err(|error| match error {
                            StoreOpError::SyncChangeStale => Refusal::NotFound,
                            StoreOpError::SyncChangeOutdated => Refusal::StatementOutdated,
                            StoreOpError::SyncUpdateNeeded => Refusal::SyncUpdateNeeded,
                            StoreOpError::SyncConflictUnresolved { .. } => Refusal::SyncConflictUnresolved,
                            _ => Refusal::StartFailed,
                        })?;
                    }
                }
            }
            let deadline = sessions.clock().now() + SESSION_LIFETIME;
            bind.while_live(&routes.0, || {
                sessions.registry().publish(
                    key,
                    target,
                    InputMode::Key(row, account),
                    Some(deadline),
                    None,
                )
            })
            .flatten()
            .ok_or(Refusal::Retired)?;
            tokio::spawn(expire(Arc::clone(routes), key.clone(), abort, deadline));
            Ok(json!({"session": key.id, "mode": "key"}))
        }
        Selection::Browser(wire, mcp, own_client_input) => {
            let (resource, more_scopes) =
                mcp.map_or((None, None), |mcp| (Some(mcp.resource), mcp.more_scopes));
            let more = match (more_scopes, existing.as_ref()) {
                (Some(added), Some(meta)) => Some(MoreAccess {
                    granted: meta.mcp_granted_scopes.clone(),
                    added,
                }),
                // The sign-in to add to was removed; answer like signing in again by id.
                (Some(_), None) => return Err(Refusal::NotFound),
                (None, _) => None,
            };
            let mcp_target = match (wire.exchange, resource.as_ref()) {
                (ExchangeWire::HostedMcp(profile), _) => Some(McpTarget::Hosted(profile)),
                (ExchangeWire::GenericMcp, Some(resource)) => {
                    Some(McpTarget::Generic(resource, more.as_ref()))
                }
                _ => None,
            };
            let (reply, deadline, path) = if let Some(input) = own_client_input {
                // A replacement that omits the client asks to reuse the sealed one. With
                // no record there is nothing to sign in to again (the account was removed),
                // so answer like signing in again by id rather than asking for a client.
                if target.replace && existing.is_none() && input.client.is_none() {
                    return Err(Refusal::NotFound);
                }
                let previous = existing
                    .as_ref()
                    .map(|meta| meta.own_client.as_ref().ok_or(Refusal::IdInUse))
                    .transpose()?;
                let stored_client = if previous.is_some() && input.client.is_none() {
                    let id = target.id.clone();
                    let provider = input.provider;
                    Some(tokio::select! {
                        biased;
                        _ = abort.changed() => return Err(Refusal::Retired),
                        result = crate::blocking_task(move || store.own_client_login_client(&id, provider)) => {
                            result.map_err(|_| Refusal::StartFailed)?.map_err(|error| match error {
                                StoreOpError::OwnClientIdInUse => Refusal::IdInUse,
                                _ => Refusal::StartFailed,
                            })?
                        }
                    })
                } else {
                    None
                };
                let sign_in = OwnClientSignIn::new(
                    input.provider,
                    input.client,
                    &input.scopes,
                    previous.map(|meta| meta.scopes.as_slice()),
                    stored_client,
                )
                .map_err(|error| match error {
                    OwnClientError::ScopeNotAllowed => Refusal::ScopeNotAllowed(input.provider),
                    _ => Refusal::InvalidParams,
                })?;
                bind.while_live(&routes.0, || {
                    start_own_client_browser(sessions, key, target, wire, sign_in)
                })
                .ok_or(Refusal::Retired)??
            } else if let Some(mcp_target) = mcp_target {
                let listener = bind
                    .while_live(&routes.0, || sessions.bind(wire.redirect_uri))
                    .ok_or(Refusal::Retired)?
                    .ok_or(Refusal::PortBusy)?;
                let addr = listener.local_addr().map_err(|_| Refusal::StartFailed)?;
                let pkce = generate_pkce().map_err(|_| Refusal::StartFailed)?;
                let verifier = pkce.verifier.into();
                let state = generate_state().map_err(|_| Refusal::StartFailed)?;
                let clock = sessions.clock();
                let http = sessions.transport()?;
                let plan = tokio::select! {
                    biased;
                    _ = abort.changed() => return Err(Refusal::Retired),
                    _ = clock.sleep_until(clock.now() + LOGIN_START_LIMIT) => return Err(Refusal::StartFailed),
                    result = login_shared::plan_mcp_login_wire(wire, mcp_target, Some(addr), &pkce.challenge, &state, http.as_ref()) => result.map_err(mcp_start_refusal)?,
                };
                let browser = Browser {
                    wire: *wire,
                    plan,
                    state,
                    verifier,
                    challenge: pkce.challenge,
                    own_client: None,
                    google: None,
                };
                bind.while_live(&routes.0, || {
                    publish_browser(sessions, key, target, browser, Some(listener))
                })
                .ok_or(Refusal::Retired)??
            } else {
                bind.while_live(&routes.0, || start_browser(sessions, key, target, wire))
                    .ok_or(Refusal::Retired)??
            };
            if let Some(path) = path {
                tokio::spawn(listen(
                    Arc::clone(routes),
                    Arc::clone(admin),
                    key.clone(),
                    abort.clone(),
                    path,
                ));
            }
            tokio::spawn(expire(Arc::clone(routes), key.clone(), abort, deadline));
            Ok(reply)
        }
        Selection::Device(wire, kind) => {
            let clock = sessions.clock();
            let http = sessions.transport()?;
            let data_dir = match (kind, admin.login_data_dir()) {
                (DeviceKind::Kimi, None) => return Err(Refusal::StartFailed),
                (_, path) => path.unwrap_or_else(|| std::path::Path::new("")),
            };
            let deadline = clock.now() + LOGIN_START_LIMIT;
            let authorization = {
                let stopped = abort.clone();
                let aborted = || stopped.has_changed().is_err();
                tokio::select! {
                    biased;
                    _ = abort.changed() => return Err(Refusal::Retired),
                    _ = clock.sleep_until(deadline) => return Err(Refusal::ProviderError),
                    result = login_shared::authorize_device(http.as_ref(), kind, data_dir, clock, &aborted) => result.map_err(|_| Refusal::ProviderError)?,
                }
            };
            if clock.now() >= deadline || authorization.verification_uri.trim().is_empty() {
                return Err(Refusal::ProviderError);
            }
            let mut reply = json!({"session": key.id, "mode": "device", "url": authorization.verification_uri, "user_code": authorization.user_code});
            if let Some(url) = &authorization.verification_uri_complete {
                reply["url_complete"] = json!(url);
            }
            bind.while_live(&routes.0, || {
                sessions
                    .registry()
                    .publish(key, target, InputMode::Device, None, None)
            })
            .flatten()
            .ok_or(Refusal::Retired)?;
            tokio::spawn(poll_device(
                Arc::clone(routes),
                Arc::clone(admin),
                key.clone(),
                abort,
                (wire, kind),
                http,
                authorization,
            ));
            Ok(reply)
        }
    }
}

fn start_own_client_browser(
    sessions: &LoginSessions,
    key: &SessionKey,
    target: Target,
    wire: &'static LoginProvider,
    sign_in: OwnClientSignIn,
) -> Result<(Value, Instant, Option<String>), Refusal> {
    let listener = sessions.bind(wire.redirect_uri).ok_or(Refusal::PortBusy)?;
    let port = listener
        .local_addr()
        .map_err(|_| Refusal::StartFailed)?
        .port();
    let redirect = login_shared::bound_redirect(wire.redirect_uri, port);
    let pkce = generate_pkce().map_err(|_| Refusal::StartFailed)?;
    let state = generate_state().map_err(|_| Refusal::StartFailed)?;
    let plan = login_shared::plan_own_client_login_wire(
        wire,
        &sign_in,
        wire.authorize_url,
        redirect,
        &pkce.challenge,
        &state,
    )
    .map_err(|_| Refusal::StartFailed)?;
    let browser = Browser {
        wire: *wire,
        plan,
        state,
        verifier: pkce.verifier.into(),
        challenge: pkce.challenge,
        own_client: Some(sign_in),
        google: None,
    };
    publish_browser(sessions, key, target, browser, Some(listener))
}

fn start_browser(
    sessions: &LoginSessions,
    key: &SessionKey,
    target: Target,
    wire: &'static LoginProvider,
) -> Result<(Value, Instant, Option<String>), Refusal> {
    if let Some(google) = GoogleLoginProvider::parse(wire.key) {
        return start_google_browser(sessions, key, target, wire, google);
    }
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let wire = sessions.hooks.browser_wire.as_ref().unwrap_or(wire);
    let pkce = generate_pkce().map_err(|_| Refusal::StartFailed)?;
    let verifier = pkce.verifier.into();
    let state = generate_state().map_err(|_| Refusal::StartFailed)?;
    let nonce = wire
        .needs_oidc_nonce
        .then(generate_state)
        .transpose()
        .map_err(|_| Refusal::StartFailed)?;
    let mut extra = wire.extra_authorize_params.to_vec();
    if let Some(nonce) = nonce.as_deref() {
        extra.push(("nonce", nonce));
    }
    let listener = sessions.bind(wire.redirect_uri);
    if listener.is_none() && (wire.code_redirect_uri.is_none() || wire.code_paste_prompt.is_none())
    {
        return Err(Refusal::PortBusy);
    }
    let plan =
        login_shared::plan_login_wire(wire, listener.is_some(), &pkce.challenge, &state, &extra)
            .map_err(|_| Refusal::StartFailed)?;
    let browser = Browser {
        wire: *wire,
        plan,
        state,
        verifier,
        challenge: pkce.challenge,
        own_client: None,
        google: None,
    };
    publish_browser(sessions, key, target, browser, listener)
}

/// Start a Gemini CLI or Antigravity sign-in. Each Google client is registered for
/// one fixed loopback redirect and Google shows no code to paste, so the daemon
/// binds exactly that port or refuses with `login_port_busy`, as the terminal
/// sign-in does. Pasting the browser's callback URL into `login.complete` still
/// works while the listener waits.
fn start_google_browser(
    sessions: &LoginSessions,
    key: &SessionKey,
    target: Target,
    wire: &'static LoginProvider,
    google: GoogleLoginProvider,
) -> Result<(Value, Instant, Option<String>), Refusal> {
    let redirect = google.redirect_uri();
    let listener = sessions.bind(redirect).ok_or(Refusal::PortBusy)?;
    let state = generate_state().map_err(|_| Refusal::StartFailed)?;
    let plan =
        login_shared::plan_google_login_wire(google, google_login::AUTHORIZE_URL, redirect, &state)
            .map_err(|_| Refusal::StartFailed)?;
    let browser = Browser {
        wire: *wire,
        plan,
        state,
        // Google's installed-app exchange sends no PKCE verifier.
        verifier: String::new().into(),
        challenge: String::new(),
        own_client: None,
        google: Some(google),
    };
    publish_browser(sessions, key, target, browser, Some(listener))
}

fn publish_browser(
    sessions: &LoginSessions,
    key: &SessionKey,
    target: Target,
    browser: Browser,
    listener: Option<TcpListener>,
) -> Result<(Value, Instant, Option<String>), Refusal> {
    let path = listener
        .as_ref()
        .map(|_| login_shared::redirect_path(&browser.plan.redirect_uri).to_owned());
    let mode = if path.is_some() { "loopback" } else { "paste" };
    let reply = json!({"session": key.id, "mode": mode, "url": browser.plan.authorize_url});
    let deadline = sessions.clock().now() + SESSION_LIFETIME;
    sessions
        .registry()
        .publish(
            key,
            target,
            InputMode::Browser(Box::new(browser)),
            Some(deadline),
            listener,
        )
        .ok_or(Refusal::Retired)?;
    Ok((reply, deadline, path))
}

fn fail_live(routes: &RouteEpochs, key: &SessionKey, reason: &'static str) {
    fail_live_with(routes, key, failure(reason));
}

fn fail_live_with(routes: &RouteEpochs, key: &SessionKey, event: Value) {
    let (channel, epoch) = key.route;
    while_live(&routes.0, channel, epoch, || {
        routes
            .3
            .registry()
            .fail_live(key, event, routes.3.clock().now());
    });
}

async fn expire(routes: Arc<RouteEpochs>, key: SessionKey, mut abort: AbortRx, deadline: Instant) {
    tokio::select! {
        biased;
        _ = abort.changed() => {},
        _ = routes.3.clock().sleep_until(deadline) => fail_live(&routes, &key, "expired"),
    }
}

async fn poll_device(
    routes: Arc<RouteEpochs>,
    admin: Arc<AdminSurface>,
    key: SessionKey,
    mut abort: AbortRx,
    provider: (&'static LoginProvider, DeviceKind),
    http: Arc<dyn HttpTransport>,
    authorization: credentials_core::DeviceAuthorization,
) {
    let (wire, kind) = provider;
    let clock = routes.3.clock();
    let code_ends = authorization.deadline();
    let result = {
        let stopped = abort.clone();
        let aborted = || stopped.has_changed().is_err();
        // The poll itself stops when the device code ends. No timer here may stop it
        // then: an approval that came in time is redeemed with a time limit of its own,
        // and dropping the poll would throw the approval away.
        tokio::select! {
            biased;
            _ = abort.changed() => return,
            result = authorization.poll(http.as_ref(), clock, &aborted) => result,
        }
    };
    match result {
        Ok(tokens) => {
            // Some providers need one more request to turn the tokens into a login. It
            // gets the time of one request even when the code ends meanwhile.
            let deadline = code_ends.max(clock.now() + REQUEST_TIMEOUT);
            routes.3.registry().device_approved(&key, deadline);
            complete_claimed(
                routes,
                admin,
                Claimed {
                    session: key,
                    abort,
                    deadline,
                    input: ClaimedInput::Device(wire, kind, tokens, http),
                },
            )
            .await
        }
        Err(DeviceFlowError::Cancelled) => {}
        Err(DeviceFlowError::Expired(_)) => fail_live(&routes, &key, "expired"),
        Err(DeviceFlowError::ProviderDenied) => fail_live(&routes, &key, "provider_denied"),
        Err(DeviceFlowError::ProviderError(_)) => fail_live(&routes, &key, "provider_error"),
    }
}

async fn listen(
    routes: Arc<RouteEpochs>,
    admin: Arc<AdminSurface>,
    key: SessionKey,
    mut abort: AbortRx,
    path: String,
) {
    let sessions = &routes.3;
    loop {
        // Poll while borrowing the registry's listener, without retaining a socket
        // reference across the await. Cancel or commit can close the port immediately.
        let accept = std::future::poll_fn(|cx| {
            let mut registry = sessions.registry();
            let Some(Entry {
                phase: Phase::Live(live),
                ..
            }) = registry.entry(&key)
            else {
                return Poll::Ready(None);
            };
            let Some(listener) = &live.listener else {
                return Poll::Ready(None);
            };
            listener.poll_accept(cx).map(Some)
        });
        let mut stream = tokio::select! {
            biased;
            _ = abort.changed() => return,
            result = accept => match result {
                Some(Ok((stream, _))) => stream,
                Some(Err(_)) => { fail_live(&routes, &key, "provider_error"); return; }
                None => return,
            },
        };
        let request = tokio::select! {
            biased;
            _ = abort.changed() => return,
            request = login_shared::read_request_target(&mut stream) => request,
        };
        let claimed = request.and_then(|(method, target)| {
            let (request_path, query) = target.split_once('?').unwrap_or((&target, ""));
            if method != "GET" || request_path != path {
                return None;
            }
            while_live(&routes.0, key.route.0, key.route.1, || {
                let mut registry = sessions.registry();
                // A stale accept from another generation must not claim the new session.
                registry.entry(&key)?;
                registry
                    .claim_input(
                        key.route,
                        &key.id,
                        Some(query),
                        None,
                        sessions.clock().now(),
                    )
                    .ok()
            })
            .flatten()
        });
        let accepted = claimed.is_some();
        if let Some(claimed) = claimed {
            tokio::spawn(complete_claimed(
                Arc::clone(&routes),
                Arc::clone(&admin),
                claimed,
            ));
        }
        answer_browser(stream, accepted).await;
        if accepted {
            return;
        }
    }
}

async fn answer_browser(mut stream: TcpStream, accepted: bool) {
    // Reply without waiting for sign-in to finish. `write_all` handles short writes.
    let response = browser_page::response(accepted);
    let _ = stream.write_all(response.as_bytes()).await;
}

async fn complete_claimed(routes: Arc<RouteEpochs>, admin: Arc<AdminSurface>, claimed: Claimed) {
    let Claimed {
        session,
        input,
        mut abort,
        deadline,
    } = claimed;
    let too_late = match &input {
        // The approval came in time, so only the provider can have been slow.
        ClaimedInput::Device(..) => "provider_error",
        _ => "expired",
    };
    let prepared = {
        let stopped = abort.clone();
        let aborted = || stopped.has_changed().is_err() || routes.3.clock().now() >= deadline;
        tokio::select! {
            biased;
            _ = abort.changed() => return,
            _ = routes.3.clock().sleep_until(deadline) => Err(too_late.into()),
            result = prepare_record(&routes.3, input, &aborted) => result,
        }
    };
    let prepared = match prepared {
        Ok(record) => record,
        Err(error) => {
            fail_live_with(&routes, &session, error.event());
            return;
        }
    };
    let Some(target) = while_live(&routes.0, session.route.0, session.route.1, || {
        routes
            .3
            .registry()
            .claim_commit(&session, routes.3.clock().now())
    })
    .flatten() else {
        return;
    };

    // This task is daemon-owned. Losing the route does not cancel the lock wait
    // or either transaction; the registry discards the outcome on a closed route.
    let terminal = commit(&routes.3, &admin, session.route, target, prepared).await;
    routes.3.registry().finish_commit(&session, terminal);
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    if let Some(finished) = &routes.3.hooks.finished {
        finished();
    }
}

struct PreparedRecord {
    record: VaultRecord,
    key: bool,
    notes: Vec<&'static str>,
}

enum PrepareError {
    Reason(&'static str),
    OwnClient(OwnClientError),
}

impl From<&'static str> for PrepareError {
    fn from(reason: &'static str) -> Self {
        Self::Reason(reason)
    }
}

impl PrepareError {
    fn event(self) -> Value {
        match self {
            Self::Reason(reason) => failure(reason),
            Self::OwnClient(OwnClientError::ScopeNotGranted(missing)) => {
                missing_scope_event(missing)
            }
            Self::OwnClient(error) => failure(error.code()),
        }
    }
}

fn missing_scope_event(missing: Vec<String>) -> Value {
    json!({"event": "failed", "reason": "scope_not_granted", "missing_scopes": missing})
}

async fn prepare_record(
    sessions: &LoginSessions,
    input: ClaimedInput,
    aborted: &credentials_core::device_flow::DeviceAbort<'_>,
) -> Result<PreparedRecord, PrepareError> {
    if aborted() {
        return Err("cancelled".into());
    }
    let mut notes = Vec::new();
    let key = matches!(&input, ClaimedInput::Key(..));
    let record = match input {
        ClaimedInput::Denied => return Err("provider_denied".into()),
        ClaimedInput::Browser(browser, code, iss) => {
            let http = sessions.transport().map_err(|_| "provider_error")?;
            let callback = Callback {
                code: code.expose().clone(),
                state: browser.state.clone(),
                iss,
            };
            if let Some(sign_in) = browser.own_client {
                let record = sign_in
                    .exchange(
                        http.as_ref(),
                        browser.wire.token_url,
                        credentials_core::google_workspace::USERINFO_URL,
                        &browser.plan.redirect_uri,
                        &callback,
                        &browser.state,
                        browser.verifier.expose(),
                        sessions.clock().now_ms(),
                    )
                    .await
                    .map_err(PrepareError::OwnClient)?;
                return Ok(PreparedRecord { record, key, notes });
            }
            if let Some(google) = browser.google {
                let record = login_shared::google_sign_in(
                    http.as_ref(),
                    google,
                    google_login::TOKEN_URL,
                    &browser.plan,
                    &callback,
                    &browser.state,
                    sessions.clock().now_ms(),
                )
                .await
                .map_err(|error| match error {
                    // Google answers a bad, expired or reused code with a 400; the
                    // helper keeps only the status, never the provider's body.
                    login_shared::GoogleSignInError::Exchange(
                        LoginError::Status(400, _)
                        | LoginError::Unparseable
                        | LoginError::StateMismatch,
                    ) => "callback_invalid",
                    login_shared::GoogleSignInError::Exchange(_)
                    | login_shared::GoogleSignInError::Discovery(_) => "provider_error",
                })?;
                return Ok(PreparedRecord { record, key, notes });
            }
            let tokens = login_shared::exchange_code_with_pkce(
                http.as_ref(),
                &browser.wire,
                &browser.plan,
                &callback,
                &browser.state,
                (browser.verifier.expose(), &browser.challenge),
                sessions.clock().now_ms(),
            )
            .await
            .map_err(|error| match error {
                // The exchange helper returns only an allow-listed OAuth code or
                // a fixed fallback, never the provider body. An explicit grant
                // rejection (any status) or an unclassified 400 rejects the code;
                // other recognized OAuth errors and statuses are provider failures.
                LoginError::Status(status, code)
                    if code == "invalid_grant"
                        || (status == 400 && code == "provider rejected the exchange") =>
                {
                    "callback_invalid"
                }
                LoginError::Unparseable | LoginError::StateMismatch | LoginError::OtherService => {
                    "callback_invalid"
                }
                _ => "provider_error",
            })?;
            if aborted() {
                return Err("cancelled".into());
            }
            let login_shared::BrowserRecord {
                mut record,
                long_lived_not_granted,
                ..
            } = login_shared::browser_record(&browser.wire, &browser.plan, tokens);
            if login_shared::browser_plan_unavailable(http.as_ref(), &browser.wire, &mut record)
                .await
            {
                notes.push("plan_unavailable");
            }
            if long_lived_not_granted {
                notes.push("long_lived_not_granted");
            }
            record
        }
        ClaimedInput::Key(row, account, secret) => {
            let key = row
                .key_for_storage(secret.expose())
                .map_err(|_| "key_rejected")?;
            // The D-ID pair rule above already refuses empty input. A pasted key that
            // is empty or only whitespace must not reach the probe below: refuse it
            // here, before any request carrying it is made.
            if key.trim().is_empty() {
                return Err("key_rejected".into());
            }
            if matches!(row.validation, KeyValidation::Unvalidated { .. }) {
                notes.push("key_unvalidated");
            } else {
                let http = sessions.transport().map_err(|_| "provider_error")?;
                match login_shared::probe_api_key(
                    http.as_ref(),
                    row,
                    key.as_ref(),
                    account.as_deref(),
                )
                .await
                {
                    ValidationOutcome::Invalid(_) => return Err("key_rejected".into()),
                    ValidationOutcome::Warning(_) => notes.push("key_check_incomplete"),
                    ValidationOutcome::Unchecked(_) => notes.push("key_unchecked"),
                    ValidationOutcome::Valid => {}
                }
            }
            login_shared::api_key_record(key.into_owned(), account)
        }
        ClaimedInput::Device(wire, kind, tokens, http) => {
            login_shared::device_record(wire, kind, tokens, http.as_ref(), aborted)
                .await
                .map_err(|_| "provider_error")?
                .record
        }
    };
    Ok(PreparedRecord { record, key, notes })
}

async fn commit(
    sessions: &LoginSessions,
    admin: &AdminSurface,
    route: Route,
    target: Target,
    record: PreparedRecord,
) -> Value {
    #[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
    let _ = sessions;
    let engine = admin.login_engine();
    let (record, flow_pins) = if target.replace && record.key {
        let store = Arc::clone(engine.store());
        let id = target.id.clone();
        let Ok(Ok((record, plan))) = crate::blocking_task(move || {
            let plan = store.plan_flow_pin_carry(&id, Some(&record.record))?;
            Ok::<_, StoreOpError>((record, plan))
        })
        .await
        else {
            return failure("store_error");
        };
        let plan =
            confirm_flow_pin_carry(admin.desktop_confirmation(), route, "login.complete", plan)
                .await;
        (record, plan)
    } else {
        (record, None)
    };
    let lock = engine.acquire_admin_lock(&target.id);
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let lock = async {
        let mut lock = std::pin::pin!(lock);
        let mut waiting = sessions.hooks.lock_waiting.as_ref();
        std::future::poll_fn(|cx| {
            let poll = std::future::Future::poll(lock.as_mut(), cx);
            if poll.is_pending() {
                if let Some(waiting) = waiting.take() {
                    waiting();
                }
            }
            poll
        })
        .await
    };
    let guard = lock.await;
    let store = Arc::clone(engine.store());
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let deposited = sessions.hooks.deposited.clone();
    crate::blocking_task(move || {
        let _guard = guard;
        commit_locked(
            &store,
            target,
            record,
            flow_pins.as_ref(),
            #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
            deposited.as_deref(),
        )
    })
    .await
    .unwrap_or_else(|_| failure("store_error"))
}

fn commit_locked(
    store: &EncryptedStore,
    target: Target,
    prepared: PreparedRecord,
    flow_pins: Option<&FlowPinCarryPlan>,
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))] deposited: Option<
        &DepositHook,
    >,
) -> Value {
    let Target {
        id,
        replace,
        items,
        connect_ref,
        media,
        keep_granted_scopes,
        replace_account,
        actor,
    } = target;
    let PreparedRecord {
        record,
        key,
        mut notes,
    } = prepared;
    let Ok(ids) = login_shared::deposit_provider_ids(
        &id,
        Vec::new(),
        || store.registered_providers().unwrap_or_default(),
        || {
            store
                .meta(&id)
                .is_ok_and(|meta| !meta.provider_ids.is_empty())
        },
    ) else {
        return failure("store_error");
    };
    let audit = match (key, replace) {
        (false, _) => AdminAuditOp::Login,
        (true, false) => AdminAuditOp::Put,
        (true, true) => AdminAuditOp::Overwrite,
    };
    let mode = if replace {
        StoreMode::ReplaceUnconditional
    } else {
        StoreMode::Create
    };
    let mut identity = None;
    let mut pin_report = [None, None];
    let result = (|| {
        identity = if let Some(reference) = connect_ref.as_deref() {
            let (sealed_identity, media_dropped) = store
                .create_login_key_with_connect_ref(
                    PROVIDER_CATALOG,
                    &id,
                    &record,
                    reference,
                    actor,
                    media,
                    ApprovalGuard::EXEMPT,
                )
                .map_err(|error| DepositError::Store(AdminApplyError::Store(error)))?;
            if media_dropped {
                notes.push("media_dropped");
            }
            Some(sealed_identity)
        } else if key && replace {
            let (sealed_identity, pins) = store
                .replace_login_key_reviewed(&id, &record, actor, items.as_deref(), &ids, flow_pins)
                .map_err(|error| DepositError::Store(AdminApplyError::Store(error)))?;
            let mut result = json!({});
            pins.report(&mut result);
            pin_report = [
                result.get("automations_kept").cloned(),
                result.get("automations_waiting").cloned(),
            ];
            Some(sealed_identity)
        } else {
            let op = match (media, &mode) {
                (Some(media), StoreMode::Create) => AdminOpBody::StoreWithMediaChoice {
                    this_computer_only: None,
                    items: None,
                    v: ADMIN_OP_SCHEMA_V2,
                    id: id.clone(),
                    record: Box::new(record),
                    audit_op: audit,
                    mode,
                    media,
                },
                _ => login_shared::store_op(&id, record, audit, mode),
            };
            let mut op = if keep_granted_scopes {
                login_shared::keep_granted_scopes(op)
            } else {
                op
            };
            if replace_account {
                login_shared::replace_account(&mut op);
            }
            let (result, sealed_identity) = apply_unlocked_with_deposit_identity(
                store,
                op,
                actor,
                ApprovalContext::Exempt,
                flow_pins,
            )
            .map_err(DepositError::Store)?;
            pin_report = [
                result.get("automations_kept").cloned(),
                result.get("automations_waiting").cloned(),
            ];
            if result["media_dropped"] == true {
                notes.push("media_dropped");
            }
            sealed_identity
        };
        if identity.is_some() {
            #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
            if let Some(deposited) = deposited {
                deposited(store);
            }
        }
        if key {
            // Replacement assigned the defaults in its guarded write. A create
            // still initializes them after the new record and any flow binding.
            if !replace && !ids.is_empty() {
                use credentials_core::{
                    audit::{AuditCtx, AuditOp},
                    store::SetProvidersMode,
                };
                store
                    .set_providers_audited(
                        &id,
                        SetProvidersMode::Add,
                        &ids,
                        AuditCtx::route_admin(AuditOp::SetProviders, actor),
                    )
                    .map_err(|error| DepositError::SetProviders(AdminApplyError::Store(error)))?;
            }
            return Ok(());
        }
        login_shared::set_deposit_providers(&id, &ids, |op| {
            apply_unlocked_with_deposit_identity(store, op, actor, ApprovalContext::Exempt, None)
                .map(|(result, _)| result)
        })
    })();
    match result {
        Err(DepositError::Store(AdminApplyError::Store(
            StoreOpError::McpIdInUse | StoreOpError::OwnClientIdInUse,
        ))) => return failure("id_in_use"),
        Err(DepositError::Store(AdminApplyError::Store(
            StoreOpError::OwnClientScopeNotGranted(missing)
            | StoreOpError::McpScopeNotGranted(missing),
        ))) => {
            return missing_scope_event(missing);
        }
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::AccountChanged(change)))) => {
            return account_changed(&change)
        }
        Err(DepositError::Store(AdminApplyError::Store(
            StoreOpError::NeedsReauth | StoreOpError::ReplacementLoginBlocked(_),
        ))) => return failure("needs_reauth"),
        Err(DepositError::Store(AdminApplyError::Store(
            error @ (StoreOpError::OwnClientClientMismatch
            | StoreOpError::OwnClientRefreshTokenMissing
            | StoreOpError::OwnClientIdentityMissing),
        ))) => return failure(error.wire_code().expect("sign-in refusals have codes")),
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::AlreadyExists))) => {
            return failure("exists")
        }
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::ConnectRefBound))) => {
            return failure("connect_ref_bound")
        }
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::KindMismatch { .. }))) => {
            return failure("kind_mismatch")
        }
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::SyncChangeStale))) => {
            return failure("not_found")
        }
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::SyncChangeOutdated))) => {
            // Only a key-mode replacement has a form that carries `items`. A browser
            // sign-in cannot send a reviewed set, so updating the client would not
            // help; it keeps the uniform `not_found`.
            return failure(if key && replace {
                "statement_outdated"
            } else {
                "not_found"
            });
        }
        Err(DepositError::Store(AdminApplyError::Store(
            StoreOpError::SyncConflictUnresolved { .. },
        ))) => return failure("sync_conflict_unresolved"),
        Err(DepositError::Store(AdminApplyError::Store(StoreOpError::SyncUpdateNeeded))) => {
            let mut event = failure("sync_update_needed");
            event["causes"] = app_causes::login_sync_update_needed(!key);
            return event;
        }
        Err(DepositError::Store(_)) => return store_failure(store, &id),
        Err(DepositError::SetProviders(_)) => notes.push("provider_ids_failed"),
        Ok(_)
            if ids.is_empty()
                && store.meta(&id).is_ok_and(|meta| {
                    meta.provider_ids.is_empty()
                        && meta
                            .categories
                            .iter()
                            .any(|category| category == "llm-provider")
                }) =>
        {
            notes.push("no_provider_ids")
        }
        Ok(_) => {}
    }
    let mut reply = json!({"event": "done", "id": id, "identity": identity.unwrap_or_default(), "notes": notes});
    for (field, value) in ["automations_kept", "automations_waiting"]
        .into_iter()
        .zip(pin_report)
    {
        if let Some(value) = value {
            reply[field] = value;
        }
    }
    reply
}

async fn send_reply(
    writer: mpsc::Sender<Frame>,
    routes: Arc<RouteEpochs>,
    header: EnvelopeHeader,
    body: Value,
) -> Result<(), ModuleError> {
    enqueue(&writer, &routes, header, route_result_frame(header, body)?).await;
    Ok(())
}

async fn enqueue(
    writer: &mpsc::Sender<Frame>,
    routes: &RouteEpochs,
    header: EnvelopeHeader,
    frame: Frame,
) -> bool {
    if !routes.matches(header.channel, header.epoch) {
        return false;
    }
    let Ok(permit) = writer.reserve().await else {
        return false;
    };
    while_live(&routes.0, header.channel, header.epoch, || {
        permit.send(frame)
    })
    .is_some()
}

async fn serve_watch(
    writer: mpsc::Sender<Frame>,
    routes: Arc<RouteEpochs>,
    header: EnvelopeHeader,
    watch: Watch,
) -> Result<(), ModuleError> {
    let send = |ty, body| {
        let writer = &writer;
        let routes = &routes;
        async move {
            let frame = Frame::build_with_version(
                header.ver,
                ty,
                Flags::new(false, Priority::Interactive, false),
                header.channel,
                header.epoch,
                header.corr,
                body,
            )
            .map_err(|error| ModuleError::Message(error.to_string()))?;
            Ok::<bool, ModuleError>(enqueue(writer, routes, header, frame).await)
        }
    };
    let terminal = match watch {
        Watch::Terminal(event) => Some(event),
        Watch::Waiting(receiver) => {
            if !send(
                FrameType::StreamData,
                serde_json::to_vec(&json!({"event": "waiting"})).map_err(ModuleError::Json)?,
            )
            .await?
            {
                return Ok(());
            }
            match receiver.await {
                Ok(WatchOutcome::SessionEvent(event)) => Some(event),
                Ok(WatchOutcome::Cancelled) => {
                    enqueue(
                        &writer,
                        &routes,
                        header,
                        crate::cancelled_watch_frame(header)?,
                    )
                    .await;
                    return Ok(());
                }
                Err(_) => None,
            }
        }
    };
    if let Some(event) = terminal {
        send(
            FrameType::StreamData,
            serde_json::to_vec(&event).map_err(ModuleError::Json)?,
        )
        .await?;
    }
    send(FrameType::StreamEnd, Vec::new()).await?;
    Ok(())
}

#[cfg(test)]
#[cfg(debug_assertions)]
#[path = "../../credentials-module/tests/support/login_daemon.rs"]
mod tests;

#[cfg(all(test, debug_assertions))]
mod replacement_tests {
    use super::*;
    use crate::operator_op_tests::Rig;
    use credentials_core::google_workspace as workspace;
    use credentials_core::record::RecordIdentity;
    use credentials_core::refresh_adapters::fixture::FixtureTransport;
    use credentials_core::refresh_adapters::HttpResponse;
    use credentials_core::OAuthCredential;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    const NOTICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HELD: &str =
        "This computer was replaced. Keep it as a new computer before signing in again.";
    const FENCED: &str = "Sign in again on this computer.";
    const CLIENT: &str = "fixture-client";
    const SECRET: &str = "fixture-client-secret";
    const SUBJECT: &str = "fixture-subject";

    fn seed_held(rig: &Rig) {
        rig.db()
            .execute(
                "INSERT INTO replacement_ledger (id, at_ms, original_state, state) \
             VALUES (?1, 10, 'replaced', 'replaced')",
                [NOTICE],
            )
            .unwrap();
    }

    fn park_login(rig: &Rig, id: &str) {
        seed_held(rig);
        rig.store.invalidate(id).unwrap();
        assert_eq!(
            rig.db()
                .execute(
                    "INSERT INTO replacement_sign_in_fence (sign_in_id) \
                     SELECT COALESCE(sign_in_id, incarnation) FROM credentials \
                     WHERE credential_id = ?1",
                    [id],
                )
                .unwrap(),
            1
        );
    }

    fn keep(rig: &Rig) {
        rig.db()
            .execute(
                "UPDATE replacement_ledger SET state = 'kept' WHERE id = ?1",
                [NOTICE],
            )
            .unwrap();
    }

    async fn call(rig: &Rig, method: &str, params: Value) -> Value {
        let frame = tokio::time::timeout(Duration::from_secs(5), rig.request(method, params))
            .await
            .expect("login route reply");
        assert_eq!(frame.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    }

    fn refusal(message: &str) -> Value {
        json!({"error":{"code":"needs_reauth", "class":"auth_required", "message":message}})
    }

    fn workspace_record() -> VaultRecord {
        VaultRecord::new_oauth(
            "fixture",
            workspace::PROVIDER,
            OAuthCredential {
                access_token: "fixture-access".to_owned().into(),
                refresh_token: "fixture-original-refresh".to_owned().into(),
                expires_at_ms: None,
                token_url: workspace::TOKEN_URL.into(),
                client_id: Some(CLIENT.into()),
                client_secret: Some(SECRET.to_owned().into()),
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec!["openid".into(), "email".into()],
            },
            b"fixture-access".to_vec(),
        )
        .with_identity(RecordIdentity {
            account_id: Some(SUBJECT.into()),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn replacement_login_start_refuses_browser_and_device_before_reserving() {
        let mut rig = Rig::new(vec![]);
        let draws = Arc::new(AtomicUsize::new(0));
        rig.routes = Arc::new(RouteEpochs {
            3: LoginSessions {
                hooks: TestHooks {
                    entropy: Some(Arc::new({
                        let draws = Arc::clone(&draws);
                        move || Some([draws.fetch_add(1, Ordering::SeqCst) as u8; 16])
                    })),
                    fail_listener: true,
                    transport: Some(Arc::new(crate::test_support::NoHttp)),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        });
        rig.bind_desktop().await;
        seed_held(&rig);
        for params in [
            json!({"provider":"openai", "replace":false}),
            json!({"provider":"github-copilot", "replace":false, "device":true}),
        ] {
            assert_eq!(call(&rig, "login.start", params).await, refusal(HELD));
        }
        assert_eq!(draws.load(Ordering::SeqCst), 0);
        let key = call(
            &rig,
            "login.start",
            json!({
                "provider":"google", "id":"apikey:google", "replace":false,
            }),
        )
        .await;
        assert_eq!(key["mode"], "key");
    }

    #[test]
    fn replacement_login_generic_save_accepts_a_static_key_and_github_app_while_held() {
        let rig = Rig::new(vec![]);
        seed_held(&rig);
        let mut app = workspace_record();
        app.refresh_adapter =
            Some(credentials_core::refresh_adapters::github_app::ADAPTER_NAME.into());
        let key = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "fixture",
            b"fixture-key".to_vec(),
            None,
        );
        for (id, record, key) in [
            ("apikey:fixture", key, true),
            ("oauth:app-fixture", app, false),
        ] {
            let event = commit_locked(
                &rig.store,
                Target {
                    id: id.into(),
                    replace: false,
                    items: None,
                    connect_ref: None,
                    media: None,
                    keep_granted_scopes: false,
                    replace_account: false,
                    actor: "fixture",
                },
                PreparedRecord {
                    record,
                    key,
                    notes: Vec::new(),
                },
                None,
                None,
            );
            assert_eq!(event["event"], "done", "{event}");
            assert!(rig.store.get(id).is_ok());
        }
    }

    #[tokio::test]
    async fn replacement_login_workspace_terminal_keeps_the_authoritative_save_refusal() {
        for (replacement, refresh, terminal) in [
            ("kept", None, Some("needs_reauth")),
            (
                "replaced",
                Some("fixture-new-refresh"),
                Some("needs_reauth"),
            ),
            ("kept", Some("fixture-new-refresh"), None),
        ] {
            let mut token = json!({"access_token":"fixture-new-access", "scope":"openid email",
                                   "expires_in":3600});
            if let Some(refresh) = refresh {
                token["refresh_token"] = json!(refresh);
            }
            let http = Arc::new(FixtureTransport::new(
                [token, json!({"sub":SUBJECT})]
                    .into_iter()
                    .map(|body| {
                        Ok(HttpResponse {
                            status: 200,
                            body: body.to_string().into_bytes(),
                        })
                    })
                    .collect(),
            ));
            let finished = Arc::new(Notify::new());
            let mut rig = Rig::new(vec![]);
            rig.routes = Arc::new(RouteEpochs {
                3: LoginSessions {
                    hooks: TestHooks {
                        listener_port: Some(0),
                        transport: Some(http.clone()),
                        finished: Some(Arc::new({
                            let finished = Arc::clone(&finished);
                            move || finished.notify_one()
                        })),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            });
            let id = workspace::DEFAULT_ID;
            rig.store.create(id, &workspace_record()).unwrap();
            rig.bind_desktop().await;
            let started = call(
                &rig,
                "login.start",
                json!({
                    "provider":"google-workspace", "replace":true,
                    "client_id":CLIENT, "client_secret":SECRET,
                }),
            )
            .await;
            assert_eq!(started["mode"], "loopback", "{started}");
            let session = started["session"].as_str().unwrap();
            let authorize = reqwest::Url::parse(started["url"].as_str().unwrap()).unwrap();
            let (_, state) = authorize.query_pairs().find(|(k, _)| k == "state").unwrap();

            // The test drives only the session. Install the durable snapshot that
            // would be visible to its save after a replacement notice arrives.
            park_login(&rig, id);
            if replacement == "kept" {
                keep(&rig);
            }

            assert_eq!(
                call(
                    &rig,
                    "login.complete",
                    json!({
                        "session":session, "callback":format!("fixture-code#{state}"),
                    })
                )
                .await,
                json!({})
            );
            tokio::time::timeout(Duration::from_secs(5), finished.notified())
                .await
                .unwrap();
            let frame = rig.request("login.watch", json!({"session":session})).await;
            assert_eq!(frame.header.ty, FrameType::StreamData);
            let event: Value = serde_json::from_slice(&frame.body).unwrap();
            if let Some(reason) = terminal {
                assert_eq!(event, json!({"event":"failed", "reason":reason}));
            } else {
                assert_eq!(event["event"], "done");
                assert_eq!(
                    rig.store.get(id).unwrap().payload.expose(),
                    b"fixture-new-access"
                );
            }
            assert_eq!(http.requests().len(), 2);
        }
    }

    #[tokio::test]
    async fn replacement_login_reactivation_explains_the_same_refusal_to_both_operators() {
        let rig = Rig::new(vec![]);
        let id = workspace::DEFAULT_ID;
        rig.store.create(id, &workspace_record()).unwrap();
        rig.bind_desktop().await;
        park_login(&rig, id);
        let op = json!({"op":"admin.reactivate", "v":1, "id":id});
        for (kept, reason) in [(false, HELD), (true, FENCED)] {
            if kept {
                keep(&rig);
            }
            assert_eq!(
                call(&rig, crate::OP_OPERATOR_OP, op.clone()).await,
                refusal(reason)
            );
            let params = rig.signed_admin_params(&op).await;
            let frame = rig.request(crate::OP_ADMIN_OP, params).await;
            assert_eq!(frame.header.ty, FrameType::Error);
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(body["code"], "admin_refused");
            assert_eq!(
                body["message"],
                format!("needs_reauth/auth_required: {reason}")
            );
            assert_eq!(
                rig.store.meta(id).unwrap().state,
                credentials_core::store::RecordState::NeedsReauth
            );
        }
    }

    #[test]
    fn replacement_login_operator_refusal_does_not_change_after_keep() {
        use crate::operator_admission::apply_refusal;

        let rig = Rig::new(vec![]);
        let id = workspace::DEFAULT_ID;
        let apply = || {
            apply_unlocked_with_deposit_identity(
                &rig.store,
                login_shared::store_op(
                    id,
                    workspace_record(),
                    AdminAuditOp::Login,
                    StoreMode::Create,
                ),
                "fixture",
                ApprovalContext::Exempt,
                None,
            )
        };
        seed_held(&rig);
        let Err(refused) = apply() else {
            panic!("the held store accepted a sign-in")
        };
        keep(&rig);
        assert!(apply().is_ok(), "a newly allowed sign-in can now be saved");
        assert_eq!(apply_refusal(&refused), refusal(HELD));
        assert_eq!(
            store_refusal(&StoreOpError::NeedsReauth),
            refusal("Sign in again to use this credential.")
        );
        assert_eq!(
            store_refusal(&StoreOpError::ReplacementLoginBlocked(
                ReplacementLoginBlock::Fenced
            )),
            refusal(FENCED)
        );
        let missing = store_refusal(&StoreOpError::OwnClientRefreshTokenMissing);
        assert_eq!(missing["error"]["code"], "refresh_token_missing");
        assert_eq!(missing["error"]["class"], "permanent");
    }
}
