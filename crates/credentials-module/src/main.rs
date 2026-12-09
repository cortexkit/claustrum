#![forbid(unsafe_code)]

//! The claustrum subc module daemon (the credential vault).
//!
//! Authenticates to the subc daemon over its inherited registration channel (or
//! loopback TCP for older supervisors), and registers a reserved `ManagementSurface`.
//! The channel, or the legacy launch nonce, proves the spawned process owns the id
//! (closing the vault-impersonation hole). It serves the capability-handle read
//! surface plus principal-scoped `credential.get_scoped`, `credential.status`,
//! `credential.sign`, and `credential.public_key` route operations.
//! Admin writes require master-key possession. The desktop operator route instead
//! requires the daemon's signed-app stamp and limits which operations it can run.
//! Both write under the same single-writer lease.
//!
//! The subc registration handshake is a `HELLO` frame the module sends (carrying
//! its manifest and, only on the legacy connection, the launch nonce) and a `HELLO_ACK` the daemon returns
//! (carrying the resolved storage descriptor); the rest is a frame loop of route
//! requests. This mirrors the proven ai-provider-quota module.
//!
//! Boot sequence is a gate: resolve the master key → open + migrate the encrypted
//! store → reconcile any dangling refresh intents → ONLY THEN accept reads. A `get`
//! is never served while a crash-left refresh intent is unresolved.

#[cfg(test)]
#[path = "../tests/support/access_admission.rs"]
mod access_admission_tests;
#[cfg(test)]
mod access_approval_samples_tests;
mod access_cingulate;
mod access_request;
mod account_token_mint;
mod admin_surface;
mod broker_action;
#[cfg(test)]
#[path = "../tests/support/claude_token_samples.rs"]
mod claude_token_samples;
mod connect_describe;
mod connectors;
mod desktop_confirm;
mod error_class;
mod federation;
mod fleet_ops;
mod github_installations;
mod health_summary;
#[path = "federation/hub_nats.rs"]
mod hub_nats;
#[path = "federation/hub_tasks.rs"]
mod hub_tasks;
mod limiter;
mod login_daemon;
mod token_key_create;
// Used by the login.* methods.
#[allow(dead_code)]
#[path = "login_shared.rs"]
mod login_shared;
mod long_lived_plan;
mod manifest;
mod manifest_active_report;
mod manifest_identity;
mod manifest_propose;
mod module_secret;
mod operator_admission;
#[cfg(test)]
#[path = "../tests/support/operator_confirmation.rs"]
mod operator_confirmation;
#[cfg(test)]
#[path = "../tests/support/operator_op.rs"]
mod operator_op_tests;
mod org_learner;
mod plan_warnings;
mod plugin_reads;
mod policy_token;
mod read_surface;
mod recovery_change_lock;
mod recovery_create_route;
mod recovery_create_table;
mod recovery_passkey_route;
mod recovery_route;
mod recovery_status_route;
mod secret_phone;
mod secret_use;
#[cfg(test)]
mod test_support;
mod watch_scoped;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use cortexkit_store::{open_sqlite, StorageDescriptor, StoreError};
use credentials_core::audit::AuthEventKind;
use credentials_core::engine::RefreshEngine;
use credentials_core::enrollment::{EnrollmentDisposition, EnrollmentError, EnrollmentRefusal};
use credentials_core::http::{ensure_tls_provider, ReqwestTransport};
use credentials_core::recovery::RecoveryChangeActor;
use credentials_core::refresh_adapters::registered_refresh_adapters;
use credentials_core::resolver::{self, ResolverConfig};
use credentials_core::store::EncryptedStore;
#[cfg(test)]
use credentials_core::store::SelectorKind;
use hub_tasks::AbortOnDrop;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subc_client_rs::{registration, ModuleStream};
use subc_protocol::manifest::Concurrency;
use subc_protocol::manifest::{
    build_provenance, LaunchNonceSource, ManifestProvenance, SelfSignalDeclaration,
    SelfSignalEffect, SelfSignalKind, SignalAnchor, SignalCadence,
};
use subc_protocol::{
    manifest::{
        Bindings, IdentityBinding, ManagementOperation, ManagementOperationKind, ModuleManifest,
        OperationDelivery, ProviderRole, StorageBinding, StorageKind, StorageScope, TrustTier,
    },
    session::{
        HealthStatus, ModuleControlRequest, ModuleControlResponse, MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    ErrorBody, Flags, Frame, FrameType, ModuleHelloAckBody, ModuleHelloBody, Priority,
    PROTOCOL_VERSION, SUBC_MODULE_ID_ENV,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter},
    net::TcpStream,
    sync::mpsc,
};

use limiter::{Caps, FetchLimiter};
mod usage_forwarder;
use read_surface::{
    DepositCookieParams, EnrollPollParams, EnrollProposeParams, EnrollRotateParams, GetManyParams,
    GetParams, GetScopedParams, ListScopedParams, PublicKeyParams, ReadSurface,
    ReportAuthFailureParams, StatusParams,
};

// The vault's module id — re-exported from the single cross-binary definition site
// so the daemon and CLI cannot drift. The env var (SUBC_MODULE_ID) still overrides
// it at launch; this is the fallback for a dev run without a supervisor.
const DEFAULT_MODULE_ID: &str = credentials_core::contract::MODULE_ID;
const HELLO_CORR: u64 = 1;
// The data-plane (route response) egress buffer. Route responses can burst, so this is
// generous — but a hostile/slow consumer filling it must NOT be able to stall the health
// reply, which is why control frames ride a SEPARATE lane below.
const EGRESS_BUFFER: usize = 64;
// The control-plane (channel-0) egress buffer: HELLO, pongs, route-bind-acks, and the
// health.check reply. Kept on its own small channel, drained with priority, so a full
// route-response queue can never block a control frame's `send().await` — the health
// reply must reach the supervisor within the prober deadline regardless of data-plane
// load (subc-health spec §2). Only rare, tiny control frames use it, so it stays near-
// empty and a control send never waits behind route traffic.
const CONTROL_EGRESS_BUFFER: usize = 16;

// How often the background refresher recomputes the cached health snapshot. Well
// under the prober's cadence so the served snapshot is never more than one tick
// stale, and each tick is a cheap no-decrypt scan that runs OFF the probe path.
const HEALTH_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

// Capability-handle read-surface operations plus the separate principal-scoped read.
const OP_DEPOSIT_COOKIE: &str = "credential.deposit_cookie";
const OP_ACCOUNT_TOKEN: &str = "credential.account_token";
const OP_GET: &str = "credential.get";
const OP_GET_SCOPED: &str = "credential.get_scoped";
const OP_USAGE_REPORT_SCOPED: &str = "usage.report_scoped";
const OP_LIST_SCOPED: &str = "credential.list_scoped";
const OP_WATCH_SCOPED: &str = "auth.watch_scoped";
const OP_GET_MANY: &str = "credential.get_many";
const OP_STATUS: &str = "credential.status";
const OP_REPORT_AUTH_FAILURE: &str = "credential.report_auth_failure";
const OP_REPORT_CONDITION: &str = "credential.report_condition";
const OP_CLEAR_CONDITION: &str = "credential.clear_condition";
const OP_SIGN: &str = "credential.sign";
const OP_PUBLIC_KEY: &str = "credential.public_key";
const OP_OPEN: &str = "credential.open";
const OP_SEAL: &str = "credential.seal";
const OP_ENROLL_PROPOSE: &str = "auth.enroll_propose";
const OP_ENROLL_POLL: &str = "auth.enroll_poll";
const OP_ENROLL_ROTATE: &str = "auth.enroll_rotate";
/// Admin ops on the running module (authenticated: direct principal + master-key
/// challenge-response). `admin.challenge` issues a nonce; `admin.op` carries the
/// authenticated op body + tag.
const OP_ADMIN_CHALLENGE: &str = "admin.challenge";
const OP_ADMIN_OP: &str = "admin.op";
const OP_OPERATOR_OP: &str = "operator.op";

// The phone and desktop show these titles when a person chooses a device's operations.
const OPERATION_TITLES: &[(&str, &str)] = &[
    ("secret.phone_keys_register", "Register a phone's keys"),
    ("secret.deposit_keys", "Show deposit keys"),
    ("secret.deposit", "Save a secret"),
    ("key.deposit", "Save a key from the phone"),
    ("connect.describe", "Describe service connections"),
    ("secret.approve", "Approve a secret request"),
    (
        desktop_confirm::BATCH_OP,
        "Approve a batch of vault permissions",
    ),
    ("access.approve", "Approve a plugin's access"),
    ("manifest.approve", "Approve bot permissions"),
    ("secret.list", "List secrets"),
    ("secret.delete", "Delete a secret"),
    ("secret.revoke_grant", "Stop an agent's use of a secret"),
    ("secret.home", "Show where secrets are kept"),
    ("secret.use", "Use a secret"),
    ("secret.ssh_sign", "Sign with an SSH key"),
    ("manifest.propose_binding", "Propose bot repository changes"),
    ("manifest.latest", "Show the bot command list"),
    ("manifest.watch", "Watch the bot command list"),
    (
        "manifest.report_active",
        "Report the active bot command list",
    ),
    ("manifest.active_status", "Show the active bot command list"),
    ("policy.active", "Show bot GitHub permissions"),
    ("policy.watch", "Watch bot GitHub permissions"),
    ("credential.policy_token", "Create a GitHub access token"),
    (github_installations::TOKEN, "Create a GitHub clone token"),
    ("policy.request_action", "Request approval for a bot action"),
    ("policy.approve_action", "Approve a bot action"),
    (
        "federation.manifest_latest",
        "Show another computer's command list",
    ),
    (
        "federation.manifest_watch",
        "Watch another computer's command list",
    ),
    (
        "secret.request_flow_approval",
        "Request approval for an automation",
    ),
    (
        "secret.revoke_flow_grants",
        "Stop an automation's use of secrets",
    ),
    ("permissions.list", "List who can use sign-ins and keys"),
    ("connectors.list", "Show sign-ins and keys"),
    (
        github_installations::INSTALLATIONS,
        "List GitHub installations",
    ),
    (
        github_installations::REPOSITORIES,
        "List GitHub repositories",
    ),
    ("enrollment.list", "List plugins"),
    ("login.providers", "Show sign-in providers"),
    ("gateway.create", "Add a company AI gateway key"),
    ("apikey.create", "Add a named API key"),
    ("key.create", "Add or replace a token key"),
    ("connectors.watch", "Watch sign-ins and keys"),
    ("permissions.revoke", "Remove access"),
    ("credential.account_token", "Get a CortexKit account token"),
    ("admin.challenge", "Start a change from the terminal"),
    ("admin.op", "Make a change from the terminal"),
    ("operator.op", "Make a change from the desktop app"),
    ("operator.request", "Ask to approve a plugin's access"),
    ("operator.request_status", "Check a plugin approval"),
    ("credential.deposit_cookie", "Save a browser session"),
    ("module_secret.put", "Save a module secret"),
    ("module_secret.get", "Read a module secret"),
    ("module_secret.delete", "Delete a module secret"),
    ("module_secret.list", "List module secrets"),
    ("recovery.derived_key", "Get Engram's recovery-copy key"),
    (
        recovery_passkey_route::PREPARE,
        "Prepare a passkey recovery file",
    ),
    (recovery_passkey_route::SEAL, "Make a passkey recovery file"),
    (recovery_create_route::PREPARE, "Prepare a recovery key"),
    (recovery_create_route::CONFIRM, "Keep a recovery key"),
    (recovery_status_route::STATUS, "Show recovery key status"),
    (
        recovery_status_route::DISCARD,
        "Discard unfinished recovery key change",
    ),
    ("auth.enroll_propose", "Ask to connect a plugin"),
    ("auth.enroll_poll", "Check a plugin connection"),
    ("auth.enroll_rotate", "Replace a plugin's access key"),
    ("credential.get", "Read a sign-in or key"),
    ("fleet.epoch_seal", "Protect data for your computers"),
    ("fleet.epoch_open", "Open data protected for your computers"),
    ("fleet.epoch_seal_batch", "Protect items for your computers"),
    (
        "fleet.epoch_open_batch",
        "Open items protected for your computers",
    ),
    ("fleet.epoch_status", "Show your computers' key status"),
    ("fleet.epoch_mint", "Prepare a new key for your computers"),
    (
        "fleet.epoch_commit",
        "Use a prepared key for your computers",
    ),
    (
        "fleet.epoch_discard",
        "Discard your computers' prepared key",
    ),
    ("fleet.epoch_import", "Import a key for your computers"),
    ("fleet.epoch_wrap_for", "Share your computers' keys"),
    ("fleet.name_current", "Name your computer group"),
    ("fleet.list", "List groups of your computers"),
    ("fleet.adopt", "Use a saved group of your computers"),
    ("fleet.drop", "Remove a saved group of your computers"),
    ("credential.get_scoped", "Read an allowed sign-in or key"),
    ("usage.report_scoped", "Report usage limits"),
    ("credential.list_scoped", "List sign-ins and keys"),
    ("auth.watch_scoped", "Watch allowed sign-ins and keys"),
    ("credential.get_many", "Read multiple sign-ins and keys"),
    ("credential.status", "Check a sign-in or key"),
    ("credential.sign", "Sign data with a saved key"),
    ("credential.public_key", "Show a public key"),
    ("credential.open", "Open protected data"),
    ("credential.seal", "Protect data for a recipient"),
    (
        "credential.report_auth_failure",
        "Report a rejected sign-in",
    ),
    ("credential.report_condition", "Report a sign-in problem"),
    ("credential.clear_condition", "Clear a sign-in problem"),
    ("federation.remote_token", "Provide a sign-in token"),
    (
        "federation.report_auth_failure",
        "Report a shared sign-in rejection",
    ),
    (
        "federation.report_condition",
        "Report a shared sign-in problem",
    ),
    (
        "federation.clear_condition",
        "Clear a shared sign-in problem",
    ),
    ("federation.transfer_deliver", "Receive a transferred key"),
    ("federation.secret_use", "Share a secret with a computer"),
    (
        "federation.secret_ssh_sign",
        "Sign an SSH login for a computer",
    ),
    (
        "federation.secret_request_flow_approval",
        "Request secret approval for a computer",
    ),
    (
        "federation.secret_revoke_flow_grants",
        "Stop a paired computer's task",
    ),
];

pub(crate) fn wrap_result<T: serde::Serialize>(value: T) -> serde_json::Value {
    json!({ "result": value })
}

const DAEMON_HELP: &str = "usage: ck-claustrum --subc <connection-file>\n\n\
    Run the CortexKit credential vault daemon under its supervisor.\n\n\
    \x20 --subc <connection-file>  read supervisor connection details from this file\n\
    \x20                           also accepts --subc=<connection-file>\n\
    \x20 --version                print the build version and exit\n\
    \x20 --manifest               print the module manifest as JSON and exit\n\
    \x20 --help, -h               show this usage and exit";

fn main() -> Result<(), ModuleError> {
    ensure_tls_provider();
    subc_os::protect_current_thread()
        .map_err(|error| ModuleError::Message(format!("main thread protection failed: {error}")))?;
    credentials_core::harden_process()
        .map_err(|error| ModuleError::Message(format!("process hardening failed: {error}")))?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(|| {
            if let Err(error) = subc_os::protect_current_thread() {
                use std::io::Write;
                // Tokio can swallow a hook panic. Even a failed stderr write must exit.
                let _ = writeln!(
                    std::io::stderr(),
                    "claustrum: runtime thread protection failed: {error}"
                );
                std::process::exit(1);
            }
        })
        .build()
        .map_err(|error| ModuleError::Message(format!("cannot build daemon runtime: {error}")))?
        .block_on(run_from_args())
}

async fn run_from_args() -> Result<(), ModuleError> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // Lone probes are answered before the --subc gate, so a placed binary can say
    // what it is without a connection file or a live supervisor. A probe next to
    // any other argument is refused below like any extra argument.
    if args.len() == 1 {
        if args[0] == "--version" {
            println!(
                "ck-claustrum {} ({})",
                env!("CARGO_PKG_VERSION"),
                credentials_core::contract::BUILD_REV
            );
            return Ok(());
        }
        if args[0] == "--manifest" {
            // The supervisor normally passes an inherited registration channel, which
            // identifies the module. Channel registration declares no nonce source.
            let manifest = manifest(&module_id_from_env(), None);
            println!(
                "{}",
                serde_json::to_string(&manifest).map_err(ModuleError::Json)?
            );
            return Ok(());
        }
        if args[0] == "--help" || args[0] == "-h" {
            println!("{DAEMON_HELP}");
            return Ok(());
        }
    }
    // The supervisor launches this daemon as `ck-claustrum --subc <file>`: the
    // vault's subc.jsonc entry carries `args: []`, so nothing else is passed on
    // the live launch. Strict refusal is therefore safe for the live launch.
    // Any other shape -- an unknown option, a stray word, an empty value, or a
    // probe next to `--subc` -- is refused before any work: no config,
    // connection file, store, keychain, or network is touched.
    let path = parse_launch_args(&args);
    run(ModuleConfig::from_env(path)?).await
}

/// Refuse a launch before any work: one stderr line naming the problem and a
/// second line pointing at the usage, exit 2. A single `eprintln!` site keeps
/// the daemon output enumeration exact; the lines carry only the offending
/// argument text and fixed usage words, never connection, store, or secret bytes.
fn refuse_launch(first_line: &str) -> ! {
    eprintln!("{first_line}\nRun 'ck-claustrum --help' for usage.");
    std::process::exit(2);
}

fn module_id_from_env() -> String {
    std::env::var(SUBC_MODULE_ID_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODULE_ID.to_string())
}

struct ModuleConfig {
    connection_file_path: PathBuf,
    module_id: String,
    /// The adopted supervisor connection, consumed once before HELLO. Its absence
    /// selects the legacy endpoint and nonce, not a retry after channel failure.
    registration: Registration,
    /// The one-time launch nonce for a reserved module (echoed in HELLO). `None`
    /// on the registration channel or for an unsupervised development launch.
    launch_nonce: Option<String>,
    /// Where that nonce came from, declared in the manifest's provenance so the
    /// supervisor can tell which modules no longer need the environment copy.
    launch_nonce_source: Option<LaunchNonceSource>,
}

impl ModuleConfig {
    fn from_env(connection_file_path: PathBuf) -> Result<Self, ModuleError> {
        let module_id = module_id_from_env();
        // Adopt before spawning children so the inherited channel cannot leak to them.
        // A validated channel's adoption error is fatal, never a nonce fallback.
        let registration_channel = registration::adopt_channel()
            .map_err(|e| ModuleError::Message(format!("registration channel: {e}")))?;
        Self::with_registration_channel(connection_file_path, module_id, registration_channel)
    }

    fn with_registration_channel(
        connection_file_path: PathBuf,
        module_id: String,
        registration_channel: Option<Box<dyn ModuleStream>>,
    ) -> Result<Self, ModuleError> {
        // THE ONLY READ OF THE LAUNCH NONCE IN THIS DAEMON, and it must stay the only
        // one. `subc_os::launch_nonce` takes the nonce from the inherited descriptor the
        // supervisor passes (falling back to `SUBC_LAUNCH_NONCE` only when no descriptor
        // is named), closes that descriptor, and caches the answer for the process. A
        // second reader going to the environment directly would break once the
        // supervisor stops setting the environment copy, and one reading the descriptor
        // number again would consume whatever file the process opened there next.
        //
        // Called first thing in `main`, before anything is spawned, because until it
        // runs the descriptor is inheritable and a child would receive the pipe.
        let nonce = if registration_channel.is_some() {
            // The channel is the authority, so a nonce is never sent on it. A supervisor
            // may still hand one over; read it anyway, so its descriptor is closed and
            // never inherited by a child (the keychain tool, a browser), and drop it.
            let _ = subc_os::launch_nonce();
            None
        } else {
            subc_os::launch_nonce().map_err(|e| {
                ModuleError::Message(format!("cannot read the supervisor's launch nonce: {e}"))
            })?
        };
        let launch_nonce_source = nonce.as_ref().map(|n| match n.source() {
            subc_os::LaunchNonceSource::Fd => LaunchNonceSource::Fd,
            subc_os::LaunchNonceSource::Env => LaunchNonceSource::Env,
            other => LaunchNonceSource::from_wire_name(other.as_str()),
        });
        let launch_nonce = nonce
            .map(|n| n.value().to_string())
            .filter(|v| !v.trim().is_empty());
        Ok(Self {
            connection_file_path,
            module_id,
            registration: match registration_channel {
                Some(stream) => Registration::Channel(std::sync::Mutex::new(Some(stream))),
                None => Registration::Legacy,
            },
            launch_nonce,
            launch_nonce_source,
        })
    }
}

enum Registration {
    Legacy,
    // The SDK stream is Send, not Sync. It is taken before sharing the config
    // with the frame loop; the mutex is never locked during I/O.
    Channel(std::sync::Mutex<Option<Box<dyn ModuleStream>>>),
}

impl Registration {
    fn is_channel(&self) -> bool {
        matches!(self, Self::Channel(_))
    }

    /// A second take is an error, never `None`: `None` would send `run` to the legacy
    /// endpoint without a nonce.
    fn take_stream(&mut self) -> Result<Option<Box<dyn ModuleStream>>, ModuleError> {
        match self {
            Self::Legacy => Ok(None),
            Self::Channel(stream) => stream
                .get_mut()
                .unwrap()
                .take()
                .map(Some)
                .ok_or_else(|| ModuleError::Message("registration channel already used".into())),
        }
    }
}

/// The two egress lanes to the supervisor. Control-plane frames (HELLO, pong, route-bind
/// ack, and the health.check reply) ride `control`; data-plane route responses ride
/// `route`. Two separate channels, drained control-first (see [`drain_writer`]), so a
/// hostile or slow route consumer that fills the route lane can never delay the health
/// reply past the prober deadline (subc-health spec §2). Cheap to clone (two `Sender`s).
#[derive(Clone)]
struct Egress {
    control: mpsc::Sender<Frame>,
    route: mpsc::Sender<Frame>,
}

/// Module-side route map: channel → binding epoch (wire v2, spec §3.3 layer 2).
///
/// The daemon's relay validation alone is insufficient (forwarding is not atomic
/// with its table lookup), so every endpoint keeps its own `channel → epoch` map:
/// installed when a `route.bind` is accepted, removed on an epoch-valid Goodbye,
/// and checked against every nonzero-channel ingress frame BEFORE dispatch or any
/// lifecycle effect. A mismatched or unknown slot is a silent drop — never an
/// Error frame (only the daemon's relay emits `unknown_channel`), because erroring
/// would inject into the slot's NEW binding's corr space.
#[derive(Default)]
struct RouteEpochs(
    operator_admission::RouteEpochMap,
    /// `(channel, epoch)` pairs already reported as dropped, so a repeat is bounded by
    /// its absence from the log rather than adding another line.
    std::sync::Mutex<std::collections::HashSet<(u16, u32)>>,
    std::sync::Mutex<Option<WatchDrainTask>>,
    login_daemon::LoginSessions,
    Arc<tokio::sync::Notify>,
    recovery_passkey_route::PasskeyRequests,
    recovery_change_lock::RecoveryChangeLock,
    recovery_create_table::CreateRequests,
    #[cfg(test)] recovery_create_route::ConfirmHooks,
);

type WatchDrainTask = tokio::task::JoinHandle<Result<(), ModuleError>>;
const SHUTDOWN_EGRESS_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

impl RouteEpochs {
    fn recovery_change_lock(&self) -> &recovery_change_lock::RecoveryChangeLock {
        &self.6
    }

    fn create_requests(&self) -> &recovery_create_table::CreateRequests {
        &self.7
    }

    #[cfg(test)]
    fn confirm_hooks(&self) -> &recovery_create_route::ConfirmHooks {
        &self.8
    }

    fn access_card_wake(&self) -> &Arc<tokio::sync::Notify> {
        &self.4
    }

    fn install(&self, channel: u16, epoch: u32) {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(previous) = map
            .insert(channel, epoch)
            .filter(|previous| *previous != epoch)
        {
            self.3.close((channel, previous));
        }
        self.1
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(ch, _)| *ch != channel);
    }

    /// Whether `channel` is a live binding at exactly `epoch`.
    fn matches(&self, channel: u16, epoch: u32) -> bool {
        let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&channel) == Some(&epoch)
    }

    /// The epoch this module holds for `channel`, for naming what a drop expected.
    fn expected(&self, channel: u16) -> Option<u32> {
        let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&channel).copied()
    }

    /// Record a dropped frame ONCE per `(channel, epoch)`, returning whether this was
    /// the first — so a drop can be named without letting a looping sender drive
    /// unbounded log volume on the ingress path.
    ///
    /// SILENT ON THE WIRE IS A SECURITY PROPERTY; SILENT IN MY OWN DIAGNOSTICS WAS JUST
    /// A HOLE. The wire silence is settled and correct — a module-emitted Error would
    /// inject into the corr space of the slot's next tenant. But this check also wrote
    /// nothing ANYWHERE, so when a consumer hung for 30+ minutes across the 2026-08-25
    /// restart and the supervisor seat asked for the `(channel, epoch)` of the frames I
    /// had dropped, I COULD NOT ANSWER: I had never written them down. The comparison
    /// that would have decided the incident — dropped epoch against the live census —
    /// was unavailable because of this gap, not because of the silence.
    ///
    /// Third instance of one shape in a week (an unlogged drain happy-path, this, and an
    /// announcement with no join to its wire): ABSENCE OF A RECORD READ AS ABSENCE OF AN
    /// EVENT. The vault's `auth_events` emptiness is honest because every refusal path
    /// there provably writes. This emptiness was not.
    ///
    /// WHAT A CLEAN DROP RECORD DOES NOT PROVE, learned by over-reading one on
    /// 2026-08-26 and worth stating before someone repeats it: it does NOT mean no
    /// consumer held a stale binding. It means no stale frame REACHED THIS CHECK.
    ///
    /// The daemon relay sits below this code and refuses a frame for a channel it no
    /// longer holds with a class-less `unknown_channel`. Those frames never arrive here,
    /// so this record stays empty while a stale-binding outage is in progress one layer
    /// down. During a fleet speech outage I read an empty record and concluded "the
    /// stale-binding hypothesis is dead"; the cause was a stale binding, refused by the
    /// relay after a restart of this module. The operational answer (not custody, not
    /// this wire) was right and the mechanical one was wrong.
    ///
    /// So this instrument answers exactly one question: did a frame reach MY endpoint
    /// carrying an epoch I do not hold. A consumer-visible stall with a clean record
    /// here points DOWN to the relay, not away from stale bindings.
    fn note_drop(&self, channel: u16, epoch: u32) -> bool {
        let mut seen = self.1.lock().unwrap_or_else(|p| p.into_inner());
        seen.insert((channel, epoch))
    }

    fn remove(&self, channel: u16) {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(epoch) = map.remove(&channel) {
            self.3.close((channel, epoch));
        }
        self.1
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(ch, _)| *ch != channel);
    }

    fn close_login_routes(&self) {
        let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        self.3.begin_shutdown();
        for (&channel, &epoch) in map.iter() {
            self.3.close((channel, epoch));
        }
    }

    fn start_watch_drain(&self, surface: &ReadSurface, admin: &Arc<admin_surface::AdminSurface>) {
        let mut drain = self.2.lock().unwrap_or_else(|p| p.into_inner());
        drain.get_or_insert_with(|| {
            let local_endings = surface.watches.begin_finish();
            admin.home().manifest_watches.begin_drain();
            let admin = Arc::clone(admin);
            tokio::spawn(async move {
                let (remote, ()) =
                    tokio::join!(admin.home().manifest_watches.finish_all(), local_endings);
                remote.map_err(ModuleError::Message)
            })
        });
    }

    async fn finish_watch_drain(&self) -> Result<(), ModuleError> {
        let drain = self.2.lock().unwrap_or_else(|p| p.into_inner()).take();
        let Some(mut drain) = drain else {
            return Ok(());
        };
        match tokio::time::timeout(SHUTDOWN_EGRESS_GRACE, &mut drain).await {
            Ok(result) => result.map_err(|error| ModuleError::Message(error.to_string()))?,
            Err(_) => {
                drain.abort();
                let _ = drain.await;
                Ok(())
            }
        }
    }
}

async fn run(mut config: ModuleConfig) -> Result<(), ModuleError> {
    let stream = connect_to_subc(
        &config.connection_file_path,
        config.registration.take_stream()?,
    )
    .await?;
    let (read_half, write_half) = tokio::io::split(stream);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(CONTROL_EGRESS_BUFFER);
    let (route_tx, route_rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(write_half, control_rx, route_rx));
    let egress = Egress {
        control: control_tx,
        route: route_tx,
    };

    // The HELLO_ACK carries the resolved storage descriptor; the surface is built
    // AFTER the handshake (it needs the descriptor) and the boot gate runs before
    // any request is served. In-flight requests can retain route senders after the
    // loop exits, so shutdown gives the writer a bounded grace period, then aborts it.
    let loop_result = module_loop(read_half, egress, &config).await;

    let writer_result = finish_writer(writer).await;
    match (loop_result, writer_result) {
        (Err(loop_err), _) => Err(loop_err),
        (Ok(()), Ok(Ok(()))) => Ok(()),
        (Ok(()), Ok(Err(writer_err))) => Err(ModuleError::Message(writer_err.to_string())),
        (Ok(()), Err(join_err)) => Err(join_err),
    }
}

/// Bound egress draining even if an in-flight request or a stalled socket keeps it alive.
async fn finish_writer(
    mut writer: tokio::task::JoinHandle<Result<(), ModuleError>>,
) -> Result<Result<(), ModuleError>, ModuleError> {
    match tokio::time::timeout(SHUTDOWN_EGRESS_GRACE, &mut writer).await {
        Ok(result) => result.map_err(|e| ModuleError::Message(e.to_string())),
        Err(_) => {
            writer.abort();
            let _ = writer.await;
            Ok(Ok(()))
        }
    }
}

async fn connect_to_subc(
    connection_file_path: &PathBuf,
    registration_channel: Option<Box<dyn ModuleStream>>,
) -> Result<Box<dyn ModuleStream>, ModuleError> {
    let conn = connection_file::read(connection_file_path)
        .map_err(|e| ModuleError::Message(format!("reading connection file: {e}")))?;
    let mut stream = match registration_channel {
        Some(stream) => stream,
        None => {
            let endpoint = conn
                .endpoints
                .first()
                .ok_or_else(|| ModuleError::Message("connection file has no endpoints".into()))?;
            let addr = format!("{}:{}", endpoint.host, endpoint.port);
            Box::new(
                TcpStream::connect(&addr)
                    .await
                    .map_err(|e| ModuleError::Message(format!("connect {addr}: {e}")))?,
            ) as Box<dyn ModuleStream>
        }
    };
    authenticate_client(&mut stream, &conn, std::time::Duration::from_secs(2))
        .await
        .map_err(|e| ModuleError::Message(format!("authenticate: {e}")))?;
    Ok(stream)
}

mod config_gate;

async fn module_loop<R>(
    read_half: R,
    egress: Egress,
    config: &ModuleConfig,
) -> Result<(), ModuleError>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let config_path = credentials_core::login_sharing::config_path()
        .map_err(|_| ModuleError::Message("cannot resolve login sharing config path".into()))?;
    module_loop_with_config_path(
        read_half,
        egress,
        config,
        config_path,
        registration::install_claim_minter,
        |health| hub_nats::connect_with_retry(health, hub_nats::connect),
    )
    .await
}

async fn module_loop_with_config_path<R, H>(
    mut read_half: R,
    egress: Egress,
    config: &ModuleConfig,
    config_path: PathBuf,
    install_claim_minter: impl FnOnce(Arc<dyn registration::ClaimMinter>) -> Result<(), registration::RegistrationError>
        + Send,
    start_hub: impl FnOnce(Arc<hub_nats::HubHealth>) -> H,
) -> Result<(), ModuleError>
where
    R: AsyncRead + Unpin + Send + 'static,
    H: std::future::Future<Output = Option<Arc<dyn federation::hub::Hub>>> + Send + 'static,
{
    let started_at = tokio::time::Instant::now();
    // HELLO is a channel-0 control frame — send it on the control lane.
    send_hello(&egress.control, config).await?;
    let ack = expect_hello_ack(&mut read_half).await?;
    let daemon_control = federation::outbound::RegistrationClaims::new(egress.control.clone());
    let claims = config
        .registration
        .is_channel()
        .then(|| daemon_control.clone());
    let _claim_guard = CloseClaimsOnDrop(daemon_control.clone());
    if let Some(claims) = &claims {
        install_claim_minter(Arc::new(claims.clone()))
            .map_err(|e| ModuleError::Message(format!("registration claim minter: {e}")))?;
    }
    // The frame decoder must not be cancelled mid-frame when startup completes.
    // A bounded inbox makes the startup readiness select cancellation-safe.
    let (incoming, mut ingress) = mpsc::channel(EGRESS_BUFFER);
    let _reader_guard = AbortOnDrop(tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut read_half)
                .await
                .map_err(|e| ModuleError::Message(e.to_string()));
            match frame {
                Ok(Some(frame)) => {
                    if incoming.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    let _ = incoming.send(Err(error)).await;
                    break;
                }
            }
        }
    }));

    // Boot gate: build the vault from the resolved descriptor, then reconcile any
    // dangling refresh intents BEFORE accepting any request.
    let (surface, admin, login_sharing, (org_learner, plan_reader)) =
        build_surface(&ack, &config.module_id, config_path.clone()).await?;
    let _plan_reader_guard = AbortOnDrop(tokio::spawn(plan_reader.run(started_at)));
    let surface = Arc::new(surface);
    let admin = Arc::new(admin);
    if ack.subc_ops.iter().any(|op| op == "operator.confirm") {
        admin.attach_desktop_confirmation(Arc::new(daemon_control.clone()));
    }
    let routes = Arc::new(RouteEpochs::default());
    let sweep_routes = Arc::clone(&routes);
    let _create_sweeper = AbortOnDrop(tokio::spawn(async move {
        sweep_routes.create_requests().run_sweeper().await;
    }));
    let _close_logins = login_daemon::CloseLogins(Arc::clone(&routes));
    surface.set_live_routes(Arc::clone(&routes));
    let mut deferred = std::collections::VecDeque::new();
    let (gate, login_sharing_task) = if ack
        .subc_capabilities
        .iter()
        .any(|cap| cap == subc_protocol::config::CONFIG_GATE_CAPABILITY)
    {
        let (gate, mut ready, task) = config_gate::Gate::start(
            login_sharing,
            Arc::clone(surface.store()),
            config_path,
            egress.control.clone(),
        );
        let guard = AbortOnDrop(task);
        // Keep reading config replies, reviews and probes during startup, but do not
        // expose routes or start federation until the first delivery has settled.
        loop {
            tokio::select! {
                _ = &mut ready => break,
                frame = ingress.recv() => {
                    let Some(frame) = frame.transpose()? else { return Ok(()); };
                    if gate.dispatch(&frame).await? { continue; }
                    if frame.header.channel == 0 && frame.header.ty == FrameType::Goodbye { return Ok(()); }
                    if frame.header.channel == 0 && (matches!(frame.header.ty, FrameType::Ping | FrameType::Push)
                        || (frame.header.ty == FrameType::Request && serde_json::from_slice::<serde_json::Value>(&frame.body)
                            .is_ok_and(|body| body["op"] == MODULE_CONTROL_OP_HEALTH_CHECK))) {
                        handle_frame(frame, &egress, &surface, &admin, &routes).await?;
                    } else { deferred.push_back(Ok(frame)); }
                }
            }
        }
        (Some(gate), guard)
    } else {
        // Older daemons do not deliver configuration: only this branch reads and
        // polls the file. Gate refusals must never fall back to unapproved bytes.
        tracing::warn!(target: "federation", "daemon does not support config.gate; recorded safety settings retained");
        (None, AbortOnDrop(tokio::spawn(login_sharing.run())))
    };
    let _login_sharing_guard = login_sharing_task;
    let _org_learner_guard = AbortOnDrop(tokio::spawn(org_learner.run()));
    // The outbound client: this vault's own connection to subc for calls it makes as a
    // consumer (callosum's pairing and key lookups, a peer vault, insula). Built once,
    // with either a fresh self-connection claim from this registration, or the legacy
    // nonce already read at startup. It connects lazily, never anonymously after a
    // failed claim, and never reads the launch nonce again.
    let outbound = match &claims {
        Some(claims) => federation::OutboundClient::for_registration_channel(
            &config.connection_file_path,
            claims.clone(),
        ),
        None => federation::OutboundClient::for_daemon(
            &config.connection_file_path,
            &config.module_id,
            config.launch_nonce.as_deref(),
        ),
    };
    // The home side asks callosum about pairings and keys, the remote reader fetches
    // tokens from other members' vaults, and the usage relay sends insula batches.
    // Clones share one connection and one binding cache.
    admin.home().attach_outbound(outbound.clone());
    surface.remote().attach_outbound(outbound.clone());
    let config_uses_channel = claims.is_some();
    let hub_health = Arc::new(hub_nats::HubHealth::default());
    let hub = start_hub(Arc::clone(&hub_health));
    let _sharing_guards = hub_tasks::start(
        Arc::clone(surface.store()),
        outbound.clone(),
        async move {
            if config_uses_channel {
                hub.await
            } else {
                tracing::info!(target: "federation", "hub sharing needs the registration channel; disabled on the legacy launch path");
                None
            }
        },
        Some(Arc::clone(&admin.home().manifest_watches)),
        admin.fleet_recovery(),
    );
    let _access_card_guard = AbortOnDrop(access_cingulate::spawn(
        Arc::clone(surface.store()),
        outbound.clone(),
        Arc::clone(routes.access_card_wake()),
    ));
    let _usage_guard = AbortOnDrop(Arc::clone(&surface.usage).spawn(outbound));
    // `remote add` fetches through this same reader, so it validates a home reply
    // against exactly the adapter set and reply type a consumer read uses.
    admin.attach_remote_reader(Arc::clone(surface.remote()));
    // Wire v2: the module-side channel → epoch map (spec §3.3 layer 2).

    // Keep the cached health snapshot current OFF the probe path. The health.check
    // reply must be cheap/in-memory (spec §2), so the live store scan runs here on a
    // cadence, never on the channel-0 dispatch. Aborted on loop exit via the guard.
    let health_refresher = spawn_health_refresher(Arc::clone(&surface), hub_health);
    let _refresher_guard = AbortOnDrop(health_refresher);
    let _watch_guard = watch_scoped::CloseOnDrop(Arc::clone(&surface));

    // NO READ TIMEOUT HERE, AND THAT IS DELIBERATE -- but it rests on the supervisor,
    // so the dependency is named rather than left for someone to rediscover.
    //
    // An error propagates and a clean EOF returns, both ending this loop and dropping
    // the connection for the supervisor to respawn against. The uncovered case is a
    // SILENTLY HALF-OPEN connection where no bytes and no error ever arrive: this
    // blocks in `read_frame` forever, holding a corpse it cannot notice. That is the
    // vault's exact profile -- long-lived, low-traffic, idle for hours -- and it is the
    // shape that took a sibling module's credential leg dark in August.
    //
    // THIS DAEMON HAS NO SELF-LIVENESS. Detection is entirely the supervisor's prober,
    // verified at source in subconscious (supervise.rs): a timed-out probe counts into
    // consecutive_failures and at the threshold calls health_restart_child on an
    // UNCONDITIONAL path -- no action config is consulted, so `on_degraded` cannot
    // suppress it. That lane fires only for a module that does not ANSWER; the
    // configurable actions gate the other lane, where a module answers with a degraded
    // status. A deaf daemon rides the unconditional one.
    //
    // The numbers, all compiled defaults this module's config does not override, READ
    // FROM subc-core's supervise.rs AND LAST RE-DERIVED 2026-09-02 (DEFAULT_HEALTH_CADENCE,
    // DEFAULT_HEALTH_DEADLINE, DEFAULT_HEALTH_FAILURE_THRESHOLD, DEFAULT_DRAIN_TIMEOUT,
    // DEFAULT_MAX_RESTARTS -- named so a re-check is a grep rather than an archaeology):
    //
    // THE DATE IS THE POINT, not decoration. A borrowed constant that names its source but
    // not when it was last true reads as current forever, and this block instructs a future
    // reader NOT to add a liveness probe -- an instruction that survives the numbers being
    // wrong. Attribution tells you whose fact it is; only a date is falsifiable by someone
    // who knows the sibling has shipped since.
    //
    // WHEN RE-CHECKING, READ THE CONSTANT AND NOT A MATCH ON ITS NAME. A grep for
    // `failure_threshold` in that file also hits a test fixture carrying the same value 3,
    // so a wrong read and a right one are indistinguishable by their answer today, and
    // would silently "confirm" this block against a number nothing ships if the fixture
    // ever drifted from the default.
    //
    // cadence 30s, deadline 5s, failure_threshold 3, drain 30s. So the dark window is
    // ~90s to Unresponsive plus up to 30s drain before SIGKILL. Acceptable because a
    // read failing for two minutes is a `transient` refusal every consumer retries.
    //
    // THE BUDGET IS THE REAL FAILURE MODE, not the window: 3 crash restarts within a
    // 600s window (DEFAULT_MAX_RESTARTS, DEFAULT_RESTART_WINDOW), re-derived at source
    // 2026-09-05. Restarts older than the window release their slot, so the budget is a
    // RATE and not a lifetime cap.
    //
    // THIS PARAGRAPH SAID "3, LIFETIME" UNTIL subc-core 0.17.17, AND THE DATE IS WHY IT
    // WAS CAUGHT. That is the mechanism this block argues for working once: a borrowed
    // constant that named its source but not when it was last true would still read as
    // current, and the conclusion drawn from it would have kept its authority after the
    // premise stopped holding.
    //
    // What the correction changes: a recurring silent death SPREAD THIN no longer parks
    // the module -- deaths more than 600s apart never accumulate. What it does not
    // change, and the reason this paragraph still stands: a FAST loop still parks, and
    // parked means every credential in the fleet unreachable until an operator revives
    // it. So "the supervisor restarts us" remains true only three times in ten minutes,
    // which is the case a genuine crash loop produces.
    //
    // Config-gate calls now use this connection too, with a bounded deadline in
    // their worker. They never occupy this reader while awaiting a reply, so probes
    // remain responsive and the supervisor still detects a silent half-open link.
    loop {
        let frame = if let Some(frame) = deferred.pop_front() {
            Some(frame)
        } else {
            ingress.recv().await
        }
        .transpose()?;
        let Some(frame) = frame else {
            return Ok(()); // clean EOF: subc closed the connection.
        };
        if daemon_control.dispatch(&frame) {
            continue;
        }
        if let Some(gate) = &gate {
            if gate.dispatch(&frame).await? {
                continue;
            }
        }
        if !handle_ingress_frame(
            frame,
            &egress,
            &surface,
            &admin,
            &routes,
            &mut ingress,
            &mut deferred,
        )
        .await?
        {
            return Ok(());
        }
    }
}

/// Route this process's log lines into the fleet's dated segments (fleet-logging r2):
/// `<data dir>/logs/claustrum.<YYYY-MM-DD>.log`, one line per event, redacted by the
/// fleet credential redactor before the write.
///
/// THE DIRECTORY IS THE ONE THE SUPERVISOR HANDED US, not a second resolution. The spec's
/// rule is that where two components must agree on a path one resolves it and the other
/// is told; an isolated test instance that re-derived the path would append to the
/// operator's segment and read as equivalent. So this runs after the storage descriptor
/// is decoded, and before anything the serve loop could log.
///
/// A failure here must not take the vault down. The crate already falls back to stderr
/// on its own when the directory is unwritable; the only errors left are a missing module
/// id (impossible here, it is passed) and a subscriber installed twice, which is one
/// stderr line in the daemon's capture -- exactly where a logger that failed to start
/// should be visible.
fn init_fleet_log(module_id: &str, data_dir: &std::path::Path) {
    // The id this process registered under, so the segment and every logger name root
    // match what the supervisor and `ck module logs` call it.
    let mut config = cortexkit_log::Config::in_dir(module_id, data_dir.join("logs"));
    // The supervisor injects the operator's retention choices at spawn. `Config::from_env`
    // would read them too, but it also resolves the data directory itself, which is the
    // second resolution this function exists to avoid.
    let env_u32 = |name: &str| std::env::var(name).ok()?.trim().parse::<u32>().ok();
    if let Some(days) = env_u32("CK_LOG_MAX_AGE_DAYS") {
        config.retention.max_age_days = days;
    }
    if let Some(mb) = env_u32("CK_LOG_ALARM_SEGMENT_MB") {
        config.retention.alarm_segment_mb = mb;
    }
    if let Err(error) = cortexkit_log::init_with_crates(config, vault_log_crates()) {
        eprintln!("claustrum: fleet logger not installed: {error}");
    }
}

/// Crates whose events are the vault's own lines, in Rust spelling. Under a crate
/// policy every other crate counts as a dependency: it is labelled
/// `claustrum.dep.<crate>` and capped at WARN. A vault crate missing here would
/// therefore lose its INFO lines without any error, which is why a test compares
/// this list with the workspace on disk. The two bus crates are listed so they keep
/// logging as before the policy, including the INFO line the bus client writes when
/// a hub outage ends.
const VAULT_LOG_CRATES: &[&str] = &[
    "ck_claustrum",
    "claustrum_module_probe",
    "credentials_core",
    "claustrum_providers",
    "claustrum_model",
    "cortexkit_claustrum_client",
    "cortexkit_bus_client",
    "cortexkit_bus_nats",
];

/// The vault's crate policy plus the bus client's level ceilings for async-nats.
/// The bus client logs each hub outage once, as a WARN when the link drops and an
/// INFO when it is back. async-nats's connector would otherwise add one ERROR per
/// reconnect attempt, about ten in the one second of a planned bus restart. The
/// ceilings come from the bus client's own constant, so they follow its releases.
fn vault_log_crates() -> cortexkit_log::Crates {
    async_nats_ceilings().into_iter().fold(
        cortexkit_log::Crates::new().own(VAULT_LOG_CRATES.iter().copied()),
        |crates, (module, level)| crates.ceiling(module, level),
    )
}

/// Parse `cortexkit_bus_client::ASYNC_NATS_LOG_DIRECTIVE` (`path=level` pairs,
/// comma-separated) into ceilings. A piece that doesn't parse is skipped rather
/// than failing startup, since the logger isn't installed yet to report it; a test
/// pins that every piece of the shipped constant parses.
fn async_nats_ceilings() -> Vec<(&'static str, cortexkit_log::LevelFilter)> {
    cortexkit_bus_client::ASYNC_NATS_LOG_DIRECTIVE
        .split(',')
        .filter_map(|piece| {
            let (module, level) = piece.trim().split_once('=')?;
            Some((module, level.parse().ok()?))
        })
        .collect()
}

/// The backup descriptor for this module, written to `<data_dir>/engram-catalog.json`.
/// engram, the fleet's backup module, reads that file in every module's data dir to
/// learn which paths to capture and how. The daemon writes it at every start, so this
/// constant is the only copy anyone edits. It used to be placed by hand, and that copy
/// fell behind: `signed-envelopes/` was kept for weeks and never backed up.
///
/// `signed-payloads/` and `signed-envelopes/` are written by hand during manifest
/// signing ceremonies (see `docs/gh-manifest-signing.md`), not by the daemon,
/// so nothing else would notice them missing from a backup. Any new directory the vault
/// retains in its data dir belongs here, and the test beside this constant names them.
///
/// The non-captured entries say what else lives in the data dir and why engram leaves it
/// alone: `key-source` records where THIS machine keeps the master key, `logs` are this
/// daemon's diagnostics, and `restore-evidence` holds store copies made while testing a
/// restore, which must never be captured again as if they were the live store.
const ENGRAM_CATALOG_JSON: &str = r#"{
  "schema_version": 1,
  "module_id": "claustrum",
  "entries": [
    {
      "entry_id": "claustrum/store",
      "class": "portable",
      "mechanism": "whole-db",
      "path": "store.db",
      "writer_interaction": "backup-api-live"
    },
    {
      "entry_id": "claustrum/signed-payloads",
      "class": "portable",
      "mechanism": "filetree",
      "path": "signed-payloads",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/signed-envelopes",
      "class": "portable",
      "mechanism": "filetree",
      "path": "signed-envelopes",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/recovery",
      "class": "portable",
      "mechanism": "filetree",
      "path": "recovery",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/key-source",
      "class": "device-local",
      "mechanism": "filetree",
      "path": "key-source",
      "reason": "records where this machine keeps the vault master key; meaningless on another machine"
    },
    {
      "entry_id": "claustrum/logs",
      "class": "device-local",
      "mechanism": "filetree",
      "path": "logs",
      "reason": "this machine's daemon diagnostics, kept 14 days"
    },
    {
      "entry_id": "claustrum/restore-evidence",
      "class": "excluded",
      "mechanism": "filetree",
      "path": "restore-evidence",
      "reason": "store copies made while testing a restore; capturing them would back up an old vault as if it were live"
    }
  ]
}
"#;

/// Write [`ENGRAM_CATALOG_JSON`] to `<data_dir>/engram-catalog.json` unless the file
/// already holds exactly those bytes. Returns whether it wrote.
///
/// Owner-only (0600) and atomic: a temp file is written beside the old one and then
/// durably replaces it, so engram never reads a half-written descriptor. engram
/// refuses to capture a module whose descriptor fails to parse, so a torn one would
/// stop the vault being backed up.
fn place_engram_catalog(data_dir: &std::path::Path) -> std::io::Result<bool> {
    use std::io::Write as _;
    let path = data_dir.join("engram-catalog.json");
    if std::fs::read(&path).ok().as_deref() == Some(ENGRAM_CATALOG_JSON.as_bytes()) {
        return Ok(false);
    }
    let tmp = data_dir.join("engram-catalog.json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(ENGRAM_CATALOG_JSON.as_bytes())?;
    file.sync_all()?;
    drop(file);
    // `durable_replace` makes the replace survive a power loss on every OS: it flushes
    // the temp file, then renames and syncs the directory on Unix, or uses MoveFileExW
    // with write-through on Windows. A plain rename has no such guarantee on Windows.
    cortexkit_lease::durable_replace(&tmp, &path)?;
    Ok(true)
}

/// Spawn the background task that keeps the cached health snapshot current. It
/// ticks on [`HEALTH_REFRESH_INTERVAL`] and recomputes off the probe path, so the
/// channel-0 `health.check` reply is always a cheap in-memory read of the last
/// computed snapshot (spec §2: the reply must not do live store work).
fn spawn_health_refresher(
    surface: Arc<ReadSurface>,
    hub: Arc<hub_nats::HubHealth>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(HEALTH_REFRESH_INTERVAL);
        // Skip missed ticks rather than bursting to catch up if a scan ran long.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let surface = Arc::clone(&surface);
            let hub = hub.sample(tokio::time::Instant::now());
            if tokio::task::spawn_blocking(move || surface.refresh_health_with_hub(hub))
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

struct CloseClaimsOnDrop(federation::outbound::RegistrationClaims);

impl Drop for CloseClaimsOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Build the read surface from the HELLO_ACK's storage descriptor: resolve the
/// master key, open + migrate the encrypted store, build the refresh engine with
/// the registered adapters, then reconcile persisted refresh state before exposing reads.
async fn build_surface(
    ack: &ModuleHelloAckBody,
    module_id: &str,
    config_path: PathBuf,
) -> Result<
    (
        ReadSurface,
        admin_surface::AdminSurface,
        federation::login_sharing::ConfigPoll,
        (org_learner::Learner, long_lived_plan::PlanReader),
    ),
    ModuleError,
> {
    let descriptor_value = ack
        .storage
        .as_ref()
        .ok_or_else(|| ModuleError::Message("HELLO_ACK carried no storage descriptor".into()))?;
    let descriptor: StorageDescriptor = serde_json::from_value(descriptor_value.clone())
        .map_err(|e| ModuleError::Message(format!("decoding storage descriptor: {e}")))?;

    let data_dir = sqlite_data_dir(&descriptor)?;
    init_fleet_log(module_id, &data_dir);
    // Derive the vault identity before the data_dir is moved into the resolver config;
    // it binds the admin-op transcript to THIS vault.
    let vault_id = credentials_core::vault_id_for(&data_dir)
        .ok_or_else(|| ModuleError::Message("cannot derive vault id from data dir".into()))?;
    let kimi_device_id_file = credentials_core::refresh_adapters::kimi::device_id_path(&data_dir);
    let resolver_config = resolver_config_from_env(data_dir)?;

    // Open the store, resolve the master key from its plaintext fingerprint, then
    // migrate. Migration 10 needs the key before it can append its category-backfill
    // audit row; a brand-new store has no fingerprint yet and resolves Current.
    // An immediate lease collision makes the supervisor restart the module and returns
    // `Transient` to every consumer whose fetch is in that window. Waiting up to roughly
    // half a second is cheaper than that observable outage, while a persistent writer
    // still receives the same failure after the bounded retry.
    let mut attempt = 0;
    let store = loop {
        attempt += 1;
        match open_sqlite(&descriptor) {
            Ok(store) => break store,
            Err(StoreError::Lease(_)) if attempt < 5 => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(error) => return Err(ModuleError::Message(format!("open store: {error}"))),
        }
    };
    let db_key_id = EncryptedStore::read_db_key_id(&store)
        .map_err(|e| ModuleError::Message(format!("read db key id: {e}")))?;
    let key = resolver::resolve_for_startup(&resolver_config, db_key_id)
        .map_err(|e| ModuleError::Message(format!("master key: {e}")))?;
    // After key resolution, because the resolver creates the data dir and sets it
    // owner-only. Failing to write the descriptor only means engram keeps backing up
    // whatever descriptor is already there (or none), so it is logged and the vault
    // still starts.
    if let Err(error) = place_engram_catalog(&resolver_config.data_dir) {
        tracing::warn!(
            target: "backup",
            kind = ?error.kind(),
            "could not write engram-catalog.json; engram backs up the previous descriptor, if any"
        );
    }
    EncryptedStore::migrate_with_key(&store, &key)
        .map_err(|e| ModuleError::Message(format!("migrate: {e}")))?;

    // Derive the admin-op authority material from the master key BEFORE it is moved
    // into the store: the MAC key (Gate 2's authority root) and this key's non-secret
    // fingerprint (returned in a challenge so the CLI resolves the same key without
    // opening the DB).
    let admin_mac_key = credentials_core::admin_auth::AdminMacKey::derive(&key);
    let admin_key_id = key.key_id();

    let store = EncryptedStore::open(store, key)
        .map_err(|e| ModuleError::Message(format!("open vault: {e}")))?;
    let data_dir = &resolver_config.data_dir;
    let heal_detail = store
        .heal_recovery(data_dir, RecoveryChangeActor::Vault)
        .err()
        .map(|error| {
            let detail = error.health_detail();
            tracing::warn!(target: "claustrum.recovery", "{detail}");
            detail
        });
    let recovery_health_details = [heal_detail, recovery_create_route::no_key_detail(data_dir)];
    store
        .ensure_secret_deposit_key()
        .map_err(|e| ModuleError::Message(format!("bootstrap deposit key: {e}")))?;
    store
        .ensure_cortexkit_github_record()
        .map_err(|e| ModuleError::Message(format!("bootstrap CortexKit GitHub credential: {e}")))?;
    store
        .ensure_fleet_keys(federation::transfer::wall_now_ms())
        .map_err(|e| ModuleError::Message(format!("bootstrap fleet keys: {e}")))?;
    let store = Arc::new(store);
    // Legacy startup reads before surface construction. Gate delivery applies in
    // the module loop before exposing routes or starting federation workers.
    let mut login_sharing =
        federation::login_sharing::ConfigPoll::new(config_path, Arc::clone(&store));
    if !ack
        .subc_capabilities
        .iter()
        .any(|cap| cap == subc_protocol::config::CONFIG_GATE_CAPABILITY)
    {
        login_sharing
            .poll()
            .await
            .map_err(|_| ModuleError::Message("cannot apply login sharing config".into()))?;
    }

    let http =
        Arc::new(ReqwestTransport::new().map_err(|e| ModuleError::Message(format!("http: {e}")))?);
    let org_learner = org_learner::Learner::new(Arc::clone(&store), http.clone());
    let plan_reader = long_lived_plan::PlanReader::new(Arc::clone(&store), http.clone());
    let adapters = registered_refresh_adapters(kimi_device_id_file);
    // A remote record's home names its refresh adapter; this vault lists only one it
    // registers itself, so the remote read validates against exactly this set.
    let adapter_names: Vec<String> = adapters
        .iter()
        .map(|adapter| adapter.name().to_string())
        .collect();
    let engine = Arc::new(RefreshEngine::new(store, adapters, http));

    // THE BOOT GATE: resolve every dangling intent before serving any read.
    //
    // Each outcome names WHY a credential was forced to needs_reauth, and that reason
    // is otherwise unrecoverable: the store's audit entry for these is a generic
    // `invalidate` from actor `vault`, identical whether the adapter had no validity
    // check, ran one and it failed, or the record could not be read. Only the
    // corruption-guard arm writes a distinguishing alarm. So an operator asking why a
    // credential needed re-login after a crash gets no answer unless the reason is
    // recorded here.
    //
    // Written to `auth_events` rather than the chain: the chain already holds the
    // authoritative invalidate, and this is the explanation, which is exactly the
    // split that table exists for. Best-effort -- a diagnostics write must never fail
    // the boot gate, whose job is to resolve intents before serving reads.
    let outcomes = engine
        .reconcile()
        .await
        .map_err(|e| ModuleError::Message(format!("boot reconciliation: {e}")))?;
    record_reconciliation_reasons(&engine, &outcomes);

    // The admin surface shares the engine (same store + per-credential single-flight
    // locks), so a route-driven admin write and a refresh for one credential are
    // serialized by the same lock.
    let admin = admin_surface::AdminSurface::new(
        Arc::clone(&engine),
        admin_mac_key,
        vault_id,
        admin_key_id,
    )
    .with_login_data_dir(resolver_config.data_dir);
    Ok((
        ReadSurface::new(engine, FetchLimiter::new(Caps::default()))
            .with_refresh_adapter_names(adapter_names)
            .with_recovery_health_details(recovery_health_details),
        admin,
        login_sharing,
        (org_learner, plan_reader),
    ))
}

/// Record WHY boot reconciliation forced any credential to `needs_reauth`.
///
/// A free function rather than an inline loop so the boot gate and its test call the
/// SAME code. Written inline first, which made the test pass with the boot gate's copy
/// deleted -- it was exercising its own duplicate, not the daemon's path.
///
/// Best-effort: a diagnostics write must never fail the boot gate, whose job is to
/// resolve dangling intents before any read is served.
fn record_reconciliation_reasons(
    engine: &RefreshEngine,
    outcomes: &[credentials_core::engine::Reconciliation],
) {
    for outcome in outcomes {
        if let credentials_core::engine::Reconciliation::NeedsReauth {
            credential_id,
            reason,
        } = outcome
        {
            let _ = engine.store().record_auth_event(
                credential_id,
                credentials_core::store::AuthObservation {
                    kind: AuthEventKind::ReconcileNeedsReauth.as_str(),
                    provider_status: None,
                    detail: Some(reason.as_str()),
                    reporter_source: None,
                    principal: None,
                },
                None,
            );
        }
    }
}

/// Drain both egress lanes to the wire, CONTROL-FIRST. On every wakeup, all currently-
/// queued control frames are flushed before any route frame, and `select!` biases toward
/// the control lane — so a health.check reply can never sit behind a backlog of route
/// responses (the liveness guarantee: control egress is not starvable by data traffic).
/// Returns when BOTH lanes are closed and drained; shutdown separately bounds this wait.
async fn drain_writer<W>(
    write_half: W,
    mut control_rx: mpsc::Receiver<Frame>,
    mut route_rx: mpsc::Receiver<Frame>,
) -> Result<(), ModuleError>
where
    W: AsyncWrite + Unpin,
{
    let mut writer = BufWriter::new(write_half);
    let mut control_open = true;
    let mut route_open = true;

    // Write every frame currently queued on a lane without awaiting new arrivals.
    macro_rules! drain_ready {
        ($rx:expr) => {
            while let Ok(frame) = $rx.try_recv() {
                write_frame(&mut writer, &frame)
                    .await
                    .map_err(|e| ModuleError::Message(e.to_string()))?;
            }
        };
    }

    while control_open || route_open {
        // Bias to control: `select!`'s first-listed branch is polled first, and after any
        // wakeup we flush ALL pending control frames before touching the route lane.
        tokio::select! {
            biased;
            maybe = control_rx.recv(), if control_open => match maybe {
                Some(frame) => {
                    write_frame(&mut writer, &frame)
                        .await
                        .map_err(|e| ModuleError::Message(e.to_string()))?;
                    drain_ready!(control_rx);
                }
                None => control_open = false,
            },
            maybe = route_rx.recv(), if route_open => match maybe {
                Some(frame) => {
                    // Control frames that arrived meanwhile jump ahead of this route frame.
                    drain_ready!(control_rx);
                    write_frame(&mut writer, &frame)
                        .await
                        .map_err(|e| ModuleError::Message(e.to_string()))?;
                    // Deliberately NO route-lane drain here: emit ONE route frame per
                    // iteration, then fall back to the biased select so the control
                    // lane is re-polled between every route frame. Draining all ready
                    // route frames in a loop would let a producer that keeps the route
                    // queue non-empty starve control indefinitely — the exact
                    // liveness hole the two-lane split exists to close.
                }
                None => route_open = false,
            },
        }
        writer
            .flush()
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    Ok(())
}

async fn send_hello(
    writer: &mpsc::Sender<Frame>,
    config: &ModuleConfig,
) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&ModuleHelloBody {
        manifest: manifest(&config.module_id, config.launch_nonce_source.clone()),
        protocol_ver: PROTOCOL_VERSION,
        // Advertise health.check so the daemon actively probes us (capability-
        // gated: unadvertised = health "unknown", never probed). We answer L2
        // through the same channel-0 dispatch and report L3 domain health from a
        // cheap no-decrypt metadata scan.
        control_ops: Some(vec![
            MODULE_CONTROL_OP_HEALTH_CHECK.to_string(),
            subc_protocol::config::CONFIG_REVIEW_OP.into(),
        ]),
        // Only legacy endpoint registration echoes the supervisor's launch nonce.
        // On that path it proves this process was spawned by the
        // supervisor rather than merely able to complete the handshake.
        //
        // Whether the supervisor ENFORCES that is a property of its config, not of
        // this code -- an id it does not treat as reserved authorizes any HELLO,
        // and the echo is then a key for a lock nobody installed. This module
        // cannot observe which case it is in and must send the nonce on that path,
        // so nothing here should be read as evidence that the check happens.
        launch_nonce: config.launch_nonce.clone(),
        // Do not advertise new connection capabilities or resume registration.
        // The protocol omits both fields when unset.
        module_capabilities: None,
        resume_token: None,
    })
    .map_err(ModuleError::Json)?;
    // Channel-0 control frames carry the reserved epoch 0 (wire v2 §3.1).
    let frame = Frame::build(FrameType::Hello, control_flags(), 0, 0, HELLO_CORR, body)
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

async fn expect_hello_ack<R>(reader: &mut R) -> Result<ModuleHelloAckBody, ModuleError>
where
    R: AsyncRead + Unpin,
{
    let frame = read_frame(reader)
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?
        .ok_or_else(|| ModuleError::Message("connection closed before HELLO_ACK".into()))?;
    match frame.header.ty {
        FrameType::HelloAck => serde_json::from_slice(&frame.body).map_err(ModuleError::Json),
        FrameType::Error => {
            let body =
                serde_json::from_slice::<ErrorBody>(&frame.body).map_err(ModuleError::Json)?;
            Err(ModuleError::Message(format!(
                "subc rejected HELLO: {} — {}",
                body.code, body.message
            )))
        }
        // Named in full because this line is the only record of the event: the process
        // exits and the supervisor restarts it. The channel and epoch say whether a
        // consumer's request reached us before the supervisor acknowledged the handshake.
        ty => Err(ModuleError::Message(format!(
            "unexpected frame {ty:?} awaiting HELLO_ACK (channel {}, epoch {}, corr {})",
            frame.header.channel, frame.header.epoch, frame.header.corr
        ))),
    }
}

/// A bind may wait for a durable commit. Ingress stays ordered across that wait,
/// except that a channel-0 Ping can use the control lane immediately.
async fn handle_ingress_frame(
    frame: Frame,
    egress: &Egress,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    routes: &Arc<RouteEpochs>,
    ingress: &mut mpsc::Receiver<Result<Frame, ModuleError>>,
    deferred: &mut std::collections::VecDeque<Result<Frame, ModuleError>>,
) -> Result<bool, ModuleError> {
    let control_request = frame.header.channel == 0 && frame.header.ty == FrameType::Request;
    let handling = handle_frame(frame, egress, surface, admin, routes);
    if !control_request {
        return handling.await;
    }
    tokio::pin!(handling);
    while deferred.len() < EGRESS_BUFFER {
        tokio::select! {
            biased;
            result = &mut handling => return result,
            next = ingress.recv() => match next {
                Some(Ok(frame)) if frame.header.channel == 0 && frame.header.ty == FrameType::Ping => {
                    handle_frame(frame, egress, surface, admin, routes).await?;
                }
                Some(frame) => deferred.push_back(frame),
                None => break,
            },
        }
    }
    // A full inbox applies backpressure instead of accumulating more deferred frames.
    handling.await
}

/// Returns `Ok(false)` to stop the loop (graceful goodbye / EOF). Channel-0 control
/// frames (ping/pong, route-bind, health.check) egress on the priority control lane;
/// data-plane route responses egress on the route lane, so control liveness is never
/// starved by route traffic.
async fn handle_frame(
    frame: Frame,
    egress: &Egress,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    routes: &Arc<RouteEpochs>,
) -> Result<bool, ModuleError> {
    // Wire v2 layer-2 validation (spec §3.3): every nonzero-channel ingress frame
    // is checked against the local route map BEFORE dispatch or any lifecycle
    // effect — Request, Cancel, and Goodbye alike. Epoch mismatch or unknown slot
    // is a SILENT drop (never an Error frame: only the daemon's relay emits
    // unknown_channel; a module-emitted Error would inject into the corr space of
    // the slot's next tenant, the exact confusion the epoch exists to prevent).
    if frame.header.channel != 0 && !routes.matches(frame.header.channel, frame.header.epoch) {
        // Loud here, silent on the wire. First occurrence per (channel, epoch) only: a
        // stale sender loops, and an unbounded write on the ingress path is a lever.
        if routes.note_drop(frame.header.channel, frame.header.epoch) {
            let expected = routes
                .expected(frame.header.channel)
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown-slot".to_string());
            // Every field is a frame-header integer or a value this module chose. Nothing
            // from a request body can reach this line -- see `LOG_SITES`.
            tracing::warn!(
                target: "routes",
                channel = frame.header.channel,
                arrived_epoch = frame.header.epoch,
                expected = %expected,
                "route-epoch drop: frames for a binding this module does not hold; compare \
                 with the supervisor's live route census -- equal to the live epoch means \
                 the census moved under this check, lower means the sender predates its \
                 own re-bind",
            );
        }
        return Ok(true);
    }
    match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => {
            let pong = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(&egress.control, pong).await?;
            Ok(true)
        }
        FrameType::Goodbye if frame.header.channel == 0 => {
            routes.close_login_routes();
            routes.start_watch_drain(surface, admin);
            routes.finish_watch_drain().await?;
            Ok(false)
        }
        FrameType::Push if frame.header.channel == 0 => {
            if matches!(
                serde_json::from_slice::<subc_protocol::session::ModuleControlCommand>(&frame.body),
                Ok(subc_protocol::session::ModuleControlCommand::Draining { .. })
            ) {
                routes.start_watch_drain(surface, admin);
            }
            Ok(true)
        }
        FrameType::Goodbye => {
            // An epoch-valid route goodbye: forget the binding, that connection's
            // limiter state, AND its admin bind state (principal + nonce).
            routes.remove(frame.header.channel);
            surface.watches.close(frame.header.channel);
            admin.home().manifest_watches.close(frame.header.channel);
            surface
                .drop_connection(route_connection_id(
                    frame.header.channel,
                    frame.header.epoch,
                ))
                .await;
            admin.drop_bind(frame.header.channel);
            Ok(true)
        }
        FrameType::Request if frame.header.channel == 0 => {
            handle_control_request(frame, &egress.control, surface, admin, routes).await?;
            Ok(true)
        }
        FrameType::Request => {
            // Data-plane request on a route channel: a read op or an admin op. Spawn
            // so a slow refresh/commit never head-of-line-blocks another route. Its
            // response egresses on the route lane, never the control lane.
            let route = egress.route.clone();
            let admin = Arc::clone(admin);
            let request = RouteRequest::decode(frame);
            if let Some(method) = request
                .body
                .as_ref()
                .ok()
                .and_then(|body| login_daemon::Method::parse(&body.method))
            {
                login_daemon::serve(method, request, route, admin, Arc::clone(routes));
                return Ok(true);
            }
            if request.body.as_ref().is_ok_and(|r| {
                matches!(
                    r.method.as_str(),
                    OP_OPERATOR_OP
                        | access_request::OP_REQUEST
                        | access_request::OP_STATUS
                        | recovery_passkey_route::PREPARE
                        | recovery_passkey_route::SEAL
                        | recovery_create_route::PREPARE
                        | recovery_create_route::CONFIRM
                        | recovery_status_route::STATUS
                        | recovery_status_route::DISCARD
                ) || github_installations::is_picker_op(&r.method)
            }) {
                let bind =
                    admin.capture_operator_bind(request.header.channel, request.header.epoch);
                let routes = Arc::clone(routes);
                let surface = Arc::clone(surface);
                tokio::spawn(async move {
                    let _ =
                        serve_operator(request, &route, &admin, &surface, bind.as_ref(), &routes)
                            .await;
                });
                return Ok(true);
            }
            let surface = Arc::clone(surface);
            // The epoch check above accepted this frame under the current bind. Snapshot
            // who that bind speaks for and its declared grants before spawning so a later
            // route reuse cannot lend new authority to an already-accepted request.
            let caller = admin.route_caller(request.header.channel);
            let secret_carrier = secret_carrier(&request, &admin, &caller);
            let remote_watch = if matches!(&caller, federation::RouteCaller::Member(_))
                && request
                    .body
                    .as_ref()
                    .is_ok_and(|request| request.method == federation::ingress::OP_MANIFEST_WATCH)
            {
                Some(admin.home().manifest_watches.register(request.header))
            } else {
                None
            };
            // Register subscriptions before reading the next ingress frame, so a
            // following CANCEL or route close cannot race ahead of registration.
            // Opening only spawns the SQLite work; it never waits on the reactor.
            if request
                .body
                .as_ref()
                .is_ok_and(|request| request.method == "connectors.watch")
            {
                serve_read_request(
                    request,
                    &route,
                    &surface,
                    &admin,
                    federation::ingress::ScopedCaller::hand_only(caller.principal()),
                )
                .await?;
                return Ok(true);
            }
            if let federation::RouteCaller::Principal(principal) = &caller {
                if request.body.as_ref().is_ok_and(|request| {
                    request.method == OP_WATCH_SCOPED
                        || (matches!(
                            request.method.as_str(),
                            manifest::OP_WATCH | manifest::OP_POLICY_WATCH
                        ) && manifest::admitted(&request.method, principal.as_ref())
                            && request.params.as_object().is_some_and(|p| p.is_empty()))
                }) {
                    let principal = principal.clone();
                    serve_read_request(request, &route, &surface, &admin, principal).await?;
                    return Ok(true);
                }
            }
            // Everything else runs on its own task, including a federation op, whose
            // callosum lookups and refresh wait on the outbound client: no outbound
            // wait ever runs on this frame loop or the control lane.
            let routes = Arc::clone(routes);
            tokio::spawn(async move {
                let _ = dispatch_request(
                    request,
                    &route,
                    &surface,
                    &admin,
                    caller,
                    remote_watch,
                    secret_carrier,
                    &routes,
                )
                .await;
            });
            Ok(true)
        }
        FrameType::Cancel => {
            routes.3.cancel_watch(frame.header);
            surface
                .watches
                .cancel(frame.header.channel, frame.header.corr);
            admin
                .home()
                .manifest_watches
                .cancel(frame.header.channel, frame.header.corr);
            Ok(true)
        }
        _ => Ok(true),
    }
}

async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    routes: &Arc<RouteEpochs>,
) -> Result<(), ModuleError> {
    let request = match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
        Ok(request) => request,
        Err(_) => {
            // Control variants and their fields grow independently of this module: a
            // newer daemon can send a `route.bind` whose scope stamp carries a field this
            // build's protocol crate refuses. REFUSE IT on the Error lane, the protocol's
            // rejection path, rather than leaving it unanswered. An unanswered bind holds
            // the opener until the daemon's bind timeout and reads as a slow vault; a
            // refusal fails that one route at once and leaves every other route alone.
            // The body is never logged or echoed: it may carry a principal or scope data.
            tracing::warn!(target: "routes", "refused undecodable channel-0 control request");
            return send_route_error(
                writer,
                frame.header.ver,
                0,
                0,
                frame.header.corr,
                "invalid_control_body",
                "this vault build cannot decode the control request",
            )
            .await;
        }
    };
    let response_body = match request {
        ModuleControlRequest::RouteBind {
            route_channel,
            epoch,
            identity,
            principal,
            scope,
            ..
        } => {
            // A route opened under a FLOW's scope is refused at bind. The vault authorizes
            // on the bind's principal and never on the scope, so serving it would hand a
            // flow whatever the opening module's grants reach: credential material read on
            // a flow's behalf, attributed to the module. Nothing in the fleet reads
            // credentials for a flow, so this refuses by name rather than guessing a
            // policy, and no route is installed for it.
            if scope
                .as_ref()
                .is_some_and(|stamp| stamp.attributes.flow_id.is_some())
            {
                tracing::warn!(
                    target: "routes",
                    route_channel,
                    "refused a route bind under a flow scope"
                );
                return send_route_error(
                    writer,
                    frame.header.ver,
                    0,
                    0,
                    frame.header.corr,
                    "flow_scopes_unsupported",
                    "the vault does not serve routes opened under a flow scope",
                )
                .await;
            }
            // Retire the old epoch before clearing route state so pending requests
            // cannot restore the old counters during cleanup.
            routes.remove(route_channel);
            surface.drop_channel(route_channel).await;
            surface.watches.close(route_channel);
            admin.home().manifest_watches.close(route_channel);
            // Record the bind's daemon-stamped principal (Gate 1 provenance) against
            // the route channel, under the newly installed wire epoch. An absent principal stamp
            // records as `Unverified` — never `direct` — so admin ops fail closed on
            // an older daemon. Reads remain anonymous/handle-scoped regardless.
            // The opener's harness is recorded with it: on a `reserved:callosum` route a
            // `fed-` harness marks a call forwarded from another computer, which the bind
            // registry then serves with no principal (see `AdminSurface::principal`).
            let principal = principal.unwrap_or(subc_protocol::Principal::Unverified);
            let peer = serde_json::from_slice::<serde_json::Value>(&frame.body).and_then(|mut body| {
                // An invalid build mark grants no authority, but does not refuse the bind.
                if let Some(build) = body.get("peer_build") {
                    if build.as_str() != Some("production") {
                        tracing::warn!(target: "routes", route_channel, "ignored invalid peer_build on route bind");
                        body.as_object_mut().unwrap().remove("peer_build");
                    }
                }
                serde_json::from_value::<subc_protocol::peer::RouteBindPeer>(body)
            });
            let peer = match peer {
                Ok(peer) => peer,
                Err(_) => {
                    admin.drop_bind(route_channel);
                    return send_route_error(
                        writer,
                        frame.header.ver,
                        0,
                        0,
                        frame.header.corr,
                        "invalid_control_body",
                        "this vault build cannot decode the control request",
                    )
                    .await;
                }
            };
            if identity.harness.starts_with("fed-phone:") {
                tracing::info!(target: "routes", route_channel, production_build = peer.peer_build.as_deref() == Some("production"), "phone route bound");
            }
            let admin = Arc::clone(admin);
            blocking_task(move || {
                admin.record_connector_bind(
                    route_channel,
                    epoch,
                    principal,
                    &identity.harness,
                    peer.operator_app.map(|app| app.app),
                    scope.as_ref(),
                    peer.caller.as_ref(),
                    peer.peer_build,
                );
            })
            .await?;
            // The committed declaration and the captured bind state must be in
            // place before ingress can accept any frames for the new epoch.
            routes.install(route_channel, epoch);
            ModuleControlResponse::RouteBindAck {}
        }
        ModuleControlRequest::HealthCheck {} => {
            // L3 domain health: a cheap no-decrypt metadata scan. `Failing` only
            // when the store is unreadable (real serving inability); a credential
            // needing re-auth is `degraded` detail, never `failing`, so a healthy
            // vault is never restart-flapped.
            health_report_with_usage(surface)
        }
    };
    let body = serde_json::to_vec(&response_body).map_err(ModuleError::Json)?;
    let response = Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, response).await
}

const MAX_DOCTOR_HEALTH_IDS: usize = 3;
const HEALTH_LOGIN_TEMPLATE: &str = "ck auth login --provider <provider> --id <id> --replace";

fn health_login_command(id: &str) -> Option<String> {
    use credentials_core::catalog::{api_key_provider, login_provider};
    use credentials_core::oauth_login::login_id_is_valid;

    health_summary::command_id(id)?;
    let (method, rest) = id.split_once(':')?;
    let provider = rest.split(':').next()?;
    // Health reads metadata without opening envelopes, so the catalog and id
    // determine the suggestion; neither can confirm the existing record's kind.
    let matches_login = if method == "apikey" {
        login_id_is_valid(api_key_provider(provider)?.default_id, id)
    } else if provider == "snowflake" {
        let account = rest.split(':').nth(1)?;
        credentials_core::refresh_adapters::snowflake::validate_credential_id(account, id).is_ok()
    } else {
        login_id_is_valid(login_provider(provider)?.default_id, id)
    };
    matches_login.then(|| format!("ck auth login --provider {provider} --id {id} --replace"))
}

fn append_health_ids(
    detail: &mut String,
    ids: &[String],
    shown: usize,
    total: usize,
    sanitize: fn(&str) -> String,
) {
    if shown == 0 {
        return;
    }
    detail.push_str(": ");
    for (i, id) in ids.iter().take(shown).enumerate() {
        if i > 0 {
            detail.push_str(", ");
        }
        detail.push_str(&sanitize(id));
    }
    if shown < total {
        detail.push_str(&format!(" and {} more", total - shown));
    }
}

fn health_action_count(n: usize, compact_counts: bool) -> String {
    if compact_counts && n > 9999 {
        "9999+".to_string()
    } else {
        n.to_string()
    }
}

fn needs_action_summary(health: &credentials_core::health::VaultHealth) -> String {
    use health_summary::{fits, summary_id};

    let render = |login_ids, corrupt_ids, command, compact_counts| {
        let mut summary = String::new();
        if health.corrupt > 0 {
            let count = health_action_count(health.corrupt, compact_counts);
            let subject = if health.corrupt == 1 {
                "credential"
            } else {
                "credentials"
            };
            summary.push_str(&format!(
                "{count} {subject} can't be read and must be added again"
            ));
            append_health_ids(
                &mut summary,
                &health.corrupt_ids,
                corrupt_ids,
                health.corrupt,
                summary_id,
            );
            summary.push('.');
        }
        if health.needs_reauth > 0 {
            if !summary.is_empty() {
                summary.push(' ');
            }
            let count = health_action_count(health.needs_reauth, compact_counts);
            let (subject, scope) = if health.needs_reauth == 1 {
                ("login needs", "it")
            } else {
                ("logins need", "each one")
            };
            summary.push_str(&format!("{count} {subject} signing in again"));
            append_health_ids(
                &mut summary,
                &health.needs_reauth_ids,
                login_ids,
                health.needs_reauth,
                summary_id,
            );
            summary.push_str(&format!(
                ". Signing in again usually fixes {scope}: run `{command}`"
            ));
        }
        summary
    };
    let login_ids = health.needs_reauth_ids.len().min(MAX_DOCTOR_HEALTH_IDS);
    let corrupt_ids = health.corrupt_ids.len().min(MAX_DOCTOR_HEALTH_IDS);
    let concrete = if health.needs_reauth == 1 {
        health
            .needs_reauth_ids
            .first()
            .and_then(|id| health_login_command(id))
    } else {
        None
    };
    let command = concrete.as_deref().unwrap_or(HEALTH_LOGIN_TEMPLATE);
    if health.token_ends_soon > 0 {
        let full = render(login_ids, corrupt_ids, command, false);
        if let Some(summary) = health_summary::with_token_end(&full, health) {
            return summary;
        }
    }
    // Drop corrupt ids before login ids. Prefer the actual command to an id
    // list, but try the list again if a template is the only command that fits.
    let id_counts = (0..=corrupt_ids)
        .rev()
        .map(|shown| (login_ids, shown))
        .chain((0..login_ids).rev().map(|shown| (shown, 0)));
    for (login_ids, corrupt_ids) in id_counts {
        let summary = render(login_ids, corrupt_ids, command, false);
        if fits(&summary) {
            return summary;
        }
    }
    if concrete.is_some() {
        for shown in (0..=login_ids).rev() {
            let summary = render(shown, 0, HEALTH_LOGIN_TEMPLATE, false);
            if fits(&summary) {
                return summary;
            }
        }
    }
    render(0, 0, HEALTH_LOGIN_TEMPLATE, true)
}

/// Map the wire-agnostic core [`VaultHealth`] onto the subc health-report wire
/// shape. Readers take the next step from `summary`; `detail` is operator text
/// with no next-step command.
fn health_report(
    health: &credentials_core::health::VaultHealth,
    hub: Option<&str>,
) -> ModuleControlResponse {
    use credentials_core::health::VaultHealthStatus;
    let status = match health.status {
        VaultHealthStatus::Ok if hub.is_none() => HealthStatus::Ok,
        VaultHealthStatus::Ok => HealthStatus::Degraded,
        VaultHealthStatus::Degraded => HealthStatus::Degraded,
        VaultHealthStatus::Failing => HealthStatus::Failing,
    };
    let overdue = (health.status == VaultHealthStatus::Degraded && health.overdue_intents > 0)
        .then(|| {
            format!(
                "{} overdue refresh intent(s) [{}]",
                health.overdue_intents,
                health.overdue_intent_ids.join(", ")
            )
        });
    let mut summary = None;
    let mut detail = if health.refresher_stalled {
        Some(
            "health refresher stalled: the background snapshot task stopped updating \
             (wedged or panicked); serving a possibly-stale snapshot, restart the daemon"
                .to_string(),
        )
    } else if health.fenced_out {
        Some(
            "fenced out by a newer writer: this daemon lost the single-writer lease \
             (find the other writer)"
                .to_string(),
        )
    } else if !health.store_readable {
        Some("store unreadable: cannot serve any credential (check disk / lease)".to_string())
    } else if health.needs_reauth > 0 || health.corrupt > 0 || health.token_ends_soon > 0 {
        let advice = needs_action_summary(health);
        if advice.is_empty() {
            // An ending-soon id can be too long for even the shortest advice.
            Some(format!(
                "{} Claude login token(s) ending soon",
                health.token_ends_soon
            ))
        } else {
            summary = Some(advice);
            None
        }
    } else {
        None
    };
    for suffix in [overdue.as_deref(), hub].into_iter().flatten() {
        match &mut detail {
            Some(detail) => {
                detail.push_str("; ");
                detail.push_str(suffix);
            }
            None => detail = Some(suffix.to_string()),
        }
    }
    // The counts are OMITTED when the store could not be read, rather than reported as
    // zero.
    //
    // Zero is what an empty vault reports, so a consumer plotting `active` cannot tell
    // "no credentials" from "could not count credentials" and draws a clean line either
    // way. The provenance is available -- `storeReadable` is false in the same object,
    // and `detail` names the reason -- but that requires the consumer to correlate two
    // fields, and nothing makes it. Omission does: a field that is absent cannot be
    // plotted as a value, so the bad reading becomes impossible instead of merely
    // avoidable.
    //
    // The flags stay present in both cases, because they are measurements about the
    // daemon rather than about the store, and they remain true when the store is
    // unreadable.
    let mut metrics = json!({
        "storeReadable": health.store_readable,
        "fencedOut": health.fenced_out,
        "refresherStalled": health.refresher_stalled,
    });
    if health.store_readable {
        let counted = json!({
            "credentialsTotal": health.credentials_total,
            "active": health.active,
            "needsReauth": health.needs_reauth,
            "retired": health.retired,
            "corrupt": health.corrupt,
            "needsReauthIds": health.needs_reauth_ids,
            "tokenEndsSoon": health.token_ends_soon,
            "tokenEndsSoonIds": health.token_ends_soon_ids,
            "retiredIds": health.retired_ids,
            "corruptIds": health.corrupt_ids,
            "openIntents": health.open_intents,
        });
        if let (Some(target), Some(source)) = (metrics.as_object_mut(), counted.as_object()) {
            for (k, v) in source {
                target.insert(k.clone(), v.clone());
            }
        }
        // The witness needs the sequence and the row MAC as one atomic observation.
        // Omitting either half would let a sequence-only comparison miss a truncated
        // tail that was replaced by fresh legitimate appends at the same sequence.
        if let (Some(seq), Some(entry_mac)) = (&health.audit_seq, &health.audit_tip_mac) {
            if let Some(target) = metrics.as_object_mut() {
                target.insert("auditSeq".to_string(), json!(seq));
                target.insert("auditTipMac".to_string(), json!(entry_mac));
            }
        }
    }
    ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics: Some(metrics),
        summary,
    }
}

fn health_report_with_usage(surface: &ReadSurface) -> ModuleControlResponse {
    use hub_nats::HubHealthStatus;

    let (health, hub) = surface.health_snapshot_with_hub();
    let hub_detail = match hub {
        Some(HubHealthStatus::Unreachable(Some(reason))) => {
            Some(format!("bus_unreachable (hub: {})", reason.as_str()))
        }
        Some(HubHealthStatus::Unreachable(None)) => Some("bus_unreachable (hub)".to_string()),
        Some(HubHealthStatus::NotSetUp | HubHealthStatus::Moving) | None => None,
    };
    let mut report = health_report(&health, hub_detail.as_deref());
    if let ModuleControlResponse::HealthCheck {
        detail,
        metrics: Some(metrics),
        ..
    } = &mut report
    {
        for suffix in surface.recovery_health_details() {
            match detail {
                Some(detail) => {
                    detail.push_str("; ");
                    detail.push_str(suffix);
                }
                None => *detail = Some(suffix.to_string()),
            }
        }
        let metrics = metrics.as_object_mut().expect("health metrics object");
        metrics.extend(
            surface
                .usage
                .metrics()
                .as_object()
                .expect("usage metrics object")
                .clone(),
        );
        let hub_metric = match hub {
            Some(HubHealthStatus::NotSetUp) => Some("not_set_up"),
            Some(HubHealthStatus::Moving) => Some("moving"),
            _ => None,
        };
        if let Some(hub_metric) = hub_metric {
            metrics.insert("hub".to_string(), json!(hub_metric));
        }
    }
    report
}

/// A read-surface request body: `{ "method": "...", "params": { ... } }`.
#[derive(Deserialize)]
struct ReadRequest {
    #[cfg_attr(test, serde(deserialize_with = "count_route_decode"))]
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

struct RouteRequest {
    header: subc_protocol::EnvelopeHeader,
    body: Result<ReadRequest, serde_json::Error>,
}

#[cfg(test)]
thread_local! {
    static ROUTE_DECODE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_route_decode<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    ROUTE_DECODE_COUNT.with(|count| count.set(count.get() + 1));
    String::deserialize(de)
}

impl RouteRequest {
    fn decode(frame: Frame) -> Self {
        Self {
            header: frame.header,
            body: serde_json::from_slice(&frame.body),
        }
    }
}

impl std::fmt::Debug for ReadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut request = f.debug_struct("ReadRequest");
        request.field("method", &self.method);
        if matches!(
            self.method.as_str(),
            OP_OPERATOR_OP
                | access_request::OP_REQUEST
                | OP_REPORT_CONDITION
                | OP_CLEAR_CONDITION
                | federation::ingress::OP_REPORT_CONDITION
                | federation::ingress::OP_CLEAR_CONDITION
                | broker_action::OP_REQUEST_ACTION
                | secret_phone::OP_APPROVE_ACTION
                | secret_phone::OP_ACCESS_APPROVE
                | secret_phone::KEY_DEPOSIT_OP
                | policy_token::OP_POLICY_TOKEN
                | github_installations::TOKEN
                | recovery_passkey_route::SEAL
                | recovery_create_route::PREPARE
                | recovery_create_route::CONFIRM
                | recovery_status_route::STATUS
                | recovery_status_route::DISCARD
        ) || login_daemon::Method::parse(&self.method).is_some()
        {
            request.finish_non_exhaustive()
        } else {
            request.field("params", &self.params).finish()
        }
    }
}

/// The `admin.op` request params: the EXACT authenticated op-body bytes (as a JSON
/// string, so the byte string the caller MAC'd survives the outer envelope verbatim)
/// plus the caller's transcript MAC.
#[derive(Debug, Deserialize)]
struct AdminOpParams {
    /// The op body EXACTLY as MAC'd, carried as a string so no JSON re-encoding on
    /// the outer envelope can perturb the authenticated bytes.
    op_body: String,
    tag_hex: String,
}

#[cfg(test)]
async fn dispatch_route_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    remote_watch: Option<federation::manifest_watch_ingress::PendingOpen>,
) -> Result<(), ModuleError> {
    let request = RouteRequest::decode(frame);
    let carrier = secret_carrier(&request, admin, &caller);
    let routes = Arc::new(RouteEpochs::default());
    dispatch_request(
        request,
        writer,
        surface,
        admin,
        caller,
        remote_watch,
        carrier,
        &routes,
    )
    .await
}

enum SecretCarrier {
    Desktop,
    Phone,
    Missing,
    NotRequired,
}

fn secret_carrier(
    request: &RouteRequest,
    admin: &admin_surface::AdminSurface,
    caller: &federation::RouteCaller,
) -> SecretCarrier {
    if !request.body.as_ref().is_ok_and(|body| {
        matches!(
            body.method.as_str(),
            secret_phone::HOME_OP
                | secret_phone::LIST_OP
                | secret_phone::DELETE_OP
                | "secret.approve"
                | desktop_confirm::BATCH_OP
                | connect_describe::OP
                | "manifest.approve"
                | secret_phone::OP_APPROVE_ACTION
                | secret_phone::OP_ACCESS_APPROVE
        )
    }) {
        return SecretCarrier::NotRequired;
    }
    let header = request.header;
    if admin
        .capture_operator_bind(header.channel, header.epoch)
        .is_some()
    {
        SecretCarrier::Desktop
    } else if matches!(caller, federation::RouteCaller::Phone(_))
        || admin.is_phone_bind(header.channel, header.epoch)
    {
        SecretCarrier::Phone
    } else {
        SecretCarrier::Missing
    }
}

/// Serve one data-plane request according to who its bind speaks for.
///
/// The one dispatch hook for federation: a federation channel reaches only the
/// federation ops (`federation::HomeVault::serve` enforces the closed allowlist), a
/// refused channel otherwise answers with the uniform `not_found`. On the read
/// surface, federation ops answer the uniform `not_found` regardless of grants.
#[allow(clippy::too_many_arguments)]
async fn dispatch_request(
    decoded: RouteRequest,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    remote_watch: Option<federation::manifest_watch_ingress::PendingOpen>,
    secret_carrier: SecretCarrier,
    routes: &Arc<RouteEpochs>,
) -> Result<(), ModuleError> {
    let header = decoded.header;
    let method = decoded.body.as_ref().ok();
    if let Some(request) = method.filter(|request| request.method == desktop_confirm::BATCH_OP) {
        if !matches!(secret_carrier, SecretCarrier::Desktop)
            || !matches!(caller, federation::RouteCaller::Principal(_))
        {
            return send_route_result(writer, header, uniform_not_found()).await;
        }
        let answer = desktop_confirm::serve_batch(
            Arc::clone(surface.store()),
            admin.desktop_confirmation(),
            header,
            &request.params,
        )
        .await;
        return send_phone_answer(writer, header, answer).await;
    }
    if matches!(secret_carrier, SecretCarrier::Missing) {
        return send_operator_carrier_required(writer, header).await;
    }
    let trusted_desktop_secrets = matches!(secret_carrier, SecretCarrier::Desktop);
    if let Some(request) = method.filter(|r| r.method == broker_action::OP_REQUEST_ACTION) {
        return broker_action::serve(
            header,
            writer,
            surface.store(),
            caller.principal().as_ref(),
            &request.params,
        )
        .await;
    }
    if let Some(retired) = method.filter(|request| {
        matches!(
            request.method.as_str(),
            "federation.remote_watch" | "federation.manifest_report_active"
        ) && !matches!(caller, federation::RouteCaller::Refused)
    }) {
        // Old members keep their login copies on an unknown method. A not_found
        // stream refusal would tell them that the home revoked access.
        return send_route_error(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "unknown_method",
            &format!("unknown method '{}'", retired.method),
        )
        .await;
    }
    if let Some(request) = method {
        if fleet_ops::is_op(&request.method)
            && !matches!(&caller, federation::RouteCaller::Principal(context) if fleet_ops::admitted(context.as_ref(), &request.method))
        {
            fleet_ops::log_refusal(
                &request.method,
                credentials_core::fleet::FleetError::NotFound,
            );
            return send_route_result(writer, header, uniform_not_found()).await;
        }
    }
    if let Some(request) = method.as_ref().filter(|r| module_secret::is_op(&r.method)) {
        if module_secret::admit(&caller, &request.params).is_none() {
            return send_route_result(writer, header, uniform_not_found()).await;
        }
    }
    if let Some(request) = method.filter(|r| r.method == recovery_route::DERIVED_KEY) {
        return recovery_route::serve(
            writer,
            header,
            surface.store(),
            routes,
            &caller,
            &request.params,
        )
        .await;
    }
    if let Some(request) = method.as_ref().filter(|r| manifest::is_op(&r.method)) {
        if !matches!(&caller, federation::RouteCaller::Principal(principal) if manifest::admitted(&request.method, principal.as_ref()))
        {
            return send_route_result(writer, header, uniform_not_found()).await;
        }
    }
    if method
        .as_ref()
        .is_some_and(|request| request.method == manifest_propose::OP_PROPOSE_BINDING)
        && !matches!(&caller, federation::RouteCaller::Principal(context) if matches!(context.as_ref(), Some(subc_protocol::Principal::Reserved { module_id }) if module_id == "plexus"))
    {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    if method.as_ref().is_some_and(|request| {
        connectors::is_op(&request.method) || plugin_reads::is_op(&request.method)
    }) {
        return serve_read_request(
            decoded,
            writer,
            surface,
            admin,
            federation::ingress::ScopedCaller::hand_only(caller.principal()),
        )
        .await;
    }
    if let Some(request) = method
        .as_ref()
        .filter(|r| matches!(r.method.as_str(), "permissions.list" | "permissions.revoke"))
    {
        if !matches!(&caller, federation::RouteCaller::Principal(context) if matches!(context.as_ref(), Some(subc_protocol::Principal::Reserved { module_id }) if module_id=="cingulate"))
        {
            return send_route_error(writer,header.ver,header.channel,header.epoch,header.corr,"permissions_operator_required","permissions operations need reserved:cingulate or the local operator's direct route").await;
        }
        let admin = Arc::clone(admin);
        let method = request.method.clone();
        let params = request.params.clone();
        return match blocking_task(move || {
            admin.serve_permissions(&method, &params, "reserved:cingulate")
        })
        .await?
        {
            Ok(reply) => send_route_result(writer, header, wrap_result(reply)).await,
            Err(_) => {
                invalid_params(
                    writer,
                    header.ver,
                    header.channel,
                    header.epoch,
                    header.corr,
                    "invalid permissions params",
                )
                .await
            }
        };
    }
    // Sender admission precedes even phone/member parameter preflight.
    if method
        .as_ref()
        .is_some_and(|r| matches!(r.method.as_str(), "secret.use" | "secret.ssh_sign"))
        && !matches!(caller, federation::RouteCaller::Principal(_))
    {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    if method.is_some_and(|request| request.method == federation::ingress::OP_MANIFEST_WATCH)
        && !matches!(caller, federation::RouteCaller::Member(_))
    {
        let refusal = federation::manifest_watch_ingress::refusal(
            header,
            federation::HomeAnswer::Reply(
                json!({"error":{"code":"not_found","class":"permanent"}}),
            ),
        )
        .map_err(ModuleError::Message)?;
        return writer
            .send(refusal)
            .await
            .map_err(|_| ModuleError::Message("egress channel closed".into()));
    }
    match caller {
        federation::RouteCaller::Principal(principal) => {
            let delete_commit = method.is_some_and(|request| {
                request.method == secret_phone::DELETE_OP
                    && request.params.get("envelope_b64url").is_some()
            });
            if let Some(request) = method.filter(|request| {
                trusted_desktop_secrets
                    && !delete_commit
                    && matches!(
                        request.method.as_str(),
                        secret_phone::HOME_OP
                            | secret_phone::LIST_OP
                            | secret_phone::DELETE_OP
                            | connect_describe::OP
                    )
            }) {
                let answer = secret_phone::serve_trusted_desktop(
                    Arc::clone(surface.store()),
                    &request.method,
                    &request.params,
                )
                .await;
                return send_phone_answer(writer, header, answer).await;
            }
            if let Some(request) = method.filter(|_| trusted_desktop_secrets) {
                if let Some(answer) = desktop_confirm::serve(
                    Arc::clone(surface.store()),
                    admin.desktop_confirmation(),
                    header,
                    &request.method,
                    &request.params,
                )
                .await
                {
                    return send_phone_answer(writer, header, answer).await;
                }
            }
            if let Some(request) = method.as_ref().filter(|request| {
                trusted_desktop_secrets
                    && (matches!(
                        request.method.as_str(),
                        "secret.approve"
                            | "manifest.approve"
                            | secret_phone::OP_APPROVE_ACTION
                            | secret_phone::OP_ACCESS_APPROVE
                    ) || (delete_commit && request.params.get("signature_b64url").is_none()))
            }) {
                return match admin
                    .serve_dev_desktop_approval(
                        header.channel,
                        header.epoch,
                        &request.method,
                        &request.params,
                    )
                    .await
                {
                    // A desktop bind can retire after the frame is accepted. Keep that
                    // refusal uniform, as well as an unexpected permissions answer.
                    None | Some(secret_phone::PhoneAnswer::PermissionsOperatorRequired) => {
                        send_route_result(writer, header, uniform_not_found()).await
                    }
                    Some(answer) => send_phone_answer(writer, header, answer).await,
                };
            }
            if method.as_ref().is_some_and(|request| {
                federation::is_federation_op(&request.method)
                    || secret_phone::is_phone_route_op(&request.method)
            }) {
                return send_route_result(writer, header, uniform_not_found()).await;
            }
            serve_read_request(decoded, writer, surface, admin, principal).await
        }
        federation::RouteCaller::Refused => {
            send_route_result(writer, header, uniform_not_found()).await
        }
        federation::RouteCaller::Member(member) => {
            let Some(request) = method else {
                return send_route_error(
                    writer,
                    header.ver,
                    header.channel,
                    header.epoch,
                    header.corr,
                    "invalid_request",
                    "request body not decodable",
                )
                .await;
            };
            if request.method == federation::ingress::OP_MANIFEST_WATCH {
                let Some(pending) = remote_watch else {
                    return Ok(());
                };
                let home = admin.home();
                return home
                    .manifest_watches
                    .open(home, pending, writer, header, &member, &request.params)
                    .await
                    .map_err(ModuleError::Message);
            }
            match admin
                .home()
                .serve(&member, &request.method, &request.params)
                .await
            {
                federation::HomeAnswer::Reply(reply) => {
                    send_route_result(writer, header, wrap_result(reply)).await
                }
                federation::HomeAnswer::InvalidParams(detail) => {
                    invalid_params(
                        writer,
                        header.ver,
                        header.channel,
                        header.epoch,
                        header.corr,
                        &detail,
                    )
                    .await
                }
            }
        }
        federation::RouteCaller::Phone(phone) => {
            let Some(request) = method else {
                return invalid_params(
                    writer,
                    header.ver,
                    header.channel,
                    header.epoch,
                    header.corr,
                    "invalid secret request",
                )
                .await;
            };
            let answer = admin
                .serve_phone(&phone, &request.method, &request.params)
                .await;
            send_phone_answer(writer, header, answer).await
        }
    }
}

async fn send_phone_answer(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    answer: secret_phone::PhoneAnswer,
) -> Result<(), ModuleError> {
    match answer {
        secret_phone::PhoneAnswer::Reply(reply) => {
            send_route_result(writer, header, wrap_result(reply)).await
        }
        secret_phone::PhoneAnswer::ConnectDescription {
            providers,
            connected,
        } => {
            send_route_result(
                writer,
                header,
                wrap_result(connect_describe::reply(&providers, &connected)),
            )
            .await
        }
        secret_phone::PhoneAnswer::PermissionsOperatorRequired => send_route_error(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "permissions_operator_required",
            "permissions operations need reserved:cingulate or the local operator's direct route",
        )
        .await,
        secret_phone::PhoneAnswer::InvalidParams(detail) => {
            invalid_params(
                writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                &detail,
            )
            .await
        }
    }
}

/// The uniform `not_found` reply body, the same value a scoped read answers for an
/// unknown or ungranted id.
fn uniform_not_found() -> serde_json::Value {
    let code = read_surface::ReadError::NotFound;
    wrap_result(json!({
        "error": read_surface::ErrorBody { code, class: code.class() }
    }))
}

/// Answer one route request with an ordinary `Response` frame carrying `body`.
async fn send_route_result(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    body: serde_json::Value,
) -> Result<(), ModuleError> {
    send(writer, route_result_frame(header, body)?).await
}

fn route_result_frame<T: serde::Serialize>(
    header: subc_protocol::EnvelopeHeader,
    body: T,
) -> Result<Frame, ModuleError> {
    let body = serde_json::to_vec(&body).map_err(ModuleError::Json)?;
    Frame::build_with_version(
        header.ver,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        header.channel,
        header.epoch,
        header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))
}

async fn serve_operator(
    request: RouteRequest,
    writer: &mpsc::Sender<Frame>,
    admin: &admin_surface::AdminSurface,
    surface: &Arc<ReadSurface>,
    bind: Option<&operator_admission::OperatorBind>,
    routes: &Arc<RouteEpochs>,
) -> Result<(), ModuleError> {
    let header = request.header;
    let ReadRequest { method, params } = request.body.map_err(ModuleError::Json)?;
    if github_installations::is_picker_op(&method) {
        return github_installations::serve_picker(
            header, writer, admin, &method, params, bind, routes,
        )
        .await;
    }
    if bind.is_none() {
        return send_live_operator_carrier_required(writer, header, routes).await;
    }
    let store = surface.store();
    let result = if method == OP_OPERATOR_OP {
        operator_admission::execute_operator_op(admin, bind, &routes.0, header, params).await
    } else if method == recovery_passkey_route::PREPARE {
        recovery_passkey_route::prepare(store, routes, header, bind, &params).await?
    } else if method == recovery_passkey_route::SEAL {
        recovery_passkey_route::seal(
            store,
            routes,
            header,
            bind,
            admin.desktop_confirmation(),
            params,
        )
        .await
    } else if method == recovery_create_route::PREPARE {
        recovery_create_route::prepare(surface, routes, header, bind, admin, &params).await
    } else if method == recovery_create_route::CONFIRM {
        recovery_create_route::confirm(surface, routes, header, bind, admin, &params).await
    } else if matches!(
        method.as_str(),
        recovery_status_route::STATUS | recovery_status_route::DISCARD
    ) {
        recovery_status_route::serve(&method, surface, routes, header, bind, admin, &params).await
    } else {
        access_request::serve(
            &method,
            store,
            admin.home().outbound(),
            bind,
            routes,
            header,
            params,
        )
        .await
    };
    if !routes.matches(header.channel, header.epoch) {
        return Ok(());
    }
    let reply = result.map(wrap_result).unwrap_or_else(uniform_not_found);
    let frame = route_result_frame(header, reply)?;
    send_live_operator_frame(writer, header, routes, frame).await
}

async fn send_live_operator_frame(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    routes: &RouteEpochs,
    frame: Frame,
) -> Result<(), ModuleError> {
    if !routes.matches(header.channel, header.epoch) {
        return Ok(());
    }
    let permit = writer
        .reserve()
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))?;
    // Queue backpressure can span a route close. Check again with the queue slot
    // reserved, so the epoch cannot change between the check and the enqueue.
    let _ = operator_admission::while_live(&routes.0, header.channel, header.epoch, || {
        permit.send(frame)
    });
    Ok(())
}

/// Each binding has separate counters even when a late task outlives Goodbye.
fn route_connection_id(channel: u16, epoch: u32) -> u64 {
    (u64::from(epoch) << 16) | u64::from(channel)
}

/// Serve one sender secret call (`secret.use`, `secret.ssh_sign`, `secret.request_flow_approval`,
/// `secret.revoke_flow_grants`). Entry approvals and releases run on this vault.
/// When the secret home is another member, the agent-secret calls go there, and a
/// flow revocation also clears local entry approvals and grants.
async fn serve_secret_call(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    principal: Option<&subc_protocol::Principal>,
    method: &str,
    params: &serde_json::Value,
) -> Result<secret_use::UseAnswer, ModuleError> {
    use federation::remote_read::{SecretForwardAnswer, SecretRoute};
    let route = match secret_use::sender_call(method, principal, params) {
        Some(call) => surface.remote().route_secret_call(call).await,
        None => SecretRoute::Local,
    };
    Ok(match route {
        SecretRoute::Answer(SecretForwardAnswer::Reply(reply)) => {
            secret_use::UseAnswer::Reply(reply)
        }
        SecretRoute::Answer(SecretForwardAnswer::InvalidParams) => {
            secret_use::UseAnswer::InvalidParams
        }
        SecretRoute::Local => {
            let admin = Arc::clone(admin);
            let principal = principal.cloned();
            let method = method.to_owned();
            let params = params.clone();
            blocking_task(move || match method.as_str() {
                "secret.use" => admin.serve_secret_use(principal.as_ref(), &params),
                "secret.ssh_sign" => admin.serve_secret_ssh_sign(principal.as_ref(), &params),
                "secret.request_flow_approval" => {
                    admin.serve_flow_approval(principal.as_ref(), &params)
                }
                _ => admin.serve_revoke_flow_grants(principal.as_ref(), &params),
            })
            .await?
        }
    })
}

#[cfg(test)]
async fn handle_read_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::ingress::ScopedCaller,
) -> Result<(), ModuleError> {
    serve_read_request(RouteRequest::decode(frame), writer, surface, admin, caller).await
}

async fn serve_read_request(
    decoded: RouteRequest,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::ingress::ScopedCaller,
) -> Result<(), ModuleError> {
    let RouteRequest { header, body } = decoded;
    let principal = caller.principal.clone();
    let channel = header.channel;
    // Echo the validated ingress epoch on every frame of this route (wire v2:
    // a response must carry the epoch of the binding it answers for).
    let epoch = header.epoch;
    let corr = header.corr;
    let ver = header.ver;
    let connection_id = route_connection_id(channel, epoch);

    let request = match body {
        Ok(r) => r,
        Err(e) => {
            return send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "invalid_request",
                &format!("request body not decodable: {e}"),
            )
            .await;
        }
    };

    let last_use = plugin_reads::LastUse::capture(&request.method, &request.params);
    let result = match request.method.as_str() {
        github_installations::TOKEN => {
            return github_installations::serve_token(
                header,
                writer,
                admin,
                principal.as_ref(),
                request.params,
            )
            .await;
        }
        method if github_installations::is_picker_op(method) => {
            return send_operator_carrier_required(writer, header).await;
        }
        method if module_secret::is_op(method) => {
            let route = federation::RouteCaller::Principal(caller.clone());
            match module_secret::admit(&route, &request.params) {
                Some(owner) => {
                    let store = Arc::clone(surface.store());
                    wrap_result(
                        blocking_task(move || {
                            module_secret::serve(&store, &owner, &request.method, &request.params)
                        })
                        .await?,
                    )
                }
                None => uniform_not_found(),
            }
        }
        method if fleet_ops::is_op(method) => {
            match fleet_ops::serve(
                Arc::clone(surface.store()),
                admin.home().outbound(),
                principal.as_ref(),
                method,
                &request.params,
            )
            .await
            {
                fleet_ops::Answer::Reply(reply) => wrap_result(reply),
                fleet_ops::Answer::InvalidParams => {
                    return invalid_params(
                        writer,
                        ver,
                        channel,
                        epoch,
                        corr,
                        "invalid fleet parameters",
                    )
                    .await;
                }
            }
        }
        method if manifest::is_op(method) => {
            return manifest::serve(
                header,
                writer,
                surface,
                principal.as_ref(),
                method,
                &request.params,
            )
            .await;
        }
        manifest_propose::OP_PROPOSE_BINDING => {
            match manifest_propose::serve(
                Arc::clone(surface.store()),
                admin.home().outbound(),
                principal.as_ref(),
                &request.params,
            )
            .await
            {
                manifest_propose::ProposeAnswer::Reply(reply) => wrap_result(reply),
                manifest_propose::ProposeAnswer::InvalidParams => {
                    return invalid_params(
                        writer,
                        ver,
                        channel,
                        epoch,
                        corr,
                        "invalid manifest proposal parameters",
                    )
                    .await
                }
            }
        }
        method @ ("connectors.list" | "connectors.watch") => {
            return connectors::serve(header, writer, surface, admin, method, &request.params)
                .await;
        }
        method if plugin_reads::is_op(method) => {
            return plugin_reads::serve(header, writer, surface, admin, method, &request.params)
                .await;
        }
        method @ ("secret.use"
        | "secret.ssh_sign"
        | "secret.request_flow_approval"
        | "secret.revoke_flow_grants") => {
            match serve_secret_call(surface, admin, principal.as_ref(), method, &request.params)
                .await?
            {
                secret_use::UseAnswer::Reply(reply) => wrap_result(reply),
                secret_use::UseAnswer::InvalidParams => {
                    let detail = if method == "secret.ssh_sign" {
                        "invalid secret ssh sign parameters"
                    } else if method == "secret.use" {
                        "invalid secret use parameters"
                    } else {
                        "invalid flow secret parameters"
                    };
                    return invalid_params(writer, ver, channel, epoch, corr, detail).await;
                }
            }
        }
        OP_ACCOUNT_TOKEN => {
            match serde_json::from_value::<read_surface::AccountTokenParams>(request.params) {
                Ok(params) => match surface.account_token(&caller, &params).await {
                    Ok(result) => wrap_result(result),
                    Err(error) => wrap_result(json!({"error": error})),
                },
                Err(_) => {
                    return invalid_params(
                        writer,
                        ver,
                        channel,
                        epoch,
                        corr,
                        "invalid account token parameters",
                    )
                    .await
                }
            }
        }
        OP_WATCH_SCOPED => {
            let params = match serde_json::from_value::<ListScopedParams>(request.params) {
                Ok(params) => params,
                Err(error) => {
                    let writer = writer.clone();
                    tokio::spawn(async move {
                        let _ =
                            invalid_params(&writer, ver, channel, epoch, corr, &error.to_string())
                                .await;
                    });
                    return Ok(());
                }
            };
            if !surface.watches.open(
                Arc::clone(surface),
                writer.clone(),
                header,
                caller.clone(),
                params,
            ) {
                let writer = writer.clone();
                tokio::spawn(async move {
                    let _ = watch_scoped::refusal(
                        &writer,
                        header,
                        FrameType::Response,
                        read_surface::ReadError::NotFound,
                    )
                    .await;
                });
            }
            return Ok(());
        }
        OP_DEPOSIT_COOKIE => match serde_json::from_value::<DepositCookieParams>(request.params) {
            Ok(params) => {
                let surface = Arc::clone(surface);
                match blocking_task(move || surface.deposit_cookie(&caller, &params)).await? {
                    Ok(result) => wrap_result(result),
                    Err(code) => {
                        wrap_result(json!({ "error": { "code": code, "class": code.class() } }))
                    }
                }
            }
            Err(_) => {
                return invalid_params(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    "invalid cookie deposit parameters",
                )
                .await
            }
        },
        OP_ENROLL_PROPOSE => match serde_json::from_value::<EnrollProposeParams>(request.params) {
            Ok(params) => {
                let surface = Arc::clone(surface);
                match blocking_task(move || surface.enroll_propose(principal.as_ref(), &params))
                    .await?
                {
                    Ok(result) => wrap_result(result),
                    Err(error) => {
                        return send_enrollment_error(writer, ver, channel, epoch, corr, &error)
                            .await
                    }
                }
            }
            Err(_) => {
                return send_enrollment_refusal(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    EnrollmentRefusal::InvalidParams,
                )
                .await
            }
        },
        OP_ENROLL_POLL => match serde_json::from_value::<EnrollPollParams>(request.params) {
            Ok(params) => {
                let surface = Arc::clone(surface);
                match blocking_task(move || surface.enroll_poll(principal.as_ref(), &params))
                    .await?
                {
                    Ok(result) => wrap_result(result),
                    Err(error) => {
                        return send_enrollment_error(writer, ver, channel, epoch, corr, &error)
                            .await
                    }
                }
            }
            Err(_) => {
                return send_enrollment_refusal(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    EnrollmentRefusal::InvalidParams,
                )
                .await
            }
        },
        OP_ENROLL_ROTATE => match serde_json::from_value::<EnrollRotateParams>(request.params) {
            Ok(params) => {
                let surface = Arc::clone(surface);
                match blocking_task(move || surface.enroll_rotate(&params)).await? {
                    Ok(result) => wrap_result(result),
                    Err(error) => {
                        return send_enrollment_error(writer, ver, channel, epoch, corr, &error)
                            .await
                    }
                }
            }
            Err(_) => {
                return send_enrollment_refusal(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    EnrollmentRefusal::InvalidParams,
                )
                .await
            }
        },
        OP_GET => match serde_json::from_value::<GetParams>(request.params) {
            Ok(p) => wrap_result(surface.get(connection_id, &p).await),
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_GET_SCOPED => match serde_json::from_value::<GetScopedParams>(request.params) {
            Ok(p) => wrap_result(surface.get_scoped(&caller, &p).await),
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_USAGE_REPORT_SCOPED => {
            match serde_json::from_value::<read_surface::UsageReportScopedParams>(request.params) {
                Ok(params) if usage_forwarder::valid_reading(&params.reading) => {
                    match surface.report_usage_scoped(&caller, &params) {
                        Ok(()) => wrap_result(json!({"accepted": true})),
                        Err(code) => wrap_result(json!({
                            "error": read_surface::ErrorBody { code, class: code.class() }
                        })),
                    }
                }
                _ => {
                    return invalid_params(
                        writer, ver, channel, epoch, corr,
                        "reading must be an object of at most 15360 bytes without credentialId or vouched",
                    ).await;
                }
            }
        }
        OP_LIST_SCOPED => match serde_json::from_value::<ListScopedParams>(request.params) {
            Ok(params) => {
                let surface = Arc::clone(surface);
                match blocking_task(move || surface.list_scoped(&caller, &params)).await? {
                    Ok(result) => wrap_result(result),
                    Err(code) => wrap_result(json!({
                        "error": read_surface::ErrorBody { code, class: code.class() }
                    })),
                }
            }
            Err(error) => {
                return invalid_params(writer, ver, channel, epoch, corr, &error.to_string()).await
            }
        },
        OP_GET_MANY => match serde_json::from_value::<GetManyParams>(request.params) {
            Ok(p) => json!({ "results": surface.get_many(connection_id, &p).await }),
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_SIGN => match serde_json::from_value::<read_surface::SignParams>(request.params) {
            Ok(p) if p.has_exactly_one_authorization() => {
                match surface.sign(connection_id, &caller, &p).await {
                    Ok(r) => wrap_result(r),
                    Err(read_surface::SignError::InvalidParams) => {
                        return invalid_params(
                            writer,
                            ver,
                            channel,
                            epoch,
                            corr,
                            "signing input does not match the bus key purpose",
                        )
                        .await
                    }
                    // Keep the same { code, class } shape every other op uses: the class
                    // gives retry policy and the code names the request-specific remedy.
                    Err(read_surface::SignError::Credential(code)) => wrap_result(json!({
                        "error": read_surface::ErrorBody { code, class: code.class() }
                    })),
                }
            }
            Ok(_) => {
                return invalid_params(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    "credential.sign requires exactly one of handle or credential_id",
                )
                .await
            }
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_OPEN => match serde_json::from_value::<read_surface::OpenParams>(request.params) {
            Ok(p) => match surface.open(connection_id, &caller, &p).await {
                Ok(result) => wrap_result(result),
                Err(code) => wrap_result(json!({
                    "error": read_surface::ErrorBody { code, class: code.class() }
                })),
            },
            Err(error) => {
                return invalid_params(writer, ver, channel, epoch, corr, &error.to_string()).await
            }
        },
        OP_SEAL => match serde_json::from_value::<read_surface::SealParams>(request.params) {
            Ok(p) => match surface.seal(connection_id, &caller, &p).await {
                Ok(result) => wrap_result(result),
                Err(code) => wrap_result(json!({
                    "error": read_surface::ErrorBody { code, class: code.class() }
                })),
            },
            Err(error) => {
                return invalid_params(writer, ver, channel, epoch, corr, &error.to_string()).await
            }
        },
        OP_PUBLIC_KEY => match serde_json::from_value::<PublicKeyParams>(request.params) {
            Ok(p) if p.has_exactly_one_authorization() => {
                match surface.public_key(connection_id, &caller, &p).await {
                    Ok(r) => wrap_result(r),
                    Err(code) => wrap_result(json!({
                        "error": read_surface::ErrorBody { code, class: code.class() }
                    })),
                }
            }
            Ok(_) => {
                return invalid_params(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    "credential.public_key requires exactly one of handle or credential_id",
                )
                .await
            }
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_STATUS => match serde_json::from_value::<StatusParams>(request.params) {
            Ok(p) if p.has_mutually_exclusive_addressing() => {
                wrap_result(surface.status_reply(connection_id, &caller, &p).await)
            }
            Ok(_) => {
                return invalid_params(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    "credential.status accepts at most one of handle or credential_id",
                )
                .await
            }
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        OP_REPORT_AUTH_FAILURE => {
            match serde_json::from_value::<ReportAuthFailureParams>(request.params) {
                Ok(p) => wrap_result(
                    surface
                        .report_auth_failure_reply(connection_id, &caller, &p)
                        .await,
                ),
                Err(e) => {
                    return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
                }
            }
        }
        OP_REPORT_CONDITION | OP_CLEAR_CONDITION => {
            let reply = if request.method == OP_REPORT_CONDITION {
                match serde_json::from_value::<read_surface::ReportConditionParams>(request.params)
                {
                    Ok(params) => Ok(surface.report_condition_reply(&caller, &params).await),
                    Err(error) => Err(error),
                }
            } else {
                match serde_json::from_value::<read_surface::ClearConditionParams>(request.params) {
                    Ok(params) => Ok(surface.clear_condition_reply(&caller, &params).await),
                    Err(error) => Err(error),
                }
            };
            match reply {
                Ok(reply) => wrap_result(reply),
                // Serde can echo off-contract field names and values from the request.
                Err(_) => {
                    return invalid_params(
                        writer,
                        ver,
                        channel,
                        epoch,
                        corr,
                        "invalid condition parameters",
                    )
                    .await
                }
            }
        }
        OP_ADMIN_CHALLENGE => match admin.challenge_as(channel, epoch, principal.as_ref()) {
            admin_surface::AdminOutcome::Challenge {
                nonce_hex,
                vault_id_hex,
                key_id_hex,
            } => wrap_result(json!({
                "nonce_hex": nonce_hex,
                "vault_id_hex": vault_id_hex,
                "key_id_hex": key_id_hex,
            })),
            admin_surface::AdminOutcome::Refused(reason) => {
                return send_route_error(
                    writer,
                    ver,
                    channel,
                    epoch,
                    corr,
                    "admin_refused",
                    &reason,
                )
                .await;
            }
            // challenge() only ever returns Challenge or Refused.
            admin_surface::AdminOutcome::Ok(_) => unreachable!("challenge returns Challenge"),
        },
        OP_ADMIN_OP => match serde_json::from_value::<AdminOpParams>(request.params) {
            Ok(p) => match admin
                .execute_as(
                    channel,
                    epoch,
                    principal.as_ref(),
                    p.op_body.as_bytes(),
                    &p.tag_hex,
                )
                .await
            {
                admin_surface::AdminOutcome::Ok(v) => wrap_result(v),
                admin_surface::AdminOutcome::Refused(reason) => {
                    return send_route_error(
                        writer,
                        ver,
                        channel,
                        epoch,
                        corr,
                        "admin_refused",
                        &reason,
                    )
                    .await;
                }
                admin_surface::AdminOutcome::Challenge { .. } => {
                    unreachable!("execute never returns Challenge")
                }
            },
            Err(e) => {
                return invalid_params(writer, ver, channel, epoch, corr, &e.to_string()).await
            }
        },
        other => {
            return send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "unknown_method",
                &format!("unknown method '{other}'"),
            )
            .await;
        }
    };
    if let Some(last_use) = last_use {
        last_use.record_if_succeeded(surface.store(), &result).await;
    }

    let body = serde_json::to_vec(&result).map_err(ModuleError::Json)?;
    let response = Frame::build_with_version(
        ver,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, response).await
}

/// An enrollment refusal as it appears under `result.error`: the same `{code, class}`
/// pair every read-surface refusal carries, so a consumer decodes enrollment and
/// credential refusals with one decoder and one retry policy.
#[derive(Serialize)]
struct EnrollmentErrorBody<'a> {
    code: &'a str,
    class: EnrollmentDisposition,
}

/// The complete reply body for an enrollment refusal.
///
/// A refusal is the module's answer to a request it received, so it travels in an
/// ordinary `Response` frame. `Error` frames are reserved for requests that never reached
/// the module (malformed frames, unknown operations, params that fail to decode), and
/// clients treat them as a broken connection: an enrollment refusal sent that way made a
/// client reconnect, re-send the call, and report every refusal as retryable, so a
/// consumer polling an expired request polled forever.
fn enrollment_refusal_reply(code: &str, class: EnrollmentDisposition) -> serde_json::Value {
    wrap_result(json!({ "error": EnrollmentErrorBody { code, class } }))
}

async fn send_enrollment_error(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    error: &EnrollmentError,
) -> Result<(), ModuleError> {
    send_enrollment_error_body(
        writer,
        ver,
        channel,
        epoch,
        corr,
        error.code(),
        error.disposition(),
    )
    .await
}

async fn send_enrollment_refusal(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    refusal: EnrollmentRefusal,
) -> Result<(), ModuleError> {
    send_enrollment_error_body(
        writer,
        ver,
        channel,
        epoch,
        corr,
        refusal.code(),
        refusal.disposition(),
    )
    .await
}

async fn send_enrollment_error_body(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    code: &str,
    class: EnrollmentDisposition,
) -> Result<(), ModuleError> {
    let body =
        serde_json::to_vec(&enrollment_refusal_reply(code, class)).map_err(ModuleError::Json)?;
    let frame = Frame::build_with_version(
        ver,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    send(writer, frame).await
}

async fn invalid_params(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    detail: &str,
) -> Result<(), ModuleError> {
    send_route_error(
        writer,
        ver,
        channel,
        epoch,
        corr,
        "invalid_params",
        &format!("params not decodable: {detail}"),
    )
    .await
}

async fn send_route_error(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    send(
        writer,
        route_error_frame(ver, channel, epoch, corr, code, message)?,
    )
    .await
}

const OPERATOR_CARRIER_REQUIRED: &str = "operator_carrier_required";
const OPERATOR_CARRIER_MESSAGE: &str =
    "This operation needs the Alfonso desktop app on a route the daemon trusts.";

#[cfg(test)]
fn assert_operator_carrier_required(kind: FrameType, bytes: &[u8], method: &str) {
    assert_eq!(kind, FrameType::Error, "{method}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(bytes).unwrap(),
        json!({
            "code": "operator_carrier_required",
            "message": "This operation needs the Alfonso desktop app on a route the daemon trusts."
        }),
        "{method}"
    );
}

async fn send_operator_carrier_required(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
) -> Result<(), ModuleError> {
    send_route_error(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        OPERATOR_CARRIER_REQUIRED,
        OPERATOR_CARRIER_MESSAGE,
    )
    .await
}

async fn send_live_operator_carrier_required(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    routes: &RouteEpochs,
) -> Result<(), ModuleError> {
    let frame = route_error_frame(
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        OPERATOR_CARRIER_REQUIRED,
        OPERATOR_CARRIER_MESSAGE,
    )?;
    send_live_operator_frame(writer, header, routes, frame).await
}

fn route_error_frame(
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    code: &str,
    message: &str,
) -> Result<Frame, ModuleError> {
    // ErrorBody::new rather than a struct literal: detail is None here deliberately,
    // and the constructor keeps a future required field from silently defaulting.
    //
    // NO DETAIL ON THIS PATH, and that is a decision rather than an omission. These
    // are transport-level refusals (malformed frame, unknown operation), whose remedy
    // is fully carried by the code. The vault's READ-surface errors are the ones a
    // consumer branches on, and they already carry their machine-parsable half as the
    // `class` field inside the result body per the fleet error-class contract --
    // moving that into `detail` would fork one contract across two wire locations.
    //
    // If a refusal here ever needs more than a code, it must not carry secrets:
    // handle values, credential payloads and key material are all out of bounds, and
    // an error body is exactly where they would look harmless.
    let body = serde_json::to_vec(&ErrorBody::new(code, message)).map_err(ModuleError::Json)?;
    Frame::build_with_version(
        ver,
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))
}

async fn send(writer: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), ModuleError> {
    writer
        .send(frame)
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))
}

fn control_flags() -> Flags {
    Flags::new(false, Priority::Passive, false)
}

async fn blocking_task<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ModuleError> {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    // Dropping the waiter does not cancel an admitted store operation.
    tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || span.in_scope(task))
    })
    .await
    .map_err(|_| ModuleError::Message("blocking route task failed".into()))
}

/// The data directory the vault lives in (the parent of the sqlite store path), so
/// the master-key resolver can enforce the operator key path is outside it.
fn sqlite_data_dir(descriptor: &StorageDescriptor) -> Result<PathBuf, ModuleError> {
    use cortexkit_store::StorageBackend;
    match &descriptor.backend {
        StorageBackend::Sqlite { path } => Ok(PathBuf::from(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))),
        other => Err(ModuleError::Message(format!(
            "credential vault requires a sqlite backend, got {}",
            other.label()
        ))),
    }
}

/// Read the master-key backend recorded in `key-source`; file overrides from the
/// flag and environment must agree with it, using the same resolver as `ck auth`.
fn resolver_config_from_env(data_dir: PathBuf) -> Result<ResolverConfig, ModuleError> {
    resolver_config_from_args(data_dir, std::env::args_os().skip(1))
}

fn resolver_config_from_args(
    data_dir: PathBuf,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<ResolverConfig, ModuleError> {
    let mut args = args.into_iter();
    let mut key_path = None;
    while let Some(arg) = args.next() {
        let value = if arg == "--key-path" {
            Some(
                args.next()
                    .ok_or_else(|| ModuleError::Message("--key-path requires a value".into()))?,
            )
        } else {
            arg.to_str()
                .and_then(|s| s.strip_prefix("--key-path="))
                .map(Into::into)
        };
        if let Some(value) = value {
            if value.is_empty() || key_path.is_some() {
                return Err(ModuleError::Message(
                    "--key-path requires one non-empty value".into(),
                ));
            }
            key_path = Some(PathBuf::from(value));
        }
    }
    let source = resolver::key_source(&data_dir, key_path.as_deref())
        .map_err(|e| ModuleError::Message(format!("master key: {e}")))?;
    Ok(ResolverConfig { data_dir, source })
}

/// The module's capability manifest: a ManagementSurface exposing its read
/// and authenticated operator operations. Storage is `owns_schema: true` (the vault owns its schema). The
/// `reserved: true` binding lives in the daemon's subc.jsonc config, not here; the
/// module proves its reserved identity by echoing the launch nonce in HELLO.
fn manifest(module_id: &str, launch_nonce_source: Option<LaunchNonceSource>) -> ModuleManifest {
    // BUILT THROUGH THE BUILDER, NOT A STRUCT LITERAL, because subc-protocol 0.16.0
    // made `ModuleManifest` `#[non_exhaustive]`. That migration was compile-loud -- a
    // literal simply stops compiling -- and the point of it is that FUTURE field
    // additions upstream will not break this module at all.
    //
    // THE HAZARD THE BUILDER INTRODUCES, WHICH THE COMPILER CANNOT CATCH: every optional
    // field defaults to `None`, so a setter dropped in a later edit is a SILENT semantic
    // change rather than a build failure. `self_signals` is the one that matters --
    // `Some(vec![..])` and `None` are different CLAIMS (see below), and dropping the call
    // would quietly retract the stronger one while everything still compiled and passed.
    // Pinned by `the_self_signal_declaration_matches_what_the_refresher_actually_does`,
    // which `expect`s Some with the reason attached.
    //
    // So EVERY optional field is set EXPLICITLY below, including the one whose value
    // equals the builder's default. A deliberate absence expressed by omission reads as
    // an absence nobody considered, and it takes its explaining comment with it when it
    // goes.
    //
    // `protocol_ver` is the deliberate exception: the builder bakes in the
    // `PROTOCOL_VERSION` of the crate compiled into this binary, which is strictly better
    // than restating it here, because a restatement is a second place that can disagree
    // with the wire it names.
    let mut builder = ModuleManifest::builder(
        module_id.to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    )
    // Support declaration, not authority: only the inherited stream selects the path.
    .registration_channel(true)
    // TRUST TIER AND BINDINGS MOVED OUT OF `builder()` IN PROTOCOL 0.19 and are set here
    // explicitly for the same reason every other optional setter below is: the builder
    // defaults both to None, and an absence expressed by omission is indistinguishable
    // from a field nobody considered.
    //
    // 0.19's own note says the daemon evaluates neither on any production path, and that
    // a required-but-unread field forces producers to invent fabricated values. Both are
    // true and neither makes these values fabricated HERE: this module really is
    // first-party, and it really does own a project-scoped SQLite schema. Keeping them
    // declared costs two calls and keeps the manifest a description of the module rather
    // than of what the supervisor currently bothers to read -- which is a fact about the
    // reader, and readers change.
    .trust_tier(Some(TrustTier::FirstParty))
    // The vault runs only its own code. With false, any provider_declarations it
    // requests in HELLO become effective without operator approval. It requests
    // none today; adding provider declarations requires the owner's approval first.
    .hosts_third_party_code(false)
    // The person-facing name the apps' Permissions pages show for this module's grants.
    // The builder refuses text that isn't plain or is over 40 characters; this literal
    // passes, and every test that builds the manifest would panic here if it ever didn't.
    .display_name(Some("Credential Vault".into()))
    .expect("the vault's display name is a valid literal")
    // The project name the desktop app's Settings page shows over the module id.
    // Without it the app can only capitalise the module id. Validated like
    // `display_name`; this literal passes, and every test that builds the
    // manifest would panic here if it ever didn't.
    .module_name(Some("Claustrum".into()))
    .expect("the vault's project name is a valid literal")
    .bindings(Some(Bindings {
        storage: StorageBinding {
            kind: StorageKind::Sqlite,
            scope: StorageScope::Project,
            owns_schema: true,
        },
        vault_grants: Vec::new(),
        identity: IdentityBinding {
            requires: Vec::new(),
            optional: Vec::new(),
        },
    }))
    // Cingulate discovers grant inventories by capability rather than module name.
    // Protocol 0.33.2 stamps flow_version, flow_code_hash and flow_install_id only
    // for readers providing flow-identity-scopes/v1. This vault reads those fields
    // from sender params; it still refuses flow-scoped transport route binds.
    // The vault never reads project fields from route.bind, so the supervisor can
    // omit its legacy project-root compatibility field on binds to this target.
    // The daemon sends route.bind's `caller` record only to targets declaring
    // caller-attestation/v1. Without it every bind arrives with no attestation, so
    // declared grants and module secrets, which both require one, admit nobody.
    .capabilities(Some(subc_protocol::manifest::CapabilityDeclarations {
        provides: vec![
            "permissions/v1".to_owned(),
            subc_protocol::peer::OPERATOR_APP_CAPABILITY.to_owned(),
            subc_protocol::peer::PEER_BUILD_CAPABILITY.to_owned(),
            subc_protocol::scope::FLOW_IDENTITY_SCOPES_CAPABILITY.to_owned(),
            subc_protocol::scope::BIND_NO_PROJECT_CAPABILITY.to_owned(),
            subc_protocol::peer::CALLER_ATTESTATION_CAPABILITY.to_owned(),
            "secret-use-query/v1".to_owned(),
        ],
        requires: Vec::new(),
        must_never_reach: Vec::new(),
    }))
    // Keep the vault switch's stable id so existing approvals remain on the same switch.
    .role_declarations(BTreeMap::from([(
        "peer-sharing/v1".to_owned(),
        serde_json::Map::from_iter([("shares".to_owned(), json!([{
            "id": "vault",
            "label": "Use sign-ins and secrets saved here",
            "operations": [
                federation::ingress::OP_REMOTE_TOKEN,
                federation::ingress::OP_REPORT_AUTH_FAILURE,
                federation::ingress::OP_REPORT_CONDITION,
                federation::ingress::OP_CLEAR_CONDITION,
                federation::ingress::OP_TRANSFER_DELIVER,
                federation::ingress::OP_SECRET_USE,
                federation::ingress::OP_SECRET_SSH_SIGN,
                federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
                federation::ingress::OP_MANIFEST_LATEST,
                federation::ingress::OP_MANIFEST_WATCH,
            ],
            "peer_classes": ["computer"],
        }]))]),
    )]))
    .operation_delivery(BTreeMap::from([
        ("connectors.watch".to_owned(), OperationDelivery::WATCH),
        (manifest::OP_WATCH.to_owned(), OperationDelivery::WATCH),
        (manifest::OP_POLICY_WATCH.to_owned(), OperationDelivery::WATCH),
        (federation::ingress::OP_MANIFEST_WATCH.to_owned(), OperationDelivery::WATCH),
    ]))
    // `provenance` carries the ONE fact this build actually knows about itself.
    //
    // The protocol's four fields are build_git_sha, build_lock_digest, wire_crate_version
    // and store_schema_version, each optional, validated for shape only (non-empty, <=128
    // bytes, printable ASCII). So the constraint on filling them is honesty rather than
    // syntax, and a value invented to look complete is worse than an absent one: a
    // supervisor comparing provenance across a fleet treats a present field as a claim.
    //
    // WHAT IS DECLARED:
    //   build_git_sha        from the same `BUILD_REV` that `--version` reports.
    //                        `scripts/release-build.sh` stamps CK_BUILD_REV from a clean
    //                        tree; an unstamped development build reports "unknown", and
    //                        the block is omitted rather than publish a placeholder
    //                        wearing the shape of a sha.
    //   wire_crate_version   filled BY `build_provenance()` from the subc-protocol linked
    //                        into this binary. This module no longer names it at all --
    //                        the constant is not even imported here any more, which is the
    //                        mechanical evidence that the hand-copied path is gone rather
    //                        than merely discouraged. Distinct from `module_version` above,
    //                        which is this module's own version and says nothing about the
    //                        wire it speaks.
    //
    // WHAT IS NOT, and why it is absent rather than forgotten:
    //   build_lock_digest    nothing hashes Cargo.lock at build time today. Adding it is
    //                        a release-script change, not a manifest one.
    //
    // store_schema_version is DERIVED, never typed. `newest_migration_version()` reads the
    // migration list, so this declaration cannot drift from the schema it describes -- and
    // drift was the live hazard, not a hypothetical: the issue asking for the accessor
    // cited 6, this comment used to say 6, and the list already held 7. Both were true
    // when written.
    //
    // DO NOT fill it from `RECORD_SCHEMA_VERSION`. That constant is public, is a
    // compile-time integer, and names the encrypted record BODY schema -- a different
    // domain that reads 1. It would be a WELL-FORMED value from the WRONG DOMAIN, which
    // every check on this path (non-empty, <=128 bytes, printable ASCII) accepts, and
    // which is worse than absence because a present field stops the reader asking.
    // BUILT THROUGH `build_provenance()` RATHER THAN AS A STRUCT LITERAL, and the reason
    // is not the form validation it adds. The constructor takes three arguments and fills
    // `wire_crate_version` ITSELF from the linked crate -- so the one field whose entire
    // content is a referent to "the subc-protocol compiled into this binary" can no longer
    // be passed by hand. The literal above passed it correctly, and passing it at all is
    // the hand-copied-string failure mode the field's own doc warns about. Deleting the
    // ability to get it wrong beats getting it right.
    //
    // ON `Err` THE WHOLE BLOCK IS OMITTED. A nonconforming fact is not repaired into a
    // conforming one, and a partially-populated provenance would be a claim the census
    // cannot distinguish from a complete one.
    //
    // The `!= "unknown"` guard is REDUNDANT -- `normalize_provenance_fact` filters
    // "unknown", "unavailable" and "none" to omission before any form check. It stays
    // because a reader of THIS file should see the omission decision where they are
    // looking, without having to know a sentinel list that lives in another crate. Braces,
    // documented as braces.
    .provenance({
        let rev = credentials_core::contract::BUILD_REV;
        let built = (rev != "unknown")
            .then(|| {
                build_provenance(
                    Some(rev),
                    None,
                    Some(&credentials_core::store::newest_migration_version().to_string()),
                )
                .ok()
            })
            .flatten();
        // The nonce source is a fact about this LAUNCH, not about the build, so it is
        // declared even on a dev build that has no revision to state. The supervisor
        // reads it to decide when the environment copy of the nonce can be withdrawn.
        match (built, launch_nonce_source) {
            (built, None) => built,
            (Some(p), source) => Some(p.with_launch_nonce_source(source)),
            (None, source) => Some(ManifestProvenance::new().with_launch_nonce_source(source)),
        }
    })
    // ONE periodic behaviour exists in this daemon, and the list is exhaustive by
    // inspection rather than recollection: every `interval`/`sleep` outside `#[cfg(test)]`
    // was enumerated, and the only non-test tick is the health refresher. The
    // per-connection spawn is event-driven, not periodic.
    //
    // `Some(vec![..])` NOT `None`, and the difference is the whole value: an exhaustive
    // list also states what is ABSENT. This module generates NO periodic traffic against
    // any provider -- refresh is strictly demand-driven, dispatched by a caller's
    // `credential.get` and never by a timer of mine. An analyst seeing rhythmic token
    // traffic attributed to this vault is looking at a consumer's poll; `None` would leave
    // that question open.
    .self_signals(Some(vec![SelfSignalDeclaration {
        name: "health_snapshot_refresh".to_string(),
        kind: SelfSignalKind::Poller,
        // Observe is load-bearing here: this task runs a no-decrypt metadata scan, an
        // open-intent count and the audit-tip read. It writes nothing.
        effect: SelfSignalEffect::Observe,
        anchored_to: SignalAnchor::FixedInterval,
        // DERIVED from the constant the ticker actually uses, so the declaration cannot
        // drift from the cadence in force.
        cadence: Some(SignalCadence::Literal {
            interval_ms: HEALTH_REFRESH_INTERVAL.as_millis() as u64,
        }),
        domain: Some("vault-store".to_string()),
        // The composition is what an operator gets wrong: worst-case staleness of a served
        // snapshot is THIS interval plus the supervisor's probe cadence, not either alone.
        note: Some(
            "recomputes the cached health snapshot off the probe path, so a \
             HealthCheck reply touches no database"
                .to_string(),
        ),
    }]))
    .provides(vec![ProviderRole::ManagementSurface {
        // ModuleManaged, and this is a claim about observed behaviour rather than the
        // value that compiles. All three would.
        //
        // NOT Serial: one in-flight call at a time would be a lie and an expensive one. A
        // `get` that triggers an OAuth refresh blocks on a provider's token endpoint for
        // hundreds of milliseconds, and every other consumer's read of an unrelated
        // credential would queue behind it.
        //
        // NOT StatelessParallel: this surface has ordering-sensitive state.
        // Credential-scoped admin mutations serialize under
        // RefreshEngine::with_admin_lock so they cannot interleave with a refresh of the
        // same credential, and concurrent gets on one credential are coalesced by the
        // engine's per-credential single-flight lock rather than each firing its own token
        // exchange.
        //
        // ModuleManaged says exactly what is true: calls may arrive concurrently across
        // channels, and THIS MODULE decides what may overlap -- which it does per
        // credential id, not per connection.
        //
        // BOTH HALVES OF THE CLAIM REST ON TESTS RATHER THAN ON THIS COMMENT, in
        // credentials-core/src/engine_tests.rs:
        //
        //   `concurrent_gets_single_flight_one_upstream_call` -- the module schedules
        //   internally: concurrent gets on ONE credential produce exactly ONE upstream
        //   token exchange. Delete the coalescing and each caller fires its own refresh,
        //   so the module schedules nothing.
        //
        //   `refreshes_on_different_credentials_overlap_rather_than_serialising` -- calls
        //   may overlap ACROSS credentials. Key the single-flight map globally instead of
        //   per credential and this surface is secretly Serial; the first test still
        //   passes, because it never touches a second credential.
        //
        // The second test was missing until 2026-08-16, so half of this declaration was
        // decoration. Both are proofs by construction: one counts upstream calls, the
        // other blocks each refresh on a two-party barrier so a serialising engine HANGS
        // rather than passing slowly.
        //
        // DECLARING IT EXPLICITLY CHANGES NOTHING ON THE WIRE TODAY, and that is worth
        // knowing before someone treats a protocol bump as deploy pressure.
        // `ManagementSurface.concurrency` carries `#[serde(default)]` upstream and
        // `Default for Concurrency` is `ModuleManaged`, so a daemon built before the field
        // existed registers with the same value this line states. Checked at source
        // 2026-08-16 against subc-protocol 0.12 (ToolProvider has NO default -- new roles
        // must declare it; only the pre-existing shape is defaulted).
        //
        // So an older deployed vault is safe across a supervisor upgrade: it neither fails
        // to register nor gets a different concurrency contract. The value of saying it
        // out loud is that the manifest stops depending on an upstream default staying
        // what it is.
        concurrency: Concurrency::ModuleManaged,
        operations: vec![
            ManagementOperation { name: "secret.phone_keys_register".into(), description: Some("Register the public keys a phone uses to protect secrets.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.deposit_keys".into(), description: Some("Show the public keys used to protect a deposited secret.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.deposit".into(), description: Some("Save a secret typed on this device in the vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "key.deposit".into(), description: Some("Save a sealed service key from a registered phone.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "connect.describe".into(), description: Some("Show catalog fields and whether each service is connected.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.approve".into(), description: Some("Allow an agent or automation to use a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.approve_batch".into(), description: Some("Approve several vault permissions with one desktop confirmation.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "access.approve".into(), description: Some("Allow a plugin to use the requested sign-in or key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.approve".into(), description: Some("Approve the GitHub commands and repositories agents' bots may use.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.list".into(), description: Some("List saved secrets and their approval status.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.delete".into(), description: Some("Delete a saved secret after approval.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.revoke_grant".into(), description: Some("Remove an agent's permission to use a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            // Which vault holds this account's secrets, so a phone finds the home from a field it reads.
            ManagementOperation { name: "secret.home".into(), description: Some("Show which computer holds this account's agent secrets.".into()), kind: ManagementOperationKind::Query },
            // A use can consume a grant with duration `once`, so it must not be relayed as a retryable query.
            ManagementOperation { name: "secret.use".into(), description: Some("Release a saved secret to an approved agent.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.ssh_sign".into(), description: Some("Sign an agent's SSH request with a saved key that never leaves the vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.propose_binding".into(), description: Some("Ask for approval of which repositories agents' bots may use.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.latest".into(), description: Some("Show the newest signed list of GitHub commands bots may run.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "manifest.watch".into(), description: Some("Follow changes to the signed list of GitHub commands bots may run.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "manifest.report_active".into(), description: Some("Record which signed command list this computer's GitHub filter uses.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "manifest.active_status".into(), description: Some("Show whether every computer uses the expected signed command list.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "policy.active".into(), description: Some("Show the signed GitHub permissions currently in effect for agents' bots.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "policy.watch".into(), description: Some("Follow changes to the signed GitHub permissions for agents' bots.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "credential.policy_token".into(), description: Some("Create a short-lived GitHub token limited to the approved repositories and permissions.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "credential.installation_token".into(), description: Some("Create a short-lived token that clones one GitHub repository.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "policy.request_action".into(), description: Some("Ask for approval before a bot makes a GitHub change that needs it.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "policy.approve_action".into(), description: Some("Allow a bot to make the GitHub change it asked approval for.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "federation.manifest_latest".into(), description: Some("Show the newest bot command list a paired computer has.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "federation.manifest_watch".into(), description: Some("Follow changes to a paired computer's bot command list.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "secret.request_flow_approval".into(), description: Some("Ask a person to approve an automation's use of a saved secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "secret.revoke_flow_grants".into(), description: Some("Remove an automation's permission to use saved secrets.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "permissions.list".into(), description: Some("List which modules and plugins may use each sign-in, key or secret.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "connectors.list".into(), description: Some("Show the saved sign-ins and keys available on this device.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "github.installations".into(), description: Some("List the GitHub App installations connected to this account.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "github.installation_repositories".into(), description: Some("List repositories available from a connected GitHub App installation.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "enrollment.list".into(), description: Some("List the plugins connected to this vault and when each last used it.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "login.providers".into(), description: Some("Show the providers available for signing in.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "gateway.create".into(), description: Some("Save a key for a company AI gateway on this device.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "apikey.create".into(), description: Some("Save a named API key on this device.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "key.create".into(), description: Some("Save or replace a key the vault uses to make service tokens.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "connectors.watch".into(), description: Some("Follow changes to saved sign-ins and keys as they happen.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "permissions.revoke".into(), description: Some("Stop a module or plugin from using a sign-in, key or secret.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation {
                name: OP_ACCOUNT_TOKEN.to_string(),
                description: Some("Get a short-lived CortexKit account token signed with this computer's key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_ADMIN_CHALLENGE.to_string(),
                description: Some("Start a vault change made by the person at this computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ADMIN_OP.to_string(),
                description: Some("Apply a vault change made by the person at this computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_OPERATOR_OP.to_string(),
                description: Some("Remove, re-enable, set a plan for or revoke access to a sign-in or key from the desktop app.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation { name: "operator.request".into(), description: Some("Send an approval card for a plugin or for added access.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "operator.request_status".into(), description: Some("Check whether a plugin approval card has been answered.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation {
                name: OP_DEPOSIT_COOKIE.to_string(),
                description: Some("Save an approved browser session in this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            // Written as literals, like the catalog entries above: the federation test
            // stand-in reads this list from source text. A misspelling fails the
            // connectors classification test, which matches names with `module_secret::is_op`.
            ManagementOperation { name: "module_secret.put".into(), description: Some("Save or replace a secret belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "module_secret.get".into(), description: Some("Return a saved secret to a CortexKit module that owns it.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "module_secret.delete".into(), description: Some("Delete a secret belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "module_secret.list".into(), description: Some("List the secrets belonging to a CortexKit module.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "recovery.derived_key".into(), description: Some("Return the key Engram uses to protect its recovery copy.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.passkey_prepare".into(), description: Some("Prepare a passkey recovery file.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.passkey_seal".into(), description: Some("Make a recovery file that your passkey opens.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_create_prepare".into(), description: Some("Prepare a new recovery key and show its words.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.key_create_confirm".into(), description: Some("Keep a prepared recovery key in this vault.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation { name: "recovery.status".into(), description: Some("Show whether this vault and its fleet keep a recovery key.".into()), kind: ManagementOperationKind::Query },
            ManagementOperation { name: "recovery.key_change_discard".into(), description: Some("Discard an unfinished recovery key change without creating a key.".into()), kind: ManagementOperationKind::Mutate },
            ManagementOperation {
                name: OP_ENROLL_PROPOSE.to_string(),
                description: Some("Start a plugin's request to use this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ENROLL_POLL.to_string(),
                description: Some("Check whether a plugin's request to use this vault was approved.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_ENROLL_ROTATE.to_string(),
                description: Some("Replace the key a plugin uses to reach this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_GET.to_string(),
                description: Some("Return a saved sign-in or key to the holder of its access handle, never a private signing key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_seal".into(),
                description: Some("Encrypt data so only your computers can open it.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_open".into(),
                description: Some("Open data protected for your computers and available to this device.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_seal_batch".into(),
                description: Some("Encrypt multiple items for your computers in their original order.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_open_batch".into(),
                description: Some("Open multiple items protected for your computers and return a result for each one.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_status".into(),
                description: Some("Show your computers' current key state and any pending replacement.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.epoch_mint".into(),
                description: Some("Prepare a replacement key for your computers without changing the current one.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_commit".into(),
                description: Some("Make a prepared key current for your computers.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_discard".into(),
                description: Some("Discard a prepared key for your computers without changing the current one.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_import".into(),
                description: Some("Import a verified key for your computers from a paired computer.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.epoch_wrap_for".into(),
                description: Some("Let a paired computer open data protected by your computers' keys.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.name_current".into(),
                description: Some("Give your current computer group a recognizable name.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.list".into(),
                description: Some("List your current computer group and other computer groups available to this device.".into()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: "fleet.adopt".into(),
                description: Some("Make one saved group of your computers current on this device.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: "fleet.drop".into(),
                description: Some("Remove a saved group of your computers that is not current on this device.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_GET_SCOPED.to_string(),
                description: Some("Return one allowed sign-in or key to a module or plugin, excluding private signing keys.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_USAGE_REPORT_SCOPED.to_string(),
                description: Some("Send a provider usage reading for a sign-in this caller may use.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_LIST_SCOPED.to_string(),
                description: Some("List the sign-ins and keys a module or plugin is allowed to see, without returning their secret values.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_WATCH_SCOPED.to_string(),
                description: Some("Follow changes to the sign-ins and keys a module or plugin is allowed to use.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_GET_MANY.to_string(),
                description: Some("Return a limited set of saved sign-ins and keys to a module or plugin, excluding private signing keys.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_STATUS.to_string(),
                description: Some("Show whether a sign-in or key is ready without returning its secret value.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query rather than Mutation: signing reads a stored key and returns a derived
            // value, changing NO vault state -- no version bump, no audit mutation,
            // nothing to reconcile after a crash. The authority it exercises is real, but
            // authority and mutation are different axes and the manifest kind describes
            // the second.
            ManagementOperation {
                name: OP_SIGN.to_string(),
                description: Some("Sign supplied data with a saved key while keeping the private key in this vault.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query rather than Mutation for the same reason as `credential.sign`: this
            // derives public bytes from a stored key without writing a record or appending
            // to the audit chain, so callers may publish on demand.
            ManagementOperation {
                name: OP_PUBLIC_KEY.to_string(),
                description: Some("Return the public half of a saved signing key without exposing the private key.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_OPEN.to_string(),
                description: Some("Open protected data with a saved key available to a module or plugin.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            // Query, as `credential.sign` with per-signature audit is: the one durable
            // write is an audit-chain row recording that the key was used. No record,
            // version or grant changes, and a repeated call just records a second use.
            ManagementOperation {
                name: OP_SEAL.to_string(),
                description: Some("Protect data for a chosen recipient with a saved key available to a module or plugin.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: OP_REPORT_AUTH_FAILURE.to_string(),
                description: Some("Record that a provider rejected a sign-in token issued by this vault.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_REPORT_CONDITION.to_string(),
                description: Some("Record a provider problem affecting a saved sign-in.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: OP_CLEAR_CONDITION.to_string(),
                description: Some("Clear a saved sign-in's provider problem after it recovers.".into()),
                kind: ManagementOperationKind::Mutate,
            },
            // The ops another computer's vault calls on this one, relayed by callosum.
            // Callosum only offers a paired computer what this catalog declares, so
            // leaving them out made federation unreachable however the profile was set.
            // Declaring them grants nothing: dispatch answers them only on a mapped member
            // channel, and only with that member's own grants.
            ManagementOperation {
                name: federation::ingress::OP_REMOTE_TOKEN.to_string(),
                description: Some("Give a paired computer a short-lived sign-in token without sharing the refresh secret.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_REPORT_AUTH_FAILURE.to_string(),
                description: Some("Record that a provider rejected a token shared with a paired computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_REPORT_CONDITION.to_string(),
                description: Some("Record a provider problem reported by a paired computer.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_CLEAR_CONDITION.to_string(),
                description: Some("Clear a provider problem after a paired computer reports recovery.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_TRANSFER_DELIVER.to_string(),
                description: Some("Receive a protected key from a paired computer for later approval.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            // A query: the reply is either sealed to the asking vault or holds no
            // material, so callosum keeping no reply body is right. A query may still
            // write home state, as `federation.remote_token` commits its issue audit.
            ManagementOperation {
                name: federation::ingress::OP_SECRET_USE.to_string(),
                description: Some("Release a saved secret securely to an approved paired computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_SSH_SIGN.to_string(),
                description: Some("Use a saved SSH key for an approved login from a paired computer.".to_string()),
                kind: ManagementOperationKind::Query,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL.to_string(),
                description: Some("Record a paired computer's request for approval to use a saved secret.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
            ManagementOperation {
                name: federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS.to_string(),
                description: Some("Remove a paired computer task's permission to use saved secrets.".to_string()),
                kind: ManagementOperationKind::Mutate,
            },
        ],
        config_schema: json!({ "type": "object" }),
        observability: Vec::new(),
        identity_scope: Vec::new(),
    }])
    // Empty AND explicit. This module consumes no other module's surface, and an empty
    // `consumes` is the tripwire that says so: a capability arriving here later has to
    // pass through this line.
    .consumes(Vec::new());

    for &(name, title) in OPERATION_TITLES {
        builder = builder
            .operation_title(name, title)
            .expect("operation titles are valid literals for declared operations");
    }
    builder
        .operation_requires("connectors.watch", vec!["connectors.list".to_owned()])
        .expect("connectors.watch requires a declared inventory read")
        .operation_requires("secret.deposit", vec!["secret.deposit_keys".to_owned()])
        .expect("secret.deposit requires declared deposit keys")
        .operation_requires("key.deposit", vec!["secret.deposit_keys".to_owned()])
        .expect("key.deposit requires declared deposit keys")
        .operation_requires(
            "operator.request_status",
            vec!["operator.request".to_owned()],
        )
        .expect("operator.request_status requires a declared request")
        .build()
}

fn parse_launch_args(args: &[std::ffi::OsString]) -> PathBuf {
    if args.is_empty() {
        refuse_launch("--subc <connection-file> is required");
    }
    let mut first: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--version" || arg == "--manifest" || arg == "--help" || arg == "-h" {
            refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
        } else if arg == "--subc" {
            let value: &std::ffi::OsString = match args.get(index + 1) {
                Some(value) => value,
                None => refuse_launch("--subc requires a value"),
            };
            if value.is_empty() || value.to_string_lossy().trim().is_empty() {
                refuse_launch("--subc requires a value");
            }
            if value.to_string_lossy().starts_with('-') {
                refuse_launch(&format!(
                    "unexpected argument '{}'",
                    value.to_string_lossy()
                ));
            }
            if first.is_none() {
                first = Some(PathBuf::from(value));
            }
            index += 2;
            continue;
        } else if let Some(raw) = arg.to_str().and_then(|a| a.strip_prefix("--subc=")) {
            if raw.is_empty() {
                refuse_launch("--subc= requires a value");
            }
            if raw.starts_with('-') {
                refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            if first.is_none() {
                first = Some(PathBuf::from(raw));
            }
            index += 1;
            continue;
        } else {
            refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
        }
    }
    match first {
        Some(path) => path,
        None => refuse_launch("--subc <connection-file> is required"),
    }
}

#[derive(Debug)]
enum ModuleError {
    Message(String),
    Json(serde_json::Error),
}

impl std::fmt::Display for ModuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(m) => write!(f, "{m}"),
            Self::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl std::error::Error for ModuleError {}

// The federation test harness compiles the outbound client into a test binary that is
// not the daemon (`tests/federation.rs`), so the crate needs a library target for that
// binary to link against. It exports one module and nothing else.
#[doc(hidden)]
pub mod probe {
    pub mod federation {
        pub use crate::federation::*;
    }
}

#[cfg(test)]
mod tests {
    mod incarnation_tests {
        include!("incarnation_tests.rs");
    }
    mod token_key_read_tests {
        include!("token_key_read_tests.rs");
    }
    mod usage_report_tests {
        include!("usage_report_tests.rs");
    }
    mod fleet_ops_tests {
        include!("fleet_ops_tests.rs");
    }
    mod module_secret_tests {
        include!("module_secret_tests.rs");
    }
    mod log_policy_tests {
        include!("log_policy_tests.rs");
    }
    include!("watch_scoped_tests.rs");
    include!("connectors_tests.rs");
    include!("federation/home_watch_route_tests.rs");
    include!("secret_contract_tests.rs");
    include!("credential_permissions_tests.rs");
    include!("secret_flow_contract_tests.rs");
    include!("secret_home_vectors_tests.rs");
    include!("../tests/fixtures/federation_read_producer.rs");
    include!("federation/long_lived_remote_tests.rs");
    mod consumer_condition_tests {
        include!("../tests/fixtures/login_conditions_producer.rs");
    }
    #[test]
    fn daemon_uses_shared_record_and_key_path_override_rules() {
        use credentials_core::resolver::KeySource;
        let root = credentials_core::test_support::TestTempDir::new(format!(
            "daemon-key-source-{}",
            std::process::id()
        ));
        let data_dir = root.join("vault");
        std::fs::create_dir_all(&data_dir).unwrap();
        let key_path = root.canonicalize().unwrap().join("master.key");
        std::fs::write(
            data_dir.join("key-source"),
            format!("version:1\nfile:{}\n", key_path.display()),
        )
        .unwrap();
        let args = vec!["--key-path".into(), key_path.clone().into_os_string()];
        let daemon = super::resolver_config_from_args(data_dir.clone(), args).unwrap();
        let shared = credentials_core::resolver::key_source(&data_dir, Some(&key_path)).unwrap();
        assert_eq!(daemon.source, shared);
        assert_eq!(daemon.source, KeySource::OperatorPath { path: key_path });
        assert!(super::resolver_config_from_args(
            data_dir,
            vec!["--key-path".into(), root.join("other.key").into_os_string()]
        )
        .is_err());
    }

    /// This daemon declares NO consumer role, and that is a security property rather
    /// than an empty field nobody filled in.
    ///
    /// `consumes: Vec::new()` is the machine-checkable half of a boundary held with
    /// cerebellum: nothing pushes plaintext into their context, because this module
    /// never initiates an outbound call at all. It is also why this seat is immune to
    /// the retained-dead-connection class the supervisor censused in August — with no
    /// requester role there is no reply-deadline to expire and no connection object to
    /// retain past one.
    ///
    /// THE GUARANTEE ENDS SILENTLY THE DAY THIS DAEMON GAINS ITS FIRST OUTBOUND CALL,
    /// with nothing in the diff looking like a boundary change: a consumer role added
    /// for an unrelated feature would quietly falsify both properties at once. The
    /// capability grammar cannot assert this yet, so the pin lives here until it can.
    ///
    /// If you are adding a consumer role deliberately: this test failing is the
    /// intended alarm. Read the two properties above, decide whether they still hold,
    /// and tell the cerebellum and supervisor seats before changing the expectation.
    /// The self-signal declaration is a claim about RUNTIME BEHAVIOUR, and the two
    /// halves that can silently become false are pinned here.
    ///
    /// `Observe` is the load-bearing one. A later refactor that gives the refresher a
    /// write -- a lazy backfill on the health path is the tempting shape, and was
    /// explicitly rejected once already -- turns this declaration into a lie that
    /// nothing else in the repo would catch.
    #[test]
    fn the_self_signal_declaration_matches_what_the_refresher_actually_does() {
        let m = manifest("claustrum", None);
        let signals = m.self_signals.as_ref().expect(
            "self_signals must be Some: an exhaustive list also states that no \
                     PERIODIC provider traffic exists, which None leaves open",
        );

        assert_eq!(
            signals.len(),
            1,
            "one periodic behaviour was enumerated by inspection"
        );
        let s = &signals[0];
        assert_eq!(s.name, "health_snapshot_refresh");
        assert_eq!(
            s.effect,
            SelfSignalEffect::Observe,
            "the refresher must not write. If it now does, the DECLARATION is what \
             misleads an analyst -- fix the declaration or the behaviour, not this test"
        );
        assert_eq!(s.anchored_to, SignalAnchor::FixedInterval);
        assert_eq!(
            s.cadence,
            Some(SignalCadence::Literal {
                interval_ms: HEALTH_REFRESH_INTERVAL.as_millis() as u64
            }),
            "cadence must stay derived from the constant the ticker uses"
        );
    }

    #[test]
    fn the_manifest_declares_project_free_route_binds() {
        let m = manifest("claustrum", None);
        assert_eq!(
            m.capabilities.as_ref().unwrap().provides,
            vec![
                "permissions/v1",
                "operator-app/v1",
                "peer-build/v1",
                "flow-identity-scopes/v1",
                "bind-no-project/v1",
                "caller-attestation/v1",
                "secret-use-query/v1",
            ]
        );
    }

    #[test]
    fn the_manifest_leaves_operator_remove_out_of_confirm_operations() {
        fn declares_remove(value: &serde_json::Value, in_confirm_operations: bool) -> bool {
            match value {
                serde_json::Value::Object(entries) => entries.iter().any(|(key, value)| {
                    (in_confirm_operations && key == "admin.remove")
                        || declares_remove(
                            value,
                            in_confirm_operations || key == "confirm_operations",
                        )
                }),
                serde_json::Value::Array(values) => values
                    .iter()
                    .any(|value| declares_remove(value, in_confirm_operations)),
                serde_json::Value::String(name) => in_confirm_operations && name == "admin.remove",
                _ => false,
            }
        }
        let manifest = serde_json::to_value(manifest("claustrum", None)).unwrap();
        assert!(
            !declares_remove(&manifest, false),
            "a declared operation can skip the system prompt"
        );
    }

    #[test]
    fn the_manifest_declares_peer_build_attestation() {
        assert_eq!(subc_protocol::peer::PEER_BUILD_CAPABILITY, "peer-build/v1");
        let m = manifest("claustrum", None);
        assert_eq!(
            m.capabilities
                .unwrap()
                .provides
                .iter()
                .filter(|capability| capability.as_str() == "peer-build/v1")
                .count(),
            1
        );
    }

    #[test]
    fn the_manifest_declares_every_secret_manifest_and_permissions_op_with_its_kind() {
        let m = manifest("claustrum", None);
        let ProviderRole::ManagementSurface { operations, .. } = &m.provides[0] else {
            panic!("management surface")
        };
        for name in secret_phone::PHONE_OPS.into_iter().chain([
            "secret.home",
            "secret.use",
            "secret.ssh_sign",
            manifest_propose::OP_PROPOSE_BINDING,
            "manifest.latest",
            "manifest.watch",
            "manifest.report_active",
            "manifest.active_status",
            "policy.active",
            "policy.watch",
            policy_token::OP_POLICY_TOKEN,
            broker_action::OP_REQUEST_ACTION,
            "federation.manifest_latest",
            "federation.manifest_watch",
            "secret.request_flow_approval",
            "secret.revoke_flow_grants",
            "permissions.list",
            "permissions.revoke",
            OP_OPERATOR_OP,
        ]) {
            let matches = operations
                .iter()
                .filter(|op| op.name == name)
                .collect::<Vec<_>>();
            assert_eq!(
                matches.len(),
                1,
                "missing or duplicated declaration: {name}"
            );
            let kind = if matches!(
                name,
                "secret.deposit_keys"
                    | connect_describe::OP
                    | "secret.list"
                    | "secret.home"
                    | "permissions.list"
                    | "manifest.latest"
                    | "manifest.watch"
                    | "manifest.active_status"
                    | "policy.active"
                    | "policy.watch"
                    | policy_token::OP_POLICY_TOKEN
                    | "federation.manifest_latest"
                    | "federation.manifest_watch"
            ) {
                ManagementOperationKind::Query
            } else {
                ManagementOperationKind::Mutate
            };
            assert_eq!(matches[0].kind, kind, "wrong relay kind for {name}");
        }
        assert_eq!(
            m.operation_delivery.get("manifest.watch"),
            Some(&OperationDelivery::WATCH)
        );
        assert_eq!(
            m.operation_delivery.get("policy.watch"),
            Some(&OperationDelivery::WATCH)
        );
        assert!(!m.operation_delivery.contains_key("policy.active"));
        for name in [
            policy_token::OP_POLICY_TOKEN,
            broker_action::OP_REQUEST_ACTION,
            secret_phone::OP_APPROVE_ACTION,
        ] {
            assert!(
                !m.operation_delivery.contains_key(name),
                "broker action operation must not declare watch delivery: {name}"
            );
        }
    }

    #[test]
    fn manifest_operation_titles_and_descriptions_are_plain() {
        let manifest = manifest("claustrum", None);
        let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
            panic!("management surface")
        };
        assert_eq!(
            manifest.operation_titles.len(),
            operations.len(),
            "every declared operation needs exactly one title"
        );

        for operation in operations {
            let title = manifest
                .operation_titles
                .get(&operation.name)
                .unwrap_or_else(|| panic!("missing title for {}", operation.name));
            let length = title.chars().count();
            assert!(
                (1..=40).contains(&length),
                "title for {} has {length} characters",
                operation.name
            );
            assert!(
                title.chars().next().is_some_and(char::is_uppercase),
                "title for {} must start with an uppercase letter",
                operation.name
            );
            assert!(
                !title.chars().any(|ch| matches!(ch, '.' | '_' | ':')),
                "title for {} contains an operation-name separator: {title}",
                operation.name
            );
            let lowercase = title.to_lowercase();
            for banned in ["credential", "grant", "scoped", "envelope"] {
                assert!(
                    !lowercase.contains(banned),
                    "title for {} contains banned word {banned}: {title}",
                    operation.name
                );
            }

            let description = operation
                .description
                .as_deref()
                .unwrap_or_else(|| panic!("missing description for {}", operation.name));
            let sentence = description.strip_suffix('.').unwrap_or_else(|| {
                panic!("description for {} must end in a period", operation.name)
            });
            assert!(
                !sentence.is_empty() && !sentence.chars().any(|ch| matches!(ch, '.' | '!' | '?')),
                "description for {} must be one sentence: {description}",
                operation.name
            );
            for other in operations {
                assert!(
                    !description.contains(&other.name),
                    "description for {} names operation {}",
                    operation.name,
                    other.name
                );
            }
        }
    }

    #[test]
    fn manifest_operation_titles_match_snapshot() {
        let expected: BTreeMap<String, String> = [
            ("secret.phone_keys_register", "Register a phone's keys"),
            ("secret.deposit_keys", "Show deposit keys"),
            ("secret.deposit", "Save a secret"),
            ("key.deposit", "Save a key from the phone"),
            ("connect.describe", "Describe service connections"),
            ("secret.approve", "Approve a secret request"),
            (
                "secret.approve_batch",
                "Approve a batch of vault permissions",
            ),
            ("access.approve", "Approve a plugin's access"),
            ("manifest.approve", "Approve bot permissions"),
            ("secret.list", "List secrets"),
            ("secret.delete", "Delete a secret"),
            ("secret.revoke_grant", "Stop an agent's use of a secret"),
            ("secret.home", "Show where secrets are kept"),
            ("secret.use", "Use a secret"),
            ("secret.ssh_sign", "Sign with an SSH key"),
            ("manifest.propose_binding", "Propose bot repository changes"),
            ("manifest.latest", "Show the bot command list"),
            ("manifest.watch", "Watch the bot command list"),
            (
                "manifest.report_active",
                "Report the active bot command list",
            ),
            ("manifest.active_status", "Show the active bot command list"),
            ("policy.active", "Show bot GitHub permissions"),
            ("policy.watch", "Watch bot GitHub permissions"),
            ("credential.policy_token", "Create a GitHub access token"),
            (
                "credential.installation_token",
                "Create a GitHub clone token",
            ),
            ("policy.request_action", "Request approval for a bot action"),
            ("policy.approve_action", "Approve a bot action"),
            (
                "federation.manifest_latest",
                "Show another computer's command list",
            ),
            (
                "federation.manifest_watch",
                "Watch another computer's command list",
            ),
            (
                "secret.request_flow_approval",
                "Request approval for an automation",
            ),
            (
                "secret.revoke_flow_grants",
                "Stop an automation's use of secrets",
            ),
            ("permissions.list", "List who can use sign-ins and keys"),
            ("connectors.list", "Show sign-ins and keys"),
            ("github.installations", "List GitHub installations"),
            (
                "github.installation_repositories",
                "List GitHub repositories",
            ),
            ("enrollment.list", "List plugins"),
            ("login.providers", "Show sign-in providers"),
            ("gateway.create", "Add a company AI gateway key"),
            ("apikey.create", "Add a named API key"),
            ("key.create", "Add or replace a token key"),
            ("connectors.watch", "Watch sign-ins and keys"),
            ("permissions.revoke", "Remove access"),
            ("credential.account_token", "Get a CortexKit account token"),
            ("admin.challenge", "Start a change from the terminal"),
            ("admin.op", "Make a change from the terminal"),
            ("operator.op", "Make a change from the desktop app"),
            ("operator.request", "Ask to approve a plugin's access"),
            ("operator.request_status", "Check a plugin approval"),
            ("credential.deposit_cookie", "Save a browser session"),
            ("module_secret.put", "Save a module secret"),
            ("module_secret.get", "Read a module secret"),
            ("module_secret.delete", "Delete a module secret"),
            ("module_secret.list", "List module secrets"),
            ("recovery.derived_key", "Get Engram's recovery-copy key"),
            (
                "recovery.passkey_prepare",
                "Prepare a passkey recovery file",
            ),
            ("recovery.passkey_seal", "Make a passkey recovery file"),
            ("recovery.key_create_prepare", "Prepare a recovery key"),
            ("recovery.key_create_confirm", "Keep a recovery key"),
            ("recovery.status", "Show recovery key status"),
            (
                "recovery.key_change_discard",
                "Discard unfinished recovery key change",
            ),
            ("auth.enroll_propose", "Ask to connect a plugin"),
            ("auth.enroll_poll", "Check a plugin connection"),
            ("auth.enroll_rotate", "Replace a plugin's access key"),
            ("credential.get", "Read a sign-in or key"),
            ("fleet.epoch_seal", "Protect data for your computers"),
            ("fleet.epoch_open", "Open data protected for your computers"),
            ("fleet.epoch_seal_batch", "Protect items for your computers"),
            (
                "fleet.epoch_open_batch",
                "Open items protected for your computers",
            ),
            ("fleet.epoch_status", "Show your computers' key status"),
            ("fleet.epoch_mint", "Prepare a new key for your computers"),
            (
                "fleet.epoch_commit",
                "Use a prepared key for your computers",
            ),
            (
                "fleet.epoch_discard",
                "Discard your computers' prepared key",
            ),
            ("fleet.epoch_import", "Import a key for your computers"),
            ("fleet.epoch_wrap_for", "Share your computers' keys"),
            ("fleet.name_current", "Name your computer group"),
            ("fleet.list", "List groups of your computers"),
            ("fleet.adopt", "Use a saved group of your computers"),
            ("fleet.drop", "Remove a saved group of your computers"),
            ("credential.get_scoped", "Read an allowed sign-in or key"),
            ("usage.report_scoped", "Report usage limits"),
            ("credential.list_scoped", "List sign-ins and keys"),
            ("auth.watch_scoped", "Watch allowed sign-ins and keys"),
            ("credential.get_many", "Read multiple sign-ins and keys"),
            ("credential.status", "Check a sign-in or key"),
            ("credential.sign", "Sign data with a saved key"),
            ("credential.public_key", "Show a public key"),
            ("credential.open", "Open protected data"),
            ("credential.seal", "Protect data for a recipient"),
            (
                "credential.report_auth_failure",
                "Report a rejected sign-in",
            ),
            ("credential.report_condition", "Report a sign-in problem"),
            ("credential.clear_condition", "Clear a sign-in problem"),
            ("federation.remote_token", "Provide a sign-in token"),
            (
                "federation.report_auth_failure",
                "Report a shared sign-in rejection",
            ),
            (
                "federation.report_condition",
                "Report a shared sign-in problem",
            ),
            (
                "federation.clear_condition",
                "Clear a shared sign-in problem",
            ),
            ("federation.transfer_deliver", "Receive a transferred key"),
            ("federation.secret_use", "Share a secret with a computer"),
            (
                "federation.secret_ssh_sign",
                "Sign an SSH login for a computer",
            ),
            (
                "federation.secret_request_flow_approval",
                "Request secret approval for a computer",
            ),
            (
                "federation.secret_revoke_flow_grants",
                "Stop a paired computer's task",
            ),
        ]
        .into_iter()
        .map(|(name, title)| (name.to_owned(), title.to_owned()))
        .collect();
        let manifest = manifest("claustrum", None);
        assert_eq!(manifest.operation_titles, expected);
        let expected_requires = BTreeMap::from([
            (
                "connectors.watch".to_owned(),
                vec!["connectors.list".to_owned()],
            ),
            (
                "operator.request_status".to_owned(),
                vec!["operator.request".to_owned()],
            ),
            (
                "secret.deposit".to_owned(),
                vec!["secret.deposit_keys".to_owned()],
            ),
            (
                "key.deposit".to_owned(),
                vec!["secret.deposit_keys".to_owned()],
            ),
        ]);
        assert_eq!(manifest.operation_requires, expected_requires);
    }

    #[test]
    fn permissions_provider_vectors_have_pinned_provenance() {
        use sha2::{Digest, Sha256};
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/permissions-v1");
        let provenance = std::fs::read_to_string(dir.join("PROVENANCE")).unwrap();
        let mut lines = provenance.lines();
        assert_eq!(
            lines.next(),
            Some("cingulate 49fab2eafc0a47aa44fca80d09e309ce3d70d17e test-vectors/permissions-v1/")
        );
        let mut count = 0;
        for line in lines {
            let (hash, name) = line.split_once("  ").unwrap();
            let bytes = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&bytes)), hash, "{name}");
            if name.ends_with(".json") {
                let vector: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let jcs = std::fs::read(dir.join(name.replace(".json", ".jcs"))).unwrap();
                assert_eq!(
                    serde_json::to_vec(&vector).unwrap(),
                    jcs,
                    "canonical provider vector"
                );
            }
            count += 1;
        }
        assert_eq!(count, 24);
    }

    #[test]
    fn the_manifest_declares_no_consumer_role_because_nothing_may_be_pushed_outward() {
        let manifest = super::manifest("claustrum", None);
        assert!(
            manifest.consumes.is_empty(),
            "claustrum must consume no roles: an outbound call would break both the \
             no-plaintext-outward boundary with cerebellum and the immune-by-role-shape \
             property the supervisor's connection census depends on. Found: {:?}",
            manifest.consumes
        );
    }

    /// Every federation op is in the management catalog.
    ///
    /// Callosum relays to a paired computer only the ops this module declares, so a
    /// dispatched-but-undeclared op is unreachable from another machine with no error on
    /// either side. That shipped: all three were dispatched and none was declared, and it
    /// surfaced only when callosum's live catalog came up empty for the two-computer test.
    #[test]
    fn the_manifest_declares_every_federation_op_with_its_kind() {
        let manifest = super::manifest("claustrum", None);
        let declared: Vec<(String, ManagementOperationKind)> = manifest
            .provides
            .iter()
            .flat_map(|role| match role {
                ProviderRole::ManagementSurface { operations, .. } => operations
                    .iter()
                    .map(|op| (op.name.clone(), op.kind.clone()))
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();
        for (op, kind) in [
            (
                federation::ingress::OP_REMOTE_TOKEN,
                ManagementOperationKind::Query,
            ),
            (
                federation::ingress::OP_REPORT_AUTH_FAILURE,
                ManagementOperationKind::Mutate,
            ),
            (
                federation::ingress::OP_REPORT_CONDITION,
                ManagementOperationKind::Mutate,
            ),
            (
                federation::ingress::OP_CLEAR_CONDITION,
                ManagementOperationKind::Mutate,
            ),
            (
                federation::ingress::OP_TRANSFER_DELIVER,
                ManagementOperationKind::Mutate,
            ),
            (
                federation::ingress::OP_SECRET_USE,
                ManagementOperationKind::Query,
            ),
            (
                federation::ingress::OP_SECRET_SSH_SIGN,
                ManagementOperationKind::Query,
            ),
            (
                federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                ManagementOperationKind::Mutate,
            ),
            (
                federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
                ManagementOperationKind::Mutate,
            ),
            ("federation.manifest_latest", ManagementOperationKind::Query),
            ("federation.manifest_watch", ManagementOperationKind::Query),
        ] {
            assert!(federation::is_federation_op(op), "{op} must be allowlisted");
            assert!(
                declared.iter().any(|(name, k)| name == op && *k == kind),
                "{op} must be declared as {kind:?}: callosum offers a paired computer only \
                 declared ops. Declared: {declared:?}"
            );
        }
        assert_eq!(
            manifest.operation_delivery.get("federation.manifest_watch"),
            Some(&OperationDelivery::WATCH)
        );
        for op in ["connectors.list", "connectors.watch"] {
            assert!(declared
                .iter()
                .any(|(name, kind)| name == op && *kind == ManagementOperationKind::Query));
        }
        assert_eq!(
            manifest.operation_delivery.get("connectors.watch"),
            Some(&OperationDelivery::WATCH)
        );
        assert!(!manifest.operation_delivery.contains_key("connectors.list"));
        let sharing = manifest
            .role_declarations
            .get("peer-sharing/v1")
            .expect("the vault declares its own sharing switch");
        let shares = sharing["shares"].as_array().expect("shares array");
        assert_eq!(shares.len(), 1);
        let share = &shares[0];
        assert_eq!(share["id"], "vault");
        assert_eq!(share["label"], "Use sign-ins and secrets saved here");
        assert_eq!(share["peer_classes"], json!(["computer"]));
        assert_eq!(
            share["operations"],
            json!(federation::ingress::FEDERATION_OPS),
            "the sharing switch must list exactly the federation allowlist"
        );
        for op in share["operations"].as_array().expect("operations array") {
            let op = op.as_str().expect("operation name");
            assert!(
                declared.iter().any(|(name, _)| name == op),
                "{op} must be a declared management operation to be shared"
            );
        }
        // `secret.home` is a phone op: declared, but never on the member allowlist.
        assert!(declared
            .iter()
            .any(|(name, k)| name == "secret.home" && *k == ManagementOperationKind::Query));
        assert!(!federation::is_federation_op("secret.home"));
    }

    /// The two fields protocol 0.19 moved OUT of `builder()` are still declared.
    ///
    /// 0.19 made `trust_tier` and `bindings` optional setters defaulting to `None`,
    /// on the stated grounds that the daemon reads neither on any production path.
    /// Both were previously REQUIRED positional arguments, so the compiler was the
    /// thing keeping them present — and the migration silently converted a
    /// compiler-enforced declaration into a convention.
    ///
    /// Measured rather than assumed: with `.trust_tier(...)` deleted, all 106 tests in
    /// this binary passed. So nothing defended it, and the next person tidying the
    /// builder chain would find a value the daemon admits it does not read, with no
    /// test objecting.
    ///
    /// These are not fabricated defaults filled in to clear a compile error, which is
    /// the failure 0.19's note is guarding against: this module IS first-party, and it
    /// DOES own a project-scoped SQLite schema whose migrations it applies itself. A
    /// manifest should describe the module rather than describe what the supervisor
    /// currently bothers to read, because the reader changes and the module does not.
    /// The apps name this module from the manifest; the vault writes no label of its own
    /// on module permission rows, so this is the only source of the name.
    #[test]
    fn the_manifest_declares_the_person_facing_name() {
        let manifest = super::manifest("claustrum", None);
        assert_eq!(manifest.display_name.as_deref(), Some("Credential Vault"));
        // The project name the desktop app's Settings page shows over the module
        // id. Without it the app falls back to capitalising the module id.
        assert_eq!(
            manifest.module_name.as_deref(),
            Some("Claustrum"),
            "claustrum must declare its project name: the Settings page shows \
             module_name over display_name, and omitting it is indistinguishable \
             from a field nobody considered"
        );
    }

    #[test]
    fn the_manifest_still_declares_the_fields_protocol_0_19_made_optional() {
        let manifest = super::manifest("claustrum", None);
        assert_eq!(manifest.hosts_third_party_code, Some(false));
        assert_eq!(
            manifest.trust_tier,
            Some(TrustTier::FirstParty),
            "claustrum must declare its trust tier even though the daemon does not read \
             it: 0.19 moved this out of builder() so the compiler no longer requires it, \
             and omission is indistinguishable from a field nobody considered"
        );
        let bindings = manifest
            .bindings
            .as_ref()
            .expect("claustrum must declare its bindings: it owns a project-scoped SQLite schema");
        assert!(
            matches!(bindings.storage.kind, StorageKind::Sqlite)
                && matches!(bindings.storage.scope, StorageScope::Project)
                && bindings.storage.owns_schema,
            "the storage binding must keep saying what this module actually does — \
             sqlite, project-scoped, owns its schema. Found: {:?}",
            bindings.storage
        );
    }

    use super::*;
    use cortexkit_store::{Isolation, StorageBackend};
    use credentials_core::audit::{AuditCtx, AuditOp, AuditRecord};
    use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
    use credentials_core::oauth::OAuthCredential;
    use credentials_core::record::{CredentialKind, VaultRecord};
    use credentials_core::store::{GrantOperation, RecordState};
    use credentials_core::test_support::TestTempDir;
    use read_surface::ReadSurface;

    fn tmp_surface(seed: u8) -> (Arc<ReadSurface>, TestTempDir) {
        let (surface, _, _, root) = tmp_surface_with_store(seed);
        (surface, root)
    }

    /// Boot reconciliation's REASON survives as a durable row.
    ///
    /// The engine already returns why each dangling intent forced `needs_reauth`, and
    /// its own tests assert that. What was missing is that the module DISCARDED the
    /// value: the store's audit entry for these is a generic `invalidate` from actor
    /// `vault`, identical across every cause, so after a crash an operator could see
    /// that a credential needed re-login and never why.
    ///
    /// This drives the boot-gate sequence and asserts the reason lands. Written
    /// against the same call the daemon makes, because the defect was never in the
    /// engine -- it was at the call site.
    #[tokio::test]
    async fn boot_reconciliation_records_why_a_credential_needs_reauth() {
        let (_, store, _, _root) = tmp_surface_with_store(71);
        let record = VaultRecord::new_oauth(
            "test",
            "stub",
            credentials_core::oauth::OAuthCredential {
                access_token: "at".to_string().into(),
                refresh_token: "rt".to_string().into(),
                expires_at_ms: Some(0),
                token_url: "https://example.invalid/token".into(),
                client_id: None,
                client_secret: None,
                scopes: Vec::new(),
            },
            b"payload".to_vec(),
        );
        store.create("apikey:crashed", &record).expect("create");
        let hash = credentials_core::store::refresh_token_hash("rt");
        store
            .open_intent("apikey:crashed", 1, &hash)
            .expect("open intent");

        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));

        // The daemon's own boot-gate sequence: reconcile, then record. Calls the same
        // function `build_surface` calls -- an inline copy here would pass with the
        // daemon's recording deleted, which is exactly what it did before this was
        // extracted.
        let outcomes = engine.reconcile().await.expect("reconcile");
        record_reconciliation_reasons(&engine, &outcomes);

        let events = store.recent_auth_events(10).expect("read events");
        assert_eq!(events.len(), 1, "the reconciliation must leave a row");
        assert_eq!(events[0].credential_id, "apikey:crashed");
        assert_eq!(events[0].kind, "reconcile_needs_reauth");
        assert_eq!(
            events[0].detail.as_deref(),
            Some("no_validity_check"),
            "the row must carry WHY, which is the whole point -- the audit chain's \
             entry for this is a generic invalidate that cannot distinguish causes"
        );
    }

    /// A test AdminSurface over the same engine/store shape as tmp_surface, with a
    /// known master key (seed) so tests can derive the same MAC key caller-side.
    fn tmp_admin(
        seed: u8,
    ) -> (
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
        TestTempDir,
    ) {
        let (_, store, db_path, root) = tmp_surface_with_store(seed);
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let mac_key = credentials_core::admin_auth::AdminMacKey::derive(&key);
        let vault_id =
            credentials_core::vault_id_for(db_path.parent().expect("db dir")).expect("vault id");
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            mac_key,
            vault_id,
            key.key_id(),
        ));
        (admin, store, root)
    }

    pub(crate) fn tmp_surface_with_store(
        seed: u8,
    ) -> (
        Arc<ReadSurface>,
        Arc<EncryptedStore>,
        std::path::PathBuf,
        TestTempDir,
    ) {
        tmp_surface_with_seeded_store(seed, |_| {})
    }

    fn tmp_surface_with_seeded_store(
        seed: u8,
        seed_settings: impl FnOnce(&std::path::Path),
    ) -> (
        Arc<ReadSurface>,
        Arc<EncryptedStore>,
        std::path::PathBuf,
        TestTempDir,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "ck-cred-health-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let db_path = root.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_string_lossy().into_owned(),
            },
        };
        let store = open_sqlite(&descriptor).expect("open");
        EncryptedStore::migrate(&store).expect("migrate");
        seed_settings(&db_path);
        let store = EncryptedStore::open(store, MasterKey::from_bytes([seed; MASTER_KEY_LEN]))
            .expect("open vault");
        // Seed one active + one needs_reauth so health is Degraded (never Failing).
        store
            .create(
                "apikey:active",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create active");
        store
            .create(
                "apikey:dead",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create dead");
        store.invalidate("apikey:dead").expect("invalidate");

        let store = Arc::new(store);
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
        let surface = Arc::new(ReadSurface::new(engine, FetchLimiter::new(Caps::default())));
        (surface, store, db_path, root)
    }

    /// A deterministic refresh adapter for minimum-TTL read tests. Its counter proves
    /// the read path performed one exchange, not merely that a stored version changed.
    /// Fails every refresh with `invalid_grant`, which is the ONE provider verdict the
    /// engine treats as terminal: it latches the record to `needs_reauth` and writes a
    /// `refresh_failed` observation. Any other error (transport, decode, unexpected
    /// status) takes the engine's transient arm, which clears the intent and leaves the
    /// record ACTIVE -- so a stub that merely fails cannot reproduce a latch.
    struct InvalidGrantAdapter;

    #[async_trait::async_trait]
    impl credentials_core::refresh_adapters::RefreshAdapter for InvalidGrantAdapter {
        fn name(&self) -> &str {
            "invalid-grant-fixture"
        }

        async fn refresh(
            &self,
            _credential: &credentials_core::oauth::OAuthCredential,
            _http: &dyn credentials_core::refresh_adapters::HttpTransport,
        ) -> Result<
            credentials_core::refresh_adapters::RefreshedTokens,
            credentials_core::refresh_adapters::RefreshError,
        > {
            Err(
                credentials_core::refresh_adapters::RefreshError::InvalidGrant(
                    "fixture: the provider refused the refresh token".into(),
                ),
            )
        }
    }

    struct TtlFixtureAdapter {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        fresh_ttl_ms: i64,
        first_exchange: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    }

    #[async_trait::async_trait]
    impl credentials_core::refresh_adapters::RefreshAdapter for TtlFixtureAdapter {
        fn name(&self) -> &str {
            "ttl-fixture"
        }

        async fn refresh(
            &self,
            credential: &credentials_core::oauth::OAuthCredential,
            _http: &dyn credentials_core::refresh_adapters::HttpTransport,
        ) -> Result<
            credentials_core::refresh_adapters::RefreshedTokens,
            credentials_core::refresh_adapters::RefreshError,
        > {
            let prior_calls = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let (0, Some((entered, release))) = (prior_calls, self.first_exchange.as_ref()) {
                entered.notify_one();
                release.notified().await;
            }
            Ok(credentials_core::refresh_adapters::RefreshedTokens {
                access_token: "fresh-after-ttl-check".to_string().into(),
                refresh_token: credential.refresh_token.clone(),
                expires_at_ms: Some(test_now_ms().saturating_add(self.fresh_ttl_ms)),
                github_app_permissions: None,
            })
        }
    }

    fn test_now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or(0)
    }

    fn ttl_surface(
        seed: u8,
        fresh_ttl_ms: i64,
    ) -> (
        Arc<ReadSurface>,
        Arc<EncryptedStore>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (surface, store, calls, _) = ttl_surface_with_exchange_gate(seed, fresh_ttl_ms, None);
        (surface, store, calls)
    }

    fn ttl_surface_with_exchange_gate(
        seed: u8,
        fresh_ttl_ms: i64,
        first_exchange: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) -> (
        Arc<ReadSurface>,
        Arc<EncryptedStore>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<RefreshEngine>,
    ) {
        let (_unused_surface, store, _db_path, root) = tmp_surface_with_store(seed);
        store.retain_fixture_root(root);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let adapter = TtlFixtureAdapter {
            calls: Arc::clone(&calls),
            fresh_ttl_ms,
            first_exchange,
        };
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![Arc::new(adapter)],
            http,
        ));
        let surface = Arc::new(ReadSurface::new(
            Arc::clone(&engine),
            FetchLimiter::new(Caps::default()),
        ));
        (surface, store, calls, engine)
    }

    #[tokio::test]
    async fn a_single_flight_waiter_checks_its_own_minimum_ttl_after_one_exchange() {
        use std::sync::atomic::Ordering;

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (surface, store, calls, engine) =
            ttl_surface_with_exchange_gate(91, 600_000, Some((entered.clone(), release.clone())));
        let handle = seed_ttl_refreshable(&store, "oauth:ttl-shared", 0);
        let leader_params = GetParams {
            handle: handle.clone(),
            min_ttl_ms: Some(300_000),
            force_refresh: false,
        };
        let waiter_params = GetParams {
            handle,
            min_ttl_ms: Some(1_200_000),
            force_refresh: false,
        };
        let leader = surface.get(91, &leader_params);
        let waiter = surface.get(92, &waiter_params);
        tokio::pin!(leader, waiter);
        tokio::select! {
            _ = &mut leader => panic!("the leader finished before the exchange was released"),
            _ = entered.notified() => {},
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let (queued, waiting) = tokio::sync::oneshot::channel();
        engine.set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
        tokio::select! {
            _ = &mut waiter => panic!("the waiter bypassed the held flight"),
            result = waiting => result.unwrap(),
        }
        release.notify_one();
        assert!(matches!(leader.await, read_surface::GetOutcome::Ok(_)));
        let outcome = waiter.await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            matches!(outcome, read_surface::GetOutcome::Err { error } if error.code == read_surface::ReadError::TtlUnsatisfiable)
        );
    }

    fn seed_ttl_refreshable(
        store: &EncryptedStore,
        credential_id: &str,
        initial_ttl_ms: i64,
    ) -> String {
        store
            .create(
                credential_id,
                &VaultRecord::new_oauth(
                    "test",
                    "ttl-fixture",
                    credentials_core::oauth::OAuthCredential {
                        access_token: "stored-before-refresh".to_string().into(),
                        refresh_token: "refresh-token".to_string().into(),
                        expires_at_ms: Some(test_now_ms().saturating_add(initial_ttl_ms)),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"stored-before-refresh".to_vec(),
                ),
            )
            .expect("seed refreshable credential");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        handle.raw
    }

    fn seed_ttl_static(store: &EncryptedStore, credential_id: &str) -> String {
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"static-before-refresh".to_vec(),
                    Some(test_now_ms().saturating_add(10 * 60 * 1000)),
                ),
            )
            .expect("seed static credential");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        handle.raw
    }

    /// A post-refresh lifetime that still misses the caller's demand is a request bound,
    /// not a dead credential. The counter makes a second exchange observable: a retry loop
    /// would return the same refusal but increment it twice.
    #[tokio::test]
    async fn impossible_min_ttl_refuses_after_one_exchange_with_paired_wire_error() {
        const INITIAL_TTL_MS: i64 = 10 * 60 * 1000;
        const FRESH_TTL_MS: i64 = 60 * 60 * 1000;
        const DEMAND_MS: i64 = 2 * 60 * 60 * 1000;

        let (surface, store, calls) = ttl_surface(91, FRESH_TTL_MS);
        let handle = seed_ttl_refreshable(&store, "oauth:ttl-unsatisfiable", INITIAL_TTL_MS);
        let outcome = surface
            .get(
                91,
                &GetParams {
                    handle,
                    min_ttl_ms: Some(DEMAND_MS),
                    force_refresh: false,
                },
            )
            .await;

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an unsatisfiable demand must make exactly one upstream exchange"
        );
        assert_eq!(
            serde_json::to_value(&outcome).expect("serialize refusal"),
            serde_json::json!({
                "error": {
                    "code": "ttl_unsatisfiable",
                    "class": "context_overflow",
                }
            }),
            "the wire must carry the refusal detail and class together"
        );
        let read_surface::GetOutcome::Err { error } = outcome else {
            panic!("a fresh token shorter than the demand must refuse");
        };
        assert_eq!(error.code, read_surface::ReadError::TtlUnsatisfiable);
        assert_eq!(error.class, read_surface::ErrorClass::ContextOverflow);
    }

    /// A missing `min_ttl_ms` states no requirement. This is intentionally the same
    /// credential shape as the refusal test so a default floor cannot hide behind a
    /// different record type or expiry.
    #[tokio::test]
    async fn absent_min_ttl_does_not_apply_a_default_floor() {
        let (surface, store, calls) = ttl_surface(92, 60 * 60 * 1000);
        let handle = seed_ttl_refreshable(&store, "oauth:ttl-absent", 10 * 60 * 1000);
        let outcome = surface
            .get(
                92,
                &GetParams {
                    handle,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;

        let read_surface::GetOutcome::Ok(result) = outcome else {
            panic!("a request without a demand must serve the stored token");
        };
        assert_eq!(result.payload, b"stored-before-refresh");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an absent demand must not supply an implicit refresh floor"
        );
    }

    #[tokio::test]
    async fn satisfiable_min_ttl_serves_the_fresh_token() {
        let (surface, store, calls) = ttl_surface(93, 60 * 60 * 1000);
        let handle = seed_ttl_refreshable(&store, "oauth:ttl-satisfiable", 10 * 60 * 1000);
        let outcome = surface
            .get(
                93,
                &GetParams {
                    handle,
                    min_ttl_ms: Some(30 * 60 * 1000),
                    force_refresh: false,
                },
            )
            .await;

        let read_surface::GetOutcome::Ok(result) = outcome else {
            panic!("a fresh token that meets the demand must be served");
        };
        assert_eq!(result.payload, b"fresh-after-ttl-check");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the caller's minimum-TTL demand must trigger one refresh"
        );
    }

    /// A static record cannot produce the required fresh-token proof. Even a huge demand
    /// must therefore retain the read surface's existing serve-as-stored behavior.
    #[tokio::test]
    async fn static_credential_with_oversized_min_ttl_is_served_without_a_refusal() {
        let (surface, store, calls) = ttl_surface(94, 60 * 60 * 1000);
        let handle = seed_ttl_static(&store, "apikey:ttl-static");
        let outcome = surface
            .get(
                94,
                &GetParams {
                    handle,
                    min_ttl_ms: Some(2 * 60 * 60 * 1000),
                    force_refresh: false,
                },
            )
            .await;

        let read_surface::GetOutcome::Ok(result) = outcome else {
            panic!("a static credential must not refuse without an exchange");
        };
        assert_eq!(result.payload, b"static-before-refresh");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a static credential has no exchange path to prove the demand impossible"
        );
    }

    #[tokio::test]
    async fn get_many_keeps_a_ttl_refusal_in_its_item_position() {
        let (surface, store, calls) = ttl_surface(95, 60 * 60 * 1000);
        let short_lived = seed_ttl_refreshable(&store, "oauth:ttl-batch", 10 * 60 * 1000);
        let ordinary = seed_ttl_static(&store, "apikey:ttl-batch");
        let outcomes = surface
            .get_many(
                95,
                &GetManyParams {
                    items: vec![
                        GetParams {
                            handle: short_lived,
                            min_ttl_ms: Some(2 * 60 * 60 * 1000),
                            force_refresh: false,
                        },
                        GetParams {
                            handle: ordinary,
                            min_ttl_ms: None,
                            force_refresh: false,
                        },
                    ],
                },
            )
            .await;

        assert_eq!(
            outcomes.len(),
            2,
            "one item refusal must not collapse the batch"
        );
        let read_surface::GetOutcome::Err { error } = &outcomes[0] else {
            panic!("the first item must retain its TTL refusal");
        };
        assert_eq!(error.code, read_surface::ReadError::TtlUnsatisfiable);
        assert_eq!(error.class, read_surface::ErrorClass::ContextOverflow);
        let read_surface::GetOutcome::Ok(result) = &outcomes[1] else {
            panic!("the later ordinary item must keep its position and serve");
        };
        assert_eq!(result.payload, b"static-before-refresh");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the short-lived batch item may exchange"
        );
    }

    /// Build a scoped-read rig whose route-bind registry and read surface share one
    /// store. The route helper below drives the real request dispatcher rather than
    /// calling `get_scoped` directly, so the principal snapshot is part of the proof.
    fn scoped_rig(
        seed: u8,
    ) -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
    ) {
        let (surface, admin, store, _, root) = scoped_rig_with_db(seed);
        store.retain_fixture_root(root);
        (surface, admin, store)
    }

    fn scoped_rig_with_db(
        seed: u8,
    ) -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
        std::path::PathBuf,
        TestTempDir,
    ) {
        let (surface, store, db_path, root) = tmp_surface_with_store(seed);
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let mac_key = credentials_core::admin_auth::AdminMacKey::derive(&key);
        let vault_id =
            credentials_core::vault_id_for(db_path.parent().expect("db dir")).expect("vault id");
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            mac_key,
            vault_id,
            key.key_id(),
        ));
        (surface, admin, store, db_path, root)
    }

    async fn scoped_route_request(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let response = scoped_route_reply_utf8(surface, admin, channel, method, params).await;
        serde_json::from_str(&response).expect("decode response")
    }

    async fn scoped_route_reply_utf8(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        method: &str,
        params: serde_json::Value,
    ) -> String {
        let (writer, mut responses) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            1,
            1,
            serde_json::to_vec(&json!({
                "method": method,
                "params": params,
            }))
            .expect("encode request"),
        )
        .expect("build request");
        let principal = admin.principal(channel);
        handle_read_request(
            frame,
            &writer,
            surface,
            admin,
            crate::federation::ingress::ScopedCaller::hand_only(principal),
        )
        .await
        .expect("serve request");
        let response = responses.recv().await.expect("route response");
        String::from_utf8(response.body.to_vec()).expect("response body is UTF-8")
    }

    struct DepositCookieTestStore {
        store: Arc<EncryptedStore>,
        db_path: std::path::PathBuf,
        _root: TestTempDir,
    }

    impl std::ops::Deref for DepositCookieTestStore {
        type Target = EncryptedStore;
        fn deref(&self) -> &Self::Target {
            &self.store
        }
    }

    impl DepositCookieTestStore {
        fn with_raw_conn<T>(
            &self,
            f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
        ) -> rusqlite::Result<T> {
            f(&rusqlite::Connection::open(&self.db_path)?)
        }
    }

    fn deposit_cookie_rig(
        seed: u8,
    ) -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        DepositCookieTestStore,
    ) {
        let (surface, store, db_path, _root) = tmp_surface_with_store(seed);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            Vec::new(),
            Arc::new(crate::test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            credentials_core::admin_auth::AdminMacKey::derive(&key),
            credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap(),
            key.key_id(),
        ));
        (
            surface,
            admin,
            DepositCookieTestStore {
                store,
                db_path,
                _root,
            },
        )
    }

    const DEPOSIT_COOKIE_ID: &str = "cookie:ollama.com:ufuk";

    fn deposit_cookie_params() -> serde_json::Value {
        json!({"id": DEPOSIT_COOKIE_ID, "cookie": "session=abc", "consent_ref": "consent-123"})
    }

    fn deposit_cookie_grant(store: &EncryptedStore, name: &str, operation: GrantOperation) {
        store
            .create_read_grant_audited(
                "reserved",
                name,
                SelectorKind::Category,
                "browser-session",
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn deposit_cookie_principal() -> Option<subc_protocol::Principal> {
        Some(subc_protocol::Principal::Reserved {
            module_id: "cerebellum".into(),
        })
    }

    pub(crate) async fn deposit_cookie_frame(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        principal: Option<subc_protocol::Principal>,
        method: &str,
        params: serde_json::Value,
    ) -> Frame {
        let (writer, mut responses) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            51,
            1,
            1,
            serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
        )
        .unwrap();
        handle_read_request(
            frame,
            &writer,
            surface,
            admin,
            crate::federation::ingress::ScopedCaller::hand_only(principal),
        )
        .await
        .unwrap();
        responses.recv().await.unwrap()
    }

    fn deposit_cookie_body(frame: &Frame) -> serde_json::Value {
        serde_json::from_slice(&frame.body).unwrap()
    }

    /// Every scoped op that can see a remote id routes it to the remote read after the
    /// ordinary grant check: a covered caller gets the remote read's answer (here
    /// `transfer_key_missing`, because this vault has no federation setup), an uncovered one
    /// gets the same bytes as for an unknown local id, and the key-shaped ops answer
    /// the uniform `not_found`.
    #[tokio::test]
    async fn scoped_ops_route_a_remote_id_to_the_remote_read_after_the_grant_check() {
        const REMOTE_ID: &str = "oauth:anthropic:remote";
        let (surface, admin, store) = deposit_cookie_rig(227);
        store
            .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: REMOTE_ID.into(),
                home_member: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: credentials_core::record::RecordIdentity {
                    account_id: Some("acct-1".into()),
                    email: None,
                    org_name: None,
                },
                home_version: 3,
                categories: vec!["llm-provider".into()],
            })
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "cerebellum",
                SelectorKind::Category,
                "llm-provider",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let granted = deposit_cookie_principal();
        let stranger = Some(subc_protocol::Principal::Reserved {
            module_id: "stranger".into(),
        });
        let call = |principal: Option<subc_protocol::Principal>, method: &str, params| {
            let surface = Arc::clone(&surface);
            let admin = Arc::clone(&admin);
            let method = method.to_string();
            async move {
                deposit_cookie_body(
                    &deposit_cookie_frame(&surface, &admin, principal, &method, params).await,
                )
            }
        };

        // get_scoped: the remote read answers a covered caller.
        let got = call(
            granted.clone(),
            OP_GET_SCOPED,
            json!({ "credential_id": REMOTE_ID }),
        )
        .await;
        assert_eq!(
            got["result"]["error"],
            json!({ "code": "transfer_key_missing", "class": "permanent" }),
            "this vault has no self id or transfer key, so the remote read says so"
        );
        let unknown = call(
            granted.clone(),
            OP_GET_SCOPED,
            json!({ "credential_id": "oauth:anthropic:nowhere" }),
        )
        .await;
        let uncovered = call(
            stranger.clone(),
            OP_GET_SCOPED,
            json!({ "credential_id": REMOTE_ID }),
        )
        .await;
        assert_eq!(
            uncovered, unknown,
            "an uncovered remote id is the uniform not_found"
        );

        // status: this vault's storage, plus the remote fields.
        let status = call(
            granted.clone(),
            OP_STATUS,
            json!({ "credential_id": REMOTE_ID }),
        )
        .await;
        assert_eq!(
            status["result"],
            json!({
                "ready": true,
                "last_error_code": null,
                "lease_held": true,
                "credential_id": REMOTE_ID,
                "record_version": 3,
                "stale_pending": false,
                "remote_home": "fed-computer:aa11bb22cc33dd44ee55ff6600112233",
                "last_fetch_outcome": "transfer_key_missing",
            })
        );
        let unknown_status = call(
            granted.clone(),
            OP_STATUS,
            json!({ "credential_id": "oauth:anthropic:nowhere" }),
        )
        .await;
        let uncovered_status = call(
            stranger.clone(),
            OP_STATUS,
            json!({ "credential_id": REMOTE_ID }),
        )
        .await;
        assert_eq!(uncovered_status, unknown_status);

        // report: refused before forwarding unless 401/403, then forwarded.
        let report = |status: u16| json!({ "credential_id": REMOTE_ID, "provider_status": status, "record_version": 3 });
        let refused = call(granted.clone(), OP_REPORT_AUTH_FAILURE, report(500)).await;
        assert_eq!(
            refused["result"],
            json!({ "accepted": false, "error": {
                "code": "report_status_not_credential_death", "class": "permanent" } })
        );
        assert_eq!(
            store
                .remote_record(REMOTE_ID)
                .unwrap()
                .unwrap()
                .reported_version,
            None
        );
        let forwarded = call(granted.clone(), OP_REPORT_AUTH_FAILURE, report(401)).await;
        assert_eq!(
            forwarded["result"]["error"],
            json!({ "code": "home_unreachable", "class": "transient" })
        );
        assert_eq!(
            store
                .remote_record(REMOTE_ID)
                .unwrap()
                .unwrap()
                .reported_version,
            Some(3),
            "the report is recorded before it is forwarded"
        );
        let uncovered_report = call(stranger.clone(), OP_REPORT_AUTH_FAILURE, report(401)).await;
        assert_eq!(
            uncovered_report["result"],
            json!({ "accepted": false, "error": { "code": "not_found", "class": "permanent" } })
        );

        // list_scoped: the remote id is listed from this vault's storage.
        let list = call(granted.clone(), OP_LIST_SCOPED, json!({})).await;
        let rows = list["result"]["credentials"].as_array().unwrap();
        let row = rows
            .iter()
            .find(|row| row["id"] == REMOTE_ID)
            .expect("the remote id is listed");
        assert_eq!(row["record_version"], 3);
        assert_eq!(row["state"], "active");
        assert_eq!(row["refresh_adapter"], "anthropic");
        assert_eq!(row["account_id"], "acct-1");
        let stranger_list = call(stranger.clone(), OP_LIST_SCOPED, json!({})).await;
        assert!(!stranger_list.to_string().contains(REMOTE_ID));

        // The key-shaped ops answer the uniform not_found for a remote id, even for a
        // caller whose grant covers it.
        store
            .create_read_grant_audited(
                "reserved",
                "cerebellum",
                SelectorKind::Exact,
                REMOTE_ID,
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        for (method, params) in [
            (
                OP_SIGN,
                json!({ "credential_id": REMOTE_ID, "payload_b64": "aGk=" }),
            ),
            (OP_PUBLIC_KEY, json!({ "credential_id": REMOTE_ID })),
        ] {
            let answer = call(granted.clone(), method, params).await;
            assert_eq!(
                answer["result"]["error"]["code"], "not_found",
                "{method}: {answer}"
            );
        }
    }

    fn deposit_cookie_counts(store: &DepositCookieTestStore) -> (i64, i64, i64, i64) {
        store.with_raw_conn(|conn| conn.query_row("SELECT (SELECT count(*) FROM credentials), (SELECT count(*) FROM credential_categories), (SELECT count(*) FROM audit_log), (SELECT count(*) FROM auth_events WHERE kind='scoped_first_use')", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))).unwrap()
    }

    fn deposit_cookie_raw_row(store: &DepositCookieTestStore) -> (i64, Vec<u8>) {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT record_version, envelope FROM credentials WHERE credential_id=?1",
                    [DEPOSIT_COOKIE_ID],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap()
    }

    #[test]
    fn deposit_cookie_request_shape_and_secret_debug_are_pinned() {
        for (email, keys) in [
            (None, vec!["id", "cookie", "consent_ref"]),
            (
                Some("a".to_owned()),
                vec!["id", "cookie", "consent_ref", "email"],
            ),
        ] {
            let params = DepositCookieParams {
                id: DEPOSIT_COOKIE_ID.into(),
                cookie: credentials_core::secret::Secret::new("DO_NOT_PRINT_COOKIE".into()),
                consent_ref: "consent-123".into(),
                email,
            };
            assert!(!format!("{params:?}").contains("DO_NOT_PRINT_COOKIE"));
            assert_request_key_set(params, &keys, OP_DEPOSIT_COOKIE);
        }
        let mut null = deposit_cookie_params();
        null["email"] = serde_json::Value::Null;
        let decoded: DepositCookieParams = serde_json::from_value(null).unwrap();
        assert!(decoded.email.is_none());
        assert_request_key_set(decoded, &["id", "cookie", "consent_ref"], OP_DEPOSIT_COOKIE);
    }

    #[tokio::test]
    async fn deposit_cookie_create_replace_route_pins_categories_identity_and_audit() {
        let (surface, admin, store) = deposit_cookie_rig(151);
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        let mut params = deposit_cookie_params();
        params["email"] = json!("me@example.com");
        let created = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            params,
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&created),
            wrap_result(
                json!({"id": DEPOSIT_COOKIE_ID, "outcome": "created", "record_version": 1})
            )
        );
        let meta = store.meta(DEPOSIT_COOKIE_ID).unwrap();
        assert_eq!(meta.categories, ["browser-session"]);
        assert_eq!(meta.created_by.as_deref(), Some("reserved:cerebellum"));
        let birth: (i64, i64) = store
            .with_raw_conn(|c| {
                c.query_row(
                    "SELECT created_at_ms, updated_at_ms FROM credentials WHERE credential_id=?1",
                    [DEPOSIT_COOKIE_ID],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(birth.0, birth.1);
        let record = store.get(DEPOSIT_COOKIE_ID).unwrap();
        assert_eq!(record.source, "reserved:cerebellum");
        assert_eq!(record.kind, CredentialKind::Cookie);
        let operator = VaultRecord::new_cookie("operator", b"session=abc".to_vec());
        assert_eq!(record.payload, operator.payload);
        assert_eq!(
            record.identity.account_id.as_deref(),
            Some("me@example.com")
        );
        for (version, null_email) in [(2, false), (3, true)] {
            let mut params = deposit_cookie_params();
            if null_email {
                params["email"] = serde_json::Value::Null;
            }
            let response = deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                OP_DEPOSIT_COOKIE,
                params,
            )
            .await;
            assert_eq!(
                deposit_cookie_body(&response)["result"]["record_version"],
                version
            );
            assert_eq!(
                deposit_cookie_body(&response)["result"]["outcome"],
                "replaced"
            );
            assert_eq!(
                store.get(DEPOSIT_COOKIE_ID).unwrap().identity,
                record.identity
            );
            assert_eq!(
                store.meta(DEPOSIT_COOKIE_ID).unwrap().categories,
                meta.categories
            );
        }
        store
            .with_raw_conn(|c| {
                c.execute(
                    "DELETE FROM credential_categories WHERE credential_id=?1",
                    [DEPOSIT_COOKIE_ID],
                )
            })
            .unwrap();
        let response = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&response)["result"]["outcome"],
            "replaced"
        );
        assert!(store.meta(DEPOSIT_COOKIE_ID).unwrap().categories.is_empty());
        assert_eq!(
            store.meta(DEPOSIT_COOKIE_ID).unwrap().created_by,
            meta.created_by
        );
        let after_birth: i64 = store
            .with_raw_conn(|c| {
                c.query_row(
                    "SELECT created_at_ms FROM credentials WHERE credential_id=?1",
                    [DEPOSIT_COOKIE_ID],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(after_birth, birth.0);
        let audit: Vec<_> = store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|a| a.credential_id.as_deref() == Some(DEPOSIT_COOKIE_ID))
            .collect();
        assert_eq!(audit.len(), 4);
        let fingerprint = audit[0].payload_hash.clone().unwrap();
        assert_eq!(fingerprint.len(), 64);
        for entry in audit {
            assert_eq!(entry.actor, "reserved:cerebellum");
            assert!(!entry.alarm);
            assert_ne!(
                entry.payload_hash.as_deref(),
                Some("d523e692e03fc04a7700e325960047a0283a062980239e5ea7ad03b4eac9bcb7")
            );
            assert_eq!(entry.payload_hash.as_deref(), Some(fingerprint.as_str()));
        }
        let events: Vec<(String,String,String,String)> = store.with_raw_conn(|c| {
            let mut q = c.prepare("SELECT credential_id, principal_kind, principal_id, detail FROM auth_events WHERE kind='scoped_first_use'")?;
            let rows = q.query_map([], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?; rows.collect()
        }).unwrap();
        assert_eq!(
            events,
            [(
                DEPOSIT_COOKIE_ID.into(),
                "reserved".into(),
                "cerebellum".into(),
                "deposit".into()
            )]
        );
    }

    #[tokio::test]
    async fn deposit_cookie_email_is_disclosed_only_to_readers() {
        let (surface, admin, store) = deposit_cookie_rig(161);
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        deposit_cookie_grant(&store, "insula", GrantOperation::Read);
        let reader = Some(subc_protocol::Principal::Reserved {
            module_id: "insula".into(),
        });
        for (id, email) in [
            ("cookie:example.com:with-email", Some("a")),
            ("cookie:example.com:without-email", None),
        ] {
            let mut params = deposit_cookie_params();
            params["id"] = json!(id);
            if let Some(email) = email {
                params["email"] = json!(email);
            }
            let deposited = deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                OP_DEPOSIT_COOKIE,
                params,
            )
            .await;
            assert_eq!(
                deposit_cookie_body(&deposited)["result"]["outcome"],
                "created"
            );
            let fetched = deposit_cookie_frame(
                &surface,
                &admin,
                reader.clone(),
                OP_GET_SCOPED,
                json!({"credential_id": id}),
            )
            .await;
            assert_eq!(
                deposit_cookie_body(&fetched)["result"]["email"],
                json!(email)
            );
            let listed =
                deposit_cookie_frame(&surface, &admin, reader.clone(), OP_LIST_SCOPED, json!({}))
                    .await;
            let body = deposit_cookie_body(&listed);
            let row = body["result"]["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            assert_eq!(row["email"], json!(email));
        }
    }

    #[tokio::test]
    async fn deposit_cookie_creator_refusals_preserve_envelope_and_first_use() {
        for other_module in [false, true] {
            let (surface, admin, store) = deposit_cookie_rig(if other_module { 153 } else { 152 });
            deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
            if other_module {
                store
                    .deposit_cookie(
                        DEPOSIT_COOKIE_ID,
                        &credentials_core::secret::Secret::new("other".into()),
                        "consent",
                        None,
                        "reserved:other",
                    )
                    .unwrap();
            } else {
                store
                    .create(
                        DEPOSIT_COOKIE_ID,
                        &VaultRecord::new_cookie("operator", b"original".to_vec()),
                    )
                    .unwrap();
            }
            let before = deposit_cookie_raw_row(&store);
            let counts = deposit_cookie_counts(&store);
            let reply = deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                OP_DEPOSIT_COOKIE,
                deposit_cookie_params(),
            )
            .await;
            assert_eq!(
                deposit_cookie_body(&reply)["result"]["error"]["code"],
                "not_permitted"
            );
            assert_eq!(deposit_cookie_raw_row(&store), before);
            assert_eq!(deposit_cookie_counts(&store), counts);
        }
    }

    #[tokio::test]
    async fn deposit_cookie_audit_failure_rolls_back_create_and_replace() {
        let (surface, admin, store) = deposit_cookie_rig(154);
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        let before = deposit_cookie_counts(&store);
        store.force_deposit_cookie_audit_append_error_for_test(true);
        let reply = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&reply)["result"]["error"]["code"],
            "store_error"
        );
        assert_eq!(deposit_cookie_counts(&store), before);
        store.force_deposit_cookie_audit_append_error_for_test(false);
        surface.force_deposit_cookie_first_use_fault_for_test();
        let reply = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(deposit_cookie_body(&reply)["result"]["outcome"], "created");
        assert_eq!(deposit_cookie_counts(&store).3, 0);
        let row = deposit_cookie_raw_row(&store);
        let before = deposit_cookie_counts(&store);
        store.force_deposit_cookie_audit_append_error_for_test(true);
        let reply = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&reply)["result"]["error"]["code"],
            "store_error"
        );
        assert_eq!(deposit_cookie_counts(&store), before);
        assert_eq!(deposit_cookie_raw_row(&store), row);
    }

    #[tokio::test]
    async fn deposit_cookie_decode_matrix_writes_nothing_and_never_echoes_values() {
        let (surface, admin, store) = deposit_cookie_rig(155);
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        let mut rows = Vec::new();
        for field in ["id", "cookie", "consent_ref"] {
            for value in [
                None,
                Some(serde_json::Value::Null),
                Some(json!(123)),
                Some(json!(["secret"])),
            ] {
                let mut params = deposit_cookie_params();
                if let Some(value) = value {
                    params[field] = value;
                } else {
                    params.as_object_mut().unwrap().remove(field);
                }
                rows.push(params);
            }
        }
        for (field, value) in [
            ("email", json!(123)),
            ("enrollment_token", json!("DO_NOT_ECHO")),
            ("category", json!("DO_NOT_ECHO")),
        ] {
            let mut params = deposit_cookie_params();
            params[field] = value;
            rows.push(params);
        }
        for principal in [deposit_cookie_principal(), None] {
            for params in &rows {
                let before = deposit_cookie_counts(&store);
                let events: i64 = store
                    .with_raw_conn(|c| {
                        c.query_row("SELECT count(*) FROM auth_events", [], |r| r.get(0))
                    })
                    .unwrap();
                let reply = deposit_cookie_frame(
                    &surface,
                    &admin,
                    principal.clone(),
                    OP_DEPOSIT_COOKIE,
                    params.clone(),
                )
                .await;
                assert_eq!(reply.header.ty, FrameType::Error);
                let text = String::from_utf8(reply.body.to_vec()).unwrap();
                assert!(text.contains("invalid_params"));
                assert!(!text.contains("session=abc"));
                assert!(!text.contains("DO_NOT_ECHO"));
                assert_eq!(deposit_cookie_counts(&store), before);
                let after: i64 = store
                    .with_raw_conn(|c| {
                        c.query_row("SELECT count(*) FROM auth_events", [], |r| r.get(0))
                    })
                    .unwrap();
                assert_eq!(after, events);
            }
        }
        for null in [false, true] {
            let mut params = deposit_cookie_params();
            if null {
                params["email"] = serde_json::Value::Null;
            }
            deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                OP_DEPOSIT_COOKIE,
                params,
            )
            .await;
            assert!(store
                .get(DEPOSIT_COOKIE_ID)
                .unwrap()
                .identity
                .email
                .is_none());
        }
    }

    #[tokio::test]
    async fn deposit_cookie_id_and_payload_grammar_precede_authorization() {
        let (surface, admin, store) = deposit_cookie_rig(156);
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        let base = format!(
            "cookie:{}.{}.{}.com:a",
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63)
        );
        let id255 = format!("{base}{}", "a".repeat(255 - base.len()));
        let ids = vec![
            ("apikey:x".into(), false),
            ("oauth:anthropic".into(), false),
            ("cookie:example.com:a|b".into(), false),
            ("category:browser-session".into(), false),
            (id255.clone(), true),
            (format!("{id255}a"), false),
            (format!("cookie:{}.com:a", "a".repeat(63)), true),
            (format!("cookie:{}.com:a", "a".repeat(64)), false),
            (format!("cookie:a.com:{}", "a".repeat(64)), true),
            (format!("cookie:a.com:{}", "a".repeat(65)), false),
            ("cookie:-a.com:a".into(), false),
            ("cookie:a-.com:a".into(), false),
            ("cookie:A.com:a".into(), false),
            ("cookie:localhost:a".into(), false),
            ("cookie:a.com:".into(), false),
            ("cookie:a.com:a:b".into(), false),
        ];
        for principal in [deposit_cookie_principal(), None] {
            for (id, valid) in &ids {
                let mut params = deposit_cookie_params();
                params["id"] = json!(id);
                let reply = deposit_cookie_frame(
                    &surface,
                    &admin,
                    principal.clone(),
                    OP_DEPOSIT_COOKIE,
                    params,
                )
                .await;
                let body = deposit_cookie_body(&reply);
                if !valid {
                    assert_eq!(body["result"]["error"]["code"], "invalid_id", "{id}");
                } else if principal.is_none() {
                    assert_eq!(body["result"]["error"]["code"], "not_found");
                } else {
                    assert!(body["result"]["outcome"].is_string(), "{body}");
                }
            }
            for (field, value, valid) in [
                ("cookie", "\t".into(), true),
                ("cookie", "\u{7f}".into(), false),
                ("cookie", "x".repeat(16384), true),
                ("cookie", "x".repeat(16385), false),
                ("cookie", "".into(), false),
                ("cookie", "é".repeat(8192), true),
                ("cookie", "é".repeat(8193), false),
                ("consent_ref", " ".into(), false),
                ("consent_ref", "a".repeat(128), true),
                ("consent_ref", "a".repeat(129), false),
                ("email", "a".repeat(254), true),
                ("email", "a".repeat(255), false),
                ("email", " ".into(), false),
                ("email", "\u{2003}".into(), false),
                ("email", "a".into(), true),
                ("email", "\u{85}".into(), false),
            ] {
                let mut params = deposit_cookie_params();
                params[field] = json!(value);
                let reply = deposit_cookie_frame(
                    &surface,
                    &admin,
                    principal.clone(),
                    OP_DEPOSIT_COOKIE,
                    params,
                )
                .await;
                let body = deposit_cookie_body(&reply);
                if !valid {
                    assert_eq!(
                        body["result"]["error"]["code"], "invalid_payload",
                        "{field}"
                    );
                } else if principal.is_none() {
                    assert_eq!(body["result"]["error"]["code"], "not_found");
                } else {
                    assert!(body["result"]["outcome"].is_string(), "{body}");
                }
            }
        }
    }

    #[tokio::test]
    async fn deposit_cookie_wire_fixture_and_refusal_diagnostics_are_exact() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/deposit_cookie_wire_contract.json"
        ))
        .unwrap();
        for code in [
            "created",
            "replaced",
            "invalid_id",
            "invalid_payload",
            "not_found",
            "not_permitted",
            "store_error",
        ] {
            let (surface, admin, store) = deposit_cookie_rig(157);
            deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
            let mut params = deposit_cookie_params();
            let mut principal = deposit_cookie_principal();
            match code {
                "replaced" => {
                    store
                        .deposit_cookie(
                            DEPOSIT_COOKIE_ID,
                            &credentials_core::secret::Secret::new("old".into()),
                            "consent",
                            None,
                            "reserved:cerebellum",
                        )
                        .unwrap();
                }
                "invalid_id" => params["id"] = json!("secret-invalid-id"),
                "invalid_payload" => params["cookie"] = json!("\n"),
                "not_found" => principal = None,
                "not_permitted" => {
                    store
                        .create(
                            DEPOSIT_COOKIE_ID,
                            &VaultRecord::new_cookie("operator", b"old".to_vec()),
                        )
                        .unwrap();
                }
                "store_error" => store.force_deposit_cookie_audit_append_error_for_test(true),
                _ => {}
            }
            let before = deposit_cookie_counts(&store);
            let reply = deposit_cookie_frame(
                &surface,
                &admin,
                principal.clone(),
                OP_DEPOSIT_COOKIE,
                params.clone(),
            )
            .await;
            assert_eq!(reply.header.ty, FrameType::Response);
            assert_eq!(
                reply.body.as_slice(),
                fixture[code].as_str().unwrap().as_bytes(),
                "{code}"
            );
            if matches!(code, "created" | "replaced") {
                continue;
            }
            assert_eq!(deposit_cookie_counts(&store), before, "{code}");
            let subject = if matches!(code, "invalid_id" | "invalid_payload" | "not_found") {
                OP_DEPOSIT_COOKIE
            } else {
                DEPOSIT_COOKIE_ID
            };
            let reason = if code == "not_found" {
                "no_grant".to_owned()
            } else {
                format!("deposit_cookie_{code}")
            };
            let events: Vec<(String,String,String,Option<String>)>=store.with_raw_conn(|c| {
                let mut q=c.prepare("SELECT credential_id, detail, principal_kind, principal_id FROM auth_events WHERE kind='scoped_read_refusal'")?;
                let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?; rows.collect()
            }).unwrap();
            assert_eq!(
                events,
                [(
                    subject.into(),
                    reason,
                    if principal.is_none() {
                        "unverified".into()
                    } else {
                        "reserved".into()
                    },
                    principal.as_ref().map(|_| "cerebellum".into())
                )],
                "{code}"
            );
            surface.force_deposit_cookie_diagnostic_fault_for_test();
            let faulted =
                deposit_cookie_frame(&surface, &admin, principal, OP_DEPOSIT_COOKIE, params).await;
            assert_eq!(faulted.body, reply.body, "{code}");
            let count: i64 = store
                .with_raw_conn(|c| {
                    c.query_row(
                        "SELECT count(*) FROM auth_events WHERE kind='scoped_read_refusal'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(count, 1);
        }
    }

    #[tokio::test]
    async fn deposit_cookie_not_found_is_uniform_for_unbound_direct_and_ungranted() {
        let (surface, admin, _store) = deposit_cookie_rig(158);
        let mut bodies = Vec::new();
        for principal in [
            None,
            Some(subc_protocol::Principal::Direct),
            deposit_cookie_principal(),
        ] {
            let reply = deposit_cookie_frame(
                &surface,
                &admin,
                principal,
                OP_DEPOSIT_COOKIE,
                deposit_cookie_params(),
            )
            .await;
            assert_eq!(
                deposit_cookie_body(&reply)["result"]["error"]["code"],
                "not_found"
            );
            bodies.push(reply.body);
        }
        assert!(bodies.windows(2).all(|w| w[0] == w[1]));
        surface.force_scoped_grant_lookup_error_for_test();
        let reply = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&reply),
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
    }

    #[tokio::test]
    async fn deposit_only_denial_on_every_read_and_key_operation_has_positive_controls() {
        use base64::Engine as _;
        use credentials_core::kem::*;
        let (surface, admin, store) = deposit_cookie_rig(159);
        let signing_id = "cookie:example.com:sign";
        let kem_id = "cookie:example.com:kem";
        let kem = credentials_core::kem::generate_key().unwrap();
        let (public, _) = credentials_core::kem::public_half(&kem).unwrap();
        store
            .create(
                DEPOSIT_COOKIE_ID,
                &VaultRecord::new_cookie("operator", b"session=abc".to_vec()),
            )
            .unwrap();
        store
            .create(
                signing_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "operator",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .unwrap();
        store
            .create(
                kem_id,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    kem.into_bytes(),
                    None,
                ),
            )
            .unwrap();
        deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
        for operation in [
            GrantOperation::Read,
            GrantOperation::Sign,
            GrantOperation::Open,
        ] {
            deposit_cookie_grant(&store, "reader", operation);
        }
        // Seal grants are exact-only, so the positive control gets one on the KEM id.
        store
            .create_read_grant_audited(
                "reserved",
                "reader",
                SelectorKind::Exact,
                kem_id,
                GrantOperation::Seal,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let reader = Some(subc_protocol::Principal::Reserved {
            module_id: "reader".into(),
        });
        for id in [DEPOSIT_COOKIE_ID, signing_id, kem_id] {
            assert!(
                store
                    .evaluate_scoped_coverage(
                        "reserved",
                        "cerebellum",
                        id,
                        GrantOperation::Deposit,
                        &credentials_core::store::DeclaredGrantSet::empty()
                    )
                    .unwrap()
                    .covered
            );
        }
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (enc, ct) = seal_base(&public, b"plaintext", b"info", b"aad").unwrap();
        let rows = [
            (OP_GET_SCOPED, json!({"credential_id":DEPOSIT_COOKIE_ID})),
            (OP_STATUS, json!({"credential_id":DEPOSIT_COOKIE_ID})),
            (
                OP_REPORT_AUTH_FAILURE,
                json!({"credential_id":DEPOSIT_COOKIE_ID,"provider_status":401,"record_version":2}),
            ),
            (
                OP_SIGN,
                json!({"credential_id":signing_id,"payload_b64":encode(b"hello")}),
            ),
            (OP_PUBLIC_KEY, json!({"credential_id":signing_id})),
            (
                OP_OPEN,
                json!({"credential_id":kem_id,"enc_b64":encode(&enc),"ciphertext_b64":encode(&ct),"info_b64":encode(b"info"),"aad_b64":encode(b"aad")}),
            ),
            (
                OP_SEAL,
                json!({"credential_id":kem_id,"recipient_public_key_b64":encode(&public),"info_b64":encode(b"info"),"aad_b64":encode(b"aad"),"plaintext_b64":encode(b"push")}),
            ),
        ];
        for (method, params) in rows {
            let before: i64 = store
                .with_raw_conn(|c| {
                    c.query_row(
                        "SELECT COALESCE(SUM(repeat_count), 0) FROM auth_events WHERE kind='scoped_read_refusal'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            let denied = deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                method,
                params.clone(),
            )
            .await;
            if method == OP_STATUS {
                assert_eq!(
                    deposit_cookie_body(&denied)["result"]["last_error_code"],
                    "not_found"
                );
                assert_eq!(deposit_cookie_body(&denied)["result"]["ready"], false);
            } else {
                assert_eq!(
                    deposit_cookie_body(&denied)["result"]["error"]["code"],
                    "not_found",
                    "{method}"
                );
            }
            let after: i64 = store
                .with_raw_conn(|c| {
                    c.query_row(
                        "SELECT COALESCE(SUM(repeat_count), 0) FROM auth_events WHERE kind='scoped_read_refusal'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(after, before + 1, "{method}");
            let allowed =
                deposit_cookie_frame(&surface, &admin, reader.clone(), method, params).await;
            assert_eq!(allowed.header.ty, FrameType::Response, "{method}");
            assert!(
                deposit_cookie_body(&allowed)["result"]
                    .get("error")
                    .is_none(),
                "{method}: {}",
                deposit_cookie_body(&allowed)
            );
            if method == OP_STATUS {
                assert_eq!(deposit_cookie_body(&allowed)["result"]["ready"], true);
            }
        }
        let grantless = deposit_cookie_frame(
            &surface,
            &admin,
            Some(subc_protocol::Principal::Reserved {
                module_id: "grantless".into(),
            }),
            OP_LIST_SCOPED,
            json!({}),
        )
        .await;
        let deposit = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_LIST_SCOPED,
            json!({}),
        )
        .await;
        let body = deposit_cookie_body(&deposit);
        assert_eq!(body["result"]["credentials"], json!([]));
        assert_eq!(body["result"]["grants"], 0);
        assert_eq!(body["result"]["grant_tuples"], json!([]));
        assert_eq!(
            body["result"]["view"],
            deposit_cookie_body(&grantless)["result"]["view"]
        );
        let listed =
            deposit_cookie_frame(&surface, &admin, reader, OP_LIST_SCOPED, json!({})).await;
        assert!(deposit_cookie_body(&listed)["result"]["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == DEPOSIT_COOKIE_ID));
        deposit_cookie_grant(&store, "reader", GrantOperation::Deposit);
        let listed = deposit_cookie_frame(
            &surface,
            &admin,
            Some(subc_protocol::Principal::Reserved {
                module_id: "reader".into(),
            }),
            OP_LIST_SCOPED,
            json!({}),
        )
        .await;
        assert!(!String::from_utf8(listed.body.to_vec())
            .unwrap()
            .contains("deposit"));
        // The deposit grant confers no handle read authority. An independently minted
        // bearer handle remains a valid read capability, regardless of module grants.
        let refused = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_GET,
            json!({"handle":"not-a-capability"}),
        )
        .await;
        assert_eq!(
            deposit_cookie_body(&refused)["result"]["error"]["code"],
            "not_found"
        );
        let handle = credentials_core::store::mint_handle().unwrap();
        store
            .put_handle_hash(
                &handle.hash,
                DEPOSIT_COOKIE_ID,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .unwrap();
        let allowed = deposit_cookie_frame(
            &surface,
            &admin,
            deposit_cookie_principal(),
            OP_GET,
            json!({"handle":handle.raw}),
        )
        .await;
        assert!(deposit_cookie_body(&allowed)["result"]
            .get("error")
            .is_none());
        // Admin authority requires a direct operator connection, not a module grant.
        admin.record_bind_at(51, 1, deposit_cookie_principal().unwrap(), "");
        for (method, params) in [
            (OP_ADMIN_CHALLENGE, json!({})),
            (OP_ADMIN_OP, json!({"op_body":"{}","tag_hex":"00"})),
        ] {
            let refused =
                deposit_cookie_frame(&surface, &admin, deposit_cookie_principal(), method, params)
                    .await;
            assert_eq!(refused.header.ty, FrameType::Error);
            assert!(String::from_utf8(refused.body.to_vec())
                .unwrap()
                .contains("admin_refused"));
        }
        admin.record_bind_at(51, 1, subc_protocol::Principal::Direct, "");
        let allowed = deposit_cookie_frame(
            &surface,
            &admin,
            Some(subc_protocol::Principal::Direct),
            OP_ADMIN_CHALLENGE,
            json!({}),
        )
        .await;
        assert_eq!(allowed.header.ty, FrameType::Response);
    }

    #[tokio::test]
    async fn deposit_cookie_competing_creators_and_operator_replace_preserve_ownership() {
        let (surface, admin, store) = deposit_cookie_rig(160);
        for name in ["cerebellum", "other"] {
            deposit_cookie_grant(&store, name, GrantOperation::Deposit);
        }
        let (one, two) = tokio::join!(
            deposit_cookie_frame(
                &surface,
                &admin,
                deposit_cookie_principal(),
                OP_DEPOSIT_COOKIE,
                deposit_cookie_params()
            ),
            deposit_cookie_frame(
                &surface,
                &admin,
                Some(subc_protocol::Principal::Reserved {
                    module_id: "other".into()
                }),
                OP_DEPOSIT_COOKIE,
                deposit_cookie_params()
            )
        );
        let bodies = [deposit_cookie_body(&one), deposit_cookie_body(&two)];
        assert_eq!(
            bodies
                .iter()
                .filter(|b| b["result"]["outcome"] == "created")
                .count(),
            1
        );
        assert_eq!(
            bodies
                .iter()
                .filter(|b| b["result"]["error"]["code"] == "not_permitted")
                .count(),
            1
        );
        let audits = store.read_audit(None).unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|a| a.credential_id.as_deref() == Some(DEPOSIT_COOKIE_ID))
                .count(),
            1
        );
        let creator = store.meta(DEPOSIT_COOKIE_ID).unwrap().created_by.unwrap();
        store
            .overwrite_unconditional_audited(
                DEPOSIT_COOKIE_ID,
                &VaultRecord::new_cookie("operator", b"operator replace".to_vec()),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let principal = Some(subc_protocol::Principal::Reserved {
            module_id: creator.strip_prefix("reserved:").unwrap().into(),
        });
        let reply = deposit_cookie_frame(
            &surface,
            &admin,
            principal,
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert_eq!(deposit_cookie_body(&reply)["result"]["outcome"], "replaced");
        assert_eq!(
            store.meta(DEPOSIT_COOKIE_ID).unwrap().created_by.as_deref(),
            Some(creator.as_str())
        );
    }

    async fn enrollment_route_frame(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        method: &str,
        params: serde_json::Value,
    ) -> Frame {
        let (writer, mut responses) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            77,
            1,
            1,
            serde_json::to_vec(&json!({ "method": method, "params": params }))
                .expect("encode enrollment request"),
        )
        .expect("build enrollment request");
        handle_read_request(
            frame,
            &writer,
            surface,
            admin,
            crate::federation::ingress::ScopedCaller::hand_only(None),
        )
        .await
        .expect("serve enrollment request");
        responses.recv().await.expect("enrollment response")
    }

    /// An enrollment refusal is a `Response` whose body is exactly
    /// `{"result":{"error":{"class":..,"code":..}}}`. The exact-key check is what keeps
    /// the retired `disposition` field (or any other extra key) from creeping back in.
    fn assert_enrollment_refusal(frame: &Frame, code: &str, class: &str) {
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "an enrollment refusal must be a Response frame, not an Error frame"
        );
        let body: serde_json::Value =
            serde_json::from_slice(&frame.body).expect("decode enrollment refusal");
        assert_eq!(
            body,
            wrap_result(json!({ "error": { "code": code, "class": class } }))
        );
        assert!(
            body["result"]["error"].get("disposition").is_none(),
            "`disposition` is not part of the enrollment refusal wire shape"
        );
    }

    async fn scoped_request(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        credential_id: &str,
    ) -> serde_json::Value {
        scoped_route_request(
            surface,
            admin,
            channel,
            OP_GET_SCOPED,
            json!({ "credential_id": credential_id }),
        )
        .await
    }

    #[tokio::test]
    async fn consumer_reports_preserve_route_direct_and_legacy_principal_states() {
        let (surface, admin, store) = scoped_rig(76);
        let credential_ids = [
            "apikey:route-bound-report",
            "apikey:direct-report",
            "apikey:legacy-report",
        ];
        let mut handles = Vec::new();
        for credential_id in credential_ids {
            store
                .create(
                    credential_id,
                    &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
                )
                .expect("create credential");
            let handle = credentials_core::store::mint_handle().expect("mint handle");
            store
                .put_handle_hash(
                    &handle.hash,
                    credential_id,
                    AuditCtx::admin(AuditOp::MintHandle),
                )
                .expect("bind handle");
            handles.push(handle.raw);
        }

        admin.record_bind(
            76,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        let route_report = scoped_route_request(
            &surface,
            &admin,
            76,
            OP_REPORT_AUTH_FAILURE,
            json!({
                "handle": handles[0],
                "provider_status": 401,
                "record_version": 1,
            }),
        )
        .await;
        assert_eq!(route_report["result"]["accepted"], true);

        admin.record_bind(77, subc_protocol::Principal::Direct);
        let direct_report = scoped_route_request(
            &surface,
            &admin,
            77,
            OP_REPORT_AUTH_FAILURE,
            json!({
                "handle": handles[1],
                "provider_status": 401,
                "record_version": 1,
            }),
        )
        .await;
        assert_eq!(direct_report["result"]["accepted"], true);

        store
            .record_auth_event(
                credential_ids[2],
                credentials_core::store::AuthObservation {
                    kind: "legacy_report",
                    provider_status: Some(401),
                    detail: None,
                    reporter_source: None,
                    principal: None,
                },
                Some(1),
            )
            .expect("write legacy event");

        let events = store.recent_auth_events(10).expect("read all event states");
        let route = events
            .iter()
            .find(|event| event.credential_id == credential_ids[0])
            .expect("route-bound report event");
        let direct = events
            .iter()
            .find(|event| event.credential_id == credential_ids[1])
            .expect("direct report event");
        let legacy = events
            .iter()
            .find(|event| event.credential_id == credential_ids[2])
            .expect("legacy report event");

        assert_eq!(route.principal_kind.as_deref(), Some("reserved"));
        assert_eq!(route.principal_id.as_deref(), Some("prefrontal-core"));
        assert_eq!(direct.principal_kind.as_deref(), Some("direct"));
        assert_eq!(
            direct.principal_id, None,
            "a direct caller has no id; NULL is the recorded answer"
        );
        assert_eq!(legacy.principal_kind, None);
        assert_eq!(legacy.principal_id, None);
        assert_ne!(
            (
                route.principal_kind.as_deref(),
                route.principal_id.as_deref()
            ),
            (
                direct.principal_kind.as_deref(),
                direct.principal_id.as_deref()
            ),
            "a route-bound and direct caller must remain distinct"
        );
        assert_ne!(
            (
                direct.principal_kind.as_deref(),
                direct.principal_id.as_deref()
            ),
            (
                legacy.principal_kind.as_deref(),
                legacy.principal_id.as_deref()
            ),
            "a direct caller must remain distinguishable from a legacy row"
        );
    }

    async fn scoped_status_request(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        credential_id: &str,
    ) -> serde_json::Value {
        scoped_route_request(
            surface,
            admin,
            channel,
            OP_STATUS,
            json!({ "credential_id": credential_id }),
        )
        .await
    }

    async fn scoped_sign_request(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        credential_id: &str,
        payload_b64: &str,
    ) -> serde_json::Value {
        scoped_route_request(
            surface,
            admin,
            channel,
            OP_SIGN,
            json!({ "credential_id": credential_id, "payload_b64": payload_b64 }),
        )
        .await
    }

    async fn scoped_public_key_request(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        credential_id: &str,
    ) -> serde_json::Value {
        scoped_route_request(
            surface,
            admin,
            channel,
            OP_PUBLIC_KEY,
            json!({ "credential_id": credential_id }),
        )
        .await
    }

    fn assert_scoped_not_found(body: &serde_json::Value) {
        assert_eq!(
            body["result"]["error"],
            json!({ "code": "not_found", "class": "permanent" }),
            "the route frame must carry the complete uniform absence pair"
        );
    }

    #[tokio::test]
    async fn scoped_get_serves_a_covered_credential_and_does_not_audit_the_read() {
        let (surface, admin, store) = scoped_rig(72);
        store
            .create(
                "github_app:fleet-a",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:fleet-a",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "github_app:fleet-a",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store handle");
        admin.record_bind(
            41,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let normal = serde_json::to_value(
            surface
                .get(
                    42,
                    &GetParams {
                        handle: handle.raw,
                        min_ttl_ms: None,
                        force_refresh: false,
                    },
                )
                .await,
        )
        .expect("encode normal result");
        let audits_before_read = store.read_audit(None).expect("read audit");
        let scoped = scoped_request(&surface, &admin, 41, "github_app:fleet-a").await;
        assert_eq!(
            scoped["result"], normal,
            "credential.get_scoped must return the exact credential.get result body"
        );
        assert_eq!(
            store.read_audit(None).expect("read audit").len(),
            audits_before_read.len(),
            "a grant-authorized read must not append to the untrimmable audit chain"
        );

        store
            .revoke_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:fleet-a",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .expect("revoke grant");
        let grant_ops: Vec<String> = store
            .read_audit(None)
            .expect("read audit")
            .into_iter()
            .filter(|entry| matches!(entry.op.as_str(), "grant_create" | "grant_revoke"))
            .map(|entry| entry.op)
            .collect();
        assert_eq!(grant_ops, ["grant_create", "grant_revoke"]);
    }

    const FORWARDED_TEST_ID: &str = "apikey:federation-probe";

    /// A scoped rig holding one credential that `reserved:<module_id>` may read.
    fn granted_scoped_rig(
        seed: u8,
        module_id: &str,
    ) -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
        Arc<RouteEpochs>,
    ) {
        let (surface, admin, store) = scoped_rig(seed);
        store
            .create(
                FORWARDED_TEST_ID,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                module_id,
                SelectorKind::Exact,
                FORWARDED_TEST_ID,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");
        (surface, admin, store, Arc::new(RouteEpochs::default()))
    }

    /// Bind a route through the real `route.bind` control request, so the harness is
    /// recorded the way the daemon's bind records it rather than through a test seam.
    async fn bind_reserved_route(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        routes: &Arc<RouteEpochs>,
        channel: u16,
        epoch: u32,
        module_id: &str,
        harness: &str,
    ) {
        let (tx, mut rx) = mpsc::channel::<Frame>(1);
        let request = ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch,
            target: subc_protocol::RouteTarget::ToolProvider {
                module_id: credentials_core::contract::MODULE_ID.to_string(),
            },
            identity: subc_protocol::BindIdentity::new(harness, "s"),
            principal: Some(subc_protocol::Principal::Reserved {
                module_id: module_id.to_string(),
            }),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            u64::from(channel),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        handle_control_request(frame, &tx, surface, admin, routes)
            .await
            .unwrap();
        let ack = rx.try_recv().expect("the bind is answered");
        assert_eq!(
            ack.header.ty,
            FrameType::Response,
            "the bind is acknowledged"
        );
    }

    /// The exact response-body bytes the route dispatcher writes for one request, for
    /// byte-for-byte comparison of refusals (decoded JSON would hide a field-order or
    /// whitespace difference that a consumer could tell apart).
    async fn scoped_route_reply_bytes(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        method: &str,
        params: serde_json::Value,
    ) -> Vec<u8> {
        let (writer, mut responses) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            1,
            1,
            serde_json::to_vec(&json!({ "method": method, "params": params }))
                .expect("encode request"),
        )
        .expect("build request");
        let principal = admin.principal(channel);
        handle_read_request(
            frame,
            &writer,
            surface,
            admin,
            crate::federation::ingress::ScopedCaller::hand_only(principal),
        )
        .await
        .expect("serve request");
        responses.recv().await.expect("route response").body
    }

    async fn get_scoped_bytes(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        credential_id: &str,
    ) -> Vec<u8> {
        scoped_route_reply_bytes(
            surface,
            admin,
            channel,
            OP_GET_SCOPED,
            json!({ "credential_id": credential_id }),
        )
        .await
    }

    async fn list_scoped_bytes(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
    ) -> Vec<u8> {
        scoped_route_reply_bytes(surface, admin, channel, OP_LIST_SCOPED, json!({})).await
    }

    /// Assert that `channel` reads the granted credential through both scoped ops.
    async fn assert_reads_granted_credential(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        why: &str,
    ) {
        let get: serde_json::Value = serde_json::from_slice(
            &get_scoped_bytes(surface, admin, channel, FORWARDED_TEST_ID).await,
        )
        .unwrap();
        assert_eq!(
            get["result"]["credential_id"],
            json!(FORWARDED_TEST_ID),
            "{why}: get_scoped must serve the granted credential, got {get}"
        );
        let list: serde_json::Value =
            serde_json::from_slice(&list_scoped_bytes(surface, admin, channel).await).unwrap();
        assert!(
            list["result"].get("error").is_none() && list.to_string().contains(FORWARDED_TEST_ID),
            "{why}: list_scoped must list the granted credential, got {list}"
        );
    }

    /// Assert that `channel` is refused exactly as an unknown caller: `get_scoped` on a
    /// credential callosum IS granted answers the same bytes as an id that does not
    /// exist, and `list_scoped` answers the same bytes as a channel with no bind at all.
    async fn assert_refused_as_unknown(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        why: &str,
    ) {
        const UNBOUND_CHANNEL: u16 = 999;
        assert!(admin.principal(UNBOUND_CHANNEL).is_none());
        let granted = get_scoped_bytes(surface, admin, channel, FORWARDED_TEST_ID).await;
        let unknown = get_scoped_bytes(surface, admin, channel, "apikey:does-not-exist").await;
        assert_scoped_not_found(&serde_json::from_slice(&granted).unwrap());
        assert_eq!(
            granted, unknown,
            "{why}: a granted id must be byte-identical to an unknown id"
        );
        let list = list_scoped_bytes(surface, admin, channel).await;
        assert_scoped_not_found(&serde_json::from_slice(&list).unwrap());
        assert_eq!(
            list,
            list_scoped_bytes(surface, admin, UNBOUND_CHANNEL).await,
            "{why}: list_scoped must answer as for a caller with no principal"
        );
    }

    /// Callosum relays calls from other computers on routes it opens as itself, labelled
    /// with a `fed-` harness. Until the vault has a federation policy such a call must
    /// not borrow callosum's own grants. The callosum-self route on the same rig is the
    /// control: without it, a rig whose grant never matched would pass.
    #[tokio::test]
    async fn a_forwarded_call_on_a_callosum_route_is_refused_as_an_unknown_credential() {
        let (surface, admin, _store, routes) = granted_scoped_rig(180, "callosum");
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            60,
            1,
            "callosum",
            "callosum-self",
        )
        .await;
        assert_reads_granted_credential(&surface, &admin, 60, "callosum-self").await;

        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            61,
            1,
            "callosum",
            "fed-computer:0123456789abcdef0123456789abcdef",
        )
        .await;
        assert_refused_as_unknown(&surface, &admin, 61, "fed-computer harness").await;
        assert!(
            admin.principal(61).is_none(),
            "the forwarded route must carry no principal into any operation"
        );
        // The refusal also matches what the callosum-self route itself gets for an id
        // that does not exist, so a forwarded caller cannot tell refusal from absence.
        assert_eq!(
            get_scoped_bytes(&surface, &admin, 61, FORWARDED_TEST_ID).await,
            get_scoped_bytes(&surface, &admin, 60, "apikey:does-not-exist").await,
        );
    }

    #[tokio::test]
    async fn every_fed_prefixed_harness_on_a_callosum_route_is_refused() {
        let (surface, admin, _store, routes) = granted_scoped_rig(181, "callosum");
        for (channel, harness) in [(62, "fed-phone:x"), (63, "fed-")] {
            bind_reserved_route(&surface, &admin, &routes, channel, 1, "callosum", harness).await;
            assert_refused_as_unknown(&surface, &admin, channel, harness).await;
        }
    }

    /// Only the `fed-` prefix withdraws callosum's grants. Today's callosum calls, an
    /// empty harness, and strings that merely look similar keep reading as before.
    #[tokio::test]
    async fn callosum_keeps_its_grants_under_any_harness_without_the_fed_prefix() {
        let (surface, admin, _store, routes) = granted_scoped_rig(182, "callosum");
        for (channel, harness) in [
            (64, "callosum-self"),
            (65, ""),
            (66, "opencode"),
            (67, "federated"),
            (68, "FED-computer:0123456789abcdef0123456789abcdef"),
        ] {
            bind_reserved_route(&surface, &admin, &routes, channel, 1, "callosum", harness).await;
            assert_reads_granted_credential(&surface, &admin, channel, harness).await;
        }
    }

    /// The harness is client-supplied, so it is read only on callosum's routes. Any
    /// other reserved module keeps its grants whatever harness it declares.
    #[tokio::test]
    async fn another_reserved_module_ignores_a_fed_harness() {
        let (surface, admin, _store, routes) = granted_scoped_rig(183, "broca");
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            69,
            1,
            "broca",
            "fed-computer:0123456789abcdef0123456789abcdef",
        )
        .await;
        assert_reads_granted_credential(&surface, &admin, 69, "reserved:broca").await;
    }

    /// The harness is replaced with the principal on every rebind, so a channel reused
    /// by callosum for its own calls never inherits the previous bind's `fed-` refusal,
    /// and a channel rebound for a forwarded call never keeps callosum's grants.
    #[tokio::test]
    async fn rebinding_a_callosum_route_replaces_the_recorded_harness() {
        let (surface, admin, _store, routes) = granted_scoped_rig(184, "callosum");
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            70,
            1,
            "callosum",
            "fed-computer:ab",
        )
        .await;
        assert_refused_as_unknown(&surface, &admin, 70, "first bind, forwarded").await;

        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            70,
            2,
            "callosum",
            "callosum-self",
        )
        .await;
        assert_reads_granted_credential(&surface, &admin, 70, "rebound as callosum-self").await;

        bind_reserved_route(&surface, &admin, &routes, 70, 3, "callosum", "fed-phone:x").await;
        assert_refused_as_unknown(&surface, &admin, 70, "rebound as forwarded").await;
    }

    // -----------------------------------------------------------------------------
    // Federation ingress: the harness mapping through the real dispatcher
    // -----------------------------------------------------------------------------

    const MEMBER_HARNESS: &str = "fed-computer:0123456789abcdef0123456789abcdef";

    fn set_member_mapping(store: &EncryptedStore, on: bool) {
        store
            .set_federation_member_mapping_audited(on, AuditCtx::admin(AuditOp::FederationGateSet))
            .expect("set the member-mapping gate");
    }

    /// Mint a handle for `credential_id` as an operator would.
    fn mint_test_handle(store: &EncryptedStore, credential_id: &str) -> String {
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        handle.raw
    }

    /// One request through `dispatch_route_request`, exactly as the frame loop routes
    /// it: the frame type and body bytes of the reply.
    pub(crate) async fn routed_reply(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        method: &str,
        params: serde_json::Value,
    ) -> (FrameType, Vec<u8>) {
        let (writer, mut responses) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            1,
            1,
            serde_json::to_vec(&json!({ "method": method, "params": params }))
                .expect("encode request"),
        )
        .expect("build request");
        let caller = admin.route_caller(channel);
        let pending = (method == federation::ingress::OP_MANIFEST_WATCH
            && matches!(&caller, federation::RouteCaller::Member(_)))
        .then(|| admin.home().manifest_watches.register(frame.header));
        dispatch_route_request(frame, &writer, surface, admin, caller, pending)
            .await
            .expect("serve request");
        let reply = responses.recv().await.expect("route response");
        (reply.header.ty, reply.body)
    }

    async fn routed_json(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let (_, body) = routed_reply(surface, admin, channel, method, params).await;
        serde_json::from_slice(&body).expect("reply JSON")
    }

    #[tokio::test]
    async fn online_enrollment_approval_with_existing_grants_is_a_permanent_policy_refusal() {
        use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
        use credentials_core::enrollment::{
            decode_lower_hex_32, enrollment_secret_hash, EnrollmentPoll,
        };

        let seed = 97;
        let (surface, admin, store) = scoped_rig(seed);
        admin.record_bind_at(96, 1, subc_protocol::Principal::Direct, "");
        let secret = "ac".repeat(32);
        let request = store
            .propose_enrollment("consumer", &enrollment_secret_hash(&secret).unwrap())
            .unwrap();
        store
            .create_read_grant_audited(
                "enrolled",
                "consumer",
                credentials_core::SelectorKind::Exact,
                "apikey:one",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let before = store.audit_tip().unwrap();
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let mac_key = AdminMacKey::derive(&key);
        for keep_grants in [false, true] {
            let challenge = routed_json(&surface, &admin, 96, OP_ADMIN_CHALLENGE, json!({})).await;
            let nonce =
                decode_lower_hex_32(challenge["result"]["nonce_hex"].as_str().unwrap()).unwrap();
            let vault_id =
                decode_lower_hex_32(challenge["result"]["vault_id_hex"].as_str().unwrap()).unwrap();
            let op_body =
                json!({"op":"admin.enroll_approve", "v":2, "request_id":request.request_id,
                "final_name":"consumer", "keep_grants":keep_grants})
                .to_string();
            let tag = mac_key
                .sign(&TranscriptParts {
                    vault_id: &vault_id,
                    key_id: key.key_id(),
                    nonce: &nonce,
                    op_body: op_body.as_bytes(),
                })
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let (frame_type, bytes) = routed_reply(
                &surface,
                &admin,
                96,
                OP_ADMIN_OP,
                json!({"op_body":op_body, "tag_hex":tag}),
            )
            .await;
            let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if !keep_grants {
                assert_eq!(frame_type, FrameType::Error);
                assert_eq!(reply["code"], "admin_refused");
                let message = reply["message"].as_str().unwrap();
                let (code_and_class, guidance) = message.split_once(": ").unwrap();
                assert_eq!(code_and_class, "enrollment_name_has_grants/permanent");
                assert!(!message.contains("store_error"), "{message}");
                assert!(!message.contains("transient"), "{message}");
                assert!(guidance.contains("ck auth revoke-grant"), "{guidance}");
                assert!(guidance.contains("--keep-grants"), "{guidance}");
                assert_eq!(store.audit_tip().unwrap(), before);
                assert!(matches!(
                    store.poll_enrollment(&request.request_id, &secret),
                    Ok(EnrollmentPoll::Pending)
                ));
            } else {
                assert_eq!(frame_type, FrameType::Response);
                assert_eq!(reply["result"]["name"], "consumer");
            }
        }
        assert_eq!(store.list_read_grants().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn secret_use_dispatch_is_sender_only_and_grammar_uses_error_frames() {
        let (surface, admin, store) = scoped_rig(94);
        let refused = serde_json::to_vec(&uniform_not_found()).unwrap();
        for member in [false, true] {
            for phone in [false, true] {
                set_member_mapping(&store, member);
                store
                    .set_secret_phone_mapping_audited(
                        phone,
                        AuditCtx::admin(AuditOp::SecretPhoneGateSet),
                    )
                    .unwrap();
                for (channel, module) in [
                    (92, "aft"),
                    (93, "cerebellum"),
                    (94, "prefrontal-core"),
                    (95, "callosum"),
                ] {
                    admin.record_bind_at(
                        channel,
                        1,
                        subc_protocol::Principal::Reserved {
                            module_id: module.into(),
                        },
                        "harness:aft",
                    );
                    let malformed =
                        routed_reply(&surface, &admin, channel, "secret.use", json!({})).await;
                    if matches!(module, "aft" | "cerebellum") {
                        assert_eq!(malformed.0, FrameType::Error);
                        let body: serde_json::Value = serde_json::from_slice(&malformed.1).unwrap();
                        assert_eq!(body["code"], "invalid_params");
                        assert!(body.get("class").is_none());
                        let params = json!({"name":"unknown","stamp":subc_protocol::scope::ScopeStamp::new(subc_protocol::Principal::Reserved{module_id:"prefrontal-core".into()},"H",7,subc_protocol::scope::ScopeKind::Head),"target":{"scheme":"https","host":"x.test","path":"/repos/a/canary-token"}});
                        assert_eq!(
                            routed_reply(&surface, &admin, channel, "secret.use", params).await,
                            (FrameType::Response, refused.clone())
                        );
                    } else {
                        assert_eq!(malformed, (FrameType::Response, refused.clone()));
                    }
                }
                admin.record_bind_at(96, 1, subc_protocol::Principal::Direct, "reserved:aft");
                assert_eq!(
                    routed_reply(&surface, &admin, 96, "secret.use", json!({})).await,
                    (FrameType::Response, refused.clone())
                );
                for harness in [
                    "fed-phone:11111111111111111111111111111111",
                    "fed-computer:11111111111111111111111111111111",
                ] {
                    admin.record_bind_at(
                        97,
                        1,
                        subc_protocol::Principal::Reserved {
                            module_id: "callosum".into(),
                        },
                        harness,
                    );
                    assert_eq!(
                        routed_reply(
                            &surface,
                            &admin,
                            97,
                            "secret.use",
                            json!({"handle":"bearer"})
                        )
                        .await,
                        (FrameType::Response, refused.clone())
                    );
                }
            }
        }
        assert!(!format!("{:?}", store.recent_auth_events(100).unwrap()).contains("canary-token"));
    }

    #[tokio::test]
    async fn phone_dispatch_isolated_from_bearers_and_requires_both_live_gates() {
        let (surface, admin, store) = scoped_rig(93);
        let fp = "11111111111111111111111111111111";
        phone_attestation_bind(
            &surface,
            &admin,
            &Arc::new(RouteEpochs::default()),
            90,
            1,
            Some(json!("production")),
        )
        .await;
        admin.record_bind_at(
            91,
            1,
            subc_protocol::Principal::Direct,
            &format!("fed-phone:{fp}"),
        );
        let refused = serde_json::to_vec(&uniform_not_found()).unwrap();
        for member in [false, true] {
            for phone in [false, true] {
                set_member_mapping(&store, member);
                store
                    .set_secret_phone_mapping_audited(
                        phone,
                        AuditCtx::admin(AuditOp::SecretPhoneGateSet),
                    )
                    .unwrap();
                for op in secret_phone::PHONE_OPS
                    .into_iter()
                    .chain([secret_phone::HOME_OP])
                {
                    let direct = routed_reply(&surface, &admin, 91, op, json!({})).await;
                    match op {
                        "secret.approve"
                        | "manifest.approve"
                        | secret_phone::OP_APPROVE_ACTION
                        | secret_phone::OP_ACCESS_APPROVE
                        | secret_phone::LIST_OP
                        | secret_phone::DELETE_OP
                        | connect_describe::OP
                        | secret_phone::HOME_OP => {
                            assert_operator_carrier_required(direct.0, &direct.1, op);
                        }
                        _ => assert_eq!(direct, (FrameType::Response, refused.clone()), "{op}"),
                    }
                    let response =
                        routed_reply(&surface, &admin, 90, op, json!({"handle":"ckh_bearer"}))
                            .await;
                    if member && phone {
                        assert_eq!(response.0, FrameType::Error);
                        let body: serde_json::Value = serde_json::from_slice(&response.1).unwrap();
                        assert_eq!(body["code"], "invalid_params");
                        assert!(body.get("class").is_none());
                    } else {
                        assert_eq!(response, (FrameType::Response, refused.clone()));
                    }
                }
                if member && phone {
                    assert_eq!(
                        admin.route_caller(90),
                        federation::RouteCaller::Phone(federation::ingress::PhoneCaller {
                            fingerprint: fp.into(),
                            peer_build: Some("production".into()),
                        })
                    );
                    for op in [
                        OP_GET,
                        OP_GET_SCOPED,
                        OP_LIST_SCOPED,
                        OP_WATCH_SCOPED,
                        federation::ingress::OP_REMOTE_TOKEN,
                    ] {
                        assert_eq!(
                            routed_reply(&surface, &admin, 90, op, json!({})).await,
                            (FrameType::Response, refused.clone())
                        );
                    }
                    for op in ["permissions.list", "permissions.revoke"] {
                        let response = routed_reply(&surface, &admin, 90, op, json!({})).await;
                        assert_eq!(response.0, FrameType::Error);
                        let body: serde_json::Value = serde_json::from_slice(&response.1).unwrap();
                        assert_eq!(body["code"], "permissions_operator_required");
                        assert!(body.get("class").is_none());
                    }
                    // The admitted phone route dispatches `secret.home` to the phone
                    // channel, which asks callosum about the pairing first, exactly as
                    // for `secret.list`. This rig has no outbound client, so both get
                    // the same transient pairing refusal rather than `not_found`.
                    let list = routed_json(&surface, &admin, 90, "secret.list", json!({})).await;
                    let home =
                        routed_json(&surface, &admin, 90, secret_phone::HOME_OP, json!({})).await;
                    assert_eq!(
                        home["result"]["error"]["code"], "pairing_unavailable",
                        "{home}"
                    );
                    assert_eq!(home, list);
                    let approve = routed_json(
                        &surface,
                        &admin,
                        90,
                        "manifest.approve",
                        json!({"envelope_b64url":"AA","signature_b64url":"AA"}),
                    )
                    .await;
                    assert_eq!(approve, list);
                }
            }
        }
        assert!(matches!(
            admin
                .execute_as(
                    91,
                    1,
                    Some(&subc_protocol::Principal::Direct),
                    br#"{"op":"admin.secret_phone_gate_set","v":2,"enabled":false}"#,
                    &"00".repeat(32)
                )
                .await,
            admin_surface::AdminOutcome::Refused(_)
        ));
        assert!(store.secret_phone_mapping().unwrap());
    }

    #[tokio::test]
    async fn phone_gate_off_refuses_the_next_ingress_request() {
        let (surface, admin, store) = scoped_rig(23);
        let routes = Arc::new(RouteEpochs::default());
        phone_attestation_bind(&surface, &admin, &routes, 90, 1, Some(json!("production"))).await;
        set_member_mapping(&store, true);
        let set_phone_gate = |enabled| {
            assert_eq!(
                credentials_core::admin_ops::apply(
                    &store,
                    credentials_core::AdminOpBody::SecretPhoneGateSet {
                        v: credentials_core::ADMIN_OP_SCHEMA_V2,
                        enabled,
                    },
                    "offline-cli",
                    credentials_core::admin_approval::ApprovalContext::Offline,
                )
                .unwrap()["changed"],
                true
            );
        };
        set_phone_gate(true);
        let (control, _control_rx) = mpsc::channel(1);
        let (route, mut replies) = mpsc::channel(1);
        let egress = Egress { control, route };
        let request = |corr| {
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                90,
                1,
                corr,
                serde_json::to_vec(&json!({"method":"secret.list","params":{}})).unwrap(),
            )
            .unwrap()
        };
        handle_frame(request(1), &egress, &surface, &admin, &routes)
            .await
            .unwrap();
        let on = replies.recv().await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&on.body).unwrap()["result"]["error"]
                ["code"],
            "pairing_unavailable"
        );
        set_phone_gate(false);
        handle_frame(request(2), &egress, &surface, &admin, &routes)
            .await
            .unwrap();
        let off = replies.recv().await.unwrap();
        assert_eq!(off.header.ty, FrameType::Response);
        assert_eq!(off.body, serde_json::to_vec(&uniform_not_found()).unwrap());
    }

    #[tokio::test]
    async fn permissions_provider_admits_only_cingulate_on_the_plain_route() {
        let (surface, admin, _store) = scoped_rig(94);
        for (channel, principal) in [
            (101, reserved("cingulate")),
            (102, subc_protocol::Principal::Direct),
            (103, reserved("aft")),
            (104, reserved("callosum")),
        ] {
            admin.record_bind_at(channel, 1, principal, "");
            for (method, params, expected) in [
                ("permissions.list", json!({}), json!({"grants":[]})),
                (
                    "permissions.revoke",
                    json!({"id":"unknown"}),
                    json!({"outcome":"not_found"}),
                ),
            ] {
                let (kind, bytes) = routed_reply(&surface, &admin, channel, method, params).await;
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if channel == 101 {
                    assert_eq!(kind, FrameType::Response);
                    assert_eq!(body, wrap_result(expected));
                } else {
                    assert_eq!(kind, FrameType::Error);
                    assert_eq!(body["code"], "permissions_operator_required");
                    assert!(body.get("class").is_none());
                }
            }
        }
    }

    /// The gate-off bearer-read residual, pinned. Release 1 serves a forwarded call on
    /// callosum's route with no principal, but a handle read still runs: a peer holding
    /// a valid handle gets exactly what a local holder gets, through the ordinary get
    /// path and without the access-token projection. The fixture is one the projection
    /// would refuse (its payload is its refresh token), so the reply proves no
    /// federation check ran. Compared byte for byte with the same read on a channel
    /// with no bind at all, which is release 1's handle path.
    #[tokio::test]
    async fn with_the_gate_off_a_handle_read_on_a_forwarded_route_equals_release_1() {
        let (surface, admin, store, routes) = granted_scoped_rig(190, "callosum");
        let id = "oauth:anthropic:bearer";
        let mut record = VaultRecord::new_oauth(
            "opencode",
            "anthropic",
            OAuthCredential {
                access_token: "access-token".to_string().into(),
                refresh_token: "refresh-token".to_string().into(),
                expires_at_ms: Some(test_now_ms() + 3_600_000),
                token_url: "https://token.test".into(),
                client_id: None,
                client_secret: None,
                scopes: vec![],
            },
            b"refresh-token".to_vec(),
        );
        record.payload = credentials_core::secret::SecretBytes::new(b"refresh-token".to_vec());
        assert!(federation::ingress::project_access_token(&record).is_none());
        store.create(id, &record).expect("create");
        let handle = mint_test_handle(&store, id);

        bind_reserved_route(&surface, &admin, &routes, 80, 1, "callosum", MEMBER_HARNESS).await;
        let forwarded =
            routed_reply(&surface, &admin, 80, OP_GET, json!({ "handle": handle })).await;
        let unbound =
            routed_reply(&surface, &admin, 998, OP_GET, json!({ "handle": handle })).await;
        assert_eq!(forwarded.0, FrameType::Response);
        assert_eq!(
            forwarded.1, unbound.1,
            "byte-identical to release 1's handle read"
        );
        let body: serde_json::Value = serde_json::from_slice(&forwarded.1).unwrap();
        assert!(
            body["result"]["payload"].is_array(),
            "the read is served: {body}"
        );
        // And the scoped surface still refuses it as an unknown caller.
        assert_refused_as_unknown(&surface, &admin, 80, "gate off, forwarded").await;
    }

    #[tokio::test]
    async fn with_the_gate_on_only_callosum_self_keeps_callosums_grants() {
        let (surface, admin, store, routes) = granted_scoped_rig(191, "callosum");
        let handle = mint_test_handle(&store, FORWARDED_TEST_ID);
        set_member_mapping(&store, true);
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            81,
            1,
            "callosum",
            "callosum-self",
        )
        .await;
        assert_reads_granted_credential(&surface, &admin, 81, "callosum-self, gate on").await;

        // Every other harness on callosum's route is a refused channel: every op,
        // a valid handle read included, answers the uniform not_found.
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        for (channel, harness) in [
            (82, ""),
            (83, "opencode"),
            (84, "fed-phone:0123456789abcdef0123456789abcdef"),
            (85, "fed-sim:0123456789abcdef0123456789abcdef"),
            (86, "fed-unknown:0123456789abcdef0123456789abcdef"),
            (87, "fed-computer:0123456789ABCDEF0123456789ABCDEF"),
            (88, "fed-computer:0123"),
        ] {
            bind_reserved_route(&surface, &admin, &routes, channel, 1, "callosum", harness).await;
            assert_eq!(
                admin.route_caller(channel),
                federation::RouteCaller::Refused,
                "{harness:?}"
            );
            for (method, params) in [
                (OP_GET, json!({ "handle": handle })),
                (OP_GET_SCOPED, json!({ "credential_id": FORWARDED_TEST_ID })),
                (OP_LIST_SCOPED, json!({})),
                (federation::ingress::OP_REMOTE_TOKEN, json!({})),
            ] {
                let (ty, body) = routed_reply(&surface, &admin, channel, method, params).await;
                assert_eq!(ty, FrameType::Response);
                assert_eq!(body, not_found, "{harness:?} {method}");
            }
        }
        // Another reserved module's harness is still ignored.
        bind_reserved_route(&surface, &admin, &routes, 89, 1, "broca", MEMBER_HARNESS).await;
        assert!(matches!(
            admin.route_caller(89),
            federation::RouteCaller::Principal(context) if context.as_ref().is_some()
        ));
    }

    /// A federation channel answers only the federation ops, and never resolves
    /// a handle or an enrollment token: an existing op with a valid handle, or a
    /// `read` row forced for the member's name, returns no secret.
    #[tokio::test]
    async fn a_federation_channel_reaches_only_the_federation_ops() {
        let (surface, admin, store, routes) = granted_scoped_rig(192, "callosum");
        let handle = mint_test_handle(&store, FORWARDED_TEST_ID);
        // A read grant forced under the member's own name, as a module principal.
        store
            .create_read_grant_audited(
                "reserved",
                MEMBER_HARNESS,
                SelectorKind::Exact,
                FORWARDED_TEST_ID,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .ok();
        set_member_mapping(&store, true);
        bind_reserved_route(&surface, &admin, &routes, 90, 1, "callosum", MEMBER_HARNESS).await;
        assert_eq!(
            admin.route_caller(90),
            federation::RouteCaller::Member(MEMBER_HARNESS.to_string())
        );
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        for (method, params) in [
            (OP_GET, json!({ "handle": handle })),
            (OP_STATUS, json!({ "handle": handle })),
            (OP_GET_SCOPED, json!({ "credential_id": FORWARDED_TEST_ID })),
            (OP_LIST_SCOPED, json!({})),
            (OP_PUBLIC_KEY, json!({ "credential_id": FORWARDED_TEST_ID })),
            (OP_ADMIN_CHALLENGE, json!({})),
        ] {
            let (ty, body) = routed_reply(&surface, &admin, 90, method, params).await;
            assert_eq!(ty, FrameType::Response, "{method}");
            assert_eq!(
                body, not_found,
                "{method}: no secret, the uniform not_found"
            );
        }
        // A member is neither a phone nor the trusted desktop.
        let (ty, body) = routed_reply(&surface, &admin, 90, secret_phone::HOME_OP, json!({})).await;
        assert_operator_carrier_required(ty, &body, secret_phone::HOME_OP);
        // A federation op carrying a bearer param is refused as invalid params.
        for params in [
            json!({ "aad": "{}", "handle": handle }),
            json!({ "aad": "{}", "enrollment_token": "ckt_x" }),
        ] {
            let (ty, body) = routed_reply(
                &surface,
                &admin,
                90,
                federation::ingress::OP_REMOTE_TOKEN,
                params,
            )
            .await;
            assert_eq!(ty, FrameType::Error);
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "invalid_params", "{body}");
        }
    }

    /// On a mapped member channel the three `federation.secret_*` ops reach the home's
    /// own checks. A vault that is not the secret home refuses them with the uniform
    /// not_found before anything else. A home-role vault goes on to ask callosum about
    /// the member's pairing; with no outbound client attached that lookup fails, which
    /// is the transient `home_unavailable`.
    #[tokio::test]
    async fn a_federation_channel_dispatches_the_secret_ops_only_on_the_secret_home() {
        let (surface, admin, store, routes) = granted_scoped_rig(198, "callosum");
        set_member_mapping(&store, true);
        bind_reserved_route(&surface, &admin, &routes, 97, 1, "callosum", MEMBER_HARNESS).await;
        let secret_ops = [
            federation::ingress::OP_SECRET_USE,
            federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
            federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
        ];
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        for op in secret_ops {
            let (ty, body) = routed_reply(&surface, &admin, 97, op, json!({})).await;
            assert_eq!(ty, FrameType::Response, "{op}");
            assert_eq!(body, not_found, "single role: {op}");
        }
        store
            .set_secret_home_audited(
                Some(credentials_core::store::SECRET_HOME_SELF),
                credentials_core::audit::AuditCtx::admin(
                    credentials_core::audit::AuditOp::SecretHomeSet,
                ),
            )
            .unwrap();
        for op in secret_ops {
            let (ty, body) = routed_reply(&surface, &admin, 97, op, json!({})).await;
            assert_eq!(ty, FrameType::Response, "{op}");
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body["result"]["error"]["code"], "home_unavailable",
                "home role: {op} {body}"
            );
        }
    }

    // -----------------------------------------------------------------------------
    // The secret home's federation ingress
    // -----------------------------------------------------------------------------

    /// The member named as the secret home in the phone-role tests below. It is never
    /// this test vault's own self id.
    const PHONE_TEST_HOME: &str = "fed-computer:44444444444444444444444444444444";
    /// A paired phone that never registered keys with the test vault.
    const UNREGISTERED_FP: &str = "55555555555555555555555555555555";

    /// Callosum's pairing answer listing phone `fp` under pairing `pair-A`.
    fn paired_phone(fp: &str) -> serde_json::Value {
        json!({"devices":[{"class":"phone","fingerprint":fp,"pairing_id":"pair-A"}]})
    }

    /// `method` on `store`'s phone channel for phone `fp`, with callosum's pairing lookup
    /// answering `lookup` (`None` is no answer).
    async fn phone_on(
        store: &Arc<EncryptedStore>,
        fp: &str,
        method: &str,
        params: serde_json::Value,
        lookup: Option<serde_json::Value>,
    ) -> serde_json::Value {
        sc_answer(
            secret_phone::serve_with_lookup(
                Arc::clone(store),
                fp,
                Some("production"),
                method,
                &params,
                tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
                async move { lookup },
            )
            .await,
        )
    }

    /// A vault whose secrets live on another member refuses phone ops other than home
    /// discovery without writing. Secret and manifest ops name the home; approval uses its
    /// uniform approval refusal. The refusal does not depend on phone registration.
    #[tokio::test]
    async fn a_remote_role_vault_refuses_every_phone_op_and_writes_nothing() {
        use credentials_core::{agent_secret::SecretMaterial, secret::Secret};
        let flow = SecretFlow::new(201).await;
        let deposit = flow.deposit_request(
            "deposit.request.api_key",
            &SecretMaterial::ApiKey(Secret::new(b"sk-example".to_vec())),
        );
        flow.store
            .set_secret_home_audited(
                Some(PHONE_TEST_HOME),
                AuditCtx::admin(AuditOp::SecretHomeSet),
            )
            .expect("home set");
        let audit_rows = flow.store.read_audit(None).unwrap().len();
        let elsewhere = json!({"error":{
            "code":"secret_home_elsewhere","class":"permanent","remedy_member":PHONE_TEST_HOME,
        }});
        let calls = [
            ("secret.phone_keys_register", flow.register_request()),
            ("secret.deposit_keys", json!({})),
            ("secret.deposit", deposit.clone()),
            (
                secret_phone::KEY_DEPOSIT_OP,
                json!({
                    "deposit_id": deposit["deposit_id"], "member_id": deposit["member_id"],
                    "provider": "openai", "enc_b64url": deposit["enc_b64url"],
                    "ciphertext_b64url": deposit["ciphertext_b64url"],
                }),
            ),
            (connect_describe::OP, json!({"providers":["openai"]})),
            (
                "secret.approve",
                json!({"envelope_b64url":sc_b64(b"envelope"),"signature_b64url":sc_b64(b"signature")}),
            ),
            (
                "manifest.approve",
                json!({"envelope_b64url":sc_b64(b"envelope"),"signature_b64url":sc_b64(b"signature")}),
            ),
            (
                secret_phone::OP_APPROVE_ACTION,
                json!({"envelope_b64url":sc_b64(b"envelope"),"signature_b64url":sc_b64(b"signature")}),
            ),
            (
                secret_phone::OP_ACCESS_APPROVE,
                json!({"envelope_b64url":sc_b64(b"envelope"),"signature_b64url":sc_b64(b"signature")}),
            ),
            ("secret.list", json!({})),
            ("secret.delete", json!({"name": deposit["name"].clone()})),
            (
                "secret.revoke_grant",
                json!({"grant_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}),
            ),
        ];
        assert_eq!(
            calls.iter().map(|(method, _)| *method).collect::<Vec<_>>(),
            secret_phone::PHONE_OPS.to_vec()
        );
        let invalid_approval = credentials_core::agent_secret::SecretError::ApprovalInvalid.body();
        for (method, params) in &calls {
            let expected = if *method == secret_phone::OP_APPROVE_ACTION {
                &invalid_approval
            } else {
                &elsewhere
            };
            assert_eq!(
                &flow.phone(method, params.clone()).await,
                expected,
                "registered phone: {method}"
            );
            assert_eq!(
                &phone_on(
                    &flow.store,
                    UNREGISTERED_FP,
                    method,
                    params.clone(),
                    Some(paired_phone(UNREGISTERED_FP)),
                )
                .await,
                expected,
                "unregistered phone: {method}"
            );
        }
        assert_eq!(flow.store.read_audit(None).unwrap().len(), audit_rows);

        // A vault that cannot tell whether it is the home refuses the same ops with the
        // setup refusal instead: here the self id now equals the configured home.
        flow.store
            .set_federation_self_member_audited(
                PHONE_TEST_HOME,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let incomplete = json!({"error":{
            "code":"remote_setup_incomplete","class":"permanent","remedy_member":PHONE_TEST_HOME,
        }});
        for (method, params) in &calls {
            let expected = if *method == secret_phone::OP_APPROVE_ACTION {
                &invalid_approval
            } else {
                &incomplete
            };
            assert_eq!(
                &flow.phone(method, params.clone()).await,
                expected,
                "{method}"
            );
        }
        flow.store
            .set_federation_self_member_audited(
                SC_MEMBER,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();

        flow.store
            .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
            .expect("home unset");
        assert_eq!(
            flow.phone("secret.list", json!({})).await,
            json!({"secrets":[]}),
            "no refused deposit was stored"
        );
        assert_eq!(
            flow.phone("secret.deposit", deposit).await["status"],
            "stored"
        );
        assert_eq!(
            flow.phone("secret.phone_keys_register", flow.register_request())
                .await,
            json!({"status":"already_stored"})
        );
    }

    /// `secret.home` answers each row of the role table. It is admitted like
    /// `secret.list` (the phone route, then a current pairing from callosum), but needs
    /// no registered phone keys: the phone asks it to learn which vault to register with.
    #[tokio::test]
    async fn secret_home_answers_each_role_with_the_admission_of_secret_list() {
        let (_surface, store, db_path, _root) = tmp_surface_with_store(202);
        let raw = |sql: &str| {
            rusqlite::Connection::open(&db_path)
                .unwrap()
                .execute(sql, [])
                .unwrap();
        };
        let set_self = |member: &str| {
            store
                .set_federation_self_member_audited(
                    member,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
        };
        let set_home = |home: Option<&str>| {
            store
                .set_secret_home_audited(home, AuditCtx::admin(AuditOp::SecretHomeSet))
                .unwrap();
        };
        let clear_self = || raw("DELETE FROM settings WHERE name='federation.self_member'");
        let store_ref = &store;
        let ask =
            move |fp: &'static str, method: &'static str, lookup: Option<serde_json::Value>| {
                phone_on(store_ref, fp, method, json!({}), lookup)
            };
        let home = || {
            ask(
                UNREGISTERED_FP,
                secret_phone::HOME_OP,
                Some(paired_phone(UNREGISTERED_FP)),
            )
        };

        // Unset: a single computer, with or without a self id.
        assert_eq!(home().await, json!({"home":true,"home_member_id":null}));
        set_self(SC_MEMBER);
        assert_eq!(home().await, json!({"home":true,"home_member_id":null}));
        // `self`: the home, named by its self id when it has one.
        set_home(Some("self"));
        assert_eq!(
            home().await,
            json!({"home":true,"home_member_id":SC_MEMBER})
        );
        clear_self();
        assert_eq!(home().await, json!({"home":true,"home_member_id":null}));
        // Another member: a remote, naming the home.
        set_self(SC_MEMBER);
        set_home(Some(PHONE_TEST_HOME));
        assert_eq!(
            home().await,
            json!({"home":false,"home_member_id":PHONE_TEST_HOME})
        );

        // Admission: the same pairing refusals `secret.list` gets, before any role answer.
        for lookup in [None, Some(paired_phone(SC_FP))] {
            let listed = ask(UNREGISTERED_FP, "secret.list", lookup.clone()).await;
            let answered = ask(UNREGISTERED_FP, secret_phone::HOME_OP, lookup.clone()).await;
            assert!(
                matches!(
                    answered["error"]["code"].as_str(),
                    Some("pairing_unavailable" | "phone_not_registered")
                ),
                "{answered}"
            );
            assert_eq!(answered, listed, "{lookup:?}");
        }
        assert_eq!(
            phone_on(
                &store,
                UNREGISTERED_FP,
                secret_phone::HOME_OP,
                json!({"handle":"ckh_bearer"}),
                Some(paired_phone(UNREGISTERED_FP)),
            )
            .await,
            json!({"transport":"invalid_params"})
        );
        assert_eq!(
            phone_on(
                &store,
                UNREGISTERED_FP,
                secret_phone::HOME_OP,
                json!({"extra":1}),
                Some(paired_phone(UNREGISTERED_FP)),
            )
            .await,
            json!({"transport":"invalid_params"})
        );

        // A setting naming a member while the self id is equal to it, or absent: the
        // setup refusal every other phone op gets, naming this vault when it can.
        set_self(PHONE_TEST_HOME);
        assert_eq!(
            home().await,
            json!({"error":{
                "code":"remote_setup_incomplete","class":"permanent","remedy_member":PHONE_TEST_HOME,
            }})
        );
        clear_self();
        assert_eq!(
            home().await,
            json!({"error":{"code":"remote_setup_incomplete","class":"permanent"}})
        );
        // An unreadable setting decides nothing: the transient store refusal.
        raw("UPDATE settings SET value='not-a-member' WHERE name='secrets.home_member'");
        assert_eq!(
            home().await,
            credentials_core::agent_secret::SecretError::StoreError.body()
        );
    }

    /// The paired computer that forwards secret calls to the home in these tests.
    const HOME_ASKER: &str = "fed-computer:33333333333333333333333333333333";
    const HOME_ASKER_FP: &str = "33333333333333333333333333333333";
    /// The pairing id callosum reports for [`HOME_ASKER`], under which its
    /// `secret_use` member grant is stored.
    const HOME_ASKER_PAIRING: &str = "pair-M";

    /// A home-role vault (the contract tests' [`SecretFlow`] vault, `secrets.home_member`
    /// set to `self`, with a transfer key and a `secret_use` member grant for
    /// [`HOME_ASKER`]) and its [`federation::HomeVault`], whose callosum lookups are
    /// answered from `callosum`.
    struct SecretHome {
        flow: SecretFlow,
        home: federation::HomeVault,
        /// The answer for each callosum method; a missing entry is no answer.
        callosum: Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
        asker_pem: String,
        asker_key_id: String,
        home_pub: Vec<u8>,
        nonces: std::sync::atomic::AtomicU64,
    }

    impl SecretHome {
        async fn new(seed: u8, home_setting: Option<&str>) -> Self {
            let flow = SecretFlow::new(seed).await;
            flow.store
                .set_secret_home_audited(home_setting, AuditCtx::admin(AuditOp::SecretHomeSet))
                .expect("home setting");
            let transfer = credentials_core::kem::generate_key().expect("transfer key");
            let (home_pub, _) = credentials_core::kem::public_half(&transfer).unwrap();
            flow.store
                .create_audited(
                    credentials_core::federation::VAULT_TRANSFER_ID,
                    &VaultRecord::new_static(
                        CredentialKind::KemKey,
                        "operator",
                        transfer.into_bytes(),
                        None,
                    ),
                    AuditCtx::admin(AuditOp::Put),
                )
                .expect("transfer key");
            flow.store
                .create_member_grant_audited(
                    HOME_ASKER,
                    credentials_core::federation::MemberGrantOperation::SecretUse,
                    &credentials_core::federation::MemberGrantSelector::None,
                    HOME_ASKER_PAIRING,
                )
                .expect("secret_use member grant");
            let asker_pem = credentials_core::kem::pem_from_scalar(&[9; 32]);
            let (asker_pub, asker_key_id) = credentials_core::kem::public_half(&asker_pem).unwrap();
            let callosum = Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([
                (
                    "callosum.paired_devices_read".to_string(),
                    json!({"devices":[{"class":"computer","fingerprint":HOME_ASKER_FP,"pairing_id":HOME_ASKER_PAIRING}]}),
                ),
                (
                    "callosum.peer_keys_read".to_string(),
                    json!({"peers":[{"fingerprint":HOME_ASKER_FP,"key_record":{"keys":{"vault_transfer_x25519":{"pub":sc_hex(&asker_pub)}}}}]}),
                ),
            ])));
            let answers = Arc::clone(&callosum);
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&flow.store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let home = federation::HomeVault::new(engine)
                .with_secret_clock(Arc::new(sc_now_ms))
                .with_callosum_stub(Arc::new(move |method: &str| {
                    answers.lock().unwrap().get(method).cloned()
                }));
            SecretHome {
                flow,
                home,
                callosum,
                asker_pem,
                asker_key_id,
                home_pub,
                nonces: std::sync::atomic::AtomicU64::new(1),
            }
        }

        fn set_callosum(&self, method: &str, answer: Option<serde_json::Value>) {
            let mut answers = self.callosum.lock().unwrap();
            match answer {
                Some(answer) => answers.insert(method.to_string(), answer),
                None => answers.remove(method),
            };
        }

        /// A release aad in the documented field order, with a fresh nonce.
        fn aad(&self, sender: &str, call: &serde_json::Value) -> String {
            let nonce = format!(
                "{:032x}",
                self.nonces
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            );
            self.aad_with(
                call["name"].as_str().unwrap(),
                HOME_ASKER,
                SC_MEMBER,
                &nonce,
                &self.asker_key_id,
                &federation::ingress::secret_call_sha256(sender, call).unwrap(),
            )
        }

        fn aad_with(
            &self,
            name: &str,
            requester: &str,
            home: &str,
            nonce: &str,
            key_id: &str,
            call_sha256: &str,
        ) -> String {
            format!(
                r#"{{"secret_name":"{name}","requester":"{requester}","home":"{home}","nonce":"{nonce}","recipient_key_id":"{key_id}","call_sha256":"{call_sha256}"}}"#
            )
        }

        async fn serve(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
            match self.home.serve(HOME_ASKER, method, &params).await {
                federation::HomeAnswer::Reply(reply) => reply,
                federation::HomeAnswer::InvalidParams(_) => json!({"transport":"invalid_params"}),
            }
        }

        async fn forward_with(
            &self,
            aad: &str,
            sender: &str,
            call: &serde_json::Value,
        ) -> serde_json::Value {
            self.serve(
                federation::ingress::OP_SECRET_USE,
                json!({"aad":aad, "sender":sender, "call":call}),
            )
            .await
        }

        /// Forward one sender call with a fresh aad; returns the reply and the aad.
        async fn forward(
            &self,
            sender: &str,
            call: &serde_json::Value,
        ) -> (serde_json::Value, String) {
            let aad = self.aad(sender, call);
            (self.forward_with(&aad, sender, call).await, aad)
        }

        /// Open a sealed reply as the asking computer does, over the aad bytes it sent.
        fn open(&self, reply: &serde_json::Value, aad: &str) -> Result<serde_json::Value, String> {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD;
            let field = |key: &str| b64.decode(reply[key].as_str().unwrap()).unwrap();
            let plaintext = credentials_core::kem::open_auth(
                &self.asker_pem,
                &self.home_pub,
                &field("enc"),
                &field("ciphertext"),
                federation::ingress::SECRET_RELEASE_INFO,
                aad.as_bytes(),
            )?;
            Ok(serde_json::from_slice(&plaintext).unwrap())
        }

        fn statement(reply: &serde_json::Value) -> serde_json::Value {
            assert_eq!(reply["status"], "approval_required", "{reply}");
            serde_json::from_slice(&sc_unb64(reply["statement_b64url"].as_str().unwrap())).unwrap()
        }
    }

    fn sealed_keys(reply: &serde_json::Value) -> std::collections::BTreeSet<String> {
        reply.as_object().unwrap().keys().cloned().collect()
    }

    fn sh_not_found() -> serde_json::Value {
        json!({"error":{"code":"not_found","class":"permanent"}})
    }

    /// A forwarded agent call gets its own v2 approval naming the home and the asking
    /// computer. Once the phone grants it, the retry is released sealed to the asker's
    /// announced key under the secret-release info, over the aad bytes it sent, and the
    /// plaintext is exactly the local `released` object. The home's own agent with the
    /// same stamp is not served by that grant.
    #[tokio::test]
    async fn a_forwarded_secret_use_is_approved_for_its_asker_and_released_sealed() {
        use base64::Engine as _;
        let h = SecretHome::new(230, Some("self")).await;
        h.flow.deposit_both().await;
        let api = secret_golden("use.request.api_key");
        let login = secret_golden("use.request.site_login");

        let (asked, _) = h.forward("aft", &api).await;
        let statement = SecretHome::statement(&asked);
        assert_eq!(statement["v"], "ck-secret-use-statement/v2", "{statement}");
        assert_eq!(statement["member_id"], SC_MEMBER);
        assert_eq!(statement["asking_member_id"], HOME_ASKER);
        let approved = h.flow.approve(&asked, "permanent", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");

        // The home's own AFT, with the same stamp, has no grant of its own.
        let local = h.flow.use_secret("aft", &api);
        assert_eq!(local["status"], "approval_required", "{local}");
        assert!(SecretHome::statement(&local)
            .get("asking_member_id")
            .is_none());

        let (released, aad) = h.forward("aft", &api).await;
        assert_eq!(
            sealed_keys(&released),
            ["ciphertext", "enc", "status"].map(String::from).into(),
            "{released}"
        );
        assert_eq!(released["status"], "sealed");
        let key_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sk-example");
        assert!(!released.to_string().contains(&key_b64url));
        let opened = h.open(&released, &aad).unwrap();
        assert_eq!(
            opened,
            json!({
                "status":"released",
                "kind":"agent_api_key",
                "key_b64url":key_b64url,
                "location":opened["location"].clone(),
            })
        );
        assert!(opened["location"].is_string());
        // Sealed over the received aad bytes: one changed byte and it will not open.
        assert!(h
            .open(&released, &aad.replace("\"nonce\"", "\"nonce\" "))
            .is_err());
        // A transport retry with the same aad gets the same sealed bytes.
        assert_eq!(h.forward_with(&aad, "aft", &api).await, released);

        // A site login for Cerebellum releases username, password and the TOTP code.
        let (asked, _) = h.forward("cerebellum", &login).await;
        let approved = h.flow.approve(&asked, "hour", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        let (released, aad) = h.forward("cerebellum", &login).await;
        let opened = h.open(&released, &aad).unwrap();
        assert_eq!(opened["kind"], "site_login", "{opened}");
        assert_eq!(opened["username"], "alice");
        assert_eq!(opened["password"], "correct horse");
        assert!(
            opened["totp"].as_str().is_some_and(|code| code.len() == 6),
            "{opened}"
        );
    }

    /// The aad binds the release to this home, these exact params and the requester's
    /// announced key. Any mismatch releases nothing.
    #[tokio::test]
    async fn a_forwarded_secret_use_bound_elsewhere_releases_nothing() {
        let h = SecretHome::new(231, Some("self")).await;
        h.flow.deposit_both().await;
        let api = secret_golden("use.request.api_key");
        let (asked, _) = h.forward("aft", &api).await;
        h.flow.approve(&asked, "permanent", false).await;
        let digest = federation::ingress::secret_call_sha256("aft", &api).unwrap();
        let name = api["name"].as_str().unwrap();
        let nonce = "0123456789abcdef0123456789abcdef";
        let other = "fed-computer:44444444444444444444444444444444";
        let mut other_call = api.clone();
        other_call["target"]["path"] = json!("/elsewhere");
        let other_digest = federation::ingress::secret_call_sha256("aft", &other_call).unwrap();
        let key_id = h.asker_key_id.as_str();
        for (aad, detail) in [
            (
                h.aad_with("other-name", HOME_ASKER, SC_MEMBER, nonce, key_id, &digest),
                "secret_name_mismatch",
            ),
            (
                h.aad_with(name, HOME_ASKER, other, nonce, key_id, &digest),
                "home_mismatch",
            ),
            (
                h.aad_with(name, HOME_ASKER, SC_MEMBER, nonce, key_id, &other_digest),
                "call_sha256_mismatch",
            ),
            (
                h.aad_with(name, HOME_ASKER, SC_MEMBER, nonce, "kem-other", &digest),
                "recipient_key_mismatch",
            ),
        ] {
            assert_eq!(
                h.forward_with(&aad, "aft", &api).await,
                sh_not_found(),
                "{detail}"
            );
            let event = &h.flow.store.recent_auth_events(1).unwrap()[0];
            assert_eq!(event.detail.as_deref(), Some(detail));
            assert_eq!(event.principal_id.as_deref(), Some(HOME_ASKER));
        }
        // The same digest under another sender does not match either.
        let aad = h.aad("aft", &api);
        assert_eq!(
            h.forward_with(&aad, "cerebellum", &api).await,
            sh_not_found()
        );
        // An aad naming another requester is that requester's setup fault, not a release.
        let aad = h.aad_with(name, other, SC_MEMBER, nonce, key_id, &digest);
        let refused = h.forward_with(&aad, "aft", &api).await;
        assert_eq!(
            refused["error"]["code"], "remote_setup_incomplete",
            "{refused}"
        );
        assert_eq!(refused["error"]["remedy_member"], HOME_ASKER);

        // The params, the aad and the sender are closed and strict.
        let aad = h.aad("aft", &api);
        let invalid = json!({"transport":"invalid_params"});
        for params in [
            json!({"aad":aad, "sender":"aft", "call":api, "extra":1}),
            json!({"aad":aad, "call":api}),
            json!({"aad":aad, "sender":"phone", "call":api}),
            json!({"aad":aad.replace("}", r#","extra":"x"}"#), "sender":"aft", "call":api}),
            json!({"aad":aad.replace(r#""nonce":""#, r#""nonce":"X"#), "sender":"aft", "call":api}),
        ] {
            assert_eq!(
                h.serve(federation::ingress::OP_SECRET_USE, params.clone())
                    .await,
                invalid,
                "{params}"
            );
        }
        // The agent path needs its ScopeStamp.
        let mut stampless = api.clone();
        stampless.as_object_mut().unwrap().remove("stamp");
        let aad = h.aad("aft", &stampless);
        assert_eq!(h.forward_with(&aad, "aft", &stampless).await, invalid);
    }

    /// A pairing or key lookup that callosum cannot answer, or answers `fed_not_ready`,
    /// is `home_unavailable`: it writes no refusal diagnostic and leaves the release
    /// receipt in place, so the same aad is answered with the same sealed bytes once
    /// callosum answers again.
    #[tokio::test]
    async fn a_forwarded_secret_use_that_cannot_be_checked_is_transient() {
        let h = SecretHome::new(232, Some("self")).await;
        h.flow.deposit_both().await;
        let api = secret_golden("use.request.api_key");
        let (asked, _) = h.forward("aft", &api).await;
        h.flow.approve(&asked, "permanent", false).await;
        let (released, aad) = h.forward("aft", &api).await;
        assert_eq!(released["status"], "sealed", "{released}");
        let events = h.flow.store.recent_auth_events(1000).unwrap().len();
        let unavailable = json!({"error":{"code":"home_unavailable","class":"transient"}});
        for (method, answer) in [
            ("callosum.paired_devices_read", None),
            (
                "callosum.paired_devices_read",
                Some(json!({"code":"fed_not_ready"})),
            ),
            ("callosum.peer_keys_read", None),
            (
                "callosum.peer_keys_read",
                Some(json!({"code":"fed_not_ready"})),
            ),
        ] {
            let saved = h.callosum.lock().unwrap().get(method).cloned();
            h.set_callosum(method, answer);
            assert_eq!(
                h.forward_with(&aad, "aft", &api).await,
                unavailable,
                "{method}"
            );
            h.set_callosum(method, saved);
        }
        assert_eq!(h.flow.store.recent_auth_events(1000).unwrap().len(), events);
        assert_eq!(h.forward_with(&aad, "aft", &api).await, released);
    }

    /// Only a home-role vault serves the forwarded secret ops, and only to a member
    /// paired now and holding a `secret_use` grant under that pairing.
    #[tokio::test]
    async fn only_the_secret_home_serves_forwarded_secret_ops_to_a_granted_member() {
        let api = secret_golden("use.request.api_key");
        // Single (unset) and remote roles: not_found for all three ops, and nothing is
        // written, so a misrouted call ends after one hop.
        for setting in [None, Some("fed-computer:44444444444444444444444444444444")] {
            let h = SecretHome::new(233, setting).await;
            let events = h.flow.store.recent_auth_events(1000).unwrap().len();
            let (reply, _) = h.forward("aft", &api).await;
            assert_eq!(reply, sh_not_found(), "{setting:?}");
            for (op, params) in [
                (
                    federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                    sf_install(false),
                ),
                (
                    federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
                    json!({"flow_install_id":"install-A"}),
                ),
            ] {
                assert_eq!(
                    h.serve(op, params).await,
                    sh_not_found(),
                    "{setting:?} {op}"
                );
            }
            assert_eq!(sf_pending(&h.flow), 0);
            assert_eq!(h.flow.store.recent_auth_events(1000).unwrap().len(), events);
        }

        let h = SecretHome::new(234, Some("self")).await;
        h.flow.deposit_both().await;
        // Re-paired: the grant was made under the old pairing.
        h.set_callosum(
            "callosum.paired_devices_read",
            Some(json!({"devices":[{"class":"computer","fingerprint":HOME_ASKER_FP,"pairing_id":"pair-N"}]})),
        );
        let (reply, _) = h.forward("aft", &api).await;
        assert_eq!(reply, sh_not_found());
        assert_eq!(
            h.flow.store.recent_auth_events(1).unwrap()[0]
                .detail
                .as_deref(),
            Some("no_secret_use_grant")
        );
        assert_eq!(
            h.serve(
                federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                sf_install(false)
            )
            .await,
            sh_not_found()
        );
        // Unpaired.
        h.set_callosum("callosum.paired_devices_read", Some(json!({"devices":[]})));
        let (reply, _) = h.forward("aft", &api).await;
        assert_eq!(reply, sh_not_found());
        assert_eq!(sf_pending(&h.flow), 0);
        // The grant revoked under the current pairing.
        h.set_callosum(
            "callosum.paired_devices_read",
            Some(json!({"devices":[{"class":"computer","fingerprint":HOME_ASKER_FP,"pairing_id":HOME_ASKER_PAIRING}]})),
        );
        let (reply, _) = h.forward("aft", &api).await;
        assert_eq!(reply["status"], "approval_required", "{reply}");
        h.flow
            .store
            .revoke_member_grant_audited(
                HOME_ASKER,
                credentials_core::federation::MemberGrantOperation::SecretUse,
                &credentials_core::federation::MemberGrantSelector::None,
            )
            .unwrap();
        let (reply, _) = h.forward("aft", &api).await;
        assert_eq!(reply, sh_not_found());
    }

    /// Basal's forwarded flow consent and flow runs belong to the asking computer: the
    /// consent is a v2 flow statement naming it, the run is released sealed, the home's
    /// own basal with the same flow identity is not served by it, and the asker's revoke
    /// leaves the home's own flow grant in place.
    #[tokio::test]
    async fn forwarded_flow_consent_runs_and_revokes_belong_to_the_asking_computer() {
        let h = SecretHome::new(235, Some("self")).await;
        h.flow.deposit_both().await;
        let asked = h
            .serve(
                federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                sf_install(false),
            )
            .await;
        let statement = SecretHome::statement(&asked);
        assert_eq!(statement["v"], "ck-secret-flow-statement/v2", "{statement}");
        assert_eq!(statement["asking_member_id"], HOME_ASKER);
        let approved = h.flow.approve(&asked, "version", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");

        let run = sf_run(false);
        let (released, aad) = h.forward("basal", &run).await;
        assert_eq!(released["status"], "sealed", "{released}");
        assert_eq!(h.open(&released, &aad).unwrap()["status"], "released");
        // The home's own basal has no grant for this flow.
        assert_eq!(h.flow.use_secret("basal", &run), sh_not_found());
        // The flow path needs the flow attributes on its stamp.
        let (agent_stamped, _) = h.forward("basal", &api_without_flow()).await;
        assert_eq!(agent_stamped, sh_not_found());

        // The flow mutates carry no sender: their key sets are §15's, unchanged.
        let mut with_sender = sf_install(false);
        with_sender["sender"] = json!("basal");
        assert_eq!(
            h.serve(
                federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL,
                with_sender
            )
            .await,
            json!({"transport":"invalid_params"})
        );

        // The home's own basal approves the same flow; the asker's revoke removes only
        // the asker's grant.
        sf_approve(&h.flow, &sf_install(false)).await;
        let revoked = h
            .serve(
                federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS,
                json!({"flow_install_id":"install-A"}),
            )
            .await;
        assert_eq!(revoked, json!({"status":"revoked","grants":1}));
        assert_eq!(h.flow.use_secret("basal", &run)["status"], "released");
        let (after, _) = h.forward("basal", &run).await;
        assert_eq!(after, sh_not_found());
    }

    fn api_without_flow() -> serde_json::Value {
        let mut run = sf_run(false);
        run["stamp"]["attributes"]
            .as_object_mut()
            .unwrap()
            .retain(|key, _| !key.starts_with("flow_"));
        run
    }

    // -----------------------------------------------------------------------------
    // A vault whose secret home is another member
    // -----------------------------------------------------------------------------

    /// What the asking vault's route stub does with each call, and what it saw.
    #[derive(Default)]
    struct HomeLine {
        /// Answers given instead of the home's, in order, before the home is reached.
        canned: std::collections::VecDeque<Result<serde_json::Value, federation::OutboundError>>,
        /// Answer every home call with this, never reaching the home.
        always: Option<federation::OutboundError>,
        /// How many of the home's next replies are dropped after the home served them,
        /// as a lost reply frame would be.
        drop_replies: usize,
        /// Flip one ciphertext bit of a sealed home reply.
        corrupt_seal: bool,
        /// The key callosum announces for the home; `None` announces none.
        home_pub: Option<Vec<u8>>,
        /// The params of every home request, in order.
        sent: Vec<serde_json::Value>,
        /// Every reply the home gave, delivered or dropped.
        replies: Vec<serde_json::Value>,
    }

    /// A remote-role vault: self id [`HOME_ASKER`], `secrets.home_member` set to the
    /// [`SecretHome`]'s [`SC_MEMBER`], and the transfer key the home's callosum stub
    /// announces for [`HOME_ASKER`]. AFT, Cerebellum and basal are bound on channels
    /// 92, 93 and 94, and a non-sender module on 95.
    struct AskingVault {
        surface: Arc<ReadSurface>,
        admin: Arc<admin_surface::AdminSurface>,
        store: Arc<EncryptedStore>,
    }

    impl AskingVault {
        fn new(seed: u8, transfer_key: bool) -> Self {
            let (surface, admin, store) = scoped_rig(seed);
            store
                .set_federation_self_member_audited(
                    HOME_ASKER,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .expect("self member");
            if transfer_key {
                store
                    .create_audited(
                        credentials_core::federation::VAULT_TRANSFER_ID,
                        &VaultRecord::new_static(
                            CredentialKind::KemKey,
                            "operator",
                            credentials_core::kem::pem_from_scalar(&[9; 32]).into_bytes(),
                            None,
                        ),
                        AuditCtx::admin(AuditOp::Put),
                    )
                    .expect("transfer key");
            }
            store
                .set_secret_home_audited(Some(SC_MEMBER), AuditCtx::admin(AuditOp::SecretHomeSet))
                .expect("home setting");
            for (channel, module) in [
                (92, "aft"),
                (93, "cerebellum"),
                (94, "basal"),
                (95, "prefrontal-core"),
            ] {
                admin.record_bind_at(
                    channel,
                    1,
                    subc_protocol::Principal::Reserved {
                        module_id: module.into(),
                    },
                    "harness:sender",
                );
            }
            AskingVault {
                surface,
                admin,
                store,
            }
        }

        /// Route this vault's calls to `home`: callosum announces the home's transfer
        /// key, and a home call is served by the home vault as coming from
        /// [`HOME_ASKER`], subject to the returned line's faults.
        fn attach(&self, home: &Arc<SecretHome>) -> Arc<std::sync::Mutex<HomeLine>> {
            let line = Arc::new(std::sync::Mutex::new(HomeLine {
                home_pub: Some(home.home_pub.clone()),
                ..HomeLine::default()
            }));
            let (stub_home, stub_line) = (Arc::clone(home), Arc::clone(&line));
            let stub: federation::remote_read::RouteStub =
                Arc::new(move |route_key: &str, request: serde_json::Value| {
                    let (home, line) = (Arc::clone(&stub_home), Arc::clone(&stub_line));
                    let route_key = route_key.to_string();
                    Box::pin(async move { home_line_call(&home, &line, &route_key, request).await })
                });
            assert!(self.surface.remote().attach_route_stub(stub));
            line
        }

        async fn reply(
            &self,
            channel: u16,
            method: &str,
            params: &serde_json::Value,
        ) -> (FrameType, serde_json::Value) {
            let (ty, body) =
                routed_reply(&self.surface, &self.admin, channel, method, params.clone()).await;
            (ty, serde_json::from_slice(&body).expect("reply JSON"))
        }

        /// The `result` of one sender call.
        async fn call(
            &self,
            channel: u16,
            method: &str,
            params: &serde_json::Value,
        ) -> serde_json::Value {
            let (ty, body) = self.reply(channel, method, params).await;
            assert_eq!(ty, FrameType::Response, "{body}");
            body["result"].clone()
        }

        /// This vault's `secret_forward` rows: (subject, outcome, sender module).
        fn forward_rows(&self) -> Vec<(String, String, String)> {
            self.store
                .recent_auth_events(1_000)
                .unwrap()
                .into_iter()
                .filter(|row| row.kind == "secret_forward")
                .map(|row| {
                    (
                        row.credential_id,
                        row.detail.unwrap_or_default(),
                        row.principal_id.unwrap_or_default(),
                    )
                })
                .rev()
                .collect()
        }
    }

    async fn home_line_call(
        home: &SecretHome,
        line: &std::sync::Mutex<HomeLine>,
        route_key: &str,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, federation::OutboundError> {
        use base64::Engine as _;
        if route_key == "callosum" {
            assert_eq!(request["method"], "callosum.peer_keys_read", "{request}");
            let peers = match &line.lock().unwrap().home_pub {
                Some(public) => json!([{
                    "fingerprint": SC_MEMBER.strip_prefix("fed-computer:").unwrap(),
                    "key_record": {"keys": {"vault_transfer_x25519": {"pub": sc_hex(public)}}},
                }]),
                None => json!([]),
            };
            return Ok(json!({ "peers": peers }));
        }
        assert_eq!(route_key, format!("home:{SC_MEMBER}"));
        {
            let mut line = line.lock().unwrap();
            line.sent.push(request["params"].clone());
            if let Some(error) = line.always.clone() {
                return Err(error);
            }
            if let Some(canned) = line.canned.pop_front() {
                return canned;
            }
        }
        let method = request["method"].as_str().unwrap();
        let mut reply = match home
            .home
            .serve(HOME_ASKER, method, &request["params"])
            .await
        {
            federation::HomeAnswer::Reply(reply) => reply,
            federation::HomeAnswer::InvalidParams(detail) => {
                json!({"code":"invalid_params","message":detail})
            }
        };
        let mut line = line.lock().unwrap();
        line.replies.push(reply.clone());
        if line.drop_replies > 0 {
            line.drop_replies -= 1;
            return Err(federation::OutboundError::Unavailable(
                "the reply was lost".into(),
            ));
        }
        if line.corrupt_seal && reply["status"] == "sealed" {
            let b64 = base64::engine::general_purpose::STANDARD;
            let mut ciphertext = b64.decode(reply["ciphertext"].as_str().unwrap()).unwrap();
            *ciphertext.last_mut().unwrap() ^= 1;
            reply["ciphertext"] = json!(b64.encode(ciphertext));
        }
        Ok(reply)
    }

    fn sent_aad(params: &serde_json::Value) -> serde_json::Value {
        serde_json::from_str(params["aad"].as_str().expect("aad")).expect("aad JSON")
    }

    /// On a remote-role vault, AFT's and Cerebellum's `secret.use` look nothing up
    /// locally: each goes to the home as `federation.secret_use` under a fresh aad
    /// naming this vault, the home and this vault's own transfer key, and the home's
    /// answers come back in the local §15 shapes. The release is opened from the sealed
    /// reply; no request, reply or diagnostic row holds material, and a second release
    /// of the same secret writes no second diagnostic row.
    #[tokio::test]
    async fn a_remote_vault_forwards_secret_use_and_relays_the_release_it_opens() {
        let home = Arc::new(SecretHome::new(240, Some("self")).await);
        home.flow.deposit_both().await;
        let asker = AskingVault::new(241, true);
        let line = asker.attach(&home);
        let api = secret_golden("use.request.api_key");
        let login = secret_golden("use.request.site_login");

        let asked = asker.call(92, "secret.use", &api).await;
        assert_secret_reply_matches("use.result.approval_required", &asked);
        let statement = SecretHome::statement(&asked);
        assert_eq!(statement["v"], "ck-secret-use-statement/v2", "{statement}");
        assert_eq!(statement["member_id"], SC_MEMBER);
        assert_eq!(statement["asking_member_id"], HOME_ASKER);
        let approved = home.flow.approve(&asked, "permanent", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        let released = asker.call(92, "secret.use", &api).await;
        assert_secret_reply_matches("use.result.released.api_key", &released);
        assert_eq!(released["key_b64url"], sc_b64(b"sk-example"));
        assert_eq!(asker.call(92, "secret.use", &api).await, released);

        let asked = asker.call(93, "secret.use", &login).await;
        let approved = home.flow.approve(&asked, "hour", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        let released = asker.call(93, "secret.use", &login).await;
        assert_eq!(released["status"], "released", "{released}");
        assert_eq!(released["username"], "alice");
        assert_eq!(released["password"], "correct horse");
        assert!(released["totp"].is_string(), "{released}");

        // One fresh aad per sender call, in the documented field order, bound to this
        // vault, the home and this vault's own transfer key.
        let line = line.lock().unwrap();
        assert_eq!(line.sent.len(), 5);
        let (_, key_id) = credentials_core::kem::public_half(&home.asker_pem).unwrap();
        let mut nonces = std::collections::BTreeSet::new();
        for (params, sender, call) in line
            .sent
            .iter()
            .zip(
                ["aft", "aft", "aft", "cerebellum", "cerebellum"]
                    .into_iter()
                    .zip([&api, &api, &api, &login, &login]),
            )
            .map(|(params, (sender, call))| (params, sender, call))
        {
            assert_eq!(params["sender"], sender);
            assert_eq!(&params["call"], call);
            let aad_text = params["aad"].as_str().unwrap();
            assert!(aad_text.starts_with(r#"{"secret_name":"#), "{aad_text}");
            let aad = sent_aad(params);
            assert_eq!(
                aad.as_object().unwrap().keys().collect::<Vec<_>>(),
                [
                    "call_sha256",
                    "home",
                    "nonce",
                    "recipient_key_id",
                    "requester",
                    "secret_name"
                ]
            );
            assert_eq!(aad["secret_name"], call["name"]);
            assert_eq!(aad["requester"], HOME_ASKER);
            assert_eq!(aad["home"], SC_MEMBER);
            assert_eq!(aad["recipient_key_id"], key_id);
            assert_eq!(
                aad["call_sha256"],
                federation::ingress::secret_call_sha256(sender, call).unwrap()
            );
            let nonce = aad["nonce"].as_str().unwrap();
            assert!(credentials_core::federation::is_lower_hex_16_bytes(nonce));
            nonces.insert(nonce.to_string());
        }
        assert_eq!(nonces.len(), 5, "every sender call has its own nonce");

        // Material crosses only sealed, and this vault keeps none of it.
        let canaries = [sc_b64(b"sk-example"), "correct horse".to_string()];
        let wire = format!("{:?} {:?}", line.sent, line.replies);
        let rows = format!("{:?}", asker.store.recent_auth_events(1_000).unwrap());
        for canary in &canaries {
            assert!(
                !wire.contains(canary.as_str()),
                "{canary} crossed in the clear"
            );
            assert!(
                !rows.contains(canary.as_str()),
                "{canary} is in a diagnostic row"
            );
        }
        let api_subject = format!("secret|{}", api["name"].as_str().unwrap());
        let login_subject = format!("secret|{}", login["name"].as_str().unwrap());
        let row = |subject: &str, outcome: &str, module: &str| {
            (subject.to_string(), outcome.to_string(), module.to_string())
        };
        assert_eq!(
            asker.forward_rows(),
            [
                row(&api_subject, "approval_required", "aft"),
                row(&api_subject, "released", "aft"),
                row(&login_subject, "approval_required", "cerebellum"),
                row(&login_subject, "released", "cerebellum"),
            ]
        );
    }

    /// Basal's flow consent, flow run and revoke on a remote-role vault are the home's:
    /// the consent is a v2 flow statement naming this vault, the run is released
    /// sealed, and the revoke ends it. A request the home finds malformed answers the
    /// same `invalid_params` `Error` frame a local one does.
    #[tokio::test]
    async fn a_remote_vault_forwards_basals_flow_consent_run_and_revoke() {
        let home = Arc::new(SecretHome::new(242, Some("self")).await);
        home.flow.deposit_both().await;
        let asker = AskingVault::new(243, true);
        let line = asker.attach(&home);

        let asked = asker
            .call(94, "secret.request_flow_approval", &sf_install(false))
            .await;
        let statement = SecretHome::statement(&asked);
        assert_eq!(statement["v"], "ck-secret-flow-statement/v2", "{statement}");
        assert_eq!(statement["asking_member_id"], HOME_ASKER);
        let approved = home.flow.approve(&asked, "version", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        let released = asker.call(94, "secret.use", &sf_run(false)).await;
        assert_eq!(released["status"], "released", "{released}");
        assert_eq!(released["key_b64url"], sc_b64(b"sk-example"));
        assert_eq!(
            asker
                .call(
                    94,
                    "secret.revoke_flow_grants",
                    &json!({"flow_install_id":"install-A"})
                )
                .await,
            json!({"status":"revoked","grants":1})
        );
        assert_eq!(
            asker.call(94, "secret.use", &sf_run(false)).await,
            sh_not_found()
        );
        let (ty, body) = asker
            .reply(
                94,
                "secret.revoke_flow_grants",
                &json!({"flow_install_id":""}),
            )
            .await;
        assert_eq!(ty, FrameType::Error, "{body}");
        assert_eq!(body["code"], "invalid_params");

        let methods: Vec<_> = line
            .lock()
            .unwrap()
            .sent
            .iter()
            .map(|params| params.get("aad").is_some())
            .collect();
        // The two flow mutates carry basal's params unchanged, with no aad.
        assert_eq!(methods, [false, true, false, true, false]);
        let subject = format!("secret|{}", sf_run(false)["name"].as_str().unwrap());
        let outcomes: Vec<_> = asker
            .forward_rows()
            .into_iter()
            .map(|(subject, outcome, module)| {
                assert_eq!(module, "basal");
                (subject, outcome)
            })
            .collect();
        let unaddressed = "secret-use|unaddressed".to_string();
        assert_eq!(
            outcomes,
            [
                (subject.clone(), "approval_required".to_string()),
                (subject.clone(), "released".to_string()),
                (unaddressed.clone(), "revoked".to_string()),
                (subject, "not_found".to_string()),
                (unaddressed, "invalid_params".to_string()),
            ]
        );
    }

    /// A transport fault is retried with the very same aad bytes, so a release whose
    /// reply was lost after the home committed it is answered from the home's receipt
    /// with the identical sealed bytes and released once. The next sender call gets a
    /// new nonce, and the whole retry window is far inside the receipt's lifetime.
    #[tokio::test]
    async fn a_forwarded_secret_use_keeps_one_aad_across_transport_retries() {
        assert!(
            federation::outbound::SECRET_FORWARD_DEADLINE.as_millis()
                < credentials_core::store::SECRET_RELEASE_RECEIPT_LIFETIME_MS as u128
        );
        let home = Arc::new(SecretHome::new(244, Some("self")).await);
        home.flow.deposit_both().await;
        let asker = AskingVault::new(245, true);
        let line = asker.attach(&home);
        let api = secret_golden("use.request.api_key");
        let asked = asker.call(92, "secret.use", &api).await;
        home.flow.approve(&asked, "permanent", false).await;

        {
            let mut line = line.lock().unwrap();
            line.sent.clear();
            line.canned.extend([
                Err(federation::OutboundError::Unavailable("dropped".into())),
                Err(federation::OutboundError::Refused {
                    code: "fed_busy".into(),
                    message: "busy".into(),
                }),
            ]);
            line.drop_replies = 1;
        }
        let released = asker.call(92, "secret.use", &api).await;
        assert_eq!(released["key_b64url"], sc_b64(b"sk-example"));
        let next = asker.call(92, "secret.use", &api).await;
        assert_eq!(next, released);

        let line = line.lock().unwrap();
        // Two refused attempts, the attempt whose reply was lost, the retry that got
        // the receipt, then the next sender call.
        assert_eq!(line.sent.len(), 5, "{:?}", line.sent);
        for retry in &line.sent[1..4] {
            assert_eq!(retry, &line.sent[0], "a retry resends the same params");
        }
        assert_ne!(
            sent_aad(&line.sent[4])["nonce"],
            sent_aad(&line.sent[0])["nonce"],
            "a new sender call gets a new nonce"
        );
        let sealed: Vec<_> = line.replies.iter().skip(1).collect();
        assert_eq!(sealed.len(), 3);
        assert_eq!(
            sealed[0], sealed[1],
            "the retry is answered from the receipt"
        );
        assert_ne!(sealed[1], sealed[2], "a new nonce is sealed afresh");
        let releases = home
            .flow
            .store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.op == "secret_first_release")
            .count();
        assert_eq!(
            releases, 1,
            "a permanent grant audits its first release once"
        );
    }

    /// A sealed reply that will not open over the aad this vault sent, with its own
    /// key and the home's announced key, is `remote_seal_invalid` and releases nothing.
    #[tokio::test]
    async fn a_forwarded_release_that_will_not_open_releases_nothing() {
        let home = Arc::new(SecretHome::new(246, Some("self")).await);
        home.flow.deposit_both().await;
        let asker = AskingVault::new(247, true);
        let line = asker.attach(&home);
        let api = secret_golden("use.request.api_key");
        let asked = asker.call(92, "secret.use", &api).await;
        home.flow.approve(&asked, "permanent", false).await;
        let seal_invalid = json!({"error":{"code":"remote_seal_invalid","class":"permanent"}});

        line.lock().unwrap().corrupt_seal = true;
        assert_eq!(asker.call(92, "secret.use", &api).await, seal_invalid);
        {
            let mut line = line.lock().unwrap();
            line.corrupt_seal = false;
            // Another key announced for the home: the reply was not sealed by it.
            line.home_pub = Some(
                credentials_core::kem::public_half(&credentials_core::kem::pem_from_scalar(
                    &[5; 32],
                ))
                .unwrap()
                .0,
            );
        }
        assert_eq!(asker.call(92, "secret.use", &api).await, seal_invalid);
        let outcomes: Vec<_> = asker
            .store
            .recent_auth_events(1_000)
            .unwrap()
            .into_iter()
            .rev()
            .filter(|row| row.kind == "secret_forward")
            .map(|row| (row.detail.unwrap_or_default(), row.repeat_count))
            .collect();
        assert_eq!(
            outcomes,
            [
                ("approval_required".into(), 1),
                ("remote_seal_invalid".into(), 2),
            ]
        );
    }

    /// Transport and setup faults answer the codes a remote read answers, and a home
    /// refusal is relayed as the same body a local refusal is.
    #[tokio::test]
    async fn forwarding_faults_answer_the_remote_read_codes() {
        let home = Arc::new(SecretHome::new(248, Some("self")).await);
        let asker = AskingVault::new(249, true);
        let line = asker.attach(&home);
        let api = secret_golden("use.request.api_key");
        let refusal = |code: &str, class: &str, remedy: Option<&str>| {
            let mut error = json!({"code": code, "class": class});
            if let Some(member) = remedy {
                error["remedy_member"] = json!(member);
            }
            json!({ "error": error })
        };

        // The home holds no such secret: its uniform not_found, byte for byte.
        assert_eq!(asker.call(92, "secret.use", &api).await, sh_not_found());
        line.lock().unwrap().always = Some(federation::OutboundError::Refused {
            code: "fed_not_exposed".into(),
            message: "not exposed".into(),
        });
        assert_eq!(
            asker.call(92, "secret.use", &api).await,
            refusal("federation_setup_invalid", "permanent", None)
        );
        line.lock().unwrap().always =
            Some(federation::OutboundError::Unavailable("unreachable".into()));
        assert_eq!(
            asker.call(92, "secret.use", &api).await,
            refusal("home_unreachable", "transient", None)
        );
        {
            let mut line = line.lock().unwrap();
            line.always = None;
            line.home_pub = None;
        }
        assert_eq!(
            asker.call(92, "secret.use", &api).await,
            refusal("remote_setup_incomplete", "permanent", Some(SC_MEMBER))
        );

        let keyless = AskingVault::new(250, false);
        let keyless_line = keyless.attach(&home);
        assert_eq!(
            keyless.call(92, "secret.use", &api).await,
            refusal("transfer_key_missing", "permanent", Some(HOME_ASKER))
        );
        assert!(keyless_line.lock().unwrap().sent.is_empty());
    }

    /// The role is read on every call. A vault whose setting names a member while it
    /// has no self id refuses `remote_setup_incomplete` and forwards nothing, and a
    /// caller that is not a sender is refused before any forwarding.
    #[tokio::test]
    async fn secret_calls_are_forwarded_only_for_an_admitted_sender_on_a_remote_vault() {
        let home = Arc::new(SecretHome::new(251, Some("self")).await);
        let asker = AskingVault::new(252, true);
        let line = asker.attach(&home);
        let api = secret_golden("use.request.api_key");
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        for (method, params) in [
            ("secret.use", &api),
            ("secret.request_flow_approval", &sf_install(false)),
            (
                "secret.revoke_flow_grants",
                &json!({"flow_install_id":"install-A"}),
            ),
        ] {
            let (ty, body) =
                routed_reply(&asker.surface, &asker.admin, 95, method, params.clone()).await;
            assert_eq!(
                (ty, body),
                (FrameType::Response, not_found.clone()),
                "{method}"
            );
        }
        // AFT may not drive basal's flow ops.
        let (ty, body) = routed_reply(
            &asker.surface,
            &asker.admin,
            92,
            "secret.revoke_flow_grants",
            json!({"flow_install_id":"install-A"}),
        )
        .await;
        assert_eq!((ty, body), (FrameType::Response, not_found.clone()));
        assert!(line.lock().unwrap().sent.is_empty());
        assert!(asker.forward_rows().is_empty());

        let (surface, admin, store) = scoped_rig(253);
        store
            .set_secret_home_audited(Some(SC_MEMBER), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        admin.record_bind_at(
            92,
            1,
            subc_protocol::Principal::Reserved {
                module_id: "aft".into(),
            },
            "harness:sender",
        );
        assert_eq!(
            routed_json(&surface, &admin, 92, "secret.use", api).await,
            json!({"result":{"error":{"code":"remote_setup_incomplete","class":"permanent"}}})
        );
    }

    /// The federation ops answer the uniform not_found code and class on every
    /// non-federation channel. Watches use Error so Callosum relays the refusal.
    #[tokio::test]
    async fn the_federation_ops_are_not_found_everywhere_else() {
        let (surface, admin, store, routes) = granted_scoped_rig(193, "callosum");
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        let ops = federation::ingress::FEDERATION_OPS;
        let watch_not_found = serde_json::to_vec(
            &json!({"code":"not_found","message":"not found","detail":{"class":"permanent"}}),
        )
        .unwrap();
        // Gate off: callosum's own route, a forwarded route, another module, direct.
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            91,
            1,
            "callosum",
            "callosum-self",
        )
        .await;
        bind_reserved_route(&surface, &admin, &routes, 92, 1, "callosum", MEMBER_HARNESS).await;
        bind_reserved_route(&surface, &admin, &routes, 93, 1, "broca", "").await;
        admin.record_bind_at(94, 1, subc_protocol::Principal::Direct, "");
        for channel in [91, 92, 93, 94] {
            for op in ops {
                let reply = routed_reply(&surface, &admin, channel, op, json!({})).await;
                let expected = if matches!(op, federation::ingress::OP_MANIFEST_WATCH) {
                    (FrameType::Error, watch_not_found.clone())
                } else {
                    (FrameType::Response, not_found.clone())
                };
                assert_eq!(reply, expected, "gate off, channel {channel}, {op}");
            }
        }
        // Gate on: callosum-self, holding read grants covering the id, still gets
        // not_found for the federation ops.
        set_member_mapping(&store, true);
        for op in ops {
            let params = json!({ "credential_id": FORWARDED_TEST_ID });
            let reply = routed_reply(&surface, &admin, 91, op, params).await;
            let expected = if matches!(op, federation::ingress::OP_MANIFEST_WATCH) {
                (FrameType::Error, watch_not_found.clone())
            } else {
                (FrameType::Response, not_found.clone())
            };
            assert_eq!(reply, expected, "gate on, callosum-self, {op}");
        }
    }

    #[tokio::test]
    async fn retired_federation_methods_are_unknown_except_on_refused_routes() {
        let (surface, admin, store, routes) = granted_scoped_rig(195, "callosum");
        bind_reserved_route(&surface, &admin, &routes, 97, 1, "callosum", MEMBER_HARNESS).await;
        bind_reserved_route(&surface, &admin, &routes, 98, 1, "broca", "").await;
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            99,
            1,
            "callosum",
            "fed-misspelled",
        )
        .await;
        set_member_mapping(&store, true);
        assert!(matches!(
            admin.route_caller(97),
            federation::RouteCaller::Member(_)
        ));
        assert!(matches!(
            admin.route_caller(98),
            federation::RouteCaller::Principal(_)
        ));
        assert!(matches!(
            admin.route_caller(99),
            federation::RouteCaller::Refused
        ));
        let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
        for method in [
            "federation.remote_watch",
            "federation.manifest_report_active",
        ] {
            assert!(!federation::is_federation_op(method));
            for channel in [97, 98, 99] {
                let reply = routed_reply(&surface, &admin, channel, method, json!({})).await;
                if channel == 99 {
                    assert_eq!(reply, (FrameType::Response, not_found.clone()));
                } else {
                    assert_eq!(reply.0, FrameType::Error);
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&reply.1).unwrap(),
                        json!({"code":"unknown_method","message":format!("unknown method '{method}'")})
                    );
                }
            }
        }
        assert_eq!(
            routed_reply(&surface, &admin, 97, "federation.unlisted", json!({})).await,
            (FrameType::Response, not_found)
        );
    }

    /// The gate is read on every decision: switching it changes the same bound route's
    /// caller at once, with no restart and no rebind.
    #[tokio::test]
    async fn toggling_the_gate_takes_effect_without_a_restart() {
        let (surface, admin, store, routes) = granted_scoped_rig(194, "callosum");
        bind_reserved_route(&surface, &admin, &routes, 95, 1, "callosum", "opencode").await;
        bind_reserved_route(&surface, &admin, &routes, 96, 1, "callosum", MEMBER_HARNESS).await;
        assert_reads_granted_credential(&surface, &admin, 95, "gate off").await;
        assert_eq!(
            admin.route_caller(96),
            federation::RouteCaller::Principal(federation::ingress::ScopedCaller::hand_only(None))
        );
        set_member_mapping(&store, true);
        assert_eq!(admin.route_caller(95), federation::RouteCaller::Refused);
        assert_eq!(
            admin.route_caller(96),
            federation::RouteCaller::Member(MEMBER_HARNESS.to_string())
        );
        set_member_mapping(&store, false);
        assert_reads_granted_credential(&surface, &admin, 95, "gate off again").await;
        assert_eq!(
            admin.route_caller(96),
            federation::RouteCaller::Principal(federation::ingress::ScopedCaller::hand_only(None))
        );
    }

    // -----------------------------------------------------------------------------
    // The transfer-key fence on the read surface
    // -----------------------------------------------------------------------------

    #[tokio::test]
    async fn login_sharing_startup_applies_invalid_off_before_returning_any_surface() {
        let root = TestTempDir::new(format!("login-sharing-start-{}", std::process::id()));
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        credentials_core::resolver::bootstrap(&credentials_core::resolver::ResolverConfig {
            data_dir: data_dir.clone(),
            source: credentials_core::resolver::KeySource::OperatorPath { path: key_path },
        })
        .unwrap();
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let ack: ModuleHelloAckBody = serde_json::from_value(json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": [],
            "storage": serde_json::to_value(descriptor).unwrap(),
        }))
        .unwrap();
        let path = root.join("claustrum.jsonc");
        for (bytes, enabled) in [
            ("invalid-config", false),
            (r#"{"login_sharing":true}"#, true),
            ("invalid-config", false),
        ] {
            std::fs::write(&path, bytes).unwrap();
            let (surface, admin, poll, _) =
                build_surface(&ack, credentials_core::MODULE_ID, path.clone())
                    .await
                    .unwrap();
            assert_eq!(surface.store().login_sharing().unwrap(), enabled);
            let wanted = [credentials_core::federation::VaultSharingMember {
                member_id: "fed-computer:00000000000000000000000000000001".into(),
                pairing_id: "pair".into(),
            }];
            assert_eq!(
                surface
                    .store()
                    .reconcile_vault_sharing_audited(&wanted)
                    .unwrap(),
                if enabled { (2, 0) } else { (0, 0) }
            );
            assert_eq!(
                surface.store().list_member_grants().unwrap().len(),
                if enabled { 2 } else { 0 }
            );
            drop((surface, admin, poll));
        }
    }

    #[tokio::test]
    async fn daemon_start_creates_the_deposit_key_once_across_restarts() {
        let root = TestTempDir::new(format!("secret-start-{}", std::process::id()));
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        credentials_core::resolver::bootstrap(&credentials_core::resolver::ResolverConfig {
            data_dir: data_dir.clone(),
            source: credentials_core::resolver::KeySource::OperatorPath { path: key_path },
        })
        .expect("bootstrap operator key outside vault");
        let db_path = data_dir.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_string_lossy().into_owned(),
            },
        };
        let ack: ModuleHelloAckBody = serde_json::from_value(json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": [], "subc_capabilities": [],
            "storage": serde_json::to_value(descriptor).unwrap(),
        }))
        .unwrap();
        let mut first_envelope = None;
        for _ in 0..2 {
            let (surface, admin, poll, _) = build_surface(
                &ack,
                credentials_core::MODULE_ID,
                root.join("claustrum.jsonc"),
            )
            .await
            .expect("daemon start");
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let (state, blob): (String, Vec<u8>) = conn.query_row(
                "SELECT state, envelope FROM credentials WHERE credential_id = 'kem:secret-deposit:1'", [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap();
            assert_eq!(state, "active");
            if let Some(first) = &first_envelope {
                assert_eq!(&blob, first);
            } else {
                first_envelope = Some(blob);
            }
            assert_eq!(conn.query_row("SELECT count(*) FROM audit_log WHERE op = 'secret_deposit_key_create' AND actor = 'vault' AND credential_id = 'kem:secret-deposit:1'", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
            drop((conn, surface, admin, poll));
        }
    }

    #[tokio::test]
    async fn deposit_key_is_not_found_on_credential_ops_and_absent_from_list_and_watch() {
        use base64::Engine as _;
        use credentials_core::agent_secret::DEPOSIT_KEY_ID;
        let (surface, store, db_path, _root) = tmp_surface_with_store(194);
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
        let key = MasterKey::from_bytes([194; MASTER_KEY_LEN]);
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            credentials_core::admin_auth::AdminMacKey::derive(&key),
            credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap(),
            key.key_id(),
        ));
        let routes = Arc::new(RouteEpochs::default());
        let control = "kem:control";
        let pem = credentials_core::kem::generate_key().unwrap();
        store
            .create(
                control,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        // Seed grants and a handle directly: persisted authority must not bypass the fence.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        for id in [control, DEPOSIT_KEY_ID] {
            for operation in ["read", "list", "sign", "open", "seal"] {
                conn.execute("INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) VALUES ('reserved', 'callosum', 'exact', ?1, ?2, 0)", rusqlite::params![id, operation]).unwrap();
            }
        }
        let handle = credentials_core::store::mint_handle().unwrap();
        conn.execute("INSERT INTO handles (handle_hash, credential_id, created_at_ms, revoked) VALUES (?1, ?2, 0, 0)", rusqlite::params![handle.hash, DEPOSIT_KEY_ID]).unwrap();
        let control_handle = mint_test_handle(&store, control);
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            102,
            1,
            "callosum",
            "callosum-self",
        )
        .await;
        let principal = subc_protocol::Principal::Reserved {
            module_id: "callosum".into(),
        };
        let watch_params = serde_json::from_value(json!({})).unwrap();
        let before = surface
            .watch_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &watch_params,
            )
            .unwrap();
        store.ensure_secret_deposit_key().unwrap();
        assert_eq!(
            surface
                .watch_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &watch_params
                )
                .unwrap(),
            before,
            "neither rows nor held-key digest reveal the deposit key"
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        let unknown_handle = credentials_core::store::mint_handle().unwrap().raw;
        for method in [
            OP_GET,
            OP_GET_SCOPED,
            OP_STATUS,
            OP_PUBLIC_KEY,
            OP_SIGN,
            OP_OPEN,
            OP_SEAL,
            OP_REPORT_AUTH_FAILURE,
        ] {
            let mut fields = json!({});
            if method == OP_SIGN {
                fields["payload_b64"] = json!("eA==");
            }
            if method == OP_OPEN {
                fields["enc_b64"] = json!(b64.encode([0u8; 32]));
                fields["ciphertext_b64"] = json!(b64.encode([0u8; 32]));
                fields["info_b64"] = json!("eA==");
                fields["aad_b64"] = json!("");
            }
            if method == OP_SEAL {
                fields["recipient_public_key_b64"] = json!(b64.encode([9u8; 32]));
                fields["plaintext_b64"] = json!("eA==");
                fields["info_b64"] = json!("eA==");
                fields["aad_b64"] = json!("");
            }
            if method == OP_REPORT_AUTH_FAILURE {
                fields["record_version"] = json!(1);
                fields["provider_status"] = json!(401);
            }
            for address_key in ["credential_id", "handle"] {
                if (method == OP_GET && address_key != "handle")
                    || (matches!(method, OP_GET_SCOPED | OP_OPEN | OP_SEAL)
                        && address_key != "credential_id")
                {
                    continue;
                }
                let mut params = fields.clone();
                let mut unknown = fields.clone();
                if address_key == "handle" {
                    params[address_key] = json!(handle.raw);
                    unknown[address_key] = json!(unknown_handle);
                } else {
                    params[address_key] = json!(DEPOSIT_KEY_ID);
                    unknown[address_key] = json!("kem:unknown");
                }
                let reply = routed_reply(&surface, &admin, 102, method, params).await;
                let unknown_reply = routed_reply(&surface, &admin, 102, method, unknown).await;
                assert_eq!(reply, unknown_reply, "{method} by {address_key}: a fenced key must be indistinguishable from an unknown address");
                let body: serde_json::Value = serde_json::from_slice(&reply.1).unwrap();
                if method == OP_STATUS {
                    assert_eq!(body["result"]["last_error_code"], "not_found");
                    assert_eq!(body["result"]["ready"], false);
                } else {
                    assert_eq!(
                        body["result"]["error"],
                        json!({"code":"not_found","class":"permanent"}),
                        "{method}: {body}"
                    );
                }
            }
        }
        assert_eq!(
            store.meta(DEPOSIT_KEY_ID).unwrap().state,
            RecordState::Active
        );
        let list = routed_json(&surface, &admin, 102, OP_LIST_SCOPED, json!({})).await;
        assert!(!list.to_string().contains(DEPOSIT_KEY_ID));
        assert!(list.to_string().contains(control));
        let control_key = routed_json(
            &surface,
            &admin,
            102,
            OP_PUBLIC_KEY,
            json!({"credential_id":control}),
        )
        .await;
        assert_eq!(control_key["result"]["algorithm"], "x25519");
        let control_status = routed_json(
            &surface,
            &admin,
            102,
            OP_STATUS,
            json!({"credential_id":control}),
        )
        .await;
        assert_eq!(control_status["result"]["ready"], true);
        store
            .overwrite_unconditional_audited(
                control,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    credentials_core::kem::generate_key().unwrap().into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        assert_ne!(
            surface
                .watch_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &watch_params
                )
                .unwrap(),
            before,
            "the watch still observes a normal key's version change"
        );
        let control_get = routed_json(
            &surface,
            &admin,
            102,
            OP_GET,
            json!({"handle":control_handle}),
        )
        .await;
        assert_eq!(
            control_get["result"]["error"],
            json!({"code":"kind_not_gettable","class":"permanent"})
        );
    }

    #[tokio::test]
    async fn vault_transfer_key_cannot_seal_even_with_a_persisted_exact_grant() {
        use base64::Engine as _;
        use credentials_core::federation::VAULT_TRANSFER_ID;
        let (surface, store, db_path, _root) = tmp_surface_with_store(194);
        federation::transfer::ensure_transfer_key(&store, "test").unwrap();
        const CONTROL: &str = "kem:seal-control";
        let pem = credentials_core::kem::generate_key().unwrap();
        let (public, _) = credentials_core::kem::public_half(&pem).unwrap();
        store
            .create(
                CONTROL,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        for (connection, module) in [(1, "callosum"), (2, "broca")] {
            assert!(matches!(
                store.create_read_grant_audited(
                    "reserved",
                    module,
                    SelectorKind::Exact,
                    VAULT_TRANSFER_ID,
                    GrantOperation::Seal,
                    AuditCtx::admin(AuditOp::GrantCreate),
                ),
                Err(credentials_core::store::StoreOpError::TransferKeyReserved)
            ));
            // A grant left by an older database must not turn the vault into a
            // caller-directed sealing oracle for this key.
            for id in [VAULT_TRANSFER_ID, CONTROL] {
                conn.execute("INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) VALUES ('reserved', ?1, 'exact', ?2, 'seal', 0)", rusqlite::params![module, id]).unwrap();
            }
            let caller = federation::ingress::ScopedCaller::hand_only(Some(
                subc_protocol::Principal::Reserved {
                    module_id: module.into(),
                },
            ));
            let params = |id| {
                serde_json::from_value(json!({
                    "credential_id": id, "recipient_public_key_b64": b64.encode(&public),
                    "plaintext_b64": b64.encode(b"test"), "info_b64": "", "aad_b64": "",
                }))
                .unwrap()
            };
            assert!(surface
                .seal(connection, &caller, &params(CONTROL))
                .await
                .is_ok());
            assert_eq!(
                surface
                    .seal(connection, &caller, &params(VAULT_TRANSFER_ID))
                    .await
                    .unwrap_err(),
                read_surface::ReadError::NotFound
            );
        }
    }

    /// The store fences grants that NAME the transfer key, but nothing stops an
    /// operator putting the key in a category and granting the category. The read
    /// surface must still refuse every op but callosum's public-key announce.
    #[tokio::test]
    async fn a_category_grant_over_the_transfer_key_reaches_nothing_but_the_announce() {
        use base64::Engine as _;
        use credentials_core::federation::VAULT_TRANSFER_ID;
        let (surface, admin, store, routes) = granted_scoped_rig(195, "broca");
        let pem = credentials_core::kem::generate_key().expect("transfer key");
        store
            .create_audited(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("transfer init");
        store
            .set_categories_audited(
                VAULT_TRANSFER_ID,
                credentials_core::store::SetCategoryMode::Set,
                &["federation-keys".to_string()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .expect("the store lets the key into a category");
        // The store refuses some operations by category on its own (`seal` names one
        // KEM key, so it takes only an exact selector); whatever it admits, the read
        // surface must still refuse. `read` and `list` by category are admitted.
        let mut admitted = Vec::new();
        for module in ["broca", "callosum"] {
            for operation in [
                GrantOperation::Open,
                GrantOperation::Seal,
                GrantOperation::Read,
                GrantOperation::List,
            ] {
                if store
                    .create_read_grant_audited(
                        "reserved",
                        module,
                        SelectorKind::Category,
                        "federation-keys",
                        operation,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .is_ok()
                {
                    admitted.push((module, operation));
                }
            }
        }
        for module in ["broca", "callosum"] {
            assert!(
                admitted.contains(&(module, GrantOperation::Read)),
                "{admitted:?}"
            );
            assert!(
                admitted.contains(&(module, GrantOperation::List)),
                "{admitted:?}"
            );
        }
        bind_reserved_route(&surface, &admin, &routes, 100, 1, "broca", "").await;
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            101,
            1,
            "callosum",
            "callosum-self",
        )
        .await;

        let b64 = base64::engine::general_purpose::STANDARD;
        for channel in [100u16, 101] {
            let get = routed_json(
                &surface,
                &admin,
                channel,
                OP_GET_SCOPED,
                json!({ "credential_id": VAULT_TRANSFER_ID }),
            )
            .await;
            assert_scoped_not_found(&get);
            let open = routed_json(
                &surface,
                &admin,
                channel,
                OP_OPEN,
                json!({
                    "credential_id": VAULT_TRANSFER_ID,
                    "enc_b64": b64.encode([0u8; 32]),
                    "ciphertext_b64": b64.encode([0u8; 32]),
                    "info_b64": b64.encode(b"any"),
                    "aad_b64": "",
                }),
            )
            .await;
            assert_eq!(open["result"]["error"]["code"], "not_found", "{open}");
            let seal = routed_json(
                &surface,
                &admin,
                channel,
                OP_SEAL,
                json!({
                    "credential_id": VAULT_TRANSFER_ID,
                    "recipient_public_key_b64": b64.encode([9u8; 32]),
                    "plaintext_b64": b64.encode(b"x"),
                    "info_b64": b64.encode(b"any"),
                    "aad_b64": "",
                }),
            )
            .await;
            assert_eq!(seal["result"]["error"]["code"], "not_found", "{seal}");
            let list = routed_json(&surface, &admin, channel, OP_LIST_SCOPED, json!({})).await;
            assert!(
                !list.to_string().contains(VAULT_TRANSFER_ID),
                "the key is left out of the list: {list}"
            );
        }
        // The announce: public_key answers for callosum only.
        let broca_key = routed_json(
            &surface,
            &admin,
            100,
            OP_PUBLIC_KEY,
            json!({ "credential_id": VAULT_TRANSFER_ID }),
        )
        .await;
        assert_eq!(
            broca_key["result"]["error"]["code"], "not_found",
            "{broca_key}"
        );
        let callosum_key = routed_json(
            &surface,
            &admin,
            101,
            OP_PUBLIC_KEY,
            json!({ "credential_id": VAULT_TRANSFER_ID }),
        )
        .await;
        assert_eq!(
            callosum_key["result"]["algorithm"], "x25519",
            "{callosum_key}"
        );
        // Callosum brackets that read with `credential.status` to pin the version, so
        // status must answer callosum too, and still answer no one else.
        let broca_status = routed_json(
            &surface,
            &admin,
            100,
            OP_STATUS,
            json!({ "credential_id": VAULT_TRANSFER_ID }),
        )
        .await;
        assert_eq!(broca_status["result"]["ready"], false, "{broca_status}");
        assert!(
            broca_status["result"]["record_version"].is_null(),
            "{broca_status}"
        );
        let callosum_status = routed_json(
            &surface,
            &admin,
            101,
            OP_STATUS,
            json!({ "credential_id": VAULT_TRANSFER_ID }),
        )
        .await;
        assert_eq!(
            callosum_status["result"]["ready"], true,
            "{callosum_status}"
        );
        assert_eq!(
            callosum_status["result"]["record_version"], 1,
            "{callosum_status}"
        );
    }

    /// A handle to the transfer key minted before the store refused such handles is
    /// fenced on every handle arm: get, status and the report arm.
    #[tokio::test]
    async fn a_pre_existing_transfer_key_handle_is_not_found_on_every_handle_arm() {
        use credentials_core::federation::VAULT_TRANSFER_ID;
        let (surface, store, db_path, _root) = tmp_surface_with_store(196);
        let pem = credentials_core::kem::generate_key().expect("transfer key");
        store
            .create_audited(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("transfer init");
        // The store refuses to mint it now, so the old row is written directly.
        let handle = credentials_core::store::mint_handle().expect("mint");
        rusqlite::Connection::open(&db_path)
            .expect("open db")
            .execute(
                "INSERT INTO handles (handle_hash, credential_id, created_at_ms, revoked) \
                 VALUES (?1, ?2, 0, 0)",
                rusqlite::params![handle.hash, VAULT_TRANSFER_ID],
            )
            .expect("insert a pre-existing handle");

        let unknown = credentials_core::store::mint_handle().expect("mint").raw;
        let get = serde_json::to_value(
            surface
                .get(
                    1,
                    &GetParams {
                        handle: handle.raw.clone(),
                        min_ttl_ms: None,
                        force_refresh: false,
                    },
                )
                .await,
        )
        .unwrap();
        assert_eq!(get["error"]["code"], "not_found", "{get}");
        let status = |h: String| {
            let surface = Arc::clone(&surface);
            async move {
                let params: StatusParams = serde_json::from_value(json!({ "handle": h })).unwrap();
                serde_json::to_value(
                    surface
                        .status(
                            1,
                            &crate::federation::ingress::ScopedCaller::hand_only(None),
                            &params,
                        )
                        .await,
                )
                .unwrap()
            }
        };
        assert_eq!(
            status(handle.raw.clone()).await,
            status(unknown.clone()).await,
            "status answers as for an unknown handle"
        );
        let report: ReportAuthFailureParams = serde_json::from_value(json!({
            "handle": handle.raw,
            "provider_status": 401,
            "record_version": 1,
        }))
        .unwrap();
        assert_eq!(
            surface
                .report_auth_failure(
                    1,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &report
                )
                .await,
            Err(read_surface::ReadError::NotFound)
        );
        assert_eq!(
            store.meta(VAULT_TRANSFER_ID).expect("meta").state,
            RecordState::Active,
            "the report latched nothing"
        );
    }

    // -----------------------------------------------------------------------------
    // Isolation and the projection's adapter coverage
    // -----------------------------------------------------------------------------

    /// A federation op whose callosum lookup never answers must not hold up the frame
    /// loop or the control lane: `handle_frame` returns at once, a ping is answered
    /// while the op is pending, and the op ends inside the home's budget.
    #[tokio::test]
    async fn no_outbound_wait_runs_on_the_frame_loop_or_the_control_lane() {
        let (surface, admin, store, routes) = granted_scoped_rig(197, "callosum");
        set_member_mapping(&store, true);
        bind_reserved_route(
            &surface,
            &admin,
            &routes,
            110,
            1,
            "callosum",
            MEMBER_HARNESS,
        )
        .await;
        // A subc endpoint that accepts the TCP connection and never completes the
        // handshake: every outbound call stalls until its own deadline.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let root = TestTempDir::new(format!("ck-fed-isolation-{}", std::process::id()));
        let connection = root.join("subc-connection.json");
        subc_transport::connection_file::write_atomic(
            &connection,
            &subc_transport::ConnectionInfo {
                schema: subc_transport::connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![subc_transport::Endpoint {
                    host: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: vec![7u8; 32],
                daemon_id: [3u8; 16],
                pid: std::process::id(),
                daemon_ver: "stalled".into(),
            },
        )
        .expect("connection file");
        assert!(admin
            .home()
            .attach_outbound(federation::OutboundClient::for_daemon(
                &connection,
                "claustrum",
                None
            )));

        let (control_tx, mut control_rx) = mpsc::channel::<Frame>(4);
        let (route_tx, mut route_rx) = mpsc::channel::<Frame>(4);
        let egress = Egress {
            control: control_tx,
            route: route_tx,
        };
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            110,
            1,
            7,
            serde_json::to_vec(&json!({
                "method": federation::ingress::OP_REMOTE_TOKEN,
                "params": { "aad": "{}" },
            }))
            .unwrap(),
        )
        .unwrap();
        let started = std::time::Instant::now();
        assert!(handle_frame(request, &egress, &surface, &admin, &routes)
            .await
            .unwrap());
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "the frame loop moved on at once: {:?}",
            started.elapsed()
        );
        let ping = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Ping,
            control_flags(),
            0,
            0,
            9,
            Vec::new(),
        )
        .unwrap();
        assert!(handle_frame(ping, &egress, &surface, &admin, &routes)
            .await
            .unwrap());
        let pong = tokio::time::timeout(std::time::Duration::from_millis(200), control_rx.recv())
            .await
            .expect("the control lane answers while the op is pending")
            .expect("pong");
        assert_eq!(pong.header.ty, FrameType::Pong);
        assert!(route_rx.try_recv().is_err(), "the op is still pending");

        let reply = tokio::time::timeout(std::time::Duration::from_secs(3), route_rx.recv())
            .await
            .expect("the op ends inside the home's budget")
            .expect("reply");
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            body["result"]["error"]["code"], "home_unavailable",
            "{body}"
        );
        drop(listener);
    }

    /// Every adapter the daemon registers is covered by the access-token projection:
    /// a record whose payload is its own refresh component is refused for each, and
    /// the canonical shape is served, so a new adapter cannot ship unexamined.
    #[test]
    fn the_projection_refuses_a_refresh_component_payload_for_every_registered_adapter() {
        let adapters = registered_refresh_adapters(PathBuf::new());
        assert!(!adapters.is_empty());
        for adapter in adapters {
            let name = adapter.name();
            let record = |access: &str, refresh: &str, payload: &str| {
                VaultRecord::new_oauth(
                    "opencode",
                    name,
                    OAuthCredential {
                        access_token: access.to_string().into(),
                        refresh_token: refresh.to_string().into(),
                        expires_at_ms: None,
                        token_url: "https://token.test".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: vec![],
                    },
                    payload.as_bytes().to_vec(),
                )
            };
            assert_eq!(
                federation::ingress::project_access_token(&record("tok", "ref", "tok")),
                Some("tok"),
                "{name}: the canonical shape is served"
            );
            assert_eq!(
                federation::ingress::project_access_token(&record("tok", "ref", "ref")),
                None,
                "{name}: a payload that is the refresh token is refused"
            );
            assert_eq!(
                federation::ingress::project_access_token(&record("ref", "ref", "ref")),
                None,
                "{name}: an access token equal to the refresh token is refused"
            );
            assert_eq!(
                federation::ingress::project_access_token(&record("seg", "seg|rest", "seg")),
                None,
                "{name}: an access token equal to the refresh token's first segment is refused"
            );
        }
    }

    #[tokio::test]
    async fn list_scoped_records_list_first_use_even_when_the_caller_also_holds_read() {
        // A principal holding `read` on one credential and `list` on another. When the
        // first-use operation was chosen from the caller's GRANTS, its first use of the
        // `list` grant recorded `read`, a row it already had, so the vault's own record
        // could not show the new grant in use. Choosing from the returned ROWS
        // records each authority that actually disclosed a row.
        let (surface, admin, store) = scoped_rig(97);
        for id in ["apikey:zai", "apikey:deepseek"] {
            store
                .create(
                    id,
                    &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
                )
                .expect("create credential");
        }
        for (selector, operation) in [
            ("apikey:zai", GrantOperation::Read),
            ("apikey:deepseek", GrantOperation::List),
        ] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "router",
                    SelectorKind::Exact,
                    selector,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
        admin.record_bind(
            97,
            subc_protocol::Principal::Reserved {
                module_id: "router".into(),
            },
        );
        let first_uses = || {
            let mut details: Vec<String> = store
                .recent_auth_events(100)
                .unwrap()
                .into_iter()
                .filter(|event| {
                    event.credential_id == OP_LIST_SCOPED
                        && event.principal_id.as_deref() == Some("router")
                })
                .filter_map(|event| event.detail)
                .collect();
            details.sort();
            details
        };
        let listed = scoped_route_request(&surface, &admin, 97, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(listed["result"]["credentials"].as_array().unwrap().len(), 2);
        assert_eq!(first_uses(), ["list", "read"]);
        // Still idempotent: a second enumeration adds nothing.
        scoped_route_request(&surface, &admin, 97, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(first_uses(), ["list", "read"]);
    }

    #[tokio::test]
    async fn list_scoped_never_grows_the_audit_chain_and_records_first_use_once_per_principal() {
        let (surface, admin, store) = scoped_rig(94);
        store
            .create(
                "apikey:zai",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create classified credential");
        store
            .create_read_grant_audited(
                "reserved",
                "consumer",
                SelectorKind::Category,
                "llm-provider",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "consumer",
                SelectorKind::Exact,
                "apikey:zai",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        admin.record_bind(
            94,
            subc_protocol::Principal::Reserved {
                module_id: "consumer".into(),
            },
        );
        let audit_count = store.read_audit(None).unwrap().len();
        let event_count = store.recent_auth_events(100).unwrap().len();
        let listed = scoped_route_request(&surface, &admin, 94, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(listed["result"]["grants"], 2);
        assert_eq!(
            listed["result"]["grant_tuples"].as_array().unwrap().len(),
            2
        );
        let row = listed["result"]["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "apikey:zai")
            .expect("classified row");
        assert_eq!(row["id"], "apikey:zai");
        assert_eq!(row["categories"], json!(["llm-provider", "web-search"]));
        assert_eq!(row["operations"], json!(["read", "sign"]));
        assert!(listed["result"]["view"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        // THE AUDIT CHAIN MUST NOT GROW ON A READ. It is untrimmable and HMAC-linked, so
        // a row per enumeration would make it grow with traffic forever. Unchanged.
        assert_eq!(store.read_audit(None).unwrap().len(), audit_count);

        // `auth_events` IS THE OPPOSITE CASE AND USED TO BE SILENT TOO, which cost the
        // insula seat a debugging session on 2026-09-20: a REFUSAL wrote a row and a
        // SUCCESS wrote nothing, so an operator reading this table got the same empty
        // answer for "the consumer is working" and "the consumer never called". I
        // offered exactly that reading as evidence before noticing it could not answer.
        //
        // It is bounded and trimmable, and first use is IDEMPOTENT -- one row ever per
        // (subject, principal, operation), not one per call. That distinction is what
        // makes this safe: every list_scoped row shares one 64-entry ring keyed on the
        // literal op, so a per-CALL row would evict the refusals that explain failures,
        // the least interesting row pushing out the most interesting.
        let after_first = store.recent_auth_events(100).unwrap().len();
        assert_eq!(
            after_first,
            event_count + 1,
            "a successful enumeration must be visible to an operator"
        );
        let again = scoped_route_request(&surface, &admin, 94, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(again["result"]["grants"], 2, "second call still serves");
        assert_eq!(
            store.recent_auth_events(100).unwrap().len(),
            after_first,
            "first use is once per principal, not once per call"
        );
        let first_use = store
            .recent_auth_events(100)
            .unwrap()
            .into_iter()
            .find(|event| {
                event.credential_id == OP_LIST_SCOPED
                    && event.principal_id.as_deref() == Some("consumer")
            })
            .expect("the successful caller is named");
        assert_eq!(first_use.principal_kind.as_deref(), Some("reserved"));

        let invalid = scoped_route_request(
            &surface,
            &admin,
            94,
            OP_LIST_SCOPED,
            json!({ "token": "forbidden" }),
        )
        .await;
        assert_eq!(invalid["code"], "invalid_params", "{invalid}");

        admin.record_bind(95, subc_protocol::Principal::Direct);
        let refused = scoped_route_request(&surface, &admin, 95, OP_LIST_SCOPED, json!({})).await;
        assert_scoped_not_found(&refused);
        let event = store
            .recent_auth_events(100)
            .unwrap()
            .into_iter()
            .find(|event| event.credential_id == OP_LIST_SCOPED)
            .expect("rejected list event");
        assert_eq!(event.principal_kind.as_deref(), Some("direct"));
        assert_eq!(event.principal_id.as_deref(), None);

        admin.record_bind(
            96,
            subc_protocol::Principal::Reserved {
                module_id: "grantless".into(),
            },
        );
        let empty = scoped_route_request(&surface, &admin, 96, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(empty["result"]["credentials"], json!([]));
        assert_eq!(empty["result"]["grants"], 0);
        assert_eq!(empty["result"]["grant_tuples"], json!([]));
        assert_eq!(
            empty["result"]["view"],
            "vGTW0lomfgTvnoZoEYxkS/nUmfm76KhATUyAQCXGpPY="
        );
    }

    #[tokio::test]
    async fn scoped_get_refuses_both_wrong_principal_kind_and_wrong_reserved_id() {
        let (surface, admin, store) = scoped_rig(73);
        store
            .create(
                "github_app:fleet-a",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");

        admin.record_bind(43, subc_protocol::Principal::Direct);
        let direct = scoped_request(&surface, &admin, 43, "github_app:fleet-a").await;
        assert_scoped_not_found(&direct);

        admin.record_bind(
            44,
            subc_protocol::Principal::Reserved {
                module_id: "other-module".into(),
            },
        );
        let other_reserved = scoped_request(&surface, &admin, 44, "github_app:fleet-a").await;
        assert_scoped_not_found(&other_reserved);
    }

    #[tokio::test]
    async fn scoped_get_uncovered_and_unknown_ids_have_identical_wire_bodies() {
        let (surface, admin, store) = scoped_rig(74);
        store
            .create(
                "apikey:uncovered",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create uncovered credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");
        admin.record_bind(
            45,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let uncovered = scoped_request(&surface, &admin, 45, "apikey:uncovered").await;
        let unknown = scoped_request(&surface, &admin, 45, "github_app:missing").await;
        assert_eq!(
            uncovered, unknown,
            "an uncovered stored credential and an unknown credential must be indistinguishable"
        );
    }

    #[tokio::test]
    async fn scoped_get_refusals_record_discriminated_auth_events_behind_uniform_wire_bodies() {
        let (surface, admin, store) = scoped_rig(75);
        store
            .create(
                "apikey:uncovered",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create uncovered credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");
        admin.record_bind(
            46,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let no_grant = scoped_request(&surface, &admin, 46, "apikey:uncovered").await;
        let not_found = scoped_request(&surface, &admin, 46, "github_app:missing").await;
        assert_eq!(
            no_grant, not_found,
            "the operator-only distinction must not change the refused wire body"
        );
        let events = store.recent_auth_events(10).expect("read events");
        assert_eq!(
            events.len(),
            2,
            "each refused scoped read needs a diagnostic row"
        );
        assert_eq!(events[0].credential_id, "github_app:missing");
        assert_eq!(events[0].detail.as_deref(), Some("not_found"));
        assert_eq!(events[1].credential_id, "apikey:uncovered");
        assert_eq!(events[1].detail.as_deref(), Some("no_grant"));
        for event in events {
            assert_eq!(event.kind, "scoped_read_refusal");
            assert_eq!(event.principal_kind.as_deref(), Some("reserved"));
            assert_eq!(event.principal_id.as_deref(), Some("prefrontal-core"));
        }
    }

    #[tokio::test]
    async fn scoped_get_store_lookup_failure_is_uniform_on_wire_and_explicit_in_events() {
        let (surface, admin, store) = scoped_rig(77);
        store
            .create(
                "github_app:fleet-a",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create grant");

        admin.record_bind(47, subc_protocol::Principal::Direct);
        let ordinary_refusal = scoped_request(&surface, &admin, 47, "github_app:fleet-a").await;
        assert_scoped_not_found(&ordinary_refusal);
        admin.record_bind(
            48,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        // There is no public way to make an open store fail one read query. This cfg(test)
        // one-shot keeps the production surface unchanged while exercising the real route's
        // Result error arm after it has performed the normal lookup.
        surface.force_scoped_grant_lookup_error_for_test();
        let store_refusal = scoped_request(&surface, &admin, 48, "github_app:fleet-a").await;

        assert_eq!(
            store_refusal,
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
        let events = store.recent_auth_events(10).expect("read events");
        assert_eq!(events[0].detail.as_deref(), Some("store_error"));
        assert_eq!(events[0].principal_kind.as_deref(), Some("reserved"));
        assert_eq!(events[0].principal_id.as_deref(), Some("prefrontal-core"));
        assert_eq!(events[1].detail.as_deref(), Some("no_grant"));

        surface.force_scoped_grant_lookup_error_for_test();
        assert_eq!(
            scoped_request(&surface, &admin, 48, "github_app:missing").await,
            store_refusal
        );
    }

    #[tokio::test]
    async fn scoped_status_read_grant_returns_the_same_body_as_a_handle() {
        let (surface, admin, store) = scoped_rig(78);
        let credential_id = "github_app:status-covered";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        admin.record_bind(
            51,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let handle_status = serde_json::to_value(
            surface
                .status(
                    52,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &StatusParams {
                        handle: Some(handle.raw),
                        credential_id: None,
                        enrollment_token: None,
                    },
                )
                .await,
        )
        .expect("encode handle status");
        let scoped_status = scoped_status_request(&surface, &admin, 51, credential_id).await;
        assert_eq!(
            scoped_status["result"], handle_status,
            "a matching Read grant must return the same status body as the capability handle"
        );
    }

    #[tokio::test]
    async fn scoped_status_no_grant_is_uniform_and_records_the_principal() {
        let (surface, admin, store) = scoped_rig(79);
        let credential_id = "apikey:status-uncovered";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create uncovered credential");
        admin.record_bind(
            53,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refusal = scoped_status_request(&surface, &admin, 53, credential_id).await;
        let result = refusal["result"]
            .as_object()
            .expect("refused status must be a result object");
        assert_eq!(result.get("ready"), Some(&json!(false)));
        assert!(
            !result.contains_key("record_version"),
            "a principal with no grant must not learn that the credential has a record"
        );
        assert!(
            !result.contains_key("stale_pending"),
            "an unreachable credential must omit its next-get latency prediction"
        );
        let events = store.recent_auth_events(1).expect("read refusal event");
        let event = events
            .first()
            .expect("a refused scoped status needs an event");
        assert_eq!(event.kind, "scoped_read_refusal");
        assert_eq!(event.detail.as_deref(), Some("no_grant"));
        assert_eq!(event.principal_kind.as_deref(), Some("reserved"));
        assert_eq!(event.principal_id.as_deref(), Some("prefrontal-core"));
    }

    #[tokio::test]
    async fn scoped_status_grant_lookup_failure_is_uniform_and_records_store_error() {
        let (surface, admin, store) = scoped_rig(80);
        let credential_id = "github_app:status-store-error";
        let remote_id = "oauth:anthropic:status-store-error";
        let unknown_id = "github_app:status-missing";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: remote_id.into(),
                home_member: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: Default::default(),
                home_version: 1,
                categories: Vec::new(),
            })
            .expect("create remote record");
        for id in [credential_id, remote_id] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "prefrontal-core",
                    SelectorKind::Exact,
                    id,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .expect("create read grant");
        }
        admin.record_bind(
            54,
            subc_protocol::Principal::Reserved {
                module_id: "stranger".into(),
            },
        );
        admin.record_bind(
            55,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        let local_ready = scoped_status_request(&surface, &admin, 55, credential_id).await;
        assert_eq!(local_ready["result"]["ready"], true);
        assert_eq!(local_ready["result"]["credential_id"], credential_id);
        let remote_ready = scoped_status_request(&surface, &admin, 55, remote_id).await;
        assert_eq!(remote_ready["result"]["ready"], true);
        assert_eq!(remote_ready["result"]["credential_id"], remote_id);
        assert!(remote_ready["result"]["remote_home"].is_string());

        let ordinary_refusal = scoped_status_request(&surface, &admin, 54, credential_id).await;
        assert_eq!(ordinary_refusal["result"]["last_error_code"], "not_found");
        surface.force_scoped_grant_lookup_error_for_test();
        let store_refusal = scoped_status_request(&surface, &admin, 55, credential_id).await;

        assert_eq!(
            store_refusal,
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
        let events = store.recent_auth_events(2).expect("read refusal events");
        assert_eq!(events[0].detail.as_deref(), Some("store_error"));
        assert_eq!(events[0].principal_kind.as_deref(), Some("reserved"));
        assert_eq!(events[0].principal_id.as_deref(), Some("prefrontal-core"));
        assert_eq!(events[1].detail.as_deref(), Some("no_grant"));

        for (channel, id) in [(55, remote_id), (54, credential_id), (55, unknown_id)] {
            surface.force_scoped_grant_lookup_error_for_test();
            assert_eq!(
                scoped_status_request(&surface, &admin, channel, id).await,
                store_refusal,
                "a grant lookup failure must not disclose whether the id exists or is covered"
            );
        }
        assert_eq!(
            scoped_status_request(&surface, &admin, 55, credential_id).await,
            local_ready
        );
        assert_eq!(
            scoped_status_request(&surface, &admin, 55, remote_id).await,
            remote_ready
        );
    }

    #[tokio::test]
    async fn sign_only_grant_does_not_authorize_scoped_status() {
        let (surface, admin, store) = scoped_rig(80);
        let credential_id = "apikey:status-sign-only";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create sign-only credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "apikey:status-",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create Sign-only grant");
        admin.record_bind(
            54,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refusal = scoped_status_request(&surface, &admin, 54, credential_id).await;
        let result = refusal["result"]
            .as_object()
            .expect("Sign-only refusal must be a result object");
        assert_eq!(result.get("ready"), Some(&json!(false)));
        assert!(
            !result.contains_key("record_version"),
            "a Sign grant must not authorize read-shaped status metadata"
        );
        assert_eq!(
            store.recent_auth_events(1).expect("read refusal event")[0]
                .detail
                .as_deref(),
            Some("no_grant"),
            "the refusal must be classified as missing Read coverage, not as a bad record"
        );
    }

    #[tokio::test]
    async fn wrong_principal_kind_is_refused_by_scoped_status() {
        let (surface, admin, store) = scoped_rig(81);
        let credential_id = "github_app:status-direct";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(55, subc_protocol::Principal::Direct);

        let refusal = scoped_status_request(&surface, &admin, 55, credential_id).await;
        let result = refusal["result"]
            .as_object()
            .expect("wrong-kind refusal must be a result object");
        assert_eq!(result.get("ready"), Some(&json!(false)));
        assert!(
            !result.contains_key("record_version"),
            "a Direct principal must not learn a covered reserved credential exists"
        );
        let event = store
            .recent_auth_events(1)
            .expect("read refusal event")
            .pop()
            .expect("wrong principal kind needs an event");
        assert_eq!(event.detail.as_deref(), Some("no_grant"));
        assert_eq!(event.principal_kind.as_deref(), Some("direct"));
        assert_eq!(event.principal_id, None);
    }

    #[tokio::test]
    async fn scoped_status_rejects_both_addressing_forms_as_invalid_params() {
        let (surface, admin, _store) = scoped_rig(82);
        let response = scoped_route_request(
            &surface,
            &admin,
            56,
            OP_STATUS,
            json!({
                "handle": "ckh_status_both_addresses",
                "credential_id": "github_app:status-covered",
            }),
        )
        .await;
        assert_eq!(
            response["code"],
            json!("invalid_params"),
            "credential.status must refuse ambiguous handle and credential_id addressing"
        );
    }

    #[tokio::test]
    async fn unaddressed_status_still_reports_overall_vault_health() {
        let (surface, admin, _store) = scoped_rig(83);
        let routed = scoped_route_request(&surface, &admin, 57, OP_STATUS, json!({})).await;
        let direct = serde_json::to_value(
            surface
                .status(
                    57,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &StatusParams {
                        handle: None,
                        credential_id: None,
                        enrollment_token: None,
                    },
                )
                .await,
        )
        .expect("encode direct overall status");
        assert_eq!(
            routed["result"], direct,
            "neither address must retain credential.status overall-health behavior"
        );
        assert_eq!(
            routed["result"]["ready"],
            json!(true),
            "a healthy unaddressed status must remain ready, not become a refused credential probe"
        );
        assert_eq!(
            routed["result"]["last_error_code"],
            serde_json::Value::Null,
            "overall vault health must not report a credential lookup error"
        );
        assert!(
            routed["result"].get("record_version").is_none(),
            "overall vault health must not claim a record version"
        );
    }

    #[tokio::test]
    async fn scoped_status_unknown_and_no_grant_are_indistinguishable_on_the_wire() {
        let (surface, admin, store) = scoped_rig(84);
        let uncovered_id = "apikey:status-uncovered";
        store
            .create(
                uncovered_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create uncovered credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "github_app:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            58,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let no_grant = scoped_status_request(&surface, &admin, 58, uncovered_id).await;
        let unknown =
            scoped_status_request(&surface, &admin, 58, "github_app:status-missing").await;
        assert_eq!(
            no_grant, unknown,
            "a valid grant for an unknown credential must be wire-identical to missing grant coverage"
        );
        let events = store.recent_auth_events(2).expect("read refusal events");
        assert_eq!(events[0].detail.as_deref(), Some("not_found"));
        assert_eq!(events[1].detail.as_deref(), Some("no_grant"));
    }

    #[test]
    fn admin_status_lists_sorted_grants_with_their_sorted_covered_credentials() {
        let (_surface, _admin, store) = scoped_rig(76);
        for id in ["github_app:z", "github_app:a"] {
            store
                .create(
                    id,
                    &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
                )
                .expect("create credential");
        }
        for selector in ["apikey:active", "github_app:a"] {
            for operation in [GrantOperation::Read, GrantOperation::Sign] {
                credentials_core::admin_ops::apply(
                    &store,
                    credentials_core::admin_ops::AdminOpBody::GrantCreateV2 {
                        v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                        principal_kind: "reserved".into(),
                        principal_id: "prefrontal-core".into(),
                        selector_kind: credentials_core::store::SelectorKind::Exact,
                        selector: selector.into(),
                        operation,
                    },
                    "test",
                    credentials_core::admin_approval::ApprovalContext::Exempt,
                )
                .expect("create exact grant");
            }
        }
        let status = credentials_core::admin_ops::apply(
            &store,
            credentials_core::admin_ops::AdminOpBody::Status {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V1,
            },
            "test",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .expect("status");
        let mut grants = status["read_grants"]
            .as_array()
            .expect("grant array")
            .clone();
        for grant in &mut grants {
            let created_at_ms = grant
                .as_object_mut()
                .expect("grant object")
                .remove("created_at_ms")
                .expect("grant timestamp");
            assert!(
                created_at_ms.as_i64().is_some(),
                "grant timestamp must be an integer"
            );
        }
        let expected = json!([
            {
                "principal_kind": "reserved",
                "principal_id": "prefrontal-core",
                "selector_kind": "exact",
                "credential_prefix": "apikey:active",
                "operation": "read",
                "covered_credential_ids": ["apikey:active"],
            },
            {
                "principal_kind": "reserved",
                "principal_id": "prefrontal-core",
                "selector_kind": "exact",
                "credential_prefix": "apikey:active",
                "operation": "sign",
                "covered_credential_ids": ["apikey:active"],
            },
            {
                "principal_kind": "reserved",
                "principal_id": "prefrontal-core",
                "selector_kind": "exact",
                "credential_prefix": "github_app:a",
                "operation": "read",
                "covered_credential_ids": ["github_app:a"],
            },
            {
                "principal_kind": "reserved",
                "principal_id": "prefrontal-core",
                "selector_kind": "exact",
                "credential_prefix": "github_app:a",
                "operation": "sign",
                "covered_credential_ids": ["github_app:a"],
            },
        ]);
        assert_eq!(
            grants,
            expected.as_array().expect("expected grant array").clone(),
            "status must make every grant's current reach diffable"
        );
    }

    /// Bump the fence epoch above the holder on a vault's db, via a fresh raw sqlite
    /// connection (the module crate cannot reach core's test-only with_raw_conn). This
    /// simulates a newer writer claiming the single-writer lease, so the store's next
    /// fenced write is rejected and latches fenced_out — the lease-handover race.
    fn bump_fence_epoch(db_path: &std::path::Path) {
        let conn = rusqlite::Connection::open(db_path).expect("open raw db");
        conn.execute("UPDATE cortexkit_fence SET epoch = 999 WHERE id = 0", [])
            .expect("bump fence epoch");
    }

    /// A route producer that keeps the route lane non-empty must NOT starve the
    /// control lane. This drives the REAL `drain_writer` with a saturating route
    /// producer, then sends one control frame and asserts it reaches the wire
    /// within a small bounded number of frames. With an unbounded route drain
    /// (a `drain_ready!(route_rx)` loop after each route write), the producer
    /// refills the queue during every write await and the control frame never
    /// gets scheduled — this test fails against that implementation (verified),
    /// so it discriminates the exact starvation hole, not just the bias.
    #[tokio::test]
    async fn control_frame_is_not_starved_by_a_saturating_route_producer() {
        let (control_tx, control_rx) = mpsc::channel::<Frame>(CONTROL_EGRESS_BUFFER);
        let (route_tx, route_rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
        // A SMALL duplex buffer so only a handful of frames fit in flight: frames
        // already written before the control send are not starvation evidence, so
        // the wire window must be tight for the frames-until-control count to
        // measure the writer's scheduling rather than buffered backlog.
        let (client, mut server) = tokio::io::duplex(256);

        let writer_task = tokio::spawn(async move {
            let _ = drain_writer(client, control_rx, route_rx).await;
        });

        fn frame(channel: u16, corr: u64) -> Frame {
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                channel,
                0,
                corr,
                vec![0u8; 32],
            )
            .unwrap()
        }

        // Saturating producer: keeps the route lane non-empty for the whole test.
        let producer = tokio::spawn(async move {
            loop {
                if route_tx.send(frame(5, 1)).await.is_err() {
                    break;
                }
            }
        });

        // Let the producer fill the queue and the writer start draining.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        control_tx.send(frame(0, 99)).await.expect("control send");

        // The control frame must appear within a small bounded number of frames.
        let mut frames_until_control = 0usize;
        loop {
            let got = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                subc_transport::read_frame(&mut server),
            )
            .await
            .expect("wire stalled: control frame never arrived (starved)")
            .expect("read frame")
            .expect("stream closed before the control frame arrived");
            if got.header.channel == 0 && got.header.corr == 99 {
                break;
            }
            frames_until_control += 1;
            assert!(
                frames_until_control < 64,
                "control frame starved behind {frames_until_control}+ route frames"
            );
        }

        producer.abort();
        drop(control_tx);
        writer_task.abort();
    }

    /// Drive the REAL channel-0 control handler with a `health.check` Request and
    /// assert it answers with a well-formed `HealthCheck` Response carrying the
    /// domain metrics. Exercises the actual arm + surface + mapper, not a mock.
    /// The health wire key set is a CONTRACT, pinned so a rename cannot reach a
    /// consumer silently.
    ///
    /// This exists because one did. The audit-tip pair shipped on 2026-08-25 with its
    /// mac keyed `entryMac`, while the consumer-impact announcement I sent the
    /// supervisor seat said `auditTipMac`. Both artifacts were authored carefully and
    /// neither was checked against the other, because THERE IS NO MECHANICAL JOIN
    /// BETWEEN AN ANNOUNCEMENT AND THE BYTES IT DESCRIBES. Their own absent-arm check
    /// caught it on the first post-deploy read -- a good outcome, one deploy late.
    ///
    /// The keys here are HAND-TYPED STRING LITERALS with no compiler relationship to
    /// the Rust field names, which is exactly why the divergence was invisible:
    /// renaming the struct field does not touch the wire, and renaming the literal does
    /// not touch the field. Nothing but this test observes the wire.
    ///
    /// Its failure means a consumer's decoder is about to break. Announce the delta,
    /// then update this list -- and if a key disagrees with what was announced, THE
    /// ANNOUNCEMENT IS THE CONTRACT.
    ///
    /// `auditSeq` is unprefixed where `auditTipMac` is not, which looks careless and is
    /// deliberate: there is exactly one audit sequence so `auditSeq` cannot be misread,
    /// while `entryMac` never said WHICH entry and the chain holds thousands.
    /// A dropped frame names itself ONCE per (channel, epoch), and a repeat is quiet.
    ///
    /// Both halves matter and they pull opposite ways. Without the first, a stale
    /// binding is invisible and the incident that produced this code is undiagnosable
    /// from my side. Without the second, a looping sender turns the ingress path into a
    /// log-volume lever -- the same "granted party misbehaving" shape the fetch limiter
    /// answers with alarm-once rather than refuse.
    #[test]
    fn an_epoch_drop_is_recorded_once_per_pair_and_a_repeat_is_quiet() {
        let routes = RouteEpochs::default();
        routes.install(7, 3);

        assert!(!routes.matches(7, 2), "a stale epoch must not match");
        assert!(
            routes.note_drop(7, 2),
            "the first drop of a (channel, epoch) must be reportable"
        );
        assert!(
            !routes.note_drop(7, 2),
            "a repeat of the SAME pair must be quiet, or a looping sender drives \
             unbounded writes on the ingress path"
        );
        assert!(
            routes.note_drop(7, 1),
            "a DIFFERENT stale epoch on the same channel is a different event"
        );
        assert_eq!(
            routes.expected(7),
            Some(3),
            "the drop record must be able to name what this module actually holds"
        );
        assert_eq!(
            routes.expected(9),
            None,
            "an unheld channel reports no expectation rather than a stale one"
        );
    }

    /// Provenance never publishes a placeholder as a build fact.
    ///
    /// `BUILD_REV` is "unknown" on any build the release script did not stamp, and the
    /// protocol validates provenance for SHAPE ONLY -- non-empty, <=128 bytes, printable
    /// -- so "unknown" would sail through as a perfectly well-formed claim. A supervisor
    /// comparing provenance across a fleet treats a present field as an assertion about
    /// the binary, and a placeholder shaped like a sha is worse than an absent field:
    /// absence says "this build does not know", while "unknown" says "this build's sha
    /// is the string unknown".
    ///
    /// This test holds under BOTH build modes, which is what makes it worth having: on a
    /// dev build it asserts the block is absent, and on a stamped release build it
    /// asserts the sha is real. A future change that fills the field unconditionally
    /// fails here rather than in a fleet provenance comparison.
    ///
    /// THERE ARE THREE STATES, NOT TWO, AND THIS TEST CAUGHT ME LEARNING THAT. Adopting
    /// `build_provenance()` added a stamped-but-NONCONFORMING case: subc-protocol 0.17
    /// requires 40 lowercase hex, and my own release script stamped a 7-char abbreviation,
    /// so a stamped build could legitimately omit the block. The old dichotomy --
    /// "omitted implies unstamped" -- asserted something that had stopped being true, and
    /// it failed by name under `CK_BUILD_REV=0cd42dc` before any of this shipped.
    ///
    /// The omission arm now accepts exactly two causes and NAMES WHICH ONE it saw, because
    /// "no revision" and "a revision the wire will not accept" call for different actions:
    /// the first is a dev build working as designed, the second means a release script is
    /// producing a fact the fleet census will silently drop.
    #[test]
    fn provenance_never_publishes_a_placeholder_as_a_build_fact() {
        let m = manifest("claustrum", None);
        let rev = credentials_core::contract::BUILD_REV;
        // The canonical form the protocol enforces: 40 lowercase hex.
        let conforming = rev.len() == 40
            && rev
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase());
        match &m.provenance {
            None => assert!(
                rev == "unknown" || !conforming,
                "provenance was omitted on a build whose revision ({rev}) IS conforming, \
                 so neither cause applies: not an unstamped dev build, and not a form \
                 the wire refuses. Something else is dropping the block."
            ),
            Some(p) => {
                let sha = p
                    .build_git_sha
                    .as_deref()
                    .expect("a present provenance block declares the one fact it has");
                assert_ne!(
                    sha, "unknown",
                    "a placeholder must never be published as a build fact: the protocol \
                     validates shape only, so `unknown` is a well-formed lie"
                );
                assert_eq!(
                    sha,
                    credentials_core::contract::BUILD_REV,
                    "the manifest must report the same revision as --version, or two \
                     surfaces disagree about which binary this is"
                );
            }
        }
        assert!(
            m.provenance.as_ref().is_none_or(|p| p.validate().is_ok()),
            "whatever is declared must satisfy the protocol's own validator"
        );
    }

    /// The manifest declares where the launch nonce came from, on every build.
    ///
    /// The supervisor withdraws the environment copy of the nonce only once every
    /// module reports `fd`, so a module that silently omits the field holds that step
    /// up (or worse, is assumed ready without evidence). A dev build has no revision to
    /// state, and the source must survive that too: it describes the launch, not the
    /// build.
    #[test]
    fn manifest_declares_the_launch_nonce_source() {
        let fd = manifest("claustrum", Some(LaunchNonceSource::Fd));
        let p = fd
            .provenance
            .as_ref()
            .expect("a known nonce source always produces a provenance block");
        assert_eq!(p.launch_nonce_source, Some(LaunchNonceSource::Fd));
        assert!(
            p.validate().is_ok(),
            "the declared block must satisfy the protocol validator"
        );
        let wire = serde_json::to_value(&fd).expect("manifest serializes");
        assert_eq!(
            wire.pointer("/provenance/launch_nonce_source"),
            Some(&json!("fd")),
            "the wire spelling the supervisor's census reads"
        );

        let env = manifest("claustrum", Some(LaunchNonceSource::Env));
        assert_eq!(
            env.provenance
                .as_ref()
                .and_then(|p| p.launch_nonce_source.clone()),
            Some(LaunchNonceSource::Env)
        );

        // With no supervisor there is no nonce and no source, and nothing is invented.
        let none = manifest("claustrum", None);
        assert!(none
            .provenance
            .as_ref()
            .is_none_or(|p| p.launch_nonce_source.is_none()));
    }

    /// No shipped source reads the launch nonce except through `subc_os::launch_nonce`.
    ///
    /// `launch_nonce_source: fd` in the manifest only proves the HELLO read came from the
    /// descriptor. A second reader going to `SUBC_LAUNCH_NONCE` directly would keep
    /// working while the supervisor still sets the environment copy, and fail the day it
    /// stops. Two other modules shipped exactly that, and only a source scan finds it.
    ///
    /// Scans every `src/` tree in this workspace. Removing the variable is not a read
    /// and is allowed. `examples/` is excluded:
    /// the operator probe takes a nonce the operator exports by hand.
    #[test]
    fn no_shipped_source_reads_the_launch_nonce_directly() {
        fn offending(text: &str) -> Vec<String> {
            text.lines()
                .filter(|line| {
                    let code = line.split("//").next().unwrap_or("");
                    (code.contains("\"SUBC_LAUNCH_NONCE\"") && !code.contains("remove_var"))
                        || code.contains("SUBC_LAUNCH_NONCE_ENV")
                })
                .map(|line| line.trim().to_string())
                .collect()
        }
        // Positive control: the scanner must be able to say yes, or a clean result means
        // nothing.
        assert_eq!(
            offending("let n = std::env::var(\"SUBC_LAUNCH_NONCE\").ok();").len(),
            1
        );
        assert_eq!(
            offending("use subc_protocol::SUBC_LAUNCH_NONCE_ENV;").len(),
            1
        );
        assert!(offending("std::env::remove_var(\"SUBC_LAUNCH_NONCE\");").is_empty());

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut scanned = 0usize;
        let mut found = Vec::new();
        let mut stack: Vec<std::path::PathBuf> = [
            "crates/credentials-core/src",
            "crates/claustrum-model/src",
            "crates/claustrum-providers/src",
            "crates/credentials-module/src",
        ]
        .iter()
        .map(|d| root.join(d))
        .collect();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    scanned += 1;
                    let text = std::fs::read_to_string(&path).expect("read source");
                    // This test's own control strings are the one expected hit.
                    if path.ends_with("main.rs")
                        && path
                            .parent()
                            .is_some_and(|p| p.ends_with("credentials-module/src"))
                    {
                        let before_tests = text
                            .split("fn no_shipped_source_reads_the_launch_nonce_directly")
                            .next()
                            .unwrap_or("");
                        found.extend(
                            offending(before_tests)
                                .into_iter()
                                .map(|l| format!("{}: {l}", path.display())),
                        );
                    } else {
                        found.extend(
                            offending(&text)
                                .into_iter()
                                .map(|l| format!("{}: {l}", path.display())),
                        );
                    }
                }
            }
        }
        assert!(
            scanned > 20,
            "the scan must actually visit the source tree (visited {scanned})"
        );
        assert!(
            found.is_empty(),
            "read the launch nonce through subc_os::launch_nonce, never directly:\n{}",
            found.join("\n")
        );
    }
    /// Registration handoff validation belongs to subc-os, not to shipped vault code.
    #[test]
    fn no_shipped_source_reads_registration_metadata_directly() {
        fn offending(text: &str) -> bool {
            text.lines().any(|line| {
                let code = line.split("//").next().unwrap_or("");
                !code.contains("remove_var")
                    && [
                        "SUBC_REGISTRATION_FD",
                        "SUBC_REGISTRATION_PIPE",
                        "SUBC_DAEMON_PID",
                        "REGISTRATION_FD_ENV",
                        "REGISTRATION_PIPE_ENV",
                        "DAEMON_PID_ENV",
                    ]
                    .iter()
                    .any(|key| code.contains(key))
            })
        }
        for key in [
            "SUBC_REGISTRATION_FD",
            "SUBC_REGISTRATION_PIPE",
            "SUBC_DAEMON_PID",
        ] {
            assert!(offending(&format!("std::env::var(\"{key}\")")));
            assert!(!offending(&format!("std::env::remove_var(\"{key}\")")));
        }
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut stack: Vec<_> = [
            "crates/credentials-core/src",
            "crates/claustrum-model/src",
            "crates/claustrum-providers/src",
            "crates/credentials-module/src",
            "crates/claustrum-client/src",
        ]
        .iter()
        .map(|p| root.join(p))
        .collect();
        let mut scanned = 0;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    scanned += 1;
                    let text = std::fs::read_to_string(&path).unwrap();
                    let code = text
                        .split("fn no_shipped_source_reads_registration_metadata_directly")
                        .next()
                        .unwrap();
                    assert!(
                        !offending(code),
                        "use subc_os registration accessors: {}",
                        path.display()
                    );
                }
            }
        }
        assert!(scanned > 20);
    }

    #[tokio::test]
    async fn channel_registration_omits_nonce_and_never_retries_a_refusal() {
        registration_path_case(true).await;
    }

    #[tokio::test]
    async fn legacy_registration_uses_endpoint_and_nonce() {
        registration_path_case(false).await;
    }

    async fn registration_path_case(channel: bool) {
        // The nonce accessor caches process-wide. A child isolates each path from
        // other tests and proves that an offered channel ignores a present nonce.
        if std::env::var("CLAUSTRUM_REGISTRATION_TEST_CHILD").is_err() {
            let test = if channel {
                "tests::channel_registration_omits_nonce_and_never_retries_a_refusal"
            } else {
                "tests::legacy_registration_uses_endpoint_and_nonce"
            };
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env("CLAUSTRUM_REGISTRATION_TEST_CHILD", "1")
                .env("SUBC_LAUNCH_NONCE", "registration-test-nonce")
                .env_remove("SUBC_LAUNCH_NONCE_FD")
                .env_remove("SUBC_LAUNCH_NONCE_PIPE")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let root =
            credentials_core::test_support::TestTempDir::new(format!("registration-{channel}"));
        let endpoint = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        endpoint.set_nonblocking(true).unwrap();
        let conn = subc_transport::ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![subc_transport::Endpoint {
                host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                port: endpoint.local_addr().unwrap().port(),
            }],
            key: vec![7; 32],
            daemon_id: [11; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        let path = root.join("connection.json");
        connection_file::write_atomic(&path, &conn).unwrap();
        let (client, peer) = tokio::io::duplex(65536);
        let config = ModuleConfig::with_registration_channel(
            path,
            "claustrum".into(),
            channel.then(|| Box::new(client) as Box<dyn ModuleStream>),
        )
        .unwrap();
        assert_eq!(
            config.launch_nonce.as_deref(),
            if channel {
                None
            } else {
                Some("registration-test-nonce")
            }
        );
        assert_eq!(
            config.launch_nonce_source,
            if channel {
                None
            } else {
                Some(LaunchNonceSource::Env)
            }
        );
        // tokio needs the listener it wraps to be non-blocking. Set it on the clone
        // itself rather than relying on the clone inheriting it from `endpoint`: on
        // Windows this test hung in `accept` without this line, which on this
        // single-threaded runtime also starves the module that should connect.
        let clone = endpoint.try_clone().unwrap();
        clone.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(clone).unwrap();
        let daemon = tokio::spawn(async move {
            let mut peer: Box<dyn ModuleStream> = if channel {
                Box::new(peer)
            } else {
                Box::new(listener.accept().await.unwrap().0)
            };
            subc_transport::authenticate_server(
                &mut peer,
                &conn.key,
                &conn.daemon_id,
                "test",
                std::time::Duration::from_secs(2),
            )
            .await
            .unwrap();
            let hello = read_frame(&mut peer).await.unwrap().unwrap();
            assert_eq!(hello.header.ty, FrameType::Hello);
            let body: serde_json::Value = serde_json::from_slice(&hello.body).unwrap();
            assert_eq!(body["manifest"]["registration_channel"], true);
            assert!(body.get("module_capabilities").is_none());
            assert!(body.get("resume_token").is_none());
            if channel {
                assert!(body.get("launch_nonce").is_none());
                assert!(body["manifest"]["provenance"]
                    .get("launch_nonce_source")
                    .is_none());
            } else {
                assert_eq!(body["launch_nonce"], "registration-test-nonce");
                assert_eq!(body["manifest"]["provenance"]["launch_nonce_source"], "env");
            }
            let refusal = ErrorBody::new("registration_channel_module_mismatch", "test refusal");
            write_frame(
                &mut peer,
                &Frame::build(
                    FrameType::Error,
                    control_flags(),
                    0,
                    0,
                    HELLO_CORR,
                    serde_json::to_vec(&refusal).unwrap(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
            assert!(
                read_frame(&mut peer).await.unwrap().is_none(),
                "HELLO refusal must close without retrying"
            );
        });
        let error = run(config).await.expect_err("refused");
        assert!(error
            .to_string()
            .contains("registration_channel_module_mismatch"));
        daemon.await.unwrap();
        assert_eq!(
            endpoint.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "channel registration must not dial the nonce endpoint after refusal"
        );
    }

    /// The request pins below cover the parameter structs that exist for known route operations.
    /// They catch a parameter added to a known op, but a wholly new op with a new struct still
    /// depends on the person adding it to create a pin. This deliberately does not enumerate
    /// operations dynamically: scanning `OP_` constants would measure mentions rather than
    /// dispatch registrations and could falsely claim that the new surface was covered.
    /// HOW THIS ACTUALLY FIRES, measured rather than assumed: adding a field to a params
    /// struct is a COMPILE error first, not a named test failure. Rust struct literals are
    /// exhaustive, so every fixture below stops building with `missing field ... in
    /// initializer` and the message in this function never prints. That is a stronger
    /// forcing function than a red test -- it cannot be skimmed past -- but it arrives in
    /// two steps: fix the fixtures, THEN the key-set assertion fires and states the
    /// obligations. Do not read the compile error as the whole signal.
    ///
    /// WHICH MAKES ONE REFACTOR SILENTLY FATAL HERE. If these fixtures are ever changed to
    /// `..Default::default()`, the compile error disappears, and a newly added field that
    /// carries `skip_serializing_if = "Option::is_none"` would default to None, serialize
    /// away, and never reach either loop. The pin would then report a green, complete key
    /// set for a struct that had grown a parameter -- blind in exactly the case it exists
    /// for. The exhaustive literals are the mechanism, not verbosity to be tidied.
    /// The golden reply is what goes on the wire, which is `wrap_result` around the
    /// result -- a consumer decodes `result.credentials`, so pinning the bare struct would
    /// pin a shape nobody receives.
    fn main_wrap_for_fixture<T: serde::Serialize>(value: T) -> serde_json::Value {
        wrap_result(value)
    }

    fn assert_request_key_set<T: serde::Serialize>(params: T, expected: &[&str], op: &str) {
        let value = serde_json::to_value(params).expect("serialize request parameters");
        let object = value
            .as_object()
            .unwrap_or_else(|| panic!("{op} request parameters must serialize as an object"));

        // Check both directions so this fails for either a removed key or an added key.
        for key in expected {
            assert!(
                object.contains_key(*key),
                "the {op} accepted parameter set changed. Two obligations: announce the delta to consumers, and give `crates/credentials-module/examples/vault_read_probe.rs` a way to send the new parameter; a wire surface with no probe arm cannot be acceptance-tested on deploy. {op}: missing `{key}`"
            );
        }
        for key in object.keys() {
            assert!(
                expected.iter().any(|expected_key| *expected_key == key),
                "the {op} accepted parameter set changed. Two obligations: announce the delta to consumers, and give `crates/credentials-module/examples/vault_read_probe.rs` a way to send the new parameter; a wire surface with no probe arm cannot be acceptance-tested on deploy. {op}: unexpected `{key}`"
            );
        }
    }

    #[test]
    fn enrollment_wire_fixture_pins_exact_requests_successes_and_nine_refusals() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/enrollment_wire_contract.json"
        ))
        .expect("decode enrollment wire fixture");
        let operations = fixture["operations"].as_array().expect("operation rows");
        let operation = |name: &str| {
            operations
                .iter()
                .find(|row| row["op"] == name)
                .unwrap_or_else(|| panic!("missing {name} fixture row"))
        };
        let pin_list_scoped = |key: &str, actual: String| {
            if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_some() {
                let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/enrollment_wire_contract.json");
                let text = std::fs::read_to_string(&path).unwrap();
                let generated: serde_json::Value = serde_json::from_str(&text).unwrap();
                let row = generated["operations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["op"] == "credential.list_scoped")
                    .unwrap();
                let old = serde_json::to_string(&row[key]).unwrap();
                assert_eq!(
                    text.matches(&old).count(),
                    1,
                    "fixture value must be unique"
                );
                let new = serde_json::to_string(&actual).unwrap();
                std::fs::write(path, text.replacen(&old, &new, 1)).unwrap();
            } else {
                assert_eq!(actual, operation("credential.list_scoped")[key], "producer list_scoped {key} drifted; regenerate with UPDATE_ENROLLMENT_WIRE_FIXTURE=1 and review the diff");
            }
        };
        let raw = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

        assert_eq!(
            serde_json::to_string(&EnrollProposeParams {
                proposed_name: "consumer".into(),
                request_secret_hash: "0".repeat(64),
                display_name: None,
                requested_grants: None,
            })
            .unwrap(),
            operation(OP_ENROLL_PROPOSE)["request"]
        );

        // THE THREE OPS A CONSUMER ACTUALLY SPENDS, not just the ceremony that gets it a
        // token. The ceremony rows were pinned first because they were built first, and an
        // enrolled consumer that can enrol and then cannot read is not a consumer.
        //
        // These are request examples. The success replies for get_scoped, sign,
        // public_key and report_auth_failure are pinned separately by
        // `key_and_scoped_wire_fixture_pins_real_success_replies`, which produces them
        // from synthetic records (a fixed non-secret payload and a publicly known test
        // signing seed), never an operator's credentials.
        //
        // AND THE ROW SHAPE, WHICH THE REQUEST PINS CANNOT SEE.
        //
        // A list_scoped row carries no secret -- ids, categories, vendors, state -- so
        // it can be pinned without even a synthetic payload. The gap was not theoretical:
        // my own TypeScript decoder read `credential_type` where the wire says `type`
        // (the Rust field is renamed) and refused every valid row, while the
        // request-shape fixture stayed green throughout.
        //
        // EVERY FIELD COMES FROM THE PRODUCER, not typed here. Each golden row starts as
        // the `ScopedListRow` the store hands the read surface and goes through the same
        // `project_list_scoped` that `credential.list_scoped` calls, so `type` and `serves`
        // come from the catalog, `view` from the production digest, and `auth_method` from
        // `list_auth_method` over the row's kind and refresh adapter. Both pinned rows used
        // to carry `"type":"subscription"`, a value this producer has never emitted for
        // any id; a golden that consumers byte-copy must not carry a value they can never
        // receive, and hand-typing it is how it got there.
        //
        // The inputs below are what the store would return for a `read` or `list` row:
        // the record is unsealed, so identity and the refresh adapter are present and the
        // auth method is derived from the record's kind and adapter. `ScopedListRow` is an
        // exhaustive literal, so a new store field is a compile error here until each
        // golden row states it.
        use credentials_core::list_auth_method::list_auth_method;
        use credentials_core::record::{CredentialKind, RecordIdentity, RecordState};
        use credentials_core::store::{
            GrantOperation, ListedGitHubApp, ReadGrant, ScopedListRow, ScopedListSnapshot,
            SelectorKind,
        };
        struct Stored<'a> {
            id: &'a str,
            categories: &'a [&'a str],
            kind: CredentialKind,
            refresh_adapter: Option<&'a str>,
            record_version: u64,
            identity: bool,
            provider_ids: &'a [&'a str],
            plan_tier: Option<&'a str>,
            plan_tier_source: Option<&'a str>,
        }
        let unsealed_row = |stored: Stored<'_>, operation: GrantOperation| ScopedListRow {
            org_id: None,
            token_ends_at_ms: None,
            provider: credentials_core::catalog::provider(stored.id).map(str::to_owned),
            github_app: (stored.id == "github_app:plex-alfonso").then(|| ListedGitHubApp {
                app_id: "4617236".into(),
                slug: "plex-alfonso".into(),
                attestation: None,
            }),
            incarnation: "0123456789abcdef0123456789abcdef".into(),
            plan_tier_observed_at_ms: None,
            plan_tier_since_ms: None,
            id: stored.id.into(),
            categories: stored.categories.iter().map(|c| (*c).to_string()).collect(),
            state: RecordState::Active,
            record_version: stored.record_version,
            operations: vec![operation],
            identity: stored.identity.then(|| RecordIdentity {
                account_id: Some("00000000-0000-4000-8000-000000000000".into()),
                email: Some("consumer@example.invalid".into()),
                org_name: Some("Example Org".into()),
            }),
            refresh_adapter: stored.refresh_adapter.map(str::to_string),
            provider_ids: stored
                .provider_ids
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
            auth_method: list_auth_method(stored.kind, stored.refresh_adapter),
            plan_tier: stored.plan_tier.map(str::to_owned),
            plan_tier_source: stored.plan_tier_source.map(str::to_owned),
        };
        let category_grant = |category: &str, operation: GrantOperation| ReadGrant {
            principal_kind: "enrolled".into(),
            principal_id: "consumer".into(),
            selector_kind: SelectorKind::Category,
            selector: category.into(),
            operation,
            created_at_ms: 1,
        };

        let pinned_row = read_surface::project_list_scoped(ScopedListSnapshot {
            rows: vec![unsealed_row(
                Stored {
                    id: "oauth:anthropic",
                    categories: &["llm-provider"],
                    kind: CredentialKind::Oauth,
                    refresh_adapter: Some("anthropic"),
                    record_version: 232,
                    identity: false,
                    provider_ids: &["anthropic"],
                    plan_tier: Some("max_5x"),
                    plan_tier_source: Some("operator"),
                },
                GrantOperation::Read,
            )],
            grants: Vec::new(),
        });
        pin_list_scoped(
            "row",
            serde_json::to_string(&pinned_row.credentials[0]).unwrap(),
        );

        // AND THE WHOLE REPLY, NOT JUST ONE ROW.
        //
        // The row above was pinned first, and it did not stop a consumer's hand-copied
        // fixture from spelling `type` as `kind` for days: their decoder, their stub and
        // their fixture all agreed with each other and none agreed with this producer. A
        // row alone also leaves the envelope unpinned, and the envelope is where the same
        // consumer once modelled `grants` (a bare count) as the tuple array that actually
        // lives one key over in `grant_tuples`.
        //
        // This is the golden reply a consumer should BYTE-COPY, with a provenance line
        // naming the claustrum commit, rather than transcribe.
        //
        // ROWS THAT SPAN THE KEY SPACE, not one realistic example. A consumer checking
        // "every key I read is one the producer sends" against a single row cannot see an
        // optional key that row happens to omit. So between them these rows show each
        // optional key both present and absent: identity only on `oauth:anthropic`,
        // `refresh_adapter` absent on the static key, and `auth_method` absent on the
        // GitHub App row, whose adapter maps to no auth method even though the caller can
        // read it. They carry every `auth_method` value (`antigravity`, `apikey`,
        // `chatgpt`, `oauth`), and `provider_ids` with several ids, one id, and none.
        // Tier sources span operator, detected, and absent, so consumers see both
        // precedence origins as well as accounts without a known pricing tier.
        let reply = read_surface::project_list_scoped(ScopedListSnapshot {
            rows: vec![
                unsealed_row(
                    Stored {
                        id: "oauth:anthropic",
                        categories: &["anthropic-native", "llm-provider"],
                        kind: CredentialKind::Oauth,
                        refresh_adapter: Some("anthropic"),
                        record_version: 232,
                        identity: true,
                        provider_ids: &["anthropic", "claude-code"],
                        plan_tier: Some("max_20x"),
                        plan_tier_source: Some("operator"),
                    },
                    GrantOperation::Read,
                ),
                unsealed_row(
                    Stored {
                        id: "apikey:openrouter",
                        categories: &["llm-provider"],
                        kind: CredentialKind::ApiKey,
                        refresh_adapter: None,
                        record_version: 3,
                        identity: false,
                        provider_ids: &["openrouter"],
                        plan_tier: None,
                        plan_tier_source: None,
                    },
                    GrantOperation::Read,
                ),
                unsealed_row(
                    Stored {
                        id: "chatgpt:openai",
                        categories: &["llm-provider"],
                        kind: CredentialKind::Oauth,
                        refresh_adapter: Some("openai"),
                        record_version: 11,
                        identity: false,
                        provider_ids: &[],
                        plan_tier: Some("pro_200"),
                        plan_tier_source: Some("detected"),
                    },
                    GrantOperation::Read,
                ),
                unsealed_row(
                    Stored {
                        id: "antigravity:google",
                        categories: &["llm-provider"],
                        kind: CredentialKind::Oauth,
                        refresh_adapter: Some("antigravity"),
                        record_version: 5,
                        identity: false,
                        provider_ids: &["google-antigravity"],
                        plan_tier: None,
                        plan_tier_source: None,
                    },
                    GrantOperation::Read,
                ),
                unsealed_row(
                    Stored {
                        id: "github_app:plex-alfonso",
                        categories: &["github-app-native"],
                        kind: CredentialKind::Oauth,
                        refresh_adapter: Some("github_app"),
                        record_version: 2,
                        identity: false,
                        provider_ids: &[],
                        plan_tier: None,
                        plan_tier_source: None,
                    },
                    GrantOperation::Read,
                ),
            ],
            grants: vec![
                category_grant("llm-provider", GrantOperation::Read),
                category_grant("github-app-native", GrantOperation::Read),
            ],
        });
        pin_list_scoped(
            "reply",
            serde_json::to_string(&main_wrap_for_fixture(reply)).unwrap(),
        );

        // A REPLY TO A LIST-ONLY CALLER: the account roster without the tokens. The row
        // carries identity, the refresh adapter and the auth method, exactly as a `read`
        // row does, and its `operations` and the caller's tuple say `list`. A consumer
        // decoding operations as a closed set would refuse this reply, which is what this
        // golden lets it test.
        let list_only = read_surface::project_list_scoped(ScopedListSnapshot {
            rows: vec![unsealed_row(
                Stored {
                    id: "oauth:anthropic",
                    categories: &["llm-provider"],
                    kind: CredentialKind::Oauth,
                    refresh_adapter: Some("anthropic"),
                    record_version: 232,
                    identity: true,
                    provider_ids: &["anthropic"],
                    plan_tier: Some("max_5x"),
                    plan_tier_source: Some("detected"),
                },
                GrantOperation::List,
            )],
            grants: vec![category_grant("llm-provider", GrantOperation::List)],
        });
        pin_list_scoped(
            "list_only_reply",
            serde_json::to_string(&main_wrap_for_fixture(list_only)).unwrap(),
        );

        // PRESENCE AND ABSENCE, read back from the fixture a consumer copies: every
        // credential object carries a `provider_ids` array, `auth_method` appears
        // exactly where the auth-method table yields a value, and `plan_tier` is
        // exercised both present and absent.
        let pinned_credentials: Vec<serde_json::Value> = {
            let list_scoped = operation("credential.list_scoped");
            let decode = |key: &str| -> serde_json::Value {
                serde_json::from_str(list_scoped[key].as_str().expect("a JSON string"))
                    .expect("decode pinned JSON")
            };
            let mut rows = vec![decode("row")];
            for key in ["reply", "list_only_reply"] {
                rows.extend(
                    decode(key)["result"]["credentials"]
                        .as_array()
                        .expect("credentials array")
                        .iter()
                        .cloned(),
                );
            }
            rows
        };
        let expected_auth_method = |id: &str| match id {
            "oauth:anthropic" => Some("oauth"),
            "apikey:openrouter" => Some("apikey"),
            "chatgpt:openai" => Some("chatgpt"),
            "antigravity:google" => Some("antigravity"),
            "github_app:plex-alfonso" => None,
            other => panic!("no expected auth_method for pinned row {other}"),
        };
        let mut seen_methods = std::collections::BTreeSet::new();
        let mut provider_id_counts = std::collections::BTreeSet::new();
        for credential in &pinned_credentials {
            let object = credential.as_object().expect("credential object");
            let id = object["id"].as_str().expect("id");
            let provider_ids = object
                .get("provider_ids")
                .unwrap_or_else(|| panic!("{id} has no provider_ids key"))
                .as_array()
                .unwrap_or_else(|| panic!("{id} provider_ids is not an array"));
            assert!(
                provider_ids.iter().all(serde_json::Value::is_string),
                "{id}"
            );
            provider_id_counts.insert(provider_ids.len().min(2));
            let method = object.get("auth_method").map(|value| {
                value
                    .as_str()
                    .unwrap_or_else(|| panic!("{id} auth_method is not a string"))
            });
            assert_eq!(method, expected_auth_method(id), "{id} auth_method");
            seen_methods.extend(method);
        }
        assert_eq!(
            seen_methods.into_iter().collect::<Vec<_>>(),
            ["antigravity", "apikey", "chatgpt", "oauth"],
            "the golden replies carry every auth_method value"
        );
        assert_eq!(
            provider_id_counts.into_iter().collect::<Vec<_>>(),
            [0, 1, 2],
            "the golden replies carry no provider ids, one, and several"
        );
        if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_none() {
            assert!(pinned_credentials
                .iter()
                .any(|row| row["plan_tier"] == "max_20x"));
            assert!(pinned_credentials
                .iter()
                .any(|row| row.get("plan_tier").is_none()));
        }
        let github_app = pinned_credentials
            .iter()
            .find(|credential| credential["id"] == "github_app:plex-alfonso")
            .expect("a pinned GitHub App row");
        assert_eq!(
            github_app["refresh_adapter"], "github_app",
            "the row without auth_method is a readable GitHub App row, not a sealed one"
        );
        assert_eq!(github_app["operations"], json!(["read"]));
        if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_none() {
            assert_eq!(
                github_app["github_app"],
                json!({"app_id": "4617236", "slug": "plex-alfonso"})
            );
            assert!(pinned_credentials.iter().all(|row| {
                row["id"] == "github_app:plex-alfonso" || row.get("github_app").is_none()
            }));
        }

        assert_eq!(
            serde_json::to_string(&read_surface::ListScopedParams {
                enrollment_token: Some("t".repeat(64)),
            })
            .unwrap(),
            operation("credential.list_scoped")["request"]
        );
        assert_eq!(
            serde_json::to_string(&read_surface::GetScopedParams {
                scope: None,
                credential_id: "oauth:anthropic".into(),
                enrollment_token: Some("t".repeat(64)),
                min_ttl_ms: Some(300_000),
            })
            .unwrap(),
            operation("credential.get_scoped")["request"]
        );
        assert_eq!(
            serde_json::to_string(&read_surface::ReportAuthFailureParams {
                handle: None,
                credential_id: Some("oauth:anthropic".into()),
                enrollment_token: Some("t".repeat(64)),
                provider_status: 401,
                record_version: 12,
                reporter_source: Some("direct".into()),
            })
            .unwrap(),
            operation("credential.report_auth_failure")["request"]
        );
        assert_eq!(
            serde_json::to_string(&EnrollPollParams {
                request_id: "request-id".into(),
                request_secret: raw.into(),
            })
            .unwrap(),
            operation(OP_ENROLL_POLL)["request"]
        );
        assert_eq!(
            serde_json::to_string(&EnrollRotateParams {
                token: raw.into(),
                expected_token_generation: 1,
            })
            .unwrap(),
            operation(OP_ENROLL_ROTATE)["request"]
        );
        assert!(
            serde_json::from_value::<EnrollPollParams>(json!({
                "request_id": "request-id",
                "request_secret": raw,
                "proposed_name": "consumer"
            }))
            .is_err(),
            "poll accepts only request_id and request_secret"
        );

        let proposal = serde_json::to_string(&wrap_result(
            credentials_core::enrollment::EnrollmentProposal {
                request_id: "request-id".into(),
            },
        ))
        .unwrap();
        assert_eq!(proposal, operation(OP_ENROLL_PROPOSE)["success"][0]);
        let poll_successes = [
            credentials_core::enrollment::EnrollmentPoll::Pending,
            credentials_core::enrollment::EnrollmentPoll::Denied,
            credentials_core::enrollment::EnrollmentPoll::Approved {
                name: "consumer".into(),
                token: raw.into(),
                token_generation: 1,
            },
        ];
        for (index, success) in poll_successes.into_iter().enumerate() {
            assert_eq!(
                serde_json::to_string(&wrap_result(success)).unwrap(),
                operation(OP_ENROLL_POLL)["success"][index]
            );
        }
        let rotation = serde_json::to_string(&wrap_result(
            credentials_core::enrollment::EnrollmentRotation {
                token: "f".repeat(64),
                token_generation: 2,
            },
        ))
        .unwrap();
        assert_eq!(rotation, operation(OP_ENROLL_ROTATE)["success"][0]);

        let refusal_rows = fixture["refusals"].as_array().expect("refusal rows");
        assert_eq!(
            refusal_rows.len(),
            9,
            "the consumer decision table has nine rows"
        );
        let refusals = [
            EnrollmentRefusal::PendingExists,
            EnrollmentRefusal::PendingQueueFull,
            EnrollmentRefusal::InvalidParams,
            EnrollmentRefusal::NotFound,
            EnrollmentRefusal::InvalidParams,
            EnrollmentRefusal::AlreadyConsumed,
            EnrollmentRefusal::Superseded,
            EnrollmentRefusal::StaleGeneration,
            EnrollmentRefusal::NotFound,
        ];
        for (row, refusal) in refusal_rows.iter().zip(refusals) {
            assert_eq!(
                row["transport_status"], "response",
                "an enrollment refusal is a Response frame; Error frames mean the request never reached the module"
            );
            assert_eq!(
                serde_json::to_string(&enrollment_refusal_reply(
                    refusal.code(),
                    refusal.disposition()
                ))
                .unwrap(),
                row["body"]
            );
        }

        // The fixture's final refusal row ("auth.enroll_rotate and scoped operations")
        // says `credential.get_scoped` / `credential.list_scoped` answer an unknown,
        // revoked or rotated-away enrollment token with the same bytes as
        // `auth.enroll_rotate`. Build the scoped not-found reply exactly as the dispatcher
        // builds it and compare, so that shared-row claim is checked rather than assumed.
        let scoped_not_found = serde_json::to_string(&wrap_result(json!({
            "error": read_surface::ErrorBody {
                code: read_surface::ReadError::NotFound,
                class: read_surface::ReadError::NotFound.class(),
            }
        })))
        .unwrap();
        assert_eq!(
            refusal_rows[8]["op"],
            "auth.enroll_rotate and scoped operations"
        );
        assert_eq!(scoped_not_found, refusal_rows[8]["body"]);
    }

    /// The golden `credential.get` and `credential.status` replies, pinned from the producer.
    ///
    /// These are the two handle-addressed reads most consumers spend, and until they were
    /// pinned nothing checked a client decoder against what this daemon actually sends. The
    /// TypeScript client dropped five `GetResult` fields for weeks, and it refused the
    /// unresolved-handle status shape outright because it required a `record_version` this
    /// producer deliberately omits there. The client suite decodes these same bytes.
    ///
    /// WHERE THE BYTES COME FROM. The `get` replies are exhaustive `GetResult` literals
    /// (a new field is a compile error here until both cases state it; do not convert them
    /// to `..Default::default()`). The `status` replies are produced by the REAL
    /// `ReadSurface::status` over a scratch store, so the unresolved shape is whatever the
    /// production `unavailable` arm builds, not a literal restating it. Both are wrapped by
    /// `wrap_result`, exactly as the dispatcher sends them.
    ///
    /// The payload is a fixed non-secret byte string: this is a fixture consumers byte-copy,
    /// so it must never carry real material.
    ///
    /// ABSENCES ARE PINNED EXPLICITLY, not just implied by string equality, because they are
    /// the part a well-meaning change would break. An unresolved handle omits
    /// `credential_id` (so a probe learns nothing about what exists), `record_version` (a
    /// sentinel such as 0 would compare as "older than everything" and a poller would read a
    /// revoked handle as a pending change forever) and `stale_pending` (a default `false`
    /// would assert "no repair pending" about a record this path never saw).
    #[tokio::test]
    async fn handle_read_wire_fixture_pins_get_and_status_replies() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/enrollment_wire_contract.json"
        ))
        .expect("decode wire fixture");
        let operations = fixture["operations"].as_array().expect("operation rows");
        let successes = |name: &str| -> Vec<serde_json::Value> {
            let row = operations
                .iter()
                .find(|row| row["op"] == name)
                .unwrap_or_else(|| panic!("missing {name} fixture row"));
            let success = row["success"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} success must be an array of reply strings"));
            assert_eq!(
                success.len(),
                row["success_cases"].as_array().map_or(0, Vec::len),
                "every {name} success reply needs a success_cases entry naming it"
            );
            success.clone()
        };
        let result_keys = |reply: &serde_json::Value| -> Vec<String> {
            reply["result"]
                .as_object()
                .expect("a reply carries a result object")
                .keys()
                .cloned()
                .collect()
        };
        let regenerate =
            "the golden handle-read reply drifted from what this producer serialises. \
             Consumers byte-copy this file: regenerate the row from the assertion's left side, \
             announce the change, and update the client decoder and its key-coverage test";

        // credential.get, every handle-read optional field populated. Scoped-only
        // descriptor fields stay absent even in the full handle-read shape.
        let get_full = wrap_result(read_surface::GetResult {
            payload: b"fixture-not-a-secret".to_vec(),
            expires_at_ms: Some(1_900_000_000_000),
            record_version: 42,
            credential_id: Some("oauth:example".into()),
            project_id: Some("example-project-000000".into()),
            account_id: Some("00000000-0000-4000-8000-000000000000".into()),
            email: Some("consumer@example.invalid".into()),
            org_name: Some("Example Org".into()),
            scoped_descriptor: None,
        });
        assert_eq!(
            result_keys(&get_full),
            [
                "account_id",
                "credential_id",
                "email",
                "expires_at_ms",
                "org_name",
                "payload",
                "project_id",
                "record_version"
            ],
            "the full get case must populate every GetResult field"
        );

        // credential.get, every optional field absent. `expires_at_ms` is the one optional
        // field that is NOT skipped when empty: a credential with no known expiry is sent as
        // an explicit null, and this case pins that too.
        let get_bare = wrap_result(read_surface::GetResult {
            payload: b"fixture-not-a-secret".to_vec(),
            expires_at_ms: None,
            record_version: 7,
            credential_id: None,
            project_id: None,
            account_id: None,
            email: None,
            org_name: None,
            scoped_descriptor: None,
        });
        assert_eq!(
            result_keys(&get_bare),
            ["expires_at_ms", "payload", "record_version"],
            "an absent optional get field must be OMITTED, not sent as null"
        );
        assert!(get_bare["result"]["expires_at_ms"].is_null());

        // credential.status, from the real surface.
        let (surface, store, _db, _root) = tmp_surface_with_store(21);
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");
        let status_for = |handle: String| {
            let surface = Arc::clone(&surface);
            async move {
                wrap_result(
                    surface
                        .status(
                            1,
                            &crate::federation::ingress::ScopedCaller::hand_only(None),
                            &StatusParams {
                                handle: Some(handle),
                                credential_id: None,
                                enrollment_token: None,
                            },
                        )
                        .await,
                )
            }
        };
        let status_resolved = status_for(handle.raw).await;
        // A handle that never existed takes the same arm as a revoked one: resolution fails
        // and the surface answers with its uniform not-found shape.
        let status_unresolved = status_for("ckh_not_a_real_handle".to_string()).await;

        let resolved = status_resolved["result"]
            .as_object()
            .expect("status result object");
        for key in ["credential_id", "record_version", "stale_pending"] {
            assert!(
                resolved.contains_key(key),
                "a resolved handle's status must carry `{key}`"
            );
        }
        assert_eq!(resolved["ready"], true);

        let unresolved = status_unresolved["result"]
            .as_object()
            .expect("status result object");
        for key in ["credential_id", "record_version", "stale_pending"] {
            assert!(
                !unresolved.contains_key(key),
                "an unresolved handle's status must OMIT `{key}`, not default it: a present \
                 id discloses what exists, a sentinel version reads as older than every real \
                 one, and a defaulted stale mark asserts something this path never observed. \
                 Got {unresolved:?}"
            );
        }
        assert_eq!(
            result_keys(&status_unresolved),
            ["last_error_code", "lease_held", "ready"]
        );
        assert_eq!(unresolved["ready"], false);
        assert_eq!(unresolved["last_error_code"], "not_found");

        let get = successes(OP_GET);
        assert_eq!(get.len(), 2, "credential.get pins exactly two cases");
        assert_eq!(
            serde_json::to_string(&get_full).unwrap(),
            get[0],
            "{regenerate}"
        );
        assert_eq!(
            serde_json::to_string(&get_bare).unwrap(),
            get[1],
            "{regenerate}"
        );

        let status = successes(OP_STATUS);
        assert_eq!(status.len(), 2, "credential.status pins exactly two cases");
        assert_eq!(
            serde_json::to_string(&status_resolved).unwrap(),
            status[0],
            "{regenerate}"
        );
        assert_eq!(
            serde_json::to_string(&status_unresolved).unwrap(),
            status[1],
            "{regenerate}"
        );
    }

    #[tokio::test]
    async fn bus_seal_open_samples_are_producer_generated_and_pinned() {
        use base64::Engine as _;
        use credentials_core::{fleet::BUS_KEY_ID, kem};
        use sha2::{Digest, Sha256};

        let (surface, admin, store) = scoped_rig(22);
        let bytes = |start: u8| std::array::from_fn::<_, 32, _>(|i| start + i as u8);
        let pem = kem::pem_from_scalar(&bytes(32));
        let (public, key_id) = kem::public_half(&pem).unwrap();
        store
            .create(
                BUS_KEY_ID,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        store
            .set_categories_audited(
                BUS_KEY_ID,
                credentials_core::store::SetCategoryMode::Set,
                &["bus-test-keys".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "ckbus",
                SelectorKind::Category,
                "bus-test-keys",
                GrantOperation::Open,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        admin.record_bind(23, reserved("ckbus"));
        let probe = json!({
            "credential_id": BUS_KEY_ID, "enc_b64": "", "ciphertext_b64": "",
            "info_b64": "", "aad_b64": "",
        });
        let denied = scoped_route_request(&surface, &admin, 23, OP_OPEN, probe.clone()).await;
        assert_eq!(
            denied["result"]["error"],
            json!({"code": "not_found", "class": "permanent"})
        );

        for (channel, principal, operation) in [
            (22, "engram", GrantOperation::Open),
            (23, "ckbus", GrantOperation::Open),
            (24, "callosum", GrantOperation::Read),
        ] {
            store
                .create_read_grant_audited(
                    "reserved",
                    principal,
                    SelectorKind::Exact,
                    BUS_KEY_ID,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
            admin.record_bind(channel, reserved(principal));
        }
        let announce = scoped_route_request(
            &surface,
            &admin,
            24,
            OP_PUBLIC_KEY,
            json!({"credential_id": BUS_KEY_ID}),
        )
        .await;
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let public_hex = hex(&public);
        assert_eq!(announce["result"]["public_key_hex"], public_hex);
        assert_eq!(announce["result"]["key_id"], key_id);

        let archive_key = bytes(64);
        let engram = (
            b"ck-bus-seal/v1/engram/A|B|cut_id".as_slice(),
            archive_key.as_slice(),
            128,
        );
        let ckbus = (
            b"ck-bus-seal/v1/ckbus/A|B".as_slice(),
            b"sample handoff".as_slice(),
            160,
        );
        let bare = (b"ck-bus-seal/v1/ckbus/".as_slice(), ckbus.1, 192);
        let aad = b"bus-seal-v1 sample";
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        for (info, code) in [(engram.0, "bus_seal_info_domain"), (ckbus.0, "open_failed")] {
            let mut request = probe.clone();
            request["info_b64"] = b64(info).into();
            let reply = scoped_route_request(&surface, &admin, 23, OP_OPEN, request).await;
            assert_eq!(
                reply["result"]["error"],
                json!({"code": code, "class": "permanent"})
            );
        }
        let mut cases = Vec::new();
        for (name, principal, channel, (info, plaintext, start), succeeds) in [
            ("engram_open", "engram", 22, engram, true),
            ("ckbus_open", "ckbus", 23, ckbus, true),
            ("ckbus_with_engram_info", "ckbus", 23, engram, false),
            ("engram_with_ckbus_info", "engram", 22, ckbus, false),
            ("bare_prefix", "ckbus", 23, bare, false),
        ] {
            let ikm = bytes(start);
            let (enc, ciphertext) =
                kem::seal_base_with_ephemeral_ikm(&public, plaintext, info, aad, ikm)
                    .expect("seal deterministic base-mode sample");
            let request = json!({
                "credential_id": BUS_KEY_ID,
                "enc_b64": b64(&enc),
                "ciphertext_b64": b64(&ciphertext),
                "info_b64": b64(info),
                "aad_b64": b64(aad),
            });
            let request_utf8 = serde_json::to_string(&request).unwrap();
            let reply_utf8 =
                scoped_route_reply_utf8(&surface, &admin, channel, OP_OPEN, request).await;
            let reply: serde_json::Value = serde_json::from_str(&reply_utf8).unwrap();
            let expected = if succeeds {
                json!({"result": {"key_id": key_id, "plaintext_b64": b64(plaintext)}})
            } else {
                json!({"result": {"error": {"code": "bus_seal_info_domain", "class": "permanent"}}})
            };
            assert_eq!(reply, expected, "{name}");
            cases.push(json!({
                "name": name,
                "principal": format!("reserved:{principal}"),
                "recipient_public_key_hex": public_hex,
                "ephemeral_ikm_hex": hex(&ikm),
                "enc_hex": hex(&enc),
                "ciphertext_hex": hex(&ciphertext),
                "info_hex": hex(info),
                "aad_hex": hex(aad),
                "plaintext_hex": hex(plaintext),
                "request_utf8": request_utf8,
                "reply_utf8": reply_utf8,
            }));
        }

        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bus-seal-v1");
        let contents = serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n";
        let readme = std::fs::read(path.join("README.md")).unwrap();
        let sums = format!(
            "{:x}  README.md\n{:x}  cases.json\n",
            Sha256::digest(readme),
            Sha256::digest(contents.as_bytes()),
        );
        for (file, generated) in [("cases.json", contents), ("SHA256SUMS", sums)] {
            if std::env::var("CK_EMIT_BUS_SEAL_VECTORS").as_deref() == Ok("1") {
                std::fs::write(path.join(file), generated).unwrap();
            } else {
                assert_eq!(
                    std::fs::read_to_string(path.join(file)).unwrap(),
                    generated,
                    "{file}"
                );
            }
        }
    }

    /// Pin successful key and scoped replies from the real request dispatcher. Only the
    /// inputs are fixed here; the signing, public-key derivation, read, report receipt
    /// and result envelope all run through production code. A fixed Ed25519 seed and
    /// message make the signature deterministic without publishing any real key material.
    /// The seal sample is made the same way: synthetic X25519 scalars for the vault key
    /// (bytes 32..64) and the recipient (64..96), and a fixed ephemeral seed (96..128)
    /// in place of fresh randomness. `scripts/hpke-independent-open.py` opens it with a
    /// separate HPKE implementation using those same scalars. The same vault KEM key
    /// also yields the second `credential.public_key` sample, so clients decode the
    /// X25519 reply the vault really sends, not only the Ed25519 one.
    /// The base-mode open sample targets that same vault key, with ephemeral input
    /// keying material (IKM) bytes 128..160 and opaque row metadata followed by
    /// bytes 160..192 as aad.
    #[tokio::test]
    async fn key_and_scoped_wire_fixture_pins_real_success_replies() {
        use base64::Engine as _;

        let (surface, admin, store) = scoped_rig(22);
        let principal = "wire-fixture-consumer";
        let key_id = "signing:wire-fixture";
        // RFC 8410 PKCS#8 v1 container followed by a publicly known, synthetic seed.
        // The vault parses this private input and derives both public outputs itself.
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend(0_u8..32);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        store
            .create(
                key_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.into_bytes(),
                    None,
                ),
            )
            .expect("create synthetic signing key");
        store
            .create(
                "oauth:anthropic",
                &VaultRecord::new_oauth(
                    "test",
                    "anthropic",
                    credentials_core::oauth::OAuthCredential {
                        access_token: "fixture-not-a-secret".to_string().into(),
                        refresh_token: "fixture-not-a-refresh-token".to_string().into(),
                        expires_at_ms: Some(4_102_444_800_000),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"fixture-not-a-secret".to_vec(),
                ),
            )
            .expect("create synthetic scoped credential");
        let kem_id = "kem:wire-fixture";
        let scalar = |start: u8| -> [u8; 32] { std::array::from_fn(|i| start + i as u8) };
        store
            .create(
                kem_id,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    credentials_core::kem::pem_from_scalar(&scalar(32)).into_bytes(),
                    None,
                ),
            )
            .expect("create synthetic KEM key");
        let (recipient_public, _) = credentials_core::kem::public_half(
            &credentials_core::kem::pem_from_scalar(&scalar(64)),
        )
        .unwrap();
        surface.fix_seal_ephemeral_for_test(scalar(96));
        for (id, operation) in [
            (key_id, GrantOperation::Sign),
            (key_id, GrantOperation::Read),
            (key_id, GrantOperation::Open),
            ("oauth:anthropic", GrantOperation::Read),
            (kem_id, GrantOperation::Seal),
            (kem_id, GrantOperation::Open),
            (kem_id, GrantOperation::Read),
        ] {
            store
                .create_read_grant_audited(
                    "reserved",
                    principal,
                    SelectorKind::Exact,
                    id,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .expect("grant fixture operation");
        }
        admin.record_bind(22, reserved(principal));

        let payload_b64 =
            base64::engine::general_purpose::STANDARD.encode(b"fixture-ed25519-message");
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (open_public, _) = credentials_core::kem::public_half(
            &credentials_core::kem::pem_from_scalar(&scalar(32)),
        )
        .unwrap();
        let info = b"plexus-sent-text/v1";
        let aad = [b"row:42|conn:7|recipients:".as_slice(), &scalar(160)].concat();
        let plaintext = "Hello, Plexus! 👋";
        let (enc, ciphertext) = credentials_core::kem::seal_base_with_ephemeral_ikm(
            &open_public,
            plaintext.as_bytes(),
            info,
            &aad,
            scalar(128),
        )
        .expect("seal deterministic base-mode fixture");
        let open_request = json!({
            "credential_id": kem_id,
            "enc_b64": encode(&enc),
            "ciphertext_b64": encode(&ciphertext),
            "info_b64": encode(info),
            "aad_b64": encode(&aad),
        });
        let open_reply =
            scoped_route_request(&surface, &admin, 22, OP_OPEN, open_request.clone()).await;
        assert_eq!(
            open_reply["result"]["plaintext_b64"],
            encode(plaintext.as_bytes())
        );

        store
            .create(
                "kem:wire-ungranted",
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    credentials_core::kem::pem_from_scalar(&scalar(32)).into_bytes(),
                    None,
                ),
            )
            .expect("create ungranted KEM key");
        let mut modified_ciphertext = ciphertext.clone();
        modified_ciphertext[0] ^= 1;
        let mut refusal_cases = Vec::new();
        let mut refusal_requests = Vec::new();
        let mut refusals = Vec::new();
        for (outcome, field, value, code) in [
            (
                "modified ciphertext",
                "ciphertext_b64",
                encode(&modified_ciphertext),
                "open_failed",
            ),
            (
                "wrong aad",
                "aad_b64",
                encode(b"row:43|conn:7|recipients:"),
                "open_failed",
            ),
            (
                "non-KEM credential",
                "credential_id",
                key_id.to_string(),
                "kind_not_openable",
            ),
            (
                "no open grant",
                "credential_id",
                "kem:wire-ungranted".to_string(),
                "not_found",
            ),
            (
                "malformed base64",
                "enc_b64",
                "%%%".to_string(),
                "malformed_encoding",
            ),
        ] {
            let mut request = open_request.clone();
            request[field] = value.into();
            let reply = scoped_route_request(&surface, &admin, 22, OP_OPEN, request.clone()).await;
            assert_eq!(
                reply,
                json!({"result": {"error": {"class": "permanent", "code": code}}}),
                "{outcome}"
            );
            refusal_cases.push(outcome);
            refusal_requests.push(serde_json::to_string(&request).unwrap());
            refusals.push(serde_json::to_string(&reply).unwrap());
        }
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let open_row = json!({
            "op": OP_OPEN,
            "request": serde_json::to_string(&open_request).unwrap(),
            "success": [serde_json::to_string(&open_reply).unwrap()],
            "refusal_cases": refusal_cases,
            "refusal_requests": refusal_requests,
            "refusals": refusals,
            "hpke": {
                "mode": "base",
                "kem_id": 0x0020,
                "kdf_id": 0x0001,
                "aead_id": 0x0003,
                "recipient_public_key_hex": hex(&open_public),
                "enc_hex": hex(&enc),
                "ephemeral_ikm_hex": hex(&scalar(128)),
                "info": std::str::from_utf8(info).unwrap(),
                "aad_hex": hex(&aad),
                "plaintext": plaintext,
            },
        });
        // Each request names the fixture field that pins its input, or None when only
        // its reply is pinned. A row's replies are pinned in request order: the first
        // request for an op is `success[0]`, the next `success[1]`.
        let requests = [
            (
                OP_SIGN,
                Some("request"),
                json!({"credential_id": key_id, "payload_b64": payload_b64}),
            ),
            (
                OP_PUBLIC_KEY,
                Some("request"),
                json!({"credential_id": key_id}),
            ),
            (
                OP_PUBLIC_KEY,
                Some("x25519_request"),
                json!({"credential_id": kem_id}),
            ),
            (
                OP_SEAL,
                Some("request"),
                json!({
                    "credential_id": kem_id,
                    "recipient_public_key_b64": encode(&recipient_public),
                    "info_b64": encode(b"fixture-seal-info"),
                    "aad_b64": encode(b"fixture-seal-aad"),
                    "plaintext_b64": encode(b"fixture-push-payload"),
                }),
            ),
            (
                OP_GET_SCOPED,
                None,
                json!({"credential_id": "oauth:anthropic", "min_ttl_ms": 300_000}),
            ),
            (
                OP_REPORT_AUTH_FAILURE,
                None,
                json!({"credential_id": "oauth:anthropic", "provider_status": 401,
                "record_version": 1, "reporter_source": "direct"}),
            ),
        ];
        let mut produced = Vec::new();
        let mut key_requests = Vec::new();
        for (op, request_field, params) in requests {
            if let Some(field) = request_field {
                key_requests.push((op, field, serde_json::to_string(&params).unwrap()));
            }
            let reply = scoped_route_request(&surface, &admin, 22, op, params).await;
            assert!(reply["result"]["error"].is_null(), "{op}: {reply}");
            produced.push((op, serde_json::to_string(&reply).unwrap()));
        }

        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/enrollment_wire_contract.json"
        ))
        .expect("decode wire fixture");
        let pinned_open = fixture["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["op"] == OP_OPEN);
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            // Replace only the generated row so unrelated fixture bytes stay untouched.
            let render = |row: &serde_json::Value| {
                serde_json::to_string_pretty(row)
                    .unwrap()
                    .lines()
                    .map(|line| format!("    {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/enrollment_wire_contract.json");
            let text = std::fs::read_to_string(&path).unwrap();
            let (old, new) = if let Some(old) = pinned_open {
                (render(old), render(&open_row))
            } else {
                let anchor = "    {\n      \"op\": \"credential.seal\",";
                (
                    anchor.to_string(),
                    format!("{},\n{anchor}", render(&open_row)),
                )
            };
            assert_eq!(text.matches(&old).count(), 1, "unique open fixture row");
            std::fs::write(path, text.replacen(&old, &new, 1)).unwrap();
        } else {
            assert_eq!(
                Some(&open_row),
                pinned_open,
                "regenerate credential.open with UPDATE_FIXTURES=1 and review the diff"
            );
        }
        let public_key_row = fixture["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["op"] == OP_PUBLIC_KEY)
            .unwrap();
        let x25519: serde_json::Value =
            serde_json::from_str(public_key_row["success"][1].as_str().unwrap()).unwrap();
        assert_eq!(
            open_row["hpke"]["recipient_public_key_hex"],
            x25519["result"]["public_key_hex"]
        );
        assert_eq!(open_reply["result"]["key_id"], x25519["result"]["key_id"]);
        let pinned: Vec<_> = produced
            .iter()
            .enumerate()
            .map(|(position, (op, _))| {
                let index = produced[..position]
                    .iter()
                    .filter(|(earlier, _)| earlier == op)
                    .count();
                let row = fixture["operations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["op"] == *op);
                (
                    *op,
                    row.map_or(serde_json::Value::Null, |row| row["success"][index].clone()),
                )
            })
            .collect();
        let produced: Vec<_> = produced
            .into_iter()
            .map(|(op, reply)| (op, serde_json::Value::String(reply)))
            .collect();
        assert_eq!(
            produced, pinned,
            "regenerate only these fixture successes from the producer bytes on the left; \
             preserve all other entries byte-for-byte"
        );
        for (op, field, request) in key_requests {
            let row = fixture["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["op"] == op)
                .unwrap();
            assert_eq!(
                request, row[field],
                "pin the {op} input used for the real reply in `{field}`"
            );
        }
    }

    /// Enrollment refusals carry their retry policy in `class`, the field every
    /// read-surface refusal uses, and consumers validate it against the read surface's
    /// closed class set. A disposition that serialized to anything outside that set would
    /// be decoded as an unknown class and silently downgraded to retryable.
    #[test]
    fn every_enrollment_disposition_is_a_member_of_the_error_class_wire_set() {
        for disposition in [
            EnrollmentDisposition::Permanent,
            EnrollmentDisposition::Transient,
        ] {
            // Exhaustive match: adding a variant stops this from compiling, which brings
            // the author here to add the new variant to the array above.
            match disposition {
                EnrollmentDisposition::Permanent | EnrollmentDisposition::Transient => {}
            }
            let wire = serde_json::to_value(disposition).expect("serialize disposition");
            let wire = wire.as_str().expect("a disposition serializes as a string");
            assert!(
                read_surface::ERROR_CLASS_WIRE_SET.contains(&wire),
                "enrollment disposition {disposition:?} serializes to `{wire}`, which is not \
                 in the read-surface error class set {:?}",
                read_surface::ERROR_CLASS_WIRE_SET
            );
        }
    }

    #[tokio::test]
    async fn enrollment_display_name_wire_requests_replies_and_refusals() {
        use credentials_core::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V2};
        let (surface, admin, store) = scoped_rig(117);
        let before = store.audit_tip().unwrap();
        for invalid in [
            json!(""),
            json!(" "),
            json!("🦀".repeat(41)),
            json!("a\nb"),
            json!("a\u{2028}b"),
            json!("a\u{2029}b"),
            json!("a\u{202e}b"),
            json!("a\u{200d}b"),
            json!(null),
            json!(7),
        ] {
            let frame = enrollment_route_frame(&surface, &admin, OP_ENROLL_PROPOSE, json!({"proposed_name":"consumer","request_secret_hash":"a".repeat(64),"display_name":invalid})).await;
            assert_enrollment_refusal(&frame, "invalid_params", "permanent");
            assert_eq!(store.audit_tip().unwrap(), before);
        }
        let params = read_surface::EnrollProposeParams {
            proposed_name: "consumer".into(),
            request_secret_hash: "a".repeat(64),
            display_name: Some("Claude sign-in for Pi".into()),
            requested_grants: None,
        };
        let proposed = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            serde_json::to_value(&params).unwrap(),
        )
        .await;
        let body: serde_json::Value = serde_json::from_slice(&proposed.body).unwrap();
        assert_eq!(proposed.header.ty, FrameType::Response);
        let request_id = body["result"]["request_id"].as_str().unwrap().to_owned();
        let mut op = AdminOpBody::EnrollApprove {
            v: ADMIN_OP_SCHEMA_V2,
            request_id: "request-id".into(),
            final_name: "consumer".into(),
            display_name: Some("Approved Pi label".into()),
            keep_grants: false,
            grant_requested: false,
        };
        let approval_bytes = String::from_utf8(op.to_bytes().unwrap()).unwrap();
        if let AdminOpBody::EnrollApprove { request_id: id, .. } = &mut op {
            *id = request_id;
        }
        let mut reply = apply(
            &store,
            op,
            "operator",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
        assert_eq!(reply["display_name"], "Approved Pi label");
        reply["enrollment_id"] = "enrollment-id".into();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enrollment_wire_contract.json");
        let mut text = std::fs::read_to_string(&path).unwrap();
        let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
        for (operation, key, actual) in [
            (
                OP_ENROLL_PROPOSE,
                "display_name_request",
                serde_json::to_string(&params).unwrap(),
            ),
            (
                "admin.enroll_approve",
                "display_name_request",
                approval_bytes,
            ),
            (
                "admin.enroll_approve",
                "display_name_success",
                serde_json::to_string(&json!({"result":reply})).unwrap(),
            ),
        ] {
            let row = fixture["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["op"] == operation)
                .unwrap();
            if std::env::var("UPDATE_ENROLLMENT_WIRE_FIXTURE").as_deref() == Ok("1") {
                let replacement = format!("      \"{key}\": {},", json!(actual));
                if let Some(old) = row.get(key) {
                    let old_line = format!("      \"{key}\": {old},");
                    assert_eq!(text.matches(&old_line).count(), 1);
                    text = text.replacen(&old_line, &replacement, 1);
                } else {
                    let anchor = format!("      \"op\": \"{operation}\",");
                    let operations_start = text.find("\"operations\":").unwrap();
                    let offset = operations_start
                        + text[operations_start..].find(&anchor).unwrap()
                        + anchor.len();
                    text.insert_str(offset, &format!("\n{replacement}"));
                }
            } else {
                assert_eq!(
                    row[key], actual,
                    "regenerate with UPDATE_ENROLLMENT_WIRE_FIXTURE=1"
                );
            }
        }
        if std::env::var("UPDATE_ENROLLMENT_WIRE_FIXTURE").as_deref() == Ok("1") {
            std::fs::write(path, text).unwrap();
        }
    }

    #[tokio::test]
    async fn enrollment_route_refusals_are_responses_and_unknown_matches_wrong_secret() {
        let (surface, admin, store) = scoped_rig(116);
        let secret = "11".repeat(32);
        let secret_hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();

        let invalid = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            json!({"proposed_name":"bad:name","request_secret_hash":secret_hash.clone()}),
        )
        .await;
        assert_enrollment_refusal(&invalid, "invalid_params", "permanent");

        let proposed = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            json!({"proposed_name":"consumer","request_secret_hash":secret_hash.clone()}),
        )
        .await;
        assert_eq!(proposed.header.ty, FrameType::Response);
        let proposed_body: serde_json::Value = serde_json::from_slice(&proposed.body).unwrap();
        let request_id = proposed_body["result"]["request_id"]
            .as_str()
            .expect("request id")
            .to_string();

        // A DIFFERENT SECRET IS A DIFFERENT CALLER. This used to send the SAME hash and
        // assert `pending_exists`, which pinned the crash gap rather than the squatter
        // refusal: `request_id` is minted server-side, so a consumer that crashed after
        // the row committed could not poll and could not re-propose, and was wedged out
        // of its own enrollment until TTL. Same name + same secret now RESUMES (asserted
        // below); same name + different secret is the case that must still refuse.
        let duplicate = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            json!({"proposed_name":"consumer","request_secret_hash":"c".repeat(64)}),
        )
        .await;
        assert_enrollment_refusal(&duplicate, "pending_exists", "permanent");

        // THE RESUME, over the wire rather than only at the store: the same secret returns
        // the SAME id. A second id for one pending row would leave the first unreachable
        // and still holding the name.
        let resumed = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            json!({"proposed_name":"consumer","request_secret_hash":secret_hash.clone()}),
        )
        .await;
        assert_eq!(resumed.header.ty, FrameType::Response);
        let resumed_body: serde_json::Value = serde_json::from_slice(&resumed.body).unwrap();
        assert_eq!(
            resumed_body["result"]["request_id"].as_str(),
            Some(request_id.as_str()),
            "a crashed proposer resuming with its own secret must get its original id back"
        );

        let unknown = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_POLL,
            json!({"request_id":"ff".repeat(32),"request_secret":secret.clone()}),
        )
        .await;
        let wrong_secret = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_POLL,
            json!({"request_id":request_id.clone(),"request_secret":"22".repeat(32)}),
        )
        .await;
        assert_enrollment_refusal(&unknown, "not_found", "permanent");
        assert_enrollment_refusal(&wrong_secret, "not_found", "permanent");
        assert_eq!(unknown.body, wrong_secret.body);

        let pending = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_POLL,
            json!({"request_id":request_id.clone(),"request_secret":secret.clone()}),
        )
        .await;
        assert_eq!(pending.header.ty, FrameType::Response);
        assert_eq!(pending.body, br#"{"result":{"status":"pending"}}"#);

        store
            .approve_enrollment(&request_id, "consumer", "operator")
            .expect("approve");
        let approved = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_POLL,
            json!({"request_id":request_id.clone(),"request_secret":secret.clone()}),
        )
        .await;
        assert_eq!(approved.header.ty, FrameType::Response);
        let approved_body: serde_json::Value = serde_json::from_slice(&approved.body).unwrap();
        assert_eq!(approved_body["result"]["status"], "approved");
        assert_eq!(approved_body["result"]["token_generation"], 1);
        let token = approved_body["result"]["token"]
            .as_str()
            .expect("token")
            .to_string();

        let consumed = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_POLL,
            json!({"request_id":request_id.clone(),"request_secret":secret.clone()}),
        )
        .await;
        assert_enrollment_refusal(&consumed, "already_consumed", "permanent");

        let stale = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_ROTATE,
            json!({"token":token.clone(),"expected_token_generation":2}),
        )
        .await;
        assert_enrollment_refusal(&stale, "stale_generation", "permanent");
        let rotated = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_ROTATE,
            json!({"token":token.clone(),"expected_token_generation":1}),
        )
        .await;
        assert_eq!(rotated.header.ty, FrameType::Response);
        let old_token = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_ROTATE,
            json!({"token":token.clone(),"expected_token_generation":1}),
        )
        .await;
        assert_enrollment_refusal(&old_token, "not_found", "permanent");
        assert_eq!(old_token.body, unknown.body);
    }

    #[tokio::test]
    async fn enrollment_requested_grants_validates_shapes_and_four_entry_boundary() {
        let (surface, admin, store) = deposit_cookie_rig(116);
        let valid = json!([
            {"selector":{"category":"llm-provider"},"operation":"read"},
            {"selector":{"category":"llm-provider"},"operation":"list"},
            {"selector":{"exact":"apikey:zai"},"operation":"read"},
            {"selector":{"exact":"apikey:zai"},"operation":"list"}
        ]);
        let mut too_many = valid.as_array().unwrap().clone();
        too_many.push(json!({"selector":{"exact":"apikey:other"},"operation":"read"}));
        for invalid in [
            json!([]),
            json!(null),
            json!({}),
            json!(too_many),
            json!([valid[0].clone(), valid[0].clone()]),
            json!([{"selector":{"category":"llm-provider"},"operation":"sign"}]),
            json!([{"selector":{"category":"llm-provider"},"operation":"open"}]),
            json!([{"selector":{"category":"llm-provider"},"operation":"deposit"}]),
            json!([{"selector":{"category":"llm-provider"},"operation":"seal"}]),
            json!([{"selector":{"category":"llm-provider"},"operation":"account_token"}]),
            json!([{"selector":{"exact":"github_app:sample"},"operation":"policy_token"}]),
            json!([{"selector":{"category":"bad category"},"operation":"read"}]),
            json!([{"selector":{"exact":""},"operation":"read"}]),
            json!([{"selector":{"audience":"provider"},"operation":"read"}]),
            json!([{"selector":{"category":"llm-provider","exact":"apikey:zai"},"operation":"read"}]),
            json!([{"selector":{},"operation":"read"}]),
            json!([{"selector":{"exact":7},"operation":"read"}]),
            json!([{"selector":{"exact":"apikey:zai"},"operation":"read","extra":true}]),
        ] {
            let before = store.audit_tip().unwrap();
            let frame = enrollment_route_frame(&surface, &admin, OP_ENROLL_PROPOSE, json!({
                "proposed_name":"consumer", "request_secret_hash":"a".repeat(64), "requested_grants":invalid,
            })).await;
            assert_enrollment_refusal(&frame, "invalid_params", "permanent");
            assert_eq!(store.audit_tip().unwrap(), before);
            assert_eq!(
                store
                    .with_raw_conn(|conn| conn.query_row(
                        "SELECT COUNT(*) FROM pending_enrollments",
                        [],
                        |row| row.get::<_, i64>(0)
                    ))
                    .unwrap(),
                0
            );
        }
        let params: EnrollProposeParams = serde_json::from_value(json!({
            "proposed_name":"consumer", "request_secret_hash":"a".repeat(64), "requested_grants":valid,
        })).unwrap();
        let frame = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            serde_json::to_value(&params).unwrap(),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(body["result"]["request_id"].is_string(), "{body}");
        let stored: String = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT requested_grants_json FROM pending_enrollments",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap(),
            valid
        );
    }

    #[tokio::test]
    async fn enrollment_requested_grants_wire_golden() {
        use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2};
        let (surface, admin, _store) = scoped_rig(116);
        let params: EnrollProposeParams = serde_json::from_value(json!({
            "proposed_name":"consumer", "request_secret_hash":"a".repeat(64),
            "requested_grants":[{"selector":{"category":"llm-provider"},"operation":"read"}],
        }))
        .unwrap();
        let frame = enrollment_route_frame(
            &surface,
            &admin,
            OP_ENROLL_PROPOSE,
            serde_json::to_value(&params).unwrap(),
        )
        .await;
        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(body["result"]["request_id"].is_string(), "{body}");
        let op = AdminOpBody::EnrollApprove {
            v: ADMIN_OP_SCHEMA_V2,
            request_id: "request-id".into(),
            final_name: "consumer".into(),
            display_name: None,
            keep_grants: false,
            grant_requested: true,
        };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enrollment_wire_contract.json");
        let mut text = std::fs::read_to_string(&path).unwrap();
        let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
        for (operation, actual) in [
            (OP_ENROLL_PROPOSE, serde_json::to_string(&params).unwrap()),
            (
                "admin.enroll_approve",
                String::from_utf8(op.to_bytes().unwrap()).unwrap(),
            ),
        ] {
            let key = "requested_grants_request";
            let row = fixture["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["op"] == operation)
                .unwrap();
            if std::env::var("UPDATE_ENROLLMENT_WIRE_FIXTURE").as_deref() == Ok("1") {
                let replacement = format!("      \"{key}\": {},", json!(actual));
                if let Some(old) = row.get(key) {
                    let old_line = format!("      \"{key}\": {old},");
                    assert_eq!(text.matches(&old_line).count(), 1);
                    text = text.replacen(&old_line, &replacement, 1);
                } else {
                    let anchor = format!("      \"op\": \"{operation}\",");
                    let start = text.find("\"operations\":").unwrap();
                    let offset = start + text[start..].find(&anchor).unwrap() + anchor.len();
                    text.insert_str(offset, &format!("\n{replacement}"));
                }
            } else {
                assert_eq!(
                    row[key], actual,
                    "regenerate with UPDATE_ENROLLMENT_WIRE_FIXTURE=1"
                );
            }
        }
        if std::env::var("UPDATE_ENROLLMENT_WIRE_FIXTURE").as_deref() == Ok("1") {
            std::fs::write(path, text).unwrap();
        }
    }

    #[test]
    fn credential_get_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::GetParams {
                handle: "ckh_request_shape".to_owned(),
                min_ttl_ms: Some(30_000),
                force_refresh: true,
            },
            &["handle", "min_ttl_ms", "force_refresh"],
            "credential.get",
        );
    }

    #[test]
    fn credential_get_scoped_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::GetScopedParams {
                scope: None,
                credential_id: "apikey:request-shape".to_owned(),
                enrollment_token: None,
                min_ttl_ms: None,
            },
            &["credential_id"],
            "credential.get_scoped",
        );
        assert_request_key_set(
            read_surface::GetScopedParams {
                scope: None,
                credential_id: "apikey:request-shape".to_owned(),
                enrollment_token: Some("cke_request_shape".to_owned()),
                min_ttl_ms: Some(120_000),
            },
            &["credential_id", "enrollment_token", "min_ttl_ms"],
            "credential.get_scoped",
        );
    }

    /// A SCOPED READ HONOURS `min_ttl_ms` EXACTLY AS THE HANDLE PATH DOES.
    ///
    /// The consumer-visible half of the cutover from handle-addressed `credential.get` to
    /// grant-addressed `credential.get_scoped`. Nine production call sites on the insula
    /// seat pass 120_000 against a 35s fetch deadline; that 85s of margin is what makes
    /// "the token was alive when I started" imply "alive when the upstream answered". A
    /// scoped op that silently dropped the floor would let a mid-request 401 be
    /// indistinguishable from a revoked credential, so a HEALTHY credential gets reported
    /// dead and needs an operator re-login for what was a race.
    ///
    /// Mirrors `impossible_min_ttl_refuses_after_one_exchange_with_paired_wire_error`
    /// deliberately: same harness, same record shape, scoped addressing. Parity is the
    /// property, so the two must be comparable line by line.
    ///
    /// MY FIRST VERSION OF THIS TEST ASSERTED A REFUSAL ON A STATIC CREDENTIAL AND FAILED,
    /// correctly. A static record cannot refresh, so `refreshed_for_min_ttl` is false and
    /// no refusal is sound -- the tree already pinned that as
    /// `static_credential_with_oversized_min_ttl_is_served_without_a_refusal`. The
    /// refusal exists only after a real exchange provably fails the demand.
    #[tokio::test]
    async fn a_scoped_read_refuses_an_unsatisfiable_min_ttl_after_one_exchange() {
        const INITIAL_TTL_MS: i64 = 10 * 60 * 1000;
        const FRESH_TTL_MS: i64 = 60 * 60 * 1000;
        const DEMAND_MS: i64 = 2 * 60 * 60 * 1000;

        let (surface, store, calls) = ttl_surface(199, FRESH_TTL_MS);
        let _handle = seed_ttl_refreshable(&store, "oauth:ttl-scoped", INITIAL_TTL_MS);
        store
            .create_read_grant_audited(
                "reserved",
                "ttl-probe",
                credentials_core::store::SelectorKind::Exact,
                "oauth:ttl-scoped",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");
        let principal = subc_protocol::Principal::Reserved {
            module_id: "ttl-probe".to_owned(),
        };

        let outcome = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &read_surface::GetScopedParams {
                    scope: None,
                    credential_id: "oauth:ttl-scoped".to_owned(),
                    enrollment_token: None,
                    min_ttl_ms: Some(DEMAND_MS),
                },
            )
            .await;

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the demand must trigger exactly one upstream exchange on the scoped path \
             too: a scoped op that ignored min_ttl_ms would make ZERO"
        );
        let read_surface::GetOutcome::Err { error } = outcome else {
            panic!("a fresh token shorter than the demand must refuse on the scoped path");
        };
        assert_eq!(error.code, read_surface::ReadError::TtlUnsatisfiable);
        assert_eq!(
            error.class,
            read_surface::ErrorClass::ContextOverflow,
            "reduce-and-retry, never permanent: a permanent class here would license a \
             consumer to discard a credential that is merely short-lived"
        );
    }

    /// AN ENROLLMENT TOKEN AUTHORIZES A SCOPED READ, AND A REVOKED ONE DOES NOT.
    ///
    /// This is the property that makes the ceremony worth having: until the resolver
    /// existed, a consumer could complete enrollment, persist a token, and find that no
    /// operation accepted it — a credential that proved nothing, which is worse than no
    /// credential because it looks like access.
    ///
    /// The revoked arm is the load-bearing half. A token that keeps working after
    /// revocation is not a smaller defect than one that never worked; it is the one that
    /// matters, because revocation is the only control the operator has over a consumer
    /// they no longer trust.
    #[tokio::test]
    async fn an_enrollment_token_authorizes_a_scoped_read_until_it_is_revoked() {
        let (surface, store, _db, _root) = tmp_surface_with_store(197);
        store
            .create(
                "apikey:enrolled-read",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"secret".to_vec(), None),
            )
            .expect("create record");
        store
            .create_read_grant_audited(
                "enrolled",
                "probe-consumer",
                credentials_core::store::SelectorKind::Exact,
                "apikey:enrolled-read",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");

        // The request secret is minted by the CONSUMER and only its hash reaches the
        // vault, which is what stops a squatter from collecting a token for a name it
        // proposed but does not hold.
        let request_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret_hash = credentials_core::enrollment::enrollment_secret_hash(request_secret)
            .expect("hashable secret");
        let request = store
            .propose_enrollment("probe-consumer", &secret_hash)
            .expect("propose");
        // The grant is pre-provisioned on purpose; approval explicitly accepts its reach.
        store
            .approve_enrollment_with_grants(&request.request_id, "probe-consumer", true, "operator")
            .expect("approve");
        let token = match store
            .poll_enrollment(&request.request_id, request_secret)
            .expect("poll")
        {
            credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
            other => panic!("an approved request must poll Approved, got {other:?}"),
        };

        let served = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::GetScopedParams {
                    scope: None,
                    credential_id: "apikey:enrolled-read".to_owned(),
                    enrollment_token: Some(token.clone()),
                    min_ttl_ms: None,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(served) = served else {
            panic!("a live enrollment token must authorize the read its grant covers: {served:?}");
        };
        assert_eq!(
            served.credential_id.as_deref(),
            Some("apikey:enrolled-read"),
            "and the reply names the credential it resolved, for binding verification"
        );

        store
            .revoke_enrollment("probe-consumer", "operator")
            .expect("revoke");
        let refused = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::GetScopedParams {
                    scope: None,
                    credential_id: "apikey:enrolled-read".to_owned(),
                    enrollment_token: Some(token.clone()),
                    min_ttl_ms: None,
                },
            )
            .await;
        let read_surface::GetOutcome::Err { error } = refused else {
            panic!("a revoked token must stop working immediately: {refused:?}");
        };
        assert_eq!(
            error.code,
            read_surface::ReadError::NotFound,
            "and must be indistinguishable from an unknown token, so a caller cannot \
             enumerate which consumer names ever existed"
        );
    }

    /// `credential.list_scoped` carries exactly one optional parameter.
    ///
    /// This test used to be named ..._is_exactly_an_empty_object and asserted `&[]`. The
    /// rename is the point: `enrollment_token` is how a host-launched consumer identifies
    /// itself, and `skip_serializing_if` means a supervised module still sends `{}` on
    /// the wire. So the empty-object case survives as the ABSENT arm below rather than as
    /// the whole contract.
    ///
    /// Both arms are pinned because they are different claims. The absent arm says a
    /// module's call did not grow a field; the present arm says the token is spelled
    /// `enrollment_token` and nothing else, which is what a consumer's client must match
    /// byte for byte.
    #[test]
    fn credential_list_scoped_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::ListScopedParams {
                enrollment_token: None,
            },
            &[],
            "credential.list_scoped",
        );
        assert_request_key_set(
            read_surface::ListScopedParams {
                enrollment_token: Some("cke_request_shape".to_owned()),
            },
            &["enrollment_token"],
            "credential.list_scoped",
        );
    }

    #[test]
    fn credential_sign_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::SignParams {
                handle: Some("ckh_request_shape".to_owned()),
                credential_id: Some("signing_key:request-shape".to_owned()),
                payload_b64: "AQI=".to_owned(),
                enrollment_token: Some("tok_request_shape".to_owned()),
            },
            &["handle", "credential_id", "payload_b64", "enrollment_token"],
            "credential.sign",
        );
    }

    #[test]
    fn credential_public_key_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::PublicKeyParams {
                handle: Some("ckh_request_shape".to_owned()),
                credential_id: Some("signing_key:request-shape".to_owned()),
                enrollment_token: Some("tok_request_shape".to_owned()),
            },
            &["handle", "credential_id", "enrollment_token"],
            "credential.public_key",
        );
    }

    #[test]
    fn credential_seal_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::SealParams {
                credential_id: "kem:request-shape".to_owned(),
                recipient_public_key_b64: "AQI=".to_owned(),
                info_b64: "AQI=".to_owned(),
                aad_b64: "AQI=".to_owned(),
                plaintext_b64: "AQI=".to_owned(),
                enrollment_token: Some("tok_request_shape".to_owned()),
            },
            &[
                "credential_id",
                "recipient_public_key_b64",
                "info_b64",
                "aad_b64",
                "plaintext_b64",
                "enrollment_token",
            ],
            "credential.seal",
        );
    }

    #[test]
    fn credential_get_many_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::GetManyParams {
                items: vec![read_surface::GetParams {
                    handle: "ckh_request_shape".to_owned(),
                    min_ttl_ms: Some(30_000),
                    force_refresh: true,
                }],
            },
            &["items"],
            "credential.get_many",
        );
    }

    #[test]
    fn credential_status_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::StatusParams {
                handle: Some("ckh_request_shape".to_owned()),
                credential_id: Some("apikey:request-shape".to_owned()),
                enrollment_token: Some("tok_request_shape".to_owned()),
            },
            &["handle", "credential_id", "enrollment_token"],
            "credential.status",
        );
    }

    #[test]
    fn credential_report_auth_failure_request_key_set_is_pinned() {
        assert_request_key_set(
            read_surface::ReportAuthFailureParams {
                handle: Some("ckh_request_shape".to_owned()),
                credential_id: Some("apikey:request-shape".to_owned()),
                enrollment_token: Some("t".repeat(64)),
                provider_status: 401,
                record_version: 7,
                reporter_source: Some("probe".to_owned()),
            },
            &[
                "handle",
                "credential_id",
                // Added for the consumer class enrollment creates: a host-launched caller
                // binds as Direct, holds no handle, and could therefore discover and fetch
                // a credential with no way to report it dead. Exercised by
                // `vault_read_probe --report-id ... --enrollment-token`.
                "enrollment_token",
                "provider_status",
                "record_version",
                "reporter_source",
            ],
            "credential.report_auth_failure",
        );
    }

    #[tokio::test]
    async fn get_through_a_resolving_handle_returns_its_bound_credential_id() {
        let (surface, store, _db, _root) = tmp_surface_with_store(93);
        let credential_id = "apikey:get-binding-proof";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let read_surface::GetOutcome::Ok(result) = surface
            .get(
                93,
                &read_surface::GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await
        else {
            panic!("a handle bound to a live credential must resolve");
        };
        assert_eq!(
            result.credential_id.as_deref(),
            Some(credential_id),
            "get must return the credential id the presented handle was minted for"
        );
    }

    #[tokio::test]
    async fn status_through_a_resolving_handle_returns_its_bound_credential_id() {
        let (surface, store, _db, _root) = tmp_surface_with_store(94);
        let credential_id = "apikey:status-binding-proof";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let result = surface
            .status(
                94,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::StatusParams {
                    handle: Some(handle.raw),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert_eq!(
            result.credential_id.as_deref(),
            Some(credential_id),
            "status must return the credential id the presented handle resolved to"
        );
    }

    #[tokio::test]
    async fn unaddressed_status_omits_credential_id_instead_of_sending_null() {
        let (surface, _store, _db, _root) = tmp_surface_with_store(95);
        let encoded = serde_json::to_value(
            surface
                .status(
                    95,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &read_surface::StatusParams {
                        handle: None,
                        credential_id: None,
                        enrollment_token: None,
                    },
                )
                .await,
        )
        .expect("serialize overall status");

        assert!(
            encoded
                .as_object()
                .is_some_and(|result| !result.contains_key("credential_id")),
            "overall readiness names no credential, so credential_id must be absent rather than null: {encoded}"
        );
    }

    #[tokio::test]
    async fn unknown_and_revoked_get_handles_refuse_without_disclosing_a_credential_id() {
        fn body_contains_key(value: &serde_json::Value, needle: &str) -> bool {
            match value {
                serde_json::Value::Object(object) => {
                    object.contains_key(needle)
                        || object
                            .values()
                            .any(|child| body_contains_key(child, needle))
                }
                serde_json::Value::Array(array) => {
                    array.iter().any(|child| body_contains_key(child, needle))
                }
                _ => false,
            }
        }

        let (surface, store, _db, _root) = tmp_surface_with_store(96);
        let (admin, _admin_store, _admin_root) = tmp_admin(96);
        let credential_id = "apikey:revoked-binding-proof";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create credential");
        let revoked_handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &revoked_handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        store
            .revoke_handle(&revoked_handle.raw, AuditCtx::admin(AuditOp::RevokeHandle))
            .expect("revoke handle");

        let unknown = scoped_route_request(
            &surface,
            &admin,
            96,
            OP_GET,
            json!({ "handle": "ckh_unknown_credential_id_probe" }),
        )
        .await;
        let revoked = scoped_route_request(
            &surface,
            &admin,
            97,
            OP_GET,
            json!({ "handle": revoked_handle.raw }),
        )
        .await;

        assert_eq!(
            unknown["result"]["error"],
            json!({ "code": "not_found", "class": "permanent" }),
            "an unknown handle must receive the complete uniform not_found refusal"
        );
        assert!(
            !body_contains_key(&unknown, "credential_id")
                && !serde_json::to_string(&unknown)
                    .expect("render response")
                    .contains(credential_id),
            "the not_found body must disclose neither a credential_id field nor the id once bound to the revoked handle: {unknown}"
        );
        assert_eq!(
            unknown, revoked,
            "unknown and revoked handles must remain byte-equivalent after JSON decoding"
        );
    }

    /// `credential.get` is a wire contract, not merely an internal struct serialization.
    ///
    /// This drives the real route handler, so the response is produced by `GetResult` and
    /// serialized through the same `{ "result": ... }` path consumers receive. The fully
    /// populated and minimal shapes are pinned separately so optional metadata is present
    /// only when the real producer has a value for it.
    #[tokio::test]
    async fn the_get_wire_key_set_is_a_contract_and_a_rename_obliges_an_announcement() {
        async fn get_wire(
            surface: &Arc<ReadSurface>,
            admin: &Arc<admin_surface::AdminSurface>,
            handle: String,
            corr: u64,
        ) -> serde_json::Value {
            let (tx, mut rx) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                1,
                1,
                corr,
                serde_json::to_vec(&json!({
                    "method": OP_GET,
                    "params": { "handle": handle },
                }))
                .expect("serialize get request"),
            )
            .expect("build get request frame");

            // The response comes from the real route producer and serializer rather than
            // a hand-written value that could stay stable while the wire changes.
            handle_read_request(
                frame,
                &tx,
                surface,
                admin,
                crate::federation::ingress::ScopedCaller::hand_only(None),
            )
            .await
            .expect("get request must be handled");
            let response = rx.recv().await.expect("get response must be sent");
            assert_eq!(response.header.ty, FrameType::Response);
            serde_json::from_slice(&response.body).expect("decode get response")
        }

        fn assert_exact_keys(body: &serde_json::Value, expected: &[&str], shape: &str) {
            let result = body
                .get("result")
                .and_then(serde_json::Value::as_object)
                .unwrap_or_else(|| panic!("{shape}: get result must be a JSON object"));

            // Check both directions so either a missing key or an unexpected key fails
            // with the consumer-notification obligation at the contract boundary.
            for key in expected {
                assert!(
                    result.contains_key(*key),
                    "the credential.get response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. {shape}: missing `{key}`"
                );
            }
            for key in result.keys() {
                assert!(
                    expected.iter().any(|expected_key| *expected_key == key),
                    "the credential.get response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. {shape}: unexpected `{key}`"
                );
            }

            let mut actual: Vec<&str> = result.keys().map(String::as_str).collect();
            actual.sort_unstable();
            let mut expected = expected.to_vec();
            expected.sort_unstable();
            assert_eq!(
                actual,
                expected,
                "the credential.get response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list."
            );
        }

        let (surface, store, _db, _root) = tmp_surface_with_store(97);
        let (admin, _admin_store, _admin_root) = tmp_admin(97);
        let populated_id = "antigravity:get-wire-contract";
        let populated_record = VaultRecord::new_oauth(
            "test",
            "antigravity",
            OAuthCredential {
                access_token: "opaque-access".to_string().into(),
                refresh_token: "refresh-secret|project-wire|managed-wire"
                    .to_string()
                    .into(),
                expires_at_ms: Some(4_102_444_800_000),
                token_url: "https://oauth2.googleapis.com/token".to_string(),
                client_id: Some("client".to_string()),
                client_secret: None,
                scopes: Vec::new(),
            },
            b"opaque-access".to_vec(),
        )
        .with_identity(credentials_core::record::RecordIdentity {
            account_id: Some("account-wire".to_string()),
            email: Some("wire@example.com".to_string()),
            org_name: Some("Wire Organization".to_string()),
        });
        store
            .create(populated_id, &populated_record)
            .expect("create populated credential");
        let populated_handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &populated_handle.hash,
                populated_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind populated handle");

        let populated = get_wire(&surface, &admin, populated_handle.raw, 1).await;
        assert_exact_keys(
            &populated,
            &[
                "payload",
                "expires_at_ms",
                "record_version",
                "credential_id",
                "project_id",
                "account_id",
                "email",
                "org_name",
            ],
            "fully populated result",
        );

        let minimal_handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &minimal_handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind minimal handle");
        let minimal = get_wire(&surface, &admin, minimal_handle.raw, 2).await;
        assert_exact_keys(
            &minimal,
            &[
                "payload",
                "expires_at_ms",
                "record_version",
                "credential_id",
            ],
            "minimal result",
        );
    }

    #[test]
    fn the_health_wire_key_set_is_a_contract_and_a_rename_obliges_an_announcement() {
        let health = credentials_core::health::VaultHealth {
            audit_seq: Some(7),
            audit_tip_mac: Some("deadbeef".to_string()),
            ..credentials_core::health::VaultHealth::summarize(&[], 0, false)
        };
        let ModuleControlResponse::HealthCheck { metrics, .. } = health_report(&health, None)
        else {
            panic!("health_report must produce a HealthCheck");
        };
        let metrics = metrics.expect("metrics present");
        let metrics = metrics.as_object().expect("metrics object");

        let mut keys: Vec<&str> = metrics.keys().map(String::as_str).collect();
        keys.sort_unstable();

        let mut expected = vec![
            "active",
            "auditSeq",
            "auditTipMac",
            "corrupt",
            "corruptIds",
            "credentialsTotal",
            "fencedOut",
            "needsReauth",
            "needsReauthIds",
            "openIntents",
            "retired",
            "retiredIds",
            "refresherStalled",
            "storeReadable",
            "tokenEndsSoon",
            "tokenEndsSoonIds",
        ];
        expected.sort_unstable();

        assert_eq!(
            keys, expected,
            "the health metrics key set changed. Consumers decode these BY NAME, so this \
             is a consumer-impact change rather than a refactor: announce the delta to \
             the supervisor seat, then update this list."
        );
    }

    /// `credential.status` is a wire contract, not merely an internal struct serialization.
    ///
    /// This drives the real route handler, so the response is produced by `StatusResult` and
    /// serialized through the same `{ "result": ... }` path consumers receive. The resolved
    /// and unresolved shapes are pinned separately: when a handle cannot be resolved, there is
    /// no credential record to describe, so `credential_id`, `record_version`, and
    /// `stale_pending` are omitted rather than filled with defaults.
    ///
    /// The `credential.status` fields use `snake_case`; the separate `health.check` metrics use
    /// `camelCase` (`auditTipMac`, `storeReadable`). These are established wire conventions, so
    /// changing either would break consumers.
    #[tokio::test]
    async fn the_status_wire_key_set_is_a_contract_and_a_rename_obliges_an_announcement() {
        async fn status_wire(
            surface: &Arc<ReadSurface>,
            admin: &Arc<admin_surface::AdminSurface>,
            params: serde_json::Value,
            corr: u64,
        ) -> serde_json::Value {
            let (tx, mut rx) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                1,
                1,
                corr,
                serde_json::to_vec(&json!({
                    "method": OP_STATUS,
                    "params": params,
                }))
                .expect("serialize status request"),
            )
            .expect("build status request frame");

            // The response is produced by handle_read_request, not reconstructed from a
            // hand-written object, so this observes the actual producer and wire serializer.
            handle_read_request(
                frame,
                &tx,
                surface,
                admin,
                crate::federation::ingress::ScopedCaller::hand_only(None),
            )
            .await
            .expect("status request must be handled");
            let response = rx.recv().await.expect("status response must be sent");
            assert_eq!(response.header.ty, FrameType::Response);
            serde_json::from_slice(&response.body).expect("decode status response")
        }

        fn assert_exact_keys(body: &serde_json::Value, expected: &[&str], shape: &str) {
            let result = body
                .get("result")
                .and_then(serde_json::Value::as_object)
                .unwrap_or_else(|| panic!("{shape}: status result must be a JSON object"));

            // Check for both missing and unexpected keys so adding or removing a field fails
            // this contract test.
            for key in expected {
                assert!(
                    result.contains_key(*key),
                    "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. {shape}: missing `{key}`"
                );
            }
            for key in result.keys() {
                assert!(
                    expected.iter().any(|expected_key| *expected_key == key),
                    "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. {shape}: unexpected `{key}`"
                );
            }

            let mut actual: Vec<&str> = result.keys().map(String::as_str).collect();
            actual.sort_unstable();
            let mut expected = expected.to_vec();
            expected.sort_unstable();
            assert_eq!(
                actual,
                expected,
                "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list."
            );
        }

        let (surface, store, _db, _root) = tmp_surface_with_store(92);
        let (admin, _admin_store, _admin_root) = tmp_admin(92);
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let resolved = status_wire(&surface, &admin, json!({ "handle": handle.raw }), 1).await;
        assert_exact_keys(
            &resolved,
            &[
                "ready",
                "last_error_code",
                "lease_held",
                "credential_id",
                "record_version",
                "stale_pending",
            ],
            "resolved handle",
        );

        let unresolved = status_wire(
            &surface,
            &admin,
            json!({ "handle": "ckh_status_wire_unknown" }),
            2,
        )
        .await;
        let unresolved_result = unresolved
            .get("result")
            .and_then(serde_json::Value::as_object)
            .expect("unresolved status result must be an object");
        assert!(
            !unresolved_result.contains_key("credential_id"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. An unresolved handle must omit `credential_id`, not send null or echo an unverified binding"
        );
        assert!(
            !unresolved_result.contains_key("record_version"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. An unresolved handle must omit `record_version`, not send null for a record this path could not resolve"
        );
        assert!(
            !unresolved_result.contains_key("stale_pending"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. An unresolved handle must omit `stale_pending`, not send null for a record this path could not resolve"
        );
        assert_exact_keys(
            &unresolved,
            &["ready", "last_error_code", "lease_held"],
            "unresolved handle",
        );

        let overall = status_wire(&surface, &admin, json!({}), 3).await;
        let overall_result = overall
            .get("result")
            .and_then(serde_json::Value::as_object)
            .expect("overall status result must be an object");
        assert!(
            !overall_result.contains_key("credential_id"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. Overall readiness must omit `credential_id` because it names no record"
        );
        assert!(
            !overall_result.contains_key("record_version"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. Overall readiness must omit `record_version` because it names no record"
        );
        assert!(
            !overall_result.contains_key("stale_pending"),
            "the credential.status response key set changed. Consumers decode these BY NAME, so this is a consumer-impact change rather than a refactor: announce the delta to the supervisor seat, then update this list. Overall readiness must omit `stale_pending` because it names no record"
        );
        assert_exact_keys(
            &overall,
            &["ready", "last_error_code", "lease_held"],
            "overall status",
        );
    }

    /// A control request this build cannot decode (here a `route.bind` shaped the way a
    /// newer daemon might send it) is answered on the Error lane with the same corr,
    /// so the daemon fails that bind at once instead of waiting out its timeout, and no
    /// route is installed for it. The fixture is asserted undecodable first, so the
    /// test cannot pass by decoding it.
    #[tokio::test]
    async fn undecodable_control_request_is_refused_on_the_error_lane() {
        let (surface, _surface_root) = tmp_surface(171);
        let (admin, _admin_store, _admin_root) = tmp_admin(171);
        let routes = Arc::new(RouteEpochs::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let body = serde_json::json!({
            "op": "route.bind",
            "route_channel": 7,
            "epoch": 3,
            "route": "claustrum",
            "scope": { "attributes": { "field_from_a_newer_protocol": "x" } }
        });
        assert!(
            serde_json::from_value::<ModuleControlRequest>(body.clone()).is_err(),
            "the fixture must be undecodable, or this test proves nothing"
        );
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            77,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();

        handle_control_request(frame, &tx, &surface, &admin, &routes)
            .await
            .unwrap();

        let reply = rx
            .try_recv()
            .expect("an undecodable request must be answered");
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(reply.header.channel, 0);
        assert_eq!(reply.header.corr, 77);
        let error: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error.code, "invalid_control_body");
        assert!(
            !String::from_utf8_lossy(&reply.body).contains("field_from_a_newer_protocol"),
            "the refusal must not echo the request body"
        );
        assert!(rx.try_recv().is_err(), "exactly one reply");
        assert!(
            admin.principal(7).is_none(),
            "no route may be bound for a request that was refused"
        );
    }

    #[tokio::test]
    async fn malformed_bind_peer_sidecar_refuses_only_that_bind() {
        let (surface, _surface_root) = tmp_surface(171);
        let (admin, _admin_store, _admin_root) = tmp_admin(171);
        let routes = Arc::new(RouteEpochs::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let request = ModuleControlRequest::RouteBind {
            route_channel: 7,
            epoch: 1,
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: "claustrum".into(),
            },
            identity: subc_protocol::BindIdentity::new("h", "s"),
            principal: Some(subc_protocol::Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let mut bad = serde_json::to_value(&request).unwrap();
        bad["caller"] = json!({"spawn": 9_007_199_254_740_992_u64});
        assert!(serde_json::from_value::<ModuleControlRequest>(bad.clone()).is_ok());
        assert!(serde_json::from_value::<subc_protocol::peer::RouteBindPeer>(bad.clone()).is_err());
        let frame = |corr, body| {
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                0,
                0,
                corr,
                body,
            )
            .unwrap()
        };
        handle_control_request(
            frame(1, serde_json::to_vec(&bad).unwrap()),
            &tx,
            &surface,
            &admin,
            &routes,
        )
        .await
        .unwrap();
        let refusal = rx.try_recv().unwrap();
        assert_eq!(refusal.header.ty, FrameType::Error);
        assert_eq!(refusal.header.corr, 1);
        assert_eq!(
            serde_json::from_slice::<ErrorBody>(&refusal.body)
                .unwrap()
                .code,
            "invalid_control_body"
        );
        assert_eq!(routes.expected(7), None);
        assert!(admin.principal(7).is_none());
        handle_control_request(
            frame(2, serde_json::to_vec(&request).unwrap()),
            &tx,
            &surface,
            &admin,
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(rx.try_recv().unwrap().header.ty, FrameType::Response);
        assert_eq!(routes.expected(7), Some(1));
    }

    #[tokio::test]
    async fn rebinding_a_channel_cancels_its_pending_manifest_watch() {
        let (surface, _surface_root) = tmp_surface(171);
        let (admin, _admin_store, _admin_root) = tmp_admin(171);
        let routes = Arc::new(RouteEpochs::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let watch = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            7,
            1,
            42,
            Vec::new(),
        )
        .unwrap();
        routes.install(7, 1);
        let pending = admin.home().manifest_watches.register(watch.header);
        let request = ModuleControlRequest::RouteBind {
            route_channel: 7,
            epoch: 2,
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: "claustrum".into(),
            },
            identity: subc_protocol::BindIdentity::new("h", "s"),
            principal: Some(subc_protocol::Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let bind = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            1,
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        handle_control_request(bind, &tx, &surface, &admin, &routes)
            .await
            .unwrap();
        assert_eq!(rx.try_recv().unwrap().header.ty, FrameType::Response);
        assert_eq!(routes.expected(7), Some(2));

        admin
            .home()
            .manifest_watches
            .open(
                admin.home(),
                pending,
                &tx,
                watch.header,
                "old-member",
                &json!({}),
            )
            .await
            .unwrap();
        assert!(
            rx.try_recv().is_err(),
            "old watch emitted a frame after rebind"
        );
    }

    #[tokio::test]
    async fn slow_declaration_bind_answers_ping_before_commit_and_preserves_ingress_order() {
        let (surface, admin, store, db_path, _root) = scoped_rig_with_db(172);
        let routes = Arc::new(RouteEpochs::default());
        let (control, mut replies) = mpsc::channel(8);
        let egress = Egress {
            control,
            route: mpsc::channel(1).0,
        };
        let (incoming, mut ingress) = mpsc::channel(8);
        let mut deferred = std::collections::VecDeque::new();
        let frame = |ty, corr, body| {
            Frame::build_with_version(PROTOCOL_VERSION, ty, control_flags(), 0, 0, corr, body)
                .unwrap()
        };
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 7,
            epoch: 1,
            target: subc_protocol::RouteTarget::ToolProvider {
                module_id: DEFAULT_MODULE_ID.into(),
            },
            identity: subc_protocol::BindIdentity::new("h", "s"),
            principal: Some(reserved("declaration-test")),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        })
        .unwrap();
        bind["caller"] = json!({
            "incarnation": "test",
            "spawn": 1,
            "authority_epoch": 1,
            "claim": "own",
            "first_party": true,
            "origin": "other",
            "declaration": {"grants": []},
            "approved_declarations_digest": "approved",
            "declaration_digest": "current",
        });
        let health = serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap();
        for next in [
            frame(FrameType::Request, 2, health.clone()),
            frame(FrameType::Ping, 3, Vec::new()),
            frame(FrameType::Request, 4, health),
        ] {
            incoming.try_send(Ok(next)).unwrap();
        }

        let writer = rusqlite::Connection::open(db_path).unwrap();
        let lock = writer.unchecked_transaction().unwrap();
        // Take the write lock without changing any rows.
        lock.execute("UPDATE cortexkit_fence SET epoch = epoch", [])
            .unwrap();
        {
            let handling = handle_ingress_frame(
                frame(FrameType::Request, 1, serde_json::to_vec(&bind).unwrap()),
                &egress,
                &surface,
                &admin,
                &routes,
                &mut ingress,
                &mut deferred,
            );
            tokio::pin!(handling);
            let pong = tokio::select! {
                biased;
                result = &mut handling => panic!("bind completed before Pong: {result:?}"),
                reply = replies.recv() => reply.unwrap(),
            };
            assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 3));
            assert_eq!(routes.expected(7), None);
            assert!(
                replies.try_recv().is_err(),
                "bind is still waiting for a commit"
            );
            lock.rollback().unwrap();
            assert!(handling.await.unwrap());
        }
        let ack = replies.try_recv().unwrap();
        assert_eq!((ack.header.ty, ack.header.corr), (FrameType::Response, 1));
        assert_eq!(routes.expected(7), Some(1));
        let listing = store.list_declared_grant_sets().unwrap();
        assert_eq!(
            listing.rows[0].declaration_digest.as_deref(),
            Some("current")
        );

        for corr in [2, 4] {
            let next = deferred.pop_front().unwrap().unwrap();
            assert!(handle_frame(next, &egress, &surface, &admin, &routes)
                .await
                .unwrap());
            assert_eq!(replies.try_recv().unwrap().header.corr, corr);
        }
        assert!(deferred.is_empty());
    }

    #[test]
    fn unchanged_declaration_does_not_take_the_writer() {
        let (_surface, _admin, store, db_path, _root) = scoped_rig_with_db(172);
        let grants = credentials_core::store::DeclaredGrantSet::empty();
        let record = || {
            store.record_declared_grants_seen(
                "declaration-test",
                Some("current"),
                Some("approved"),
                Some("other"),
                &grants,
                0,
            )
        };
        assert!(record().unwrap());
        let writer = rusqlite::Connection::open(&db_path).unwrap();
        let lock = writer.unchecked_transaction().unwrap();
        lock.execute("UPDATE cortexkit_fence SET epoch = epoch", [])
            .unwrap();
        assert!(!record().expect("unchanged bind can read while the writer is held"));
        lock.rollback().unwrap();

        bump_fence_epoch(&db_path);
        assert!(
            record().is_err(),
            "an unchanged declaration still refuses a superseded writer"
        );
        assert!(store.is_fenced_out());
    }

    /// A bind whose scope stamp carries a `flow_id` is refused by name and binds nothing;
    /// the same bind with the flow removed is acknowledged and records its principal.
    /// The second half is the control: without it a vault that refused every scoped
    /// bind would pass.
    #[tokio::test]
    async fn a_route_bind_under_a_flow_scope_is_refused_and_binds_nothing() {
        let (surface, _surface_root) = tmp_surface(172);
        let (admin, _admin_store, _admin_root) = tmp_admin(172);
        let routes = Arc::new(RouteEpochs::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let bind = |route_channel: u16, flow_id: Option<&str>| {
            let attributes = subc_protocol::scope::ScopeAttributes::new()
                .with_flow_id(flow_id.map(str::to_string));
            let request = ModuleControlRequest::RouteBind {
                route_channel,
                epoch: 1,
                target: subc_protocol::RouteTarget::ToolProvider {
                    module_id: credentials_core::contract::MODULE_ID.to_string(),
                },
                identity: subc_protocol::BindIdentity::new("h", "s"),
                principal: Some(subc_protocol::Principal::Reserved {
                    module_id: "prefrontal-core".to_string(),
                }),
                consumer_capabilities: None,
                role_versions: None,
                admission_facts: None,
                scope: Some(
                    subc_protocol::scope::ScopeStamp::new(
                        subc_protocol::Principal::Reserved {
                            module_id: "prefrontal-core".to_string(),
                        },
                        "scope-1",
                        1,
                        subc_protocol::scope::ScopeKind::Worker,
                    )
                    .with_attributes(attributes)
                    .with_owner_authorized(true),
                ),
                // The vault does not declare call-modes/v1, so a daemon never sends it a
                // mode; the refusal must not depend on one.
                call_mode: None,
            };
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                0,
                0,
                u64::from(route_channel),
                serde_json::to_vec(&request).unwrap(),
            )
            .unwrap()
        };

        handle_control_request(bind(5, Some("flow-1")), &tx, &surface, &admin, &routes)
            .await
            .unwrap();
        let refusal = rx.try_recv().expect("a flow-scoped bind is answered");
        assert_eq!(refusal.header.ty, FrameType::Error);
        assert_eq!(refusal.header.corr, 5);
        let error: ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(error.code, "flow_scopes_unsupported");
        assert!(
            admin.principal(5).is_none(),
            "a refused bind installs nothing"
        );

        handle_control_request(bind(6, None), &tx, &surface, &admin, &routes)
            .await
            .unwrap();
        let ack = rx
            .try_recv()
            .expect("a scoped bind without a flow is answered");
        assert_eq!(ack.header.ty, FrameType::Response);
        assert_eq!(ack.header.corr, 6);
        assert!(
            admin.principal(6).is_some(),
            "a scoped bind without a flow is bound as before"
        );
    }

    /// Callosum starts stamping its federated scopes with the origin principal, the
    /// sending session's project, the peer's box id and a run id once every reader
    /// decodes them. A vault that cannot decode one of those members refuses the whole
    /// bind with `invalid_control_body`, which would cut every phone approval and every
    /// vault-to-vault call. This bind carries all of them and must still be bound.
    #[tokio::test]
    async fn a_federated_bind_carrying_every_newer_stamp_member_is_bound() {
        use subc_protocol::scope::{
            FederatedAttributes, FederatedPeerClass, FederatedProject, RemoteClaim, RootKey,
            RootKeyKind, ScopeAttributes, ScopeKind, ScopeStamp,
        };
        let (surface, _surface_root) = tmp_surface(173);
        let (admin, _admin_store, _admin_root) = tmp_admin(173);
        let routes = Arc::new(RouteEpochs::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let callosum = subc_protocol::Principal::Reserved {
            module_id: "callosum".to_string(),
        };
        let mut facts = FederatedAttributes::new(
            FederatedPeerClass::Computer,
            "a".repeat(32),
            "pairing-1".to_string(),
            "Peer".to_string(),
        )
        .with_origin_principal(Some(subc_protocol::Principal::Reserved {
            module_id: "aft".to_string(),
        }))
        .with_remote_claim(Some(RemoteClaim::run("agent-1").with_run_id("run-1")))
        .with_project(Some(FederatedProject::new(
            "pj-example",
            RootKey::new(RootKeyKind::Remote, "owner/repo"),
        )));
        facts.peer_box_id = Some("0123456789abcdef".repeat(2));
        facts.validate().expect("the stamp is well formed");
        let request = ModuleControlRequest::RouteBind {
            route_channel: 7,
            epoch: 1,
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: credentials_core::contract::MODULE_ID.to_string(),
            },
            identity: subc_protocol::BindIdentity::new(
                format!("fed-computer:{}", "a".repeat(32)),
                "s",
            ),
            principal: Some(callosum.clone()),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: Some(
                ScopeStamp::new(callosum, "federated-1", 1, ScopeKind::Federated)
                    .with_attributes(ScopeAttributes::new().with_federated(Some(facts))),
            ),
            call_mode: None,
        };
        let body = serde_json::to_vec(&request).unwrap();
        let text = String::from_utf8(body.clone()).unwrap();
        for member in ["origin_principal", "project", "peer_box_id", "run_id"] {
            assert!(text.contains(member), "the bind must carry `{member}`");
        }
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            7,
            body,
        )
        .unwrap();

        handle_control_request(frame, &tx, &surface, &admin, &routes)
            .await
            .unwrap();
        let ack = rx.try_recv().expect("the bind is answered");
        assert_eq!(
            ack.header.ty,
            FrameType::Response,
            "refused: {}",
            String::from_utf8_lossy(&ack.body)
        );
        // A `fed-` harness is served with no admin principal by design, so the installed
        // route epoch is what shows the bind took effect.
        assert!(
            routes.matches(7, 1),
            "the federated bind installs its route"
        );
    }

    #[tokio::test]
    async fn health_check_control_request_returns_domain_report() {
        let (surface, _surface_root) = tmp_surface(7);
        let (tx, mut rx) = mpsc::channel::<Frame>(4);

        let request = ModuleControlRequest::HealthCheck {};
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            42,
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();

        let (admin, _admin_store, _admin_root) = tmp_admin(7);
        let routes = Arc::new(RouteEpochs::default());
        // The probe judges refresher liveness on the real clock. Setup above can take
        // longer than the stale limit on a loaded runner, which would report Failing
        // for a reason this test is not about.
        surface.pin_fresh_refresher_for_test();
        handle_control_request(frame, &tx, &surface, &admin, &routes)
            .await
            .unwrap();

        let response = rx.try_recv().expect("a response frame was sent");
        assert_eq!(response.header.ty, FrameType::Response);
        assert_eq!(response.header.channel, 0);
        assert_eq!(response.header.corr, 42);

        let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
        let ModuleControlResponse::HealthCheck {
            status, metrics, ..
        } = body
        else {
            panic!("expected a HealthCheck response");
        };
        // One active + one needs_reauth ⇒ Degraded, never Failing (the store is
        // readable, so the vault is serving; a dead credential is detail only).
        assert_eq!(status, HealthStatus::Degraded);
        let metrics = metrics.expect("health report carries metrics");
        let obj = metrics.as_object().expect("metrics is a JSON object");
        assert_eq!(obj["credentialsTotal"], 2);
        assert_eq!(obj["active"], 1);
        assert_eq!(obj["needsReauth"], 1);
        assert_eq!(obj["storeReadable"], true);
        // The report NAMES the credential needing action (the seeded dead id).
        assert_eq!(obj["needsReauthIds"], serde_json::json!(["apikey:dead"]));
    }

    /// The first cached snapshot must expose exactly the same tip pair as the store.
    /// This proves the health path emits the current entry MAC rather than only a
    /// convenient sequence count.
    #[tokio::test]
    async fn overdue_refresh_intent_degrades_health_and_names_the_credential() {
        let (surface, store, db, _root) = tmp_surface_with_store(204);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        seed_ttl_refreshable(&store, "oauth:stuck", 600_000);
        store.open_intent("oauth:stuck", 1, "intent-hash").unwrap();
        surface.refresh_health();
        assert_eq!(
            surface.health_snapshot().status,
            credentials_core::health::VaultHealthStatus::Ok
        );
        rusqlite::Connection::open(db)
            .unwrap()
            .execute("UPDATE refresh_intent SET started_at_ms = 0", [])
            .unwrap();
        surface.refresh_health();
        let snapshot = surface.health_snapshot();
        assert_eq!(snapshot.open_intents, 1);
        let ModuleControlResponse::HealthCheck { status, detail, .. } =
            health_report(&snapshot, None)
        else {
            panic!("expected a health response");
        };
        assert_eq!(status, HealthStatus::Degraded);
        let detail = detail.unwrap();
        assert!(detail.contains("1 overdue refresh intent"));
        assert!(detail.contains("oauth:stuck"));
    }

    #[tokio::test]
    async fn health_snapshot_audit_tip_matches_store_tip_pair() {
        let (surface, store, _db, _root) = tmp_surface_with_store(10);
        let (expected_seq, expected_mac) = store
            .audit_tip()
            .expect("read audit tip")
            .expect("seeded store has an audit tip");
        let snapshot = surface.health_snapshot();

        assert_eq!(snapshot.audit_seq, Some(expected_seq));
        assert_eq!(
            snapshot.audit_tip_mac.as_deref(),
            Some(expected_mac.as_str())
        );
    }

    /// A refresh after an audit append must replace both cached halves of the tip.
    /// Keeping the original pair would make the health witness miss a legitimate row
    /// change even though the store itself has advanced.
    #[tokio::test]
    async fn health_refresh_recomputes_audit_tip_after_append() {
        let (surface, store, _db, _root) = tmp_surface_with_store(12);
        let before = surface.health_snapshot();
        store
            .append_audit(&AuditRecord {
                op: AuditOp::FetchAnomaly,
                credential_id: None,
                payload_hash: None,
                actor: "health-test".into(),
                alarm: None,
            })
            .expect("append audit entry");

        surface.refresh_health();
        let after = surface.health_snapshot();

        assert_eq!(
            after.audit_seq,
            before.audit_seq.map(|seq| seq + 1),
            "refresh must move the sequence tip"
        );
        assert_ne!(
            after.audit_tip_mac, before.audit_tip_mac,
            "refresh must move the MAC paired with the new sequence"
        );
    }

    /// The load-bearing property of the cached-snapshot fix: the probe reply is
    /// served from the in-memory snapshot and does NOT do a live store read. Prove
    /// it non-vacuously — mutate the store AFTER construction and assert the probe
    /// still returns the pre-mutation snapshot until `refresh_health` runs (the
    /// off-path recompute). A live-reading probe would reflect the mutation
    /// immediately; the cached one must not.
    #[tokio::test]
    async fn health_probe_serves_cached_snapshot_not_a_live_read() {
        let (surface, store, _db, _root) = tmp_surface_with_store(11);

        // Initial snapshot (computed at construction): 1 active + 1 needs_reauth.
        let before = surface.health_snapshot();
        assert_eq!(before.credentials_total, 2);
        assert_eq!(before.needs_reauth, 1);

        // Mutate the store directly, off any refresh: add a third credential.
        store
            .create(
                "apikey:new",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create new");

        // The probe MUST still see the cached (stale) snapshot — proving it did not
        // read the store. A live read would already report 3.
        let still_cached = surface.health_snapshot();
        assert_eq!(
            still_cached.credentials_total, 2,
            "probe must serve the cached snapshot, not a live store scan"
        );

        // Only the off-path refresh picks up the mutation.
        surface.refresh_health();
        let after = surface.health_snapshot();
        assert_eq!(
            after.credentials_total, 3,
            "refresh recomputes from the store"
        );
    }

    /// A wedged/dead refresher must fail the probe CLOSED: if no refresh has completed
    /// within the stale limit, the probe reports Failing (refresher_stalled) instead of
    /// serving the last snapshot as healthy — turning a silent refresher death into an
    /// alert. Non-vacuous: the store is healthy (would be Ok/Degraded), so only the
    /// staleness gate can drive it to Failing here.
    #[tokio::test]
    async fn a_stalled_refresher_fails_the_probe_closed() {
        let (surface, _surface_root) = tmp_surface(13);
        // Fresh snapshot: healthy store, refresher just ran → not Failing. Pinned so a
        // slow setup cannot trip the gate before the test backdates it on purpose.
        surface.pin_fresh_refresher_for_test();
        let fresh = surface.health_snapshot();
        assert_ne!(
            fresh.status,
            credentials_core::health::VaultHealthStatus::Failing
        );
        assert!(!fresh.refresher_stalled);

        // Backdate the last-refresh clock past the stale limit (refresher wedged/died).
        surface.force_stale_refresher_for_test();

        let stale = surface.health_snapshot();
        assert!(
            stale.refresher_stalled,
            "the probe must flag a stalled refresher live at read time"
        );
        assert_eq!(
            stale.status,
            credentials_core::health::VaultHealthStatus::Failing,
            "a stalled refresher fails the probe closed"
        );
        // And the control handler surfaces it as Failing on the wire.
        let report = health_report(&stale, None);
        let ModuleControlResponse::HealthCheck { status, .. } = report else {
            panic!("expected HealthCheck");
        };
        assert_eq!(status, HealthStatus::Failing);
    }

    /// A non-Ok health report ALWAYS names a reason. A degraded or failing status with an
    /// empty detail forces every observer to open an investigation just to discover whether
    /// one is needed, which is the most expensive possible way to say "something is wrong".
    ///
    /// The arms in `health_report` happen to cover today's status inputs one-for-one, so
    /// this holds by coincidence maintained by hand rather than by construction: a new
    /// input added to the ladder in `health.rs` without a matching arm here would flip the
    /// status while leaving the reason empty, and every existing test would still pass.
    /// This drives every non-Ok snapshot the ladder can produce through the wire mapping
    /// and requires a non-empty reason from each, so that omission fails here instead of
    /// arriving as an unexplained degraded state on a supervisor dashboard.
    #[test]
    fn unreadable_store_omits_counts_rather_than_reporting_zero() {
        use credentials_core::health::VaultHealth;

        // The counted fields. Each is a measurement OF THE STORE, so none of them has a
        // meaning when the store could not be read.
        const COUNTED: [&str; 11] = [
            "credentialsTotal",
            "active",
            "needsReauth",
            "retired",
            "corrupt",
            "needsReauthIds",
            "tokenEndsSoon",
            "tokenEndsSoonIds",
            "retiredIds",
            "corruptIds",
            "openIntents",
        ];
        const AUDIT_TIP: [&str; 2] = ["auditSeq", "entryMac"];

        let unreadable = health_report(&VaultHealth::unreadable(), None);
        let ModuleControlResponse::HealthCheck { metrics, .. } = unreadable else {
            panic!("expected HealthCheck");
        };
        let metrics = metrics.expect("an unreadable report still carries metrics");

        for field in COUNTED {
            assert!(
                metrics.get(field).is_none(),
                "{field} must be ABSENT when the store is unreadable: reporting 0 is what an \
                 empty vault reports, so a consumer plotting it cannot tell 'none' from \
                 'could not count'"
            );
        }
        for field in AUDIT_TIP {
            assert!(
                metrics.get(field).is_none(),
                "{field} must be ABSENT when the store is unreadable: a zero or stale audit \
                 tip would be false witness data"
            );
        }
        // The flags describe the daemon rather than the store, so they survive.
        assert_eq!(
            metrics.get("storeReadable").and_then(|v| v.as_bool()),
            Some(false),
            "the reason the counts are missing must still be readable"
        );

        // THE DISAMBIGUATOR. Without this, an implementation that omitted the counts
        // unconditionally -- or emitted no metrics at all -- would satisfy every
        // assertion above, and the omission would be indistinguishable from the field
        // never existing.
        let readable = health_report(&VaultHealth::summarize(&[], 0, false), None);
        let ModuleControlResponse::HealthCheck { metrics, .. } = readable else {
            panic!("expected HealthCheck");
        };
        let metrics = metrics.expect("a healthy report carries metrics");
        for field in COUNTED {
            assert!(
                metrics.get(field).is_some(),
                "{field} must be PRESENT when the store was read, including when the count \
                 is genuinely zero -- that is the case the absent form has to be \
                 distinguishable from"
            );
        }
        assert_eq!(
            metrics.get("active").and_then(|v| v.as_u64()),
            Some(0),
            "an empty but readable vault reports a real zero"
        );
        // An empty readable chain has no tip, so both optional fields remain absent.
        for field in AUDIT_TIP {
            assert!(
                metrics.get(field).is_none(),
                "{field} must be absent when the audit chain is empty"
            );
        }

        // A non-empty readable chain emits both halves of the witness observation.
        let mut with_tip = VaultHealth::summarize(&[], 0, false);
        with_tip.audit_seq = Some(7);
        with_tip.audit_tip_mac = Some("mac-7".to_string());
        let ModuleControlResponse::HealthCheck { metrics, .. } = health_report(&with_tip, None)
        else {
            panic!("expected HealthCheck");
        };
        let metrics = metrics.expect("health report carries metrics");
        assert_eq!(metrics.get("auditSeq").and_then(|v| v.as_i64()), Some(7));
        assert_eq!(
            metrics.get("auditTipMac").and_then(|v| v.as_str()),
            Some("mac-7")
        );
    }

    /// A SUCCESSFUL `list_scoped` MUST LEAVE A ROW, because its silence was
    /// indistinguishable from never having been called.
    ///
    /// Measured 2026-09-20: the insula seat cut over to a reserved principal, their
    /// enumeration behaved oddly, and I offered to read `auth_events` to tell them
    /// whether the call had arrived. It could not answer: a REFUSAL wrote a row and a
    /// SUCCESS wrote nothing, so the empty result meant both "working" and "never
    /// called". This is the op a consumer calls FIRST, so its first success is the exact
    /// moment a cutover is proven, and it was the one op that could not say so.
    #[test]
    fn a_successful_list_scoped_records_first_use_not_only_its_refusals() {
        let (surface, store, _db, _root) = tmp_surface_with_store(196);
        let id = "apikey:enumerated";
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None);
        store
            .create_audited(id, &record, AuditCtx::admin(AuditOp::Put))
            .expect("seed");
        store
            .create_read_grant_audited(
                "reserved",
                "a-module",
                credentials_core::store::SelectorKind::Exact,
                id,
                credentials_core::store::GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");

        let principal = subc_protocol::Principal::Reserved {
            module_id: "a-module".to_owned(),
        };
        let listed = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &read_surface::ListScopedParams {
                    enrollment_token: None,
                },
            )
            .expect("a granted reserved principal enumerates");
        assert_eq!(listed.credentials.len(), 1, "the grant covers one row");

        let events = store.recent_auth_events(32).expect("read events");
        assert!(
            events.iter().any(|event| {
                event.credential_id == "credential.list_scoped"
                    && event.principal_id.as_deref() == Some("a-module")
            }),
            "a successful enumeration must record first use under the caller, got {events:?}"
        );
    }

    /// An OAuth record with a far-future expiry, a refresh adapter and a full identity,
    /// so a scoped get serves it without an upstream exchange and a list row has every
    /// identity field to show or withhold.
    pub(super) fn roster_oauth_record() -> VaultRecord {
        let oauth = credentials_core::OAuthCredential {
            access_token: "sk-ant-oat01-roster".to_string().into(),
            refresh_token: "ref".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://api.anthropic.com/v1/oauth/token".to_string(),
            client_id: Some("client".to_string()),
            client_secret: None,
            scopes: Vec::new(),
        };
        VaultRecord::new_oauth("login", "anthropic", oauth, b"sk-ant-oat01-roster".to_vec())
            .with_identity(credentials_core::record::RecordIdentity {
                account_id: Some("roster-account".to_string()),
                email: Some("roster@example.invalid".to_string()),
                org_name: Some("Roster Org".to_string()),
            })
    }

    fn grant_for(
        store: &EncryptedStore,
        module: &str,
        credential_id: &str,
        operation: credentials_core::store::GrantOperation,
    ) {
        store
            .create_read_grant_audited(
                "reserved",
                module,
                credentials_core::store::SelectorKind::Exact,
                credential_id,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");
    }

    fn catalog_field_row(surface: &ReadSurface) -> serde_json::Value {
        let listing = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("catalog-field-reader"))).cloned(),
                ),
                &read_surface::ListScopedParams {
                    enrollment_token: None,
                },
            )
            .unwrap();
        assert_eq!(listing.credentials.len(), 1);
        serde_json::to_value(&listing.credentials[0]).unwrap()
    }

    #[test]
    fn list_scoped_provider_is_the_catalog_service_not_the_routing_id() {
        let (surface, store, _db, _root) = tmp_surface_with_store(201);
        let id = "apikey:zai:field-test";
        store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"test-key".to_vec(),
                    None,
                ),
            )
            .unwrap();
        grant_for(&store, "catalog-field-reader", id, GrantOperation::List);
        store
            .set_providers_audited(
                id,
                credentials_core::store::SetProvidersMode::Set,
                &["unrelated-route".into()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
        let row = catalog_field_row(&surface);
        assert_eq!(row["provider"], "zai");
        assert_eq!(row["provider_ids"], json!(["unrelated-route"]));
    }

    #[test]
    fn list_scoped_incarnation_keeps_replacements_and_distinguishes_recreation() {
        let (surface, store, _db, _root) = tmp_surface_with_store(202);
        let id = "apikey:exa";
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"test-key".to_vec(), None);
        store.create(id, &record).unwrap();
        grant_for(&store, "catalog-field-reader", id, GrantOperation::List);
        let first = catalog_field_row(&surface);
        assert_eq!(
            first["incarnation"].as_str().unwrap(),
            store.credential_incarnation(id).unwrap()
        );
        store
            .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
            .unwrap();
        assert_eq!(
            catalog_field_row(&surface)["incarnation"],
            first["incarnation"]
        );
        let params = read_surface::ListScopedParams {
            enrollment_token: None,
        };
        let view = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("catalog-field-reader"))).cloned(),
                ),
                &params,
            )
            .unwrap()
            .view;
        store
            .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        store.create(id, &record).unwrap();
        assert_ne!(
            catalog_field_row(&surface)["incarnation"],
            first["incarnation"]
        );
        assert_ne!(
            surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&reserved("catalog-field-reader"))).cloned()
                    ),
                    &params
                )
                .unwrap()
                .view,
            view
        );
    }

    #[test]
    fn list_scoped_plan_date_only_edits_preserve_observation_and_restore_original_view() {
        let (surface, store, db, _root) = tmp_surface_with_store(214);
        let id = "apikey:exa";
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"test-key".to_vec(), None);
        store.create(id, &record).unwrap();
        store
            .set_plan_audited(id, Some("plus"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        // Fix the initial observation independently of the wall clock, so a tier
        // change cannot appear to preserve it merely by landing in the same millisecond.
        rusqlite::Connection::open(db)
            .unwrap()
            .execute(
                "UPDATE credential_plan_tiers SET observed_at_ms = 100 WHERE credential_id = ?1",
                [id],
            )
            .unwrap();
        grant_for(&store, "catalog-field-reader", id, GrantOperation::List);
        let listing = || {
            surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&reserved("catalog-field-reader"))).cloned(),
                    ),
                    &read_surface::ListScopedParams {
                        enrollment_token: None,
                    },
                )
                .unwrap()
        };
        let original = listing();
        assert_eq!(original.credentials[0].plan_tier_observed_at_ms, Some(100));
        let original_bytes = serde_json::to_vec(&original).unwrap();
        store
            .set_plan_since_audited(id, Some("plus"), Some(1), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        let dated = listing();
        assert_eq!(dated.credentials[0].plan_tier_observed_at_ms, Some(100));
        assert_eq!(dated.credentials[0].plan_tier_since_ms, Some(1));
        assert_ne!(dated.view, original.view);
        store
            .set_plan_audited(id, Some("plus"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&listing()).unwrap(),
            original_bytes,
            "date-only set/clear restores the real listing bytes, including its view"
        );
        store
            .set_plan_since_audited(id, Some("plus"), Some(2), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        store
            .set_plan_audited(id, Some("pro_200"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        let changed = listing();
        assert!(changed.credentials[0].plan_tier_observed_at_ms.unwrap() > 100);
        assert_eq!(changed.credentials[0].plan_tier_since_ms, None);
    }

    #[test]
    fn list_scoped_plan_tier_observed_time_does_not_move_on_same_value_refresh() {
        let (surface, store, _db, _root) = tmp_surface_with_store(203);
        let id = "apikey:exa";
        let mut record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"test-key".to_vec(), None);
        record.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
            tier: Some("pro".into()),
            raw: Some("pro".into()),
            observed_at_ms: 100,
        });
        store.create(id, &record).unwrap();
        grant_for(&store, "catalog-field-reader", id, GrantOperation::List);
        assert_eq!(catalog_field_row(&surface)["plan_tier_observed_at_ms"], 100);
        record.detected_plan.as_mut().unwrap().observed_at_ms = 200;
        store
            .commit_refresh(
                id,
                1,
                &store.credential_incarnation(id).unwrap(),
                &record,
                None,
            )
            .unwrap();
        assert_eq!(catalog_field_row(&surface)["plan_tier_observed_at_ms"], 100);
        record.detected_plan.as_mut().unwrap().tier = Some("plus".into());
        store
            .commit_refresh(
                id,
                2,
                &store.credential_incarnation(id).unwrap(),
                &record,
                None,
            )
            .unwrap();
        assert_eq!(catalog_field_row(&surface)["plan_tier_observed_at_ms"], 200);
    }

    fn reserved(module: &str) -> subc_protocol::Principal {
        subc_protocol::Principal::Reserved {
            module_id: module.to_owned(),
        }
    }

    /// A `list` grant is the account roster without the tokens: the covered row comes
    /// back from `list_scoped` WITH its identity and refresh adapter, exactly as it does
    /// for `read`, and the enumeration's first-use row says `list` rather than claiming
    /// the `read` authority this principal does not hold.
    ///
    /// A `sign` principal over the same row is the control: it sees the row and no
    /// identity, so the identity here cannot come from a projection that ignores the
    /// operation.
    #[test]
    fn a_list_only_principal_sees_identity_and_adapter_in_list_scoped() {
        use credentials_core::store::GrantOperation;
        let (surface, store, _db, _root) = tmp_surface_with_store(197);
        let id = "oauth:anthropic:roster";
        store
            .create_audited(id, &roster_oauth_record(), AuditCtx::admin(AuditOp::Put))
            .expect("seed");
        grant_for(&store, "router", id, GrantOperation::List);
        grant_for(&store, "signer", id, GrantOperation::Sign);
        let params = read_surface::ListScopedParams {
            enrollment_token: None,
        };

        let listed = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("router"))).cloned(),
                ),
                &params,
            )
            .expect("a list-only principal enumerates");
        assert_eq!(listed.credentials.len(), 1, "the list grant covers one row");
        let row = &listed.credentials[0];
        assert_eq!(row.id, id);
        assert_eq!(row.operations, vec!["list".to_string()]);
        assert_eq!(row.account_id.as_deref(), Some("roster-account"));
        assert_eq!(row.email.as_deref(), Some("roster@example.invalid"));
        assert_eq!(row.org_name.as_deref(), Some("Roster Org"));
        assert_eq!(row.refresh_adapter.as_deref(), Some("anthropic"));
        assert_eq!(
            listed.grant_tuples[0].operation, "list",
            "the caller's own grant tuple names the operation"
        );

        let signer = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("signer"))).cloned(),
                ),
                &params,
            )
            .expect("a sign-only principal enumerates");
        assert_eq!(signer.credentials.len(), 1);
        assert_eq!(signer.credentials[0].account_id, None);
        assert_eq!(signer.credentials[0].refresh_adapter, None);

        let events = store.recent_auth_events(64).expect("read events");
        let first_use = events
            .iter()
            .find(|event| {
                event.credential_id == "credential.list_scoped"
                    && event.kind == credentials_core::audit::AuthEventKind::ScopedFirstUse.as_str()
                    && event.principal_id.as_deref() == Some("router")
            })
            .unwrap_or_else(|| panic!("no list_scoped first use for router: {events:?}"));
        assert_eq!(first_use.detail.as_deref(), Some("list"));
    }

    /// A Cloudflare Workers AI login stores a static API-key record whose identity
    /// `account_id` is the Cloudflare account the token acts on (`ck auth login` writes
    /// `new_static(ApiKey, "login", ..).with_identity(..)`; the CLI test
    /// `cloudflare_workers_ai_login_stores_the_account_id_as_identity` pins that the
    /// login writes it). Consumers need it to build request URLs, so both scoped reads
    /// must serve it from the stored record. API-key records carry no refresh adapter,
    /// so the value can only come from the stored identity.
    #[tokio::test]
    async fn a_stored_cloudflare_login_serves_its_account_id_on_get_and_list_scoped() {
        use credentials_core::store::GrantOperation;
        let (surface, store, _db, _root) = tmp_surface_with_store(203);
        let id = "apikey:cloudflare-workers-ai";
        let account = "0123456789abcdef0123456789abcdef";
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "login", b"cf-token".to_vec(), None)
                .with_identity(credentials_core::record::RecordIdentity {
                    account_id: Some(account.to_string()),
                    email: None,
                    org_name: None,
                });
        store
            .create_audited(id, &record, AuditCtx::admin(AuditOp::Put))
            .expect("seed");
        assert_eq!(
            store
                .get(id)
                .expect("stored")
                .identity
                .account_id
                .as_deref(),
            Some(account)
        );
        grant_for(&store, "broca", id, GrantOperation::Read);
        let broca = reserved("broca");

        let served = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&broca)).cloned()),
                &read_surface::GetScopedParams {
                    scope: None,
                    credential_id: id.into(),
                    enrollment_token: None,
                    min_ttl_ms: None,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(result) = served else {
            panic!("get_scoped must serve the granted row, got {served:?}");
        };
        assert_eq!(result.payload, b"cf-token");
        assert_eq!(result.account_id.as_deref(), Some(account));

        let listed = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&broca)).cloned()),
                &read_surface::ListScopedParams {
                    enrollment_token: None,
                },
            )
            .expect("list_scoped");
        let row = listed
            .credentials
            .iter()
            .find(|row| row.id == id)
            .unwrap_or_else(|| panic!("no {id} row in {:?}", listed.credentials));
        assert_eq!(row.account_id.as_deref(), Some(account));
    }

    /// An OAuth record whose refresh adapter is `adapter`, whatever its id says, so the
    /// auth method can be shown to follow the record and not the id.
    fn oauth_record_with_adapter(adapter: &str) -> VaultRecord {
        let oauth = credentials_core::OAuthCredential {
            access_token: "opaque-access".to_string().into(),
            refresh_token: "opaque-refresh".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://example.invalid/token".to_string(),
            client_id: Some("client".to_string()),
            client_secret: None,
            scopes: Vec::new(),
        };
        VaultRecord::new_oauth("login", adapter, oauth, b"opaque-access".to_vec())
    }

    /// Every `list_scoped` row carries its provider ids, sealed or not, and the auth
    /// method appears only on rows the caller can `read` or `list`, where the record is
    /// unsealed, and only when the record's kind and adapter yield one.
    ///
    /// The ids are chosen so the id never predicts the answer: `chatgpt:openai` holds an
    /// `anthropic` adapter and reports `oauth`, and a GitHub App record the caller can
    /// read reports no auth method at all.
    #[test]
    fn list_scoped_rows_carry_provider_ids_everywhere_and_auth_method_only_for_read_and_list() {
        use credentials_core::store::{GrantOperation, SetProvidersMode};
        let (surface, store, _db, _root) = tmp_surface_with_store(201);
        let roster = "oauth:anthropic:roster";
        let mismatched = "chatgpt:openai";
        let app = "github_app:plex-alfonso";
        let static_key = "apikey:active";
        store
            .create_audited(
                roster,
                &roster_oauth_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed roster");
        store
            .create_audited(
                mismatched,
                &oauth_record_with_adapter("anthropic"),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed mismatched");
        store
            .create_audited(
                app,
                &oauth_record_with_adapter("github_app"),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed app");
        store
            .set_providers_audited(
                roster,
                SetProvidersMode::Set,
                &["bb".to_string(), "aa".to_string()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .expect("set roster provider ids");
        store
            .set_providers_audited(
                static_key,
                SetProvidersMode::Set,
                &["zai-coding-plan".to_string()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .expect("set static key provider ids");
        for id in [roster, mismatched, app, static_key] {
            store
                .set_plan_audited(id, Some("max_5x"), AuditCtx::admin(AuditOp::SetPlan))
                .unwrap();
        }
        for (principal, operation) in [
            ("reader", GrantOperation::Read),
            ("lister", GrantOperation::List),
            ("signer", GrantOperation::Sign),
        ] {
            for id in [roster, mismatched, app, static_key] {
                grant_for(&store, principal, id, operation);
            }
        }
        let params = read_surface::ListScopedParams {
            enrollment_token: None,
        };

        for (principal, opened) in [("reader", true), ("lister", true), ("signer", false)] {
            let listed = surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&reserved(principal))).cloned(),
                    ),
                    &params,
                )
                .unwrap_or_else(|_| panic!("{principal} enumerates"));
            let wire = serde_json::to_value(&listed.credentials).expect("serialise rows");
            let rows = wire.as_array().expect("rows");
            assert_eq!(rows.len(), 4, "{principal}");
            let row = |id: &str| {
                rows.iter()
                    .find(|row| row["id"] == id)
                    .unwrap_or_else(|| panic!("{principal} has no row {id}"))
                    .as_object()
                    .expect("row object")
            };
            for (id, provider_ids, auth_method) in [
                (roster, json!(["aa", "bb"]), "oauth"),
                (mismatched, json!([]), "oauth"),
                (app, json!([]), ""),
                (static_key, json!(["zai-coding-plan"]), "apikey"),
            ] {
                assert_eq!(
                    row(id).get("provider_ids"),
                    Some(&provider_ids),
                    "{principal} {id}: provider_ids is on every row"
                );
                assert_eq!(
                    row(id).get("plan_tier").and_then(|value| value.as_str()),
                    opened.then_some("max_5x"),
                    "{principal} {id}: plan_tier follows identity, not provider_ids"
                );
                if !opened {
                    assert!(
                        !row(id).contains_key("plan_tier"),
                        "sign-only tier must be omitted"
                    );
                }
                let expected = (opened && !auth_method.is_empty()).then_some(auth_method);
                assert_eq!(
                    row(id).get("auth_method").and_then(|value| value.as_str()),
                    expected,
                    "{principal} {id}: auth_method"
                );
                if expected.is_none() {
                    assert!(
                        !row(id).contains_key("auth_method"),
                        "{principal} {id}: an absent auth_method is omitted, not null"
                    );
                }
            }
            if opened {
                assert_eq!(row(app)["refresh_adapter"], "github_app", "{principal}");
            }
        }
    }

    /// A sign-only row is never unsealed, so a garbage envelope does not stop it from
    /// listing, and it still carries the provider ids stored beside it. A `read` grant
    /// over the same row unseals it, and that failure still fails the whole snapshot:
    /// provider ids are not a reason to serve a row whose record cannot be opened.
    #[test]
    fn a_sign_only_garbage_envelope_row_lists_its_provider_ids_and_a_read_grant_still_fails() {
        use credentials_core::store::{GrantOperation, SetProvidersMode};
        let (surface, store, db_path, _root) = tmp_surface_with_store(202);
        let id = "apikey:active";
        store
            .set_providers_audited(
                id,
                SetProvidersMode::Set,
                &["zai-coding-plan".to_string()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .expect("set provider ids");
        grant_for(&store, "signer", id, GrantOperation::Sign);
        rusqlite::Connection::open(&db_path)
            .expect("raw connection")
            .execute(
                "UPDATE credentials SET envelope = X'00' WHERE credential_id = ?1",
                [id],
            )
            .expect("corrupt the envelope");
        let params = read_surface::ListScopedParams {
            enrollment_token: None,
        };

        let signer = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("signer"))).cloned(),
                ),
                &params,
            )
            .unwrap_or_else(|_| panic!("a sign-only row never opens its envelope"));
        assert_eq!(signer.credentials.len(), 1);
        assert_eq!(signer.credentials[0].id, id);
        assert_eq!(signer.credentials[0].provider_ids, ["zai-coding-plan"]);
        assert_eq!(signer.credentials[0].auth_method, None);

        grant_for(&store, "reader", id, GrantOperation::Read);
        assert!(
            matches!(
                surface.list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&reserved("reader"))).cloned()
                    ),
                    &params
                ),
                Err(read_surface::ReadError::StoreError)
            ),
            "a read row that cannot be unsealed fails the whole snapshot"
        );
    }

    /// Every adapter the daemon registers has an explicit `auth_method` decision. The
    /// registered list is the daemon's own, so an
    /// adapter added there without an entry here fails, naming it. `list_auth_method`
    /// answers "none" for any adapter name it does not know, so a new adapter would
    /// otherwise pass silently with no auth method; only this map records a decision.
    #[test]
    fn every_registered_refresh_adapter_has_an_explicit_auth_method() {
        use credentials_core::list_auth_method::list_auth_method;
        let expected: std::collections::BTreeMap<&str, Option<&str>> = [
            ("anthropic", Some("oauth")),
            ("openai", Some("chatgpt")),
            ("google", Some("oauth")),
            ("gmail", None),
            ("xai", Some("oauth")),
            ("kimi", Some("oauth")),
            ("meta", Some("oauth")),
            ("cursor", Some("oauth")),
            ("github-copilot", Some("oauth")),
            ("hosted-mcp", Some("oauth")),
            ("antigravity", Some("antigravity")),
            ("github_app", None),
            ("devin", None),
            ("digitalocean", None),
            ("snowflake", None),
        ]
        .into_iter()
        .collect();
        let registered: Vec<String> = registered_refresh_adapters("test-device".into())
            .iter()
            .map(|adapter| adapter.name().to_string())
            .collect();
        for name in &registered {
            let Some(want) = expected.get(name.as_str()) else {
                panic!(
                    "registered refresh adapter `{name}` has no entry in the expected \
                     auth_method map: decide its value in credentials_core::list_auth_method \
                     and add it here"
                );
            };
            assert_eq!(
                list_auth_method(CredentialKind::Oauth, Some(name)).map(|method| method.as_str()),
                *want,
                "adapter `{name}`"
            );
        }
        for name in expected.keys() {
            assert!(
                registered.iter().any(|registered| registered == name),
                "`{name}` is in the expected map but not registered"
            );
        }
        assert_eq!(registered.len(), expected.len());
    }

    /// `list` authorizes list_scoped and nothing else. Every scoped surface that can
    /// return a token, exercise a key, or mark a credential must refuse a list-only
    /// principal with the same `not_found` it gives a principal with no grant at all.
    ///
    /// Differential on purpose: each refusal is paired with the same call from a
    /// principal holding the operation that surface does gate on, which must succeed.
    /// Without the pair, a surface that refused everyone would pass.
    #[tokio::test]
    async fn a_list_only_principal_is_refused_by_every_other_scoped_surface() {
        use base64::Engine as _;
        use credentials_core::store::GrantOperation;
        let (surface, store, _db, _root) = tmp_surface_with_store(198);
        let oauth_id = "oauth:anthropic:roster";
        store
            .create_audited(
                oauth_id,
                &roster_oauth_record(),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed oauth");
        let signing_id = "signing:roster:1";
        store
            .create(
                signing_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("seed signing key");
        let kem_id = "kem:roster";
        let kem_pem = credentials_core::kem::generate_key().expect("generate recipient");
        store
            .create(
                kem_id,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    kem_pem.into_bytes(),
                    None,
                ),
            )
            .expect("seed kem key");
        for id in [oauth_id, signing_id, kem_id] {
            grant_for(&store, "router", id, GrantOperation::List);
            grant_for(&store, "reader", id, GrantOperation::Read);
        }
        grant_for(&store, "signer", signing_id, GrantOperation::Sign);
        grant_for(&store, "opener", kem_id, GrantOperation::Open);
        let router = reserved("router");
        let reader = reserved("reader");

        // get_scoped returns the token itself: refused for list, served for read.
        let get = |credential_id: &str| read_surface::GetScopedParams {
            scope: None,
            credential_id: credential_id.into(),
            enrollment_token: None,
            min_ttl_ms: None,
        };
        let refused = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&router)).cloned()),
                &get(oauth_id),
            )
            .await;
        assert!(
            matches!(
                refused,
                read_surface::GetOutcome::Err { ref error } if error.code == read_surface::ReadError::NotFound
            ),
            "get_scoped must refuse a list-only principal as not_found, got {refused:?}"
        );
        let served = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&reader)).cloned()),
                &get(oauth_id),
            )
            .await;
        assert!(
            matches!(served, read_surface::GetOutcome::Ok(_)),
            "the same get_scoped with a read grant serves the token, got {served:?}"
        );

        // Scoped status by credential id: refused for list, answered for read.
        let status = |credential_id: &str| read_surface::StatusParams {
            handle: None,
            credential_id: Some(credential_id.into()),
            enrollment_token: None,
        };
        let refused = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(Some(router.clone())),
                &status(oauth_id),
            )
            .await;
        assert_eq!(
            refused.last_error_code,
            Some(read_surface::ReadError::NotFound)
        );
        assert_eq!(refused.credential_id, None);
        let answered = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(Some(reader.clone())),
                &status(oauth_id),
            )
            .await;
        assert_eq!(answered.last_error_code, None);
        assert_eq!(answered.credential_id.as_deref(), Some(oauth_id));

        // sign: refused for list, signs for a sign grant.
        let sign = read_surface::SignParams {
            handle: None,
            credential_id: Some(signing_id.into()),
            payload_b64: base64::engine::general_purpose::STANDARD.encode(b"roster bytes"),
            enrollment_token: None,
        };
        assert_eq!(
            surface
                .sign(
                    1,
                    &crate::federation::ingress::ScopedCaller::hand_only((Some(&router)).cloned()),
                    &sign
                )
                .await
                .err(),
            Some(read_surface::SignError::Credential(
                read_surface::ReadError::NotFound
            )),
            "sign must refuse a list-only principal"
        );
        surface
            .sign(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&reserved("signer"))).cloned(),
                ),
                &sign,
            )
            .await
            .expect("the same sign with a sign grant signs");

        // public_key is gated on read: refused for list, published for read.
        let public = read_surface::PublicKeyParams {
            handle: None,
            credential_id: Some(signing_id.into()),
            enrollment_token: None,
        };
        assert_eq!(
            surface
                .public_key(
                    1,
                    &crate::federation::ingress::ScopedCaller::hand_only((Some(&router)).cloned()),
                    &public
                )
                .await
                .err(),
            Some(read_surface::ReadError::NotFound),
            "public_key must refuse a list-only principal"
        );
        surface
            .public_key(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&reader)).cloned()),
                &public,
            )
            .await
            .expect("the same public_key with a read grant publishes");

        // open: an `open` grant gets past authorization to the decrypt, which fails on
        // these empty fields with its own code; a list-only principal never gets there.
        let open = read_surface::OpenParams {
            credential_id: kem_id.into(),
            enc_b64: String::new(),
            ciphertext_b64: String::new(),
            info_b64: String::new(),
            aad_b64: String::new(),
            enrollment_token: None,
        };
        assert_eq!(
            surface
                .open(
                    1,
                    &crate::federation::ingress::ScopedCaller::hand_only((Some(&router)).cloned()),
                    &open
                )
                .await
                .err(),
            Some(read_surface::ReadError::NotFound),
            "open must refuse a list-only principal"
        );
        assert_eq!(
            surface
                .open(
                    2,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&reserved("opener"))).cloned()
                    ),
                    &open
                )
                .await
                .err(),
            Some(read_surface::ReadError::OpenFailed),
            "an open grant reaches the decrypt"
        );

        // report_auth_failure by credential id. It runs last because the read principal's
        // accepted 401 marks the record stale, which would change what the get_scoped
        // and status checks above observe.
        let report = read_surface::ReportAuthFailureParams {
            handle: None,
            credential_id: Some(oauth_id.into()),
            enrollment_token: None,
            provider_status: 401,
            record_version: store.meta(oauth_id).expect("meta").record_version,
            reporter_source: None,
        };
        assert_eq!(
            surface
                .report_auth_failure(
                    1,
                    &crate::federation::ingress::ScopedCaller::hand_only((Some(&router)).cloned()),
                    &report
                )
                .await
                .err(),
            Some(read_surface::ReadError::NotFound),
            "report_auth_failure must refuse a list-only principal"
        );
        surface
            .report_auth_failure(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&reader)).cloned()),
                &report,
            )
            .await
            .expect("the same report with a read grant is accepted");
    }

    #[test]
    fn health_summary_puts_the_only_command_last_and_omits_suffixes() {
        for (logins, corrupt, expected) in [
            (
                &["oauth:anthropic:dogaseker"][..],
                &[][..],
                "1 login needs signing in again: oauth:anthropic:dogaseker. \
                 Signing in again usually fixes it: run \
                 `ck auth login --provider anthropic --id oauth:anthropic:dogaseker --replace`",
            ),
            (
                &["apikey:exa"],
                &[],
                "1 login needs signing in again: apikey:exa. Signing in again usually fixes it: run \
                 `ck auth login --provider exa --id apikey:exa --replace`",
            ),
            (
                &["dsn:warehouse"],
                &[],
                "1 login needs signing in again: dsn:warehouse. Signing in again usually fixes it: run \
                 `ck auth login --provider <provider> --id <id> --replace`",
            ),
            (
                &[
                    "oauth:anthropic",
                    "chatgpt:openai",
                    "oauth:xai",
                    "oauth:google",
                    "oauth:cursor",
                ],
                &[],
                "5 logins need signing in again: oauth:anthropic, chatgpt:openai, oauth:xai and 2 more. \
                 Signing in again usually fixes each one: run \
                 `ck auth login --provider <provider> --id <id> --replace`",
            ),
            (
                &[],
                &["apikey:exa"],
                "1 credential can't be read and must be added again: apikey:exa.",
            ),
            (
                &[],
                &["one", "two", "three", "four"],
                "4 credentials can't be read and must be added again: one, two, three and 1 more.",
            ),
            (
                &["apikey:exa"],
                &["one"],
                "1 credential can't be read and must be added again: one. \
                 1 login needs signing in again: apikey:exa. Signing in again usually fixes it: run \
                 `ck auth login --provider exa --id apikey:exa --replace`",
            ),
        ] {
            let mut health = action_health(logins, corrupt);
            health.overdue_intents = 1;
            health.overdue_intent_ids = vec!["overdue:sample".to_string()];
            assert_health_summary(&health, Some("bus_unreachable (hub)"), expected);
        }
    }

    #[test]
    fn health_summary_sanitizes_ids_and_uses_the_template_for_unsafe_ids() {
        assert_health_summary(
            &action_health(&["oauth:anthropic:[{\n`ck forged`"], &[]),
            None,
            "1 login needs signing in again: oauth:anthropic:����ck forged�. \
             Signing in again usually fixes it: run `ck auth login --provider <provider> --id <id> --replace`",
        );
        assert_health_summary(
            &action_health(&[], &["broken\u{7f}\u{2028}\u{2029}"]),
            None,
            "1 credential can't be read and must be added again: broken���.",
        );
    }

    #[test]
    fn health_summary_trims_ids_then_uses_the_command_template() {
        let long = "x".repeat(255);
        assert_health_summary(
            &action_health(&["x"], &["a", &long]),
            None,
            "2 credentials can't be read and must be added again: a and 1 more. \
             1 login needs signing in again: x. Signing in again usually fixes it: run \
             `ck auth login --provider <provider> --id <id> --replace`",
        );
        let long_login = format!("oauth:anthropic:{long}");
        assert!(health_login_command(&long_login).is_some());
        assert_health_summary(
            &action_health(&[&long_login], &[]),
            None,
            "1 login needs signing in again. Signing in again usually fixes it: run \
             `ck auth login --provider <provider> --id <id> --replace`",
        );
    }

    #[test]
    fn health_summary_accepts_200_scalars_and_trims_at_201() {
        let prefix = "1 credential can't be read and must be added again: ";
        let id = "é".repeat(200 - prefix.chars().count() - 1);
        assert_health_summary(&action_health(&[], &[&id]), None, &format!("{prefix}{id}."));
        assert_health_summary(
            &action_health(&[], &[&format!("{id}é")]),
            None,
            "1 credential can't be read and must be added again.",
        );
    }

    #[test]
    fn health_summary_compacts_counts_as_a_last_resort() {
        let mut health = action_health(&[], &[]);
        health.needs_reauth = usize::MAX;
        health.corrupt = usize::MAX;
        assert_health_summary(
            &health,
            None,
            "9999+ credentials can't be read and must be added again. \
             9999+ logins need signing in again. Signing in again usually fixes each one: run \
             `ck auth login --provider <provider> --id <id> --replace`",
        );
    }

    fn assert_health_summary(
        health: &credentials_core::health::VaultHealth,
        hub: Option<&str>,
        expected: &str,
    ) {
        let ModuleControlResponse::HealthCheck { summary, .. } = health_report(health, hub) else {
            panic!("expected HealthCheck");
        };
        let summary = summary.expect("needs-action report has a summary");
        assert!(!summary.trim().is_empty());
        assert!(summary.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
        assert!(!summary.chars().any(char::is_control));
        assert!(!summary.contains(['{', '[', '\u{2028}', '\u{2029}']));
        if let Some((_, span)) = summary.split_once('`') {
            let command = span
                .strip_suffix('`')
                .expect("command must end the summary");
            let args = command.strip_prefix("ck ").expect("expected a ck command");
            assert!(!args.trim().is_empty() && !args.contains('`'));
        }
        assert_eq!(summary, expected);
    }

    #[test]
    fn health_summary_is_absent_for_other_states() {
        use credentials_core::health::VaultHealth;

        let healthy = VaultHealth::summarize(&[], 0, false);
        let mut stalled = action_health(&["apikey:exa"], &[]);
        stalled.mark_refresher_stalled();
        let fenced = VaultHealth::summarize(&[], 0, true);
        let unreadable = VaultHealth::unreadable();
        let mut overdue_only = VaultHealth::summarize(&[], 1, false);
        overdue_only.status = credentials_core::health::VaultHealthStatus::Degraded;
        overdue_only.overdue_intents = 1;
        overdue_only.overdue_intent_ids = vec!["overdue:sample".to_string()];
        for (name, health, hub) in [
            ("ok", &healthy, None),
            ("stalled", &stalled, None),
            ("fenced", &fenced, None),
            ("unreadable", &unreadable, None),
            ("overdue only", &overdue_only, None),
            ("hub only", &healthy, Some("bus_unreachable (hub)")),
        ] {
            let ModuleControlResponse::HealthCheck { summary, .. } = health_report(health, hub)
            else {
                panic!("expected HealthCheck");
            };
            assert_eq!(summary, None, "{name}");
        }
    }

    #[test]
    fn health_needs_action_detail_holds_only_suffixes() {
        // One needs-reauth login and nothing overdue: the next step lives in
        // `summary`, so `detail` stays empty while the ids stay in `metrics`.
        let health = action_health(&["apikey:exa"], &[]);
        let ModuleControlResponse::HealthCheck {
            summary,
            detail,
            metrics,
            ..
        } = health_report(&health, None)
        else {
            panic!("expected HealthCheck");
        };
        assert_eq!(
            summary.as_deref(),
            Some(
                "1 login needs signing in again: apikey:exa. \
                 Signing in again usually fixes it: run \
                 `ck auth login --provider exa --id apikey:exa --replace`"
            )
        );
        assert_eq!(detail, None);
        assert_eq!(
            metrics.expect("health report carries metrics")["needsReauthIds"],
            serde_json::json!(["apikey:exa"])
        );

        // With an overdue intent and a hub outage, `detail` holds exactly those
        // two operator suffixes, with no next-step command span.
        let mut health = action_health(&["apikey:exa"], &[]);
        health.overdue_intents = 1;
        health.overdue_intent_ids = vec!["overdue:sample".to_string()];
        let ModuleControlResponse::HealthCheck { detail, .. } =
            health_report(&health, Some("bus_unreachable (hub)"))
        else {
            panic!("expected HealthCheck");
        };
        let detail = detail.expect("suffixes fill the needs-action detail");
        assert_eq!(
            detail,
            "1 overdue refresh intent(s) [overdue:sample]; bus_unreachable (hub)"
        );
        assert!(!detail.contains('`'), "detail carries no command span");
    }

    fn action_health(
        needs_reauth: &[&str],
        corrupt: &[&str],
    ) -> credentials_core::health::VaultHealth {
        use credentials_core::health::{VaultHealth, VaultHealthStatus};

        let mut health = VaultHealth::summarize(&[], 0, false);
        health.status = VaultHealthStatus::Degraded;
        health.credentials_total = needs_reauth.len() + corrupt.len();
        health.needs_reauth = needs_reauth.len();
        health.needs_reauth_ids = needs_reauth.iter().map(ToString::to_string).collect();
        health.corrupt = corrupt.len();
        health.corrupt_ids = corrupt.iter().map(ToString::to_string).collect();
        health
    }

    #[test]
    fn every_non_ok_health_report_carries_a_reason() {
        use credentials_core::health::{VaultHealth, VaultHealthStatus};
        use credentials_core::store::{RecordMeta, RecordState};

        fn scan_row(id: &str, state: RecordState) -> (String, RecordMeta) {
            (
                id.to_string(),
                RecordMeta {
                    incarnation: None,
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    record_version: 1,
                    key_id_hex: "00".repeat(8),
                    state,
                    stale_pending: false,
                    categories: Vec::new(),
                    created_by: None,
                    provider_ids: Vec::new(),
                    plan_tier: None,
                    gateway: None,
                },
            )
        }

        // One snapshot per way the ladder can leave Ok, built through the same
        // constructors the daemon uses rather than by hand-setting `status` -- a
        // hand-built struct would prove the mapping handles values that cannot occur.
        let mut stalled = VaultHealth::summarize(&[], 0, false);
        stalled.mark_refresher_stalled();

        let fenced = VaultHealth::summarize(&[], 0, true);

        let unreadable = VaultHealth::unreadable();

        let needs_reauth = VaultHealth::summarize(
            &[scan_row("oauth:anthropic", RecordState::NeedsReauth)],
            0,
            false,
        );
        let corrupt =
            VaultHealth::summarize(&[scan_row("apikey:exa", RecordState::Corrupt)], 0, false);

        for (name, health) in [
            ("refresher_stalled", stalled),
            ("fenced_out", fenced),
            ("store_unreadable", unreadable),
            ("needs_reauth", needs_reauth),
            ("corrupt", corrupt),
        ] {
            assert_ne!(
                health.status,
                VaultHealthStatus::Ok,
                "{name}: this case must leave Ok, or it is not testing what it claims"
            );
            let ModuleControlResponse::HealthCheck {
                status,
                detail,
                summary,
                ..
            } = health_report(&health, None)
            else {
                panic!("expected HealthCheck");
            };
            assert_ne!(
                status,
                HealthStatus::Ok,
                "{name}: wire status must be non-Ok"
            );
            // A needs-action report names its reason in `summary`; every other
            // non-Ok report names it in `detail`.
            let reason = summary.or(detail).unwrap_or_default();
            assert!(
                !reason.trim().is_empty(),
                "{name}: a non-Ok report must name its reason"
            );
        }

        // The positive control: a healthy vault needs no reason, so this proves the
        // assertion above is about non-Ok reports rather than about detail being
        // unconditionally present.
        let healthy =
            VaultHealth::summarize(&[scan_row("apikey:exa", RecordState::Active)], 0, false);
        assert_eq!(healthy.status, VaultHealthStatus::Ok);
        let ModuleControlResponse::HealthCheck { status, detail, .. } =
            health_report(&healthy, None)
        else {
            panic!("expected HealthCheck");
        };
        assert_eq!(status, HealthStatus::Ok);
        assert!(detail.is_none(), "a healthy report carries no reason");
    }

    /// A fenced-out daemon reports `ready=false`/`lease_held=false` from status, agreeing
    /// with the health probe instead of always claiming a healthy lease. Non-vacuous:
    /// before fencing, an Active credential is ready with the lease held; after fencing,
    /// the same probe flips both.
    #[tokio::test]
    async fn status_reflects_fenced_out_lease_loss() {
        let (surface, store, db_path, _root) = tmp_surface_with_store(14);
        // Mint a handle for the active credential so a per-handle status has a target.
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        let params = StatusParams {
            handle: Some(handle.raw.clone()),
            credential_id: None,
            enrollment_token: None,
        };
        let before = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params,
            )
            .await;
        assert!(before.ready, "an active credential is ready before fencing");
        assert!(before.lease_held, "the lease is held before fencing");

        // A newer writer claims the db at a higher fence epoch; the next fenced write on
        // this store is rejected and latches fenced_out (the lease-handover race).
        bump_fence_epoch(&db_path);
        let _ = store.invalidate("apikey:active"); // trigger the fenced write to latch

        let after = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params,
            )
            .await;
        assert!(
            !after.lease_held,
            "a fenced-out daemon does not hold the lease"
        );
        assert!(
            !after.ready,
            "a fenced-out daemon is not ready even for an Active row"
        );

        // The overall (no-handle) status also reflects the loss.
        let overall = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &StatusParams {
                    handle: None,
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(!overall.ready);
        assert!(!overall.lease_held);
    }

    /// A status handle-probe runs the per-connection limiter BEFORE resolution, so a
    /// status-based enumeration sweep of unknown handles trips the same durable anomaly
    /// alarm as a get sweep — not a bypass. Proven by reading the audit log for the alarm.
    /// `status` must report each record state DISTINCTLY: a needs_reauth credential is
    /// not ready and names NeedsReauth, a corrupt one names Corrupt, and an active one
    /// names nothing.
    ///
    /// Both sibling status tests probe the ACTIVE row only — one for the fenced-out
    /// latch, one for the limiter — so neither can tell this mapping apart from a status
    /// that always answers `last_error_code: None`. Consumers branch on that field to
    /// decide whether a re-login is needed, so a collapsed mapping would present a dead
    /// credential as healthy.
    #[tokio::test]
    async fn status_names_the_state_of_each_credential() {
        let (surface, store, _db, _root) = tmp_surface_with_store(16);

        // The rig seeds apikey:active (Active) and apikey:dead (NeedsReauth). Add a
        // corrupt row so all three arms of the mapping are exercised in one run.
        store
            .create(
                "apikey:broken",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create broken");
        store.quarantine("apikey:broken").expect("quarantine");

        let mint_for = |id: &str| {
            let handle = credentials_core::store::mint_handle().expect("mint handle");
            store
                .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
                .expect("put handle");
            handle.raw
        };
        let active = mint_for("apikey:active");
        let dead = mint_for("apikey:dead");
        let broken = mint_for("apikey:broken");

        // POSITIVE ARM: without it, a status reporting every credential as broken would
        // satisfy both negative assertions below.
        let ok = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &StatusParams {
                    handle: Some(active),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(ok.ready, "an active credential is ready");
        assert_eq!(
            ok.last_error_code, None,
            "an active credential names no error"
        );

        let reauth = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &StatusParams {
                    handle: Some(dead),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(!reauth.ready, "a needs_reauth credential is not ready");
        assert_eq!(
            reauth.last_error_code,
            Some(read_surface::ReadError::NeedsReauth),
            "needs_reauth must be named, not collapsed into a generic failure"
        );

        let corrupt = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &StatusParams {
                    handle: Some(broken),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(!corrupt.ready, "a corrupt credential is not ready");
        assert_eq!(
            corrupt.last_error_code,
            Some(read_surface::ReadError::Corrupt),
            "corrupt is a DIFFERENT state from needs_reauth: one needs a re-login, the \
             other needs the record replaced"
        );

        // An unresolvable handle is uniformly not_found, so a probe cannot distinguish
        // a revoked handle from one that never existed.
        let unknown = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &StatusParams {
                    handle: Some("ckh_not_a_real_handle".to_string()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(!unknown.ready);
        assert_eq!(
            unknown.last_error_code,
            Some(read_surface::ReadError::NotFound)
        );
    }

    /// A real Ed25519 PKCS#8 PEM, generated per call.
    ///
    /// Generated rather than pasted as a literal so the test material comes from the
    /// same production path a deposit would: a hand-written fixture agrees with
    /// whatever its author expected, which is how this repo shipped a parser demanding
    /// PKCS#8 at a world that issues PKCS#1.
    pub(super) fn test_ed25519_pem() -> String {
        use base64::Engine;
        use ring::rand::SystemRandom;
        use ring::signature::Ed25519KeyPair;
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate");
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----");
        pem
    }

    /// A capability handle authorizes signing and public-key publication for a signing
    /// key, but must never serve the private PKCS#8 payload through any read operation.
    ///
    /// The three assertions protect distinct refusal behavior. Changing the resolved
    /// signing-key `get` error to `NotFound` fails the resolved-key assertion; changing either
    /// the unknown-handle or revoked-handle error to `KindNotGettable` fails its own
    /// `not_found` assertion.
    #[tokio::test]
    async fn signing_key_handle_cannot_get_but_can_sign_and_publish() {
        use base64::Engine as _;

        let (surface, admin, store) = scoped_rig(81);
        let pem = test_ed25519_pem();
        let credential_id = "signing:agent-assertion:handle";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .expect("create signing key");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store handle");

        // Drive the real request dispatcher so this checks the exact { code, class } pair a
        // consumer receives, rather than a reconstructed error body.
        let get = scoped_route_request(
            &surface,
            &admin,
            81,
            OP_GET,
            json!({ "handle": handle.raw.clone() }),
        )
        .await;
        assert_eq!(
            get["result"]["error"],
            json!({ "code": "kind_not_gettable", "class": "permanent" }),
            "a resolved signing key must tell a consumer to use another verb"
        );

        // The resolved-record code must not escape the two non-resolution arms. An unknown
        // handle and a revoked handle remain indistinguishable to a probing caller.
        let unknown = scoped_route_request(
            &surface,
            &admin,
            81,
            OP_GET,
            json!({ "handle": "ckh_not_a_real_handle" }),
        )
        .await;
        assert_eq!(
            unknown["result"]["error"],
            json!({ "code": "not_found", "class": "permanent" }),
            "an unknown handle must stay uniformly absent"
        );
        let revoked = credentials_core::store::mint_handle().expect("mint revoked handle");
        store
            .put_handle_hash(
                &revoked.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store revoked handle");
        store
            .revoke_handle(&revoked.raw, AuditCtx::admin(AuditOp::RevokeHandle))
            .expect("revoke handle");
        let revoked = scoped_route_request(
            &surface,
            &admin,
            81,
            OP_GET,
            json!({ "handle": revoked.raw }),
        )
        .await;
        assert_eq!(
            revoked["result"]["error"],
            json!({ "code": "not_found", "class": "permanent" }),
            "a revoked handle must remain indistinguishable from an unknown handle"
        );

        let public = surface
            .public_key(
                81,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::PublicKeyParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await
            .expect("the same handle must publish the public half");
        assert_eq!(public.algorithm, "ed25519");
        let signature = surface
            .sign(
                81,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::SignParams {
                    handle: Some(handle.raw),
                    credential_id: None,
                    payload_b64: base64::engine::general_purpose::STANDARD
                        .encode(b"handle-authorized bytes"),
                    enrollment_token: None,
                },
            )
            .await
            .expect("the same handle must still sign");
        assert!(!signature.signature_b64.is_empty());
        assert_eq!(signature.key_id, public.key_id);
    }

    /// A scoped read reveals the signing-key-specific remedy only after it proves the
    /// caller's read grant covers the credential.
    ///
    /// The paired assertions enforce that ordering. Classifying before `authorize_scoped`, or
    /// returning `KindNotGettable` without a read grant, fails the no-grant assertion.
    /// Returning `NotFound` after a valid grant fails the granted-read assertion.
    #[tokio::test]
    async fn scoped_get_reveals_signing_kind_only_after_read_grant() {
        let (surface, admin, store) = scoped_rig(86);
        let credential_id = "signing:scoped:grant-order";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    b"private key bytes".to_vec(),
                    None,
                ),
            )
            .expect("create signing key");
        admin.record_bind(
            86,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let no_grant = scoped_request(&surface, &admin, 86, credential_id).await;
        assert_scoped_not_found(&no_grant);

        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        let granted = scoped_request(&surface, &admin, 86, credential_id).await;
        assert_eq!(
            granted["result"]["error"],
            json!({ "code": "kind_not_gettable", "class": "permanent" }),
            "a granted caller must learn to use the signing verb, not that the credential is gone"
        );
    }

    /// The two read fences must both reject vault-held private keys; get_many uses
    /// the handle get path and must not turn a refused item into a successful payload.
    #[tokio::test]
    async fn kem_key_payload_is_absent_from_get_get_many_and_get_scoped() {
        let (surface, admin, store) = scoped_rig(87);
        let id = "kem:recipient:private";
        let pem = credentials_core::kem::generate_key().expect("generate recipient");
        store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .expect("deposit recipient");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
            .expect("store handle");
        admin.record_bind(
            87,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        let expected = json!({ "code": "kind_not_gettable", "class": "permanent" });
        let single = scoped_route_request(
            &surface,
            &admin,
            87,
            OP_GET,
            json!({"handle": handle.raw.clone()}),
        )
        .await;
        assert_eq!(
            single["result"]["error"], expected,
            "get must refuse private KEM payload"
        );
        let batch = scoped_route_request(
            &surface,
            &admin,
            87,
            OP_GET_MANY,
            json!({"items": [{"handle": handle.raw.clone()}]}),
        )
        .await;
        assert_eq!(
            batch["results"][0]["error"], expected,
            "get_many must refuse private KEM payload: {batch}"
        );
        let unknown = scoped_request(&surface, &admin, 87, "kem:recipient:unknown").await;
        let ungranted = scoped_request(&surface, &admin, 87, id).await;
        assert_eq!(
            ungranted, unknown,
            "a kind fence must not reveal an ungranted id"
        );
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("read grant");
        let scoped = scoped_request(&surface, &admin, 87, id).await;
        assert_eq!(
            scoped["result"]["error"], expected,
            "get_scoped must refuse private KEM payload"
        );
        for reply in [&single, &batch, &scoped] {
            let serialized = reply.to_string();
            assert!(
                !serialized.contains("\"payload\""),
                "refusal must not carry any payload field: {serialized}"
            );
            assert!(
                !serialized.contains(&pem),
                "refusal must not carry private PEM text"
            );
        }
    }

    /// `get_many` delegates every item to `get`; each response, including each refusal,
    /// stays at its input position.
    ///
    /// The indexed assertions reject a batch-level refusal, omitted failed items, or a
    /// signing-key refusal associated with the following input.
    #[tokio::test]
    async fn get_many_delegates_signing_key_refusal_without_blocking_other_items() {
        let (surface, store, _db, _root) = tmp_surface_with_store(85);
        let pem = test_ed25519_pem();
        store
            .create(
                "signing:batch:private",
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        for (credential_id, payload) in [
            ("apikey:batch:before", b"before signing refusal".as_slice()),
            ("apikey:batch:after", b"after unknown refusal".as_slice()),
        ] {
            store
                .create(
                    credential_id,
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "test",
                        payload.to_vec(),
                        None,
                    ),
                )
                .expect("create ordinary credential");
        }
        let mint_for = |credential_id: &str| {
            let handle = credentials_core::store::mint_handle().expect("mint handle");
            store
                .put_handle_hash(
                    &handle.hash,
                    credential_id,
                    AuditCtx::admin(AuditOp::MintHandle),
                )
                .expect("store handle");
            handle.raw
        };
        let before_handle = mint_for("apikey:batch:before");
        let signing_handle = mint_for("signing:batch:private");
        let after_handle = mint_for("apikey:batch:after");

        let outcomes = surface
            .get_many(
                85,
                &GetManyParams {
                    items: vec![
                        GetParams {
                            handle: before_handle,
                            min_ttl_ms: None,
                            force_refresh: false,
                        },
                        GetParams {
                            handle: signing_handle,
                            min_ttl_ms: None,
                            force_refresh: false,
                        },
                        GetParams {
                            handle: "ckh_not_a_real_handle".to_string(),
                            min_ttl_ms: None,
                            force_refresh: false,
                        },
                        GetParams {
                            handle: after_handle,
                            min_ttl_ms: None,
                            force_refresh: false,
                        },
                    ],
                },
            )
            .await;

        assert_eq!(
            outcomes.len(),
            4,
            "each input needs an outcome even when neighbouring items refuse"
        );
        let read_surface::GetOutcome::Ok(before) = &outcomes[0] else {
            panic!("the item before a refusal must serve at index zero");
        };
        assert_eq!(before.payload, b"before signing refusal");
        let read_surface::GetOutcome::Err { error } = &outcomes[1] else {
            panic!("the signing-key item must refuse at index one");
        };
        assert_eq!(error.code, read_surface::ReadError::KindNotGettable);
        assert_eq!(error.class, read_surface::ErrorClass::Permanent);
        let read_surface::GetOutcome::Err { error } = &outcomes[2] else {
            panic!("the unknown-handle item must refuse at index two");
        };
        assert_eq!(error.code, read_surface::ReadError::NotFound);
        assert_eq!(error.class, read_surface::ErrorClass::Permanent);
        let read_surface::GetOutcome::Ok(after) = &outcomes[3] else {
            panic!("the item after two refusals must serve at index three");
        };
        assert_eq!(after.payload, b"after unknown refusal");
    }

    #[tokio::test]
    async fn kem_open_sequence_zero_twice_and_failure_bodies_are_identical() {
        use base64::Engine as _;
        use credentials_core::kem::*;
        let (surface, _admin, store) = scoped_rig(91);
        let id = "kem:open:probe";
        let pem = credentials_core::kem::generate_key().unwrap();
        let (public, key_id) = credentials_core::kem::public_half(&pem).unwrap();
        store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                id,
                GrantOperation::Open,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let principal = subc_protocol::Principal::Reserved {
            module_id: "prefrontal-core".into(),
        };
        let (enc, ct) = seal_base(&public, b"plaintext", b"info", b"aad").unwrap();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut params = read_surface::OpenParams {
            credential_id: id.into(),
            enc_b64: encode(&enc),
            ciphertext_b64: encode(&ct),
            info_b64: encode(b"info"),
            aad_b64: encode(b"aad"),
            enrollment_token: None,
        };
        for _ in 0..17 {
            let opened = surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap();
            assert_eq!(opened.plaintext_b64.expose(), &encode(b"plaintext"));
            assert_eq!(opened.key_id, key_id);
        }
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let public_reply = surface
            .public_key(
                901,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &read_surface::PublicKeyParams {
                    handle: None,
                    credential_id: Some(id.into()),
                    enrollment_token: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(public_reply.algorithm, "x25519");
        assert_eq!(public_reply.key_id, key_id);
        assert_eq!(
            public_reply.public_key_hex,
            public
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert_eq!(
            public_reply.key_id,
            credentials_core::signing::key_id_for_public(&public)
        );
        let mut failures = Vec::new();
        params.enc_b64 = encode(&[0u8; 32]);
        failures.push(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap_err(),
        );
        params.enc_b64 = encode(&enc);
        params.ciphertext_b64 = encode(b"wrong recipient ciphertext");
        failures.push(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap_err(),
        );
        params.ciphertext_b64 = encode(&ct);
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        params.ciphertext_b64 = encode(&tampered);
        failures.push(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap_err(),
        );
        params.ciphertext_b64 = encode(&ct);
        params.aad_b64 = encode(b"wrong aad");
        failures.push(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap_err(),
        );
        params.aad_b64 = encode(b"aad");
        params.info_b64 = encode(b"wrong info");
        failures.push(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &params,
                )
                .await
                .unwrap_err(),
        );
        assert!(failures
            .iter()
            .all(|error| *error == read_surface::ReadError::OpenFailed));
        let api_id = "apikey:open:other";
        store
            .create(
                api_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"api".to_vec(), None),
            )
            .unwrap();
        params.credential_id = api_id.into();
        let api_without_grant = surface
            .open(
                901,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &params,
            )
            .await
            .unwrap_err();
        params.credential_id = "apikey:unknown".into();
        assert_eq!(
            api_without_grant,
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await
                .unwrap_err()
        );
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                api_id,
                GrantOperation::Open,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        params.credential_id = api_id.into();
        assert_eq!(
            surface
                .open(
                    901,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::KindNotOpenable
        );
    }

    #[tokio::test]
    async fn open_refusal_sweep_and_repeated_unknown_id_trip_without_throttling_sign() {
        use base64::Engine as _;
        use credentials_core::kem::*;
        let (surface, _admin, store) = scoped_rig(92);
        let principal = subc_protocol::Principal::Reserved {
            module_id: "prefrontal-core".into(),
        };
        let mut params = read_surface::OpenParams {
            credential_id: String::new(),
            enc_b64: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
            ciphertext_b64: String::new(),
            info_b64: String::new(),
            aad_b64: String::new(),
            enrollment_token: None,
        };
        for n in 0..16 {
            params.credential_id = format!("kem:unknown:{n}");
            assert_eq!(
                surface
                    .open(
                        92,
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned()
                        ),
                        &params
                    )
                    .await
                    .unwrap_err(),
                read_surface::ReadError::NotFound
            );
        }
        assert_eq!(
            surface
                .open(
                    92,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::OpenRateLimited
        );
        let sign = read_surface::SignParams {
            handle: None,
            credential_id: Some("signing:unknown".into()),
            payload_b64: "".into(),
            enrollment_token: None,
        };
        assert_eq!(
            surface
                .sign(
                    92,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &sign
                )
                .await
                .unwrap_err(),
            read_surface::SignError::Credential(read_surface::ReadError::NotFound)
        );
        for _ in 0..16 {
            assert_eq!(
                surface
                    .open(
                        93,
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned()
                        ),
                        &params
                    )
                    .await
                    .unwrap_err(),
                read_surface::ReadError::NotFound
            );
        }
        assert_eq!(
            surface
                .open(
                    93,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::OpenRateLimited
        );
        let id = "kem:recovery";
        let pem = credentials_core::kem::generate_key().unwrap();
        let (public, _) = credentials_core::kem::public_half(&pem).unwrap();
        store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                id,
                GrantOperation::Open,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let (enc, ct) = seal_base(&public, b"hello", b"", b"").unwrap();
        params.credential_id = id.into();
        params.enc_b64 = base64::engine::general_purpose::STANDARD.encode(enc);
        params.ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(ct);
        surface.expire_open_window_for_test(93).await;
        assert_eq!(
            surface
                .open(
                    93,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await
                .unwrap()
                .plaintext_b64
                .expose(),
            &base64::engine::general_purpose::STANDARD.encode(b"hello")
        );
    }

    #[tokio::test]
    async fn malformed_encoding_open_reply_is_permanent_result_not_transport_invalid_params() {
        let (surface, _admin, _) = scoped_rig(95);
        let mut params = read_surface::OpenParams {
            credential_id: "kem:unknown".into(),
            enc_b64: String::new(),
            ciphertext_b64: String::new(),
            info_b64: String::new(),
            aad_b64: String::new(),
            enrollment_token: None,
        };
        for field in 0..4 {
            let fields = [
                &mut params.enc_b64,
                &mut params.ciphertext_b64,
                &mut params.info_b64,
                &mut params.aad_b64,
            ];
            *fields.into_iter().nth(field).unwrap() = "!".into();
            let code = surface
                .open(
                    95,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &params,
                )
                .await
                .unwrap_err();
            assert_eq!(
                crate::wrap_result(serde_json::json!({
                    "error": read_surface::ErrorBody { code, class: code.class() }
                })),
                serde_json::json!({"result": {"error": {
                    "code": "malformed_encoding", "class": "permanent"
                }}}),
                "malformed field index {field}"
            );
            let fields = [
                &mut params.enc_b64,
                &mut params.ciphertext_b64,
                &mut params.info_b64,
                &mut params.aad_b64,
            ];
            fields.into_iter().nth(field).unwrap().clear();
        }
    }

    #[tokio::test]
    async fn open_decoded_max_sign_payload_boundary_and_encoded_bound_precede_authorization() {
        use base64::Engine as _;
        let (surface, _admin, _) = scoped_rig(94);
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut params = read_surface::OpenParams {
            credential_id: "kem:unknown".into(),
            enc_b64: encode(&[0u8; 32]),
            ciphertext_b64: String::new(),
            info_b64: encode(&vec![0u8; credentials_core::signing::MAX_SIGN_PAYLOAD - 32]),
            aad_b64: String::new(),
            enrollment_token: None,
        };
        assert_eq!(
            surface
                .open(
                    94,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::NotFound
        );
        params.aad_b64 = encode(b"x");
        assert_eq!(
            surface
                .open(
                    94,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::SignPayloadTooLarge
        );
        params.info_b64 = "!".repeat(1_398_117);
        assert_eq!(
            surface
                .open(
                    94,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &params
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::SignPayloadTooLarge
        );
    }

    /// A KEM key at `kem:push`, a seal grant for `reserved:prefrontal-core` bound on
    /// channel 193, and a recipient key pair the test holds. Returns the recipient's
    /// private PEM and the vault key's public half and key id.
    fn seal_rig() -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
        String,
        Vec<u8>,
        String,
    ) {
        let (surface, admin, store) = scoped_rig(193);
        let pem = credentials_core::kem::generate_key().unwrap();
        let (sender_public, key_id) = credentials_core::kem::public_half(&pem).unwrap();
        store
            .create_audited(
                "kem:push",
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "kem:push",
                GrantOperation::Seal,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        admin.record_bind(193, reserved("prefrontal-core"));
        (
            surface,
            admin,
            store,
            credentials_core::kem::generate_key().unwrap(),
            sender_public,
            key_id,
        )
    }

    fn seal_params(credential_id: &str, recipient: &[u8], plaintext: &[u8]) -> serde_json::Value {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        json!({
            "credential_id": credential_id,
            "recipient_public_key_b64": encode(recipient),
            "info_b64": encode(b"push-info"),
            "aad_b64": encode(b"push-aad"),
            "plaintext_b64": encode(plaintext),
        })
    }

    fn recipient_public(recipient_pem: &str) -> Vec<u8> {
        credentials_core::kem::public_half(recipient_pem).unwrap().0
    }

    /// Open a seal reply as the phone would: Auth mode, with the vault key's public half.
    fn open_seal_reply(
        reply: &serde_json::Value,
        recipient_pem: &str,
        sender_public: &[u8],
    ) -> Result<Vec<u8>, String> {
        use base64::Engine as _;
        let decode = |field: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(reply["result"][field].as_str().expect(field))
                .unwrap()
        };
        credentials_core::kem::open_auth(
            recipient_pem,
            sender_public,
            &decode("enc_b64"),
            &decode("ciphertext_b64"),
            b"push-info",
            b"push-aad",
        )
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn seal_rows(store: &EncryptedStore) -> Vec<credentials_core::audit::AuditEntry> {
        store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.op == "seal")
            .collect()
    }

    #[tokio::test]
    async fn seal_opens_for_the_recipient_under_the_vault_key_and_audits_one_row_per_call() {
        for enrolled in [false, true] {
            let (surface, admin, store, recipient, sender_public, key_id) = seal_rig();
            let token = if enrolled {
                let secret = "cd".repeat(32);
                let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
                let request = store.propose_enrollment("pusher", &hash).unwrap();
                store
                    .approve_enrollment(&request.request_id, "pusher", "operator")
                    .unwrap();
                store
                    .create_read_grant_audited(
                        "enrolled",
                        "pusher",
                        SelectorKind::Exact,
                        "kem:push",
                        GrantOperation::Seal,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .unwrap();
                match store.poll_enrollment(&request.request_id, &secret).unwrap() {
                    credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => {
                        Some(token)
                    }
                    other => panic!("approved enrollment: {other:?}"),
                }
            } else {
                None
            };
            let before = store.read_audit(None).unwrap().len();
            let plaintexts: [&[u8]; 3] = [b"first push", b"second\x00\xffpush", b"first push"];
            let mut ciphertexts = Vec::new();
            for plaintext in plaintexts {
                let mut params = seal_params("kem:push", &recipient_public(&recipient), plaintext);
                params["enrollment_token"] = json!(token);
                let reply = scoped_route_request(&surface, &admin, 193, OP_SEAL, params).await;
                assert_eq!(reply["result"]["key_id"], key_id.as_str(), "{reply}");
                assert_eq!(
                    open_seal_reply(&reply, &recipient, &sender_public).unwrap(),
                    plaintext
                );
                ciphertexts.push(reply["result"]["ciphertext_b64"].clone());
            }
            assert_ne!(
                ciphertexts[0], ciphertexts[2],
                "every seal uses a fresh ephemeral key"
            );
            let rows = store.read_audit(None).unwrap();
            let rows = &rows[before..];
            assert_eq!(rows.len(), plaintexts.len(), "exactly one row per seal");
            for (row, plaintext) in rows.iter().zip(plaintexts) {
                assert_eq!(row.op, "seal");
                assert_eq!(row.credential_id.as_deref(), Some("kem:push"));
                assert_ne!(
                    row.payload_hash.as_deref(),
                    Some(sha256_hex(plaintext).as_str())
                );
                assert_eq!(row.payload_hash.as_ref().unwrap().len(), 64);
                assert_eq!(
                    row.actor,
                    if enrolled {
                        "enrolled:pusher"
                    } else {
                        "reserved:prefrontal-core"
                    }
                );
                assert!(!row.alarm);
            }
            assert_eq!(rows[0].payload_hash, rows[2].payload_hash);
            assert_ne!(rows[0].payload_hash, rows[1].payload_hash);
            assert_eq!(store.verify_audit_chain().unwrap(), None);
        }
    }

    #[tokio::test]
    async fn seal_refusals_are_byte_identical_across_every_reason_the_key_is_out_of_reach() {
        let (surface, admin, store, recipient, _, _) = seal_rig();
        let recipient = recipient_public(&recipient);
        let api_record =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"api".to_vec(), None);
        store.create("apikey:not-kem", &api_record).unwrap();
        let other_kem = credentials_core::kem::generate_key().unwrap();
        for id in [
            "kem:read-only",
            "kem:open-only",
            "kem:sign-list",
            "kem:ungranted",
            "kem:revoked",
        ] {
            store
                .create(
                    id,
                    &VaultRecord::new_static(
                        CredentialKind::KemKey,
                        "operator",
                        other_kem.clone().into_bytes(),
                        None,
                    ),
                )
                .unwrap();
        }
        let grant = |id: &str, operation| {
            store
                .create_read_grant_audited(
                    "reserved",
                    "prefrontal-core",
                    SelectorKind::Exact,
                    id,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap()
        };
        grant("kem:read-only", GrantOperation::Read);
        grant("kem:open-only", GrantOperation::Open);
        grant("kem:sign-list", GrantOperation::Sign);
        grant("kem:sign-list", GrantOperation::List);
        // A seal grant on a record that is not a KEM key reaches nothing.
        grant("apikey:not-kem", GrantOperation::Seal);
        grant("kem:revoked", GrantOperation::Seal);
        store
            .revoke_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "kem:revoked",
                GrantOperation::Seal,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();

        let audit_before = store.read_audit(None).unwrap().len();
        let mut bodies = Vec::new();
        for id in [
            "kem:unknown",
            "kem:ungranted",
            "kem:read-only",
            "kem:open-only",
            "kem:sign-list",
            "apikey:not-kem",
            "kem:revoked",
        ] {
            let reply = scoped_route_request(
                &surface,
                &admin,
                193,
                OP_SEAL,
                seal_params(id, &recipient, b"probe"),
            )
            .await;
            bodies.push((id, serde_json::to_string(&reply).unwrap()));
        }
        let expected = r#"{"result":{"error":{"class":"permanent","code":"not_found"}}}"#;
        for (reason, body) in &bodies {
            assert_eq!(body, expected, "{reason}");
        }

        surface.force_scoped_grant_lookup_error_for_test();
        let reply = scoped_route_request(
            &surface,
            &admin,
            193,
            OP_SEAL,
            seal_params("kem:push", &recipient, b"probe"),
        )
        .await;
        assert_eq!(
            reply,
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
        assert_eq!(
            store.read_audit(None).unwrap().len(),
            audit_before,
            "a refused seal writes no audit row"
        );
        // Positive control: the same caller, request shape and connection seal the
        // granted key, so the refusals above are about reach and nothing else.
        let reply = scoped_route_request(
            &surface,
            &admin,
            193,
            OP_SEAL,
            seal_params("kem:push", &recipient, b"probe"),
        )
        .await;
        assert!(reply["result"]["error"].is_null(), "{reply}");
    }

    #[tokio::test]
    async fn a_seal_grant_authorizes_no_other_operation() {
        use base64::Engine as _;
        use credentials_core::kem::*;
        let (surface, admin, _store, _, _, _) = seal_rig();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (public, _) = public_half(&generate_key().unwrap()).unwrap();
        let (enc, ct) = seal_base(&public, b"x", b"", b"").unwrap();
        for (method, params) in [
            (OP_GET_SCOPED, json!({"credential_id": "kem:push"})),
            (OP_PUBLIC_KEY, json!({"credential_id": "kem:push"})),
            (
                OP_SIGN,
                json!({"credential_id": "kem:push", "payload_b64": encode(b"x")}),
            ),
            (
                OP_OPEN,
                json!({"credential_id": "kem:push", "enc_b64": encode(&enc),
                       "ciphertext_b64": encode(&ct), "info_b64": "", "aad_b64": ""}),
            ),
        ] {
            let reply = scoped_route_request(&surface, &admin, 193, method, params).await;
            assert_eq!(
                reply["result"]["error"]["code"], "not_found",
                "{method}: {reply}"
            );
        }
        let listing = scoped_route_request(&surface, &admin, 193, OP_LIST_SCOPED, json!({})).await;
        let rows = listing["result"]["credentials"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{listing}");
        assert_eq!(rows[0]["operations"], json!(["seal"]));
        for field in ["refresh_adapter", "auth_method", "account_id", "email"] {
            assert!(rows[0].get(field).is_none(), "seal reveals no {field}");
        }
    }

    #[tokio::test]
    async fn seal_audit_write_failure_returns_store_error_and_no_ciphertext() {
        let (surface, admin, store, recipient, sender_public, _) = seal_rig();
        let params = seal_params("kem:push", &recipient_public(&recipient), b"push");
        let before = store.read_audit(None).unwrap();
        surface.force_seal_audit_write_fault_for_test();
        let refused = scoped_route_request(&surface, &admin, 193, OP_SEAL, params.clone()).await;
        assert_eq!(
            refused["result"],
            json!({ "error": { "code": "store_error", "class": "transient" } })
        );
        assert_eq!(store.read_audit(None).unwrap(), before);
        let recovered = scoped_route_request(&surface, &admin, 193, OP_SEAL, params).await;
        assert_eq!(
            open_seal_reply(&recovered, &recipient, &sender_public).unwrap(),
            b"push"
        );
        assert_eq!(seal_rows(&store).len(), 1);
        store.verify_audit_chain().unwrap();
    }

    #[tokio::test]
    async fn seal_refuses_when_the_key_is_replaced_between_the_seal_and_its_audit() {
        let (surface, admin, store, recipient, _, _) = seal_rig();
        let params = seal_params("kem:push", &recipient_public(&recipient), b"push");
        let replacement = credentials_core::kem::generate_key().unwrap();
        let (new_public, new_key_id) = credentials_core::kem::public_half(&replacement).unwrap();
        let writer = Arc::clone(&store);
        surface.run_before_next_seal_audit_for_test(Box::new(move || {
            writer
                .overwrite_unconditional_audited(
                    "kem:push",
                    &VaultRecord::new_static(
                        CredentialKind::KemKey,
                        "operator",
                        replacement.into_bytes(),
                        None,
                    ),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        }));
        let refused = scoped_route_request(&surface, &admin, 193, OP_SEAL, params.clone()).await;
        assert_eq!(
            refused["result"],
            json!({ "error": { "code": "store_error", "class": "transient" } }),
            "a ciphertext made with the replaced key must not be returned"
        );
        assert!(seal_rows(&store).is_empty());
        // The next seal uses, names and audits the replacement key.
        let sealed = scoped_route_request(&surface, &admin, 193, OP_SEAL, params).await;
        assert_eq!(sealed["result"]["key_id"], new_key_id.as_str());
        assert_eq!(
            open_seal_reply(&sealed, &recipient, &new_public).unwrap(),
            b"push"
        );
        let ops: Vec<_> = store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.credential_id.as_deref() == Some("kem:push"))
            .map(|row| row.op)
            .collect();
        assert_eq!(ops, ["put", "overwrite", "seal"]);
        store.verify_audit_chain().unwrap();
    }

    #[test]
    fn seal_audit_append_refuses_a_replaced_generation_without_a_row() {
        let (_surface, _admin, store, _, _, _) = seal_rig();
        let incarnation = store.credential_incarnation("kem:push").unwrap();
        let original = store.get("kem:push").unwrap();
        store
            .overwrite_unconditional_audited(
                "kem:push",
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    credentials_core::kem::generate_key().unwrap().into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let before = store.read_audit(None).unwrap();
        assert!(matches!(
            store.append_seal_audit(
                "kem:push",
                (original.record_version, &incarnation),
                b"push",
                "reserved:p"
            ),
            Err(credentials_core::store::StoreOpError::CasMismatch)
        ));
        assert_eq!(store.read_audit(None).unwrap(), before);
        let current = store.get("kem:push").unwrap();
        let row = store
            .append_seal_audit(
                "kem:push",
                (current.record_version, &incarnation),
                b"push",
                "reserved:p",
            )
            .unwrap();
        assert_eq!(row.op, "seal");
        assert_eq!(store.read_audit(None).unwrap().len(), before.len() + 1);
    }

    #[tokio::test]
    async fn seal_input_checks_run_before_authorization_at_their_exact_boundaries() {
        use base64::Engine as _;
        use credentials_core::kem::{MAX_SEAL_AAD, MAX_SEAL_INFO, MAX_SEAL_PLAINTEXT};
        let (surface, admin, store, recipient, _, _) = seal_rig();
        let recipient = recipient_public(&recipient);
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let code = |reply: &serde_json::Value| reply["result"]["error"]["code"].clone();
        let audit_before = store.read_audit(None).unwrap().len();
        // An id nothing grants: a request that passes the input checks answers
        // `not_found`, so a different code proves the check ran before authorization.
        for (field, cap) in [
            ("plaintext_b64", MAX_SEAL_PLAINTEXT),
            ("info_b64", MAX_SEAL_INFO),
            ("aad_b64", MAX_SEAL_AAD),
        ] {
            for (len, expected) in [(cap, "not_found"), (cap + 1, "seal_input_too_large")] {
                let mut params = seal_params("kem:unknown", &recipient, b"");
                params[field] = json!(encode(&vec![1u8; len]));
                let reply = scoped_route_request(&surface, &admin, 194, OP_SEAL, params).await;
                assert_eq!(code(&reply), expected, "{field} at {len}");
                if expected != "not_found" {
                    assert_eq!(reply["result"]["error"]["class"], "context_overflow");
                }
            }
            // The decoded length is what counts, not the encoded text: one byte over
            // the cap is refused even though its encoding fits the encoded bound.
            let mut params = seal_params("kem:push", &recipient, b"");
            params[field] = json!(encode(&vec![1u8; cap + 1]));
            let reply = scoped_route_request(&surface, &admin, 193, OP_SEAL, params).await;
            assert_eq!(code(&reply), "seal_input_too_large", "{field} granted");
        }
        for len in [31, 33, 0] {
            let reply = scoped_route_request(
                &surface,
                &admin,
                194,
                OP_SEAL,
                seal_params("kem:unknown", &vec![9u8; len], b"push"),
            )
            .await;
            assert_eq!(
                code(&reply),
                "invalid_recipient_key",
                "{len}-byte recipient"
            );
            assert_eq!(reply["result"]["error"]["class"], "permanent");
        }
        // A low-order point is 32 bytes and passes the length check; the seal itself
        // refuses it, with no ciphertext and no audit row.
        let reply = scoped_route_request(
            &surface,
            &admin,
            193,
            OP_SEAL,
            seal_params("kem:push", &[0u8; 32], b"push"),
        )
        .await;
        assert_eq!(code(&reply), "invalid_recipient_key");
        assert!(reply["result"].get("ciphertext_b64").is_none());
        for field in [
            "recipient_public_key_b64",
            "info_b64",
            "aad_b64",
            "plaintext_b64",
        ] {
            let mut params = seal_params("kem:unknown", &recipient, b"push");
            params[field] = json!("!");
            let reply = scoped_route_request(&surface, &admin, 194, OP_SEAL, params).await;
            assert_eq!(code(&reply), "malformed_encoding", "{field}");
        }
        assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
        // Unknown fields, `handle` included, are a transport refusal like `open`'s.
        for extra in ["handle", "unexpected"] {
            let mut params = seal_params("kem:push", &recipient, b"push");
            params[extra] = json!("x");
            let (writer, mut responses) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                193,
                1,
                1,
                serde_json::to_vec(&json!({"method": OP_SEAL, "params": params})).unwrap(),
            )
            .unwrap();
            handle_read_request(
                frame,
                &writer,
                &surface,
                &admin,
                crate::federation::ingress::ScopedCaller::hand_only(admin.principal(193)),
            )
            .await
            .unwrap();
            let response = responses.recv().await.unwrap();
            assert_eq!(response.header.ty, FrameType::Error, "{extra}");
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["code"], "invalid_params", "{extra}");
        }
    }

    #[tokio::test]
    async fn seal_and_open_share_one_refusal_threshold_per_connection() {
        let (surface, _admin, _store, recipient, _, _) = seal_rig();
        let principal = reserved("prefrontal-core");
        let recipient = recipient_public(&recipient);
        let seal = |id: &str| -> read_surface::SealParams {
            serde_json::from_value(seal_params(id, &recipient, b"push")).unwrap()
        };
        let open = read_surface::OpenParams {
            credential_id: "kem:unknown".into(),
            enc_b64: String::new(),
            ciphertext_b64: String::new(),
            info_b64: String::new(),
            aad_b64: String::new(),
            enrollment_token: None,
        };
        // Eight refused opens and eight refused seals on one connection reach the
        // shared threshold of sixteen.
        for n in 0..8 {
            assert_eq!(
                surface
                    .open(
                        70,
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned()
                        ),
                        &open
                    )
                    .await
                    .unwrap_err(),
                read_surface::ReadError::NotFound
            );
            assert_eq!(
                surface
                    .seal(
                        70,
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned()
                        ),
                        &seal(&format!("kem:unknown:{n}"))
                    )
                    .await
                    .unwrap_err(),
                read_surface::ReadError::NotFound
            );
        }
        assert_eq!(
            surface
                .seal(
                    70,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &seal("kem:push")
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::SealRateLimited,
            "even a granted seal waits out the window"
        );
        assert_eq!(
            surface
                .open(
                    70,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &open
                )
                .await
                .unwrap_err(),
            read_surface::ReadError::OpenRateLimited
        );
        // Another connection is unaffected, and the window recovers.
        assert!(surface
            .seal(
                71,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &seal("kem:push")
            )
            .await
            .is_ok());
        surface.expire_open_window_for_test(70).await;
        assert!(surface
            .seal(
                70,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &seal("kem:push")
            )
            .await
            .is_ok());
        // Successful seals do not count: many in a row never trip the gate.
        for _ in 0..20 {
            assert!(surface
                .seal(
                    72,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &seal("kem:push")
                )
                .await
                .is_ok());
        }
    }

    #[tokio::test]
    async fn read_grant_does_not_authorize_scoped_signing() {
        use base64::Engine as _;

        let (surface, admin, store) = scoped_rig(82);
        let credential_id = "signing:operations:read-only";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "signing:operations:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            82,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refused = scoped_sign_request(
            &surface,
            &admin,
            82,
            credential_id,
            &base64::engine::general_purpose::STANDARD.encode(b"must not sign"),
        )
        .await;
        assert_scoped_not_found(&refused);
        let event = store
            .recent_auth_events(1)
            .expect("read auth events")
            .remove(0);
        assert_eq!(event.kind, "scoped_read_refusal");
        assert_eq!(event.detail.as_deref(), Some("no_grant"));
    }

    #[tokio::test]
    async fn sign_grant_does_not_authorize_scoped_get() {
        let (surface, admin, store) = scoped_rig(83);
        let credential_id = "apikey:operations:sign-only";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create api key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "apikey:operations:",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create sign grant");
        admin.record_bind(
            83,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refused = scoped_request(&surface, &admin, 83, credential_id).await;
        assert_scoped_not_found(&refused);
        let event = store
            .recent_auth_events(1)
            .expect("read auth events")
            .remove(0);
        assert_eq!(event.kind, "scoped_read_refusal");
        assert_eq!(event.detail.as_deref(), Some("no_grant"));
    }

    #[tokio::test]
    async fn fleet_record_sign_refuses_the_vault_hub_payload_prefix() {
        use base64::Engine as _;
        const FLEET_ID: &str = "signing:fleet-record:1";
        let (surface, admin, store) = scoped_rig(212);
        store.ensure_fleet_keys(1).unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "entorhinal",
                SelectorKind::Exact,
                FLEET_ID,
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        admin.record_bind(
            212,
            subc_protocol::Principal::Reserved {
                module_id: "entorhinal".into(),
            },
        );
        let sign = |payload: &[u8]| {
            let payload = base64::engine::general_purpose::STANDARD.encode(payload);
            let surface = &surface;
            let admin = &admin;
            async move { scoped_sign_request(surface, admin, 212, FLEET_ID, &payload).await }
        };
        let audit = store.read_audit(None).unwrap();
        let events = store.recent_auth_events(1000).unwrap().len();
        for payload in [
            b"ck-vault-hub/".as_slice(),
            b"ck-vault-hub/manifest-active/v1\0{}",
        ] {
            let answer = sign(payload).await;
            assert_eq!(
                answer,
                json!({"result":{"error":{"code":"reserved_payload_prefix","class":"permanent"}}})
            );
        }
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert_eq!(store.recent_auth_events(1000).unwrap().len(), events);
        for payload in [
            b"ck-fleet-record/v1\nrecord".as_slice(),
            b"ck-vault-hub",
            b"record:ck-vault-hub/",
        ] {
            assert!(sign(payload).await["result"]["signature_b64"].is_string());
        }
    }

    #[tokio::test]
    async fn bus_signing_purpose_errors_are_classless_only_after_authorization() {
        use base64::Engine as _;
        let (surface, admin, store) = scoped_rig(212);
        store.ensure_fleet_keys(1).unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "ckbus",
                SelectorKind::Exact,
                "signing:bus-leaf:1",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let malformed = base64::engine::general_purpose::STANDARD.encode(b"bad nonce");
        admin.record_bind(
            212,
            subc_protocol::Principal::Reserved {
                module_id: "other".into(),
            },
        );
        let unauthorized =
            scoped_sign_request(&surface, &admin, 212, "signing:bus-leaf:1", &malformed).await;
        assert_eq!(
            unauthorized["result"]["error"],
            json!({"code":"not_found", "class":"permanent"})
        );
        assert!(unauthorized.get("code").is_none());
        admin.record_bind(
            212,
            subc_protocol::Principal::Reserved {
                module_id: "ckbus".into(),
            },
        );
        let audit = store.read_audit(None).unwrap();
        let events = store.recent_auth_events(1000).unwrap().len();
        let refused =
            scoped_sign_request(&surface, &admin, 212, "signing:bus-leaf:1", &malformed).await;
        assert_eq!(refused["code"], "invalid_params");
        assert!(refused.get("class").is_none());
        assert!(refused.get("result").is_none());
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert_eq!(store.recent_auth_events(1000).unwrap().len(), events);
    }

    fn signature_audit_rig(
        enabled: bool,
    ) -> (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
    ) {
        let (surface, admin, store) = scoped_rig(188);
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            test_ed25519_pem().into_bytes(),
            None,
        );
        record.audit_each_signature = enabled;
        store
            .create_audited("signing:publish:1", &record, AuditCtx::admin(AuditOp::Put))
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "entorhinal",
                SelectorKind::Exact,
                "signing:publish:1",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        admin.record_bind(
            188,
            subc_protocol::Principal::Reserved {
                module_id: "entorhinal".into(),
            },
        );
        (surface, admin, store)
    }

    mod catalog_vectors {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../credentials-core/tests/fixtures/ck_catalog_v1/helpers.rs"
        ));
    }

    #[tokio::test]
    async fn catalog_record_vector_route_signs_exact_bytes_and_audits_their_hash() {
        use base64::Engine as _;
        let vectors = catalog_vectors::fixture();
        let pem = catalog_vectors::trusted_key_pem(&vectors);
        let (surface, admin, store) = signature_audit_rig(true);
        let mut record =
            VaultRecord::new_static(CredentialKind::SigningKey, "test", pem.into_bytes(), None);
        record.audit_each_signature = true;
        store
            .overwrite_unconditional_audited(
                "signing:publish:1",
                &record,
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let public = current_signing_public(&store);
        assert_eq!(
            public.public_key_hex,
            vectors["keys"]["trusted"]["public_key_hex"]
        );
        let vector = &vectors["valid"][0];
        let payload = catalog_vectors::bytes(vector["signing_input_hex"].as_str().unwrap());
        let before = store.read_audit(None).unwrap().len();
        let signed = scoped_sign_request(
            &surface,
            &admin,
            188,
            "signing:publish:1",
            &base64::engine::general_purpose::STANDARD.encode(&payload),
        )
        .await;
        let signature_bytes = base64::engine::general_purpose::STANDARD
            .decode(signed["result"]["signature_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            signature_bytes,
            catalog_vectors::bytes(vector["signature"].as_str().unwrap())
        );
        assert_signature_matches_public(&signed, &public, &payload);
        let rows = store.read_audit(None).unwrap();
        assert_eq!(rows.len(), before + 1);
        let row = &rows[before];
        let digest = ring::digest::digest(&ring::digest::SHA256, &payload);
        let plain_hash: String = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(row.payload_hash.as_deref(), Some(plain_hash.as_str()));
        assert_eq!(row.payload_hash.as_ref().unwrap().len(), 64);
        assert_eq!(row.credential_id.as_deref(), Some("signing:publish:1"));
        assert_eq!(row.op, "sign");
        assert_eq!(row.actor, "reserved:entorhinal");
        store.verify_audit_chain().unwrap();
    }

    fn current_signing_public(store: &EncryptedStore) -> credentials_core::signing::PublicKey {
        let record = store.get("signing:publish:1").unwrap();
        credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(record.payload.expose()).unwrap(),
        )
        .unwrap()
    }

    fn assert_signature_matches_public(
        response: &serde_json::Value,
        public: &credentials_core::signing::PublicKey,
        payload: &[u8],
    ) {
        use base64::Engine as _;
        let key: Vec<u8> = (0..public.public_key_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).unwrap())
            .collect();
        let signature = base64::engine::general_purpose::STANDARD
            .decode(
                response["result"]["signature_b64"]
                    .as_str()
                    .expect("signature result"),
            )
            .unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
            .verify(payload, &signature)
            .expect("current public key must verify the signature");
        let key_digest = ring::digest::digest(&ring::digest::SHA256, &key);
        let expected_key_id: String = key_digest.as_ref()[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(response["result"]["key_id"], expected_key_id);
    }

    #[tokio::test]
    async fn signature_audit_records_every_payload_under_the_resolved_principal() {
        use base64::Engine as _;
        for enrolled in [false, true] {
            let (surface, admin, store) = signature_audit_rig(true);
            let token = if enrolled {
                let secret = "ab".repeat(32);
                let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
                let request = store.propose_enrollment("publisher", &hash).unwrap();
                store
                    .approve_enrollment(&request.request_id, "publisher", "operator")
                    .unwrap();
                store
                    .create_read_grant_audited(
                        "enrolled",
                        "publisher",
                        SelectorKind::Exact,
                        "signing:publish:1",
                        GrantOperation::Sign,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .unwrap();
                match store.poll_enrollment(&request.request_id, &secret).unwrap() {
                    credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => {
                        Some(token)
                    }
                    other => panic!("approved enrollment: {other:?}"),
                }
            } else {
                None
            };
            let before = store.read_audit(None).unwrap().len();
            let public = current_signing_public(&store);
            let payloads: [&[u8]; 3] = [
                b"first published bytes",
                b"second\x00\xffpayload",
                b"first published bytes",
            ];
            for payload in payloads {
                let signed = scoped_route_request(
                    &surface,
                    &admin,
                    188,
                    OP_SIGN,
                    json!({
                        "credential_id": "signing:publish:1",
                        "payload_b64": base64::engine::general_purpose::STANDARD.encode(payload),
                        "enrollment_token": token,
                    }),
                )
                .await;
                assert_signature_matches_public(&signed, &public, payload);
            }
            let rows = store.read_audit(None).unwrap();
            let rows = &rows[before..];
            assert_eq!(
                rows.len(),
                payloads.len(),
                "one row per signature, even for repeated bytes"
            );
            for (row, payload) in rows.iter().zip(payloads) {
                // Use ring rather than the daemon's sha2 implementation and decoded
                // bytes rather than the request's base64 representation.
                let digest = ring::digest::digest(&ring::digest::SHA256, payload);
                let plain_hash: String = digest
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                assert_eq!(row.op, "sign");
                assert_eq!(row.credential_id.as_deref(), Some("signing:publish:1"));
                assert_eq!(row.payload_hash.as_deref(), Some(plain_hash.as_str()));
                assert_eq!(row.payload_hash.as_ref().unwrap().len(), 64);
                assert_eq!(
                    row.actor,
                    if enrolled {
                        "enrolled:publisher"
                    } else {
                        "reserved:entorhinal"
                    }
                );
                assert!(!row.alarm);
            }
            assert_eq!(rows[0].payload_hash, rows[2].payload_hash);
            assert_ne!(rows[0].payload_hash, rows[1].payload_hash);
            store
                .verify_audit_chain()
                .expect("signatures must preserve chain integrity");
        }
    }

    #[tokio::test]
    async fn signature_audit_disabled_keeps_the_chain_unchanged_and_does_not_attempt_a_write() {
        use base64::Engine as _;
        let (surface, admin, store) = signature_audit_rig(false);
        let before = store.read_audit(None).unwrap();
        surface.force_sign_audit_write_fault_for_test();
        for _ in 0..3 {
            let signed = scoped_sign_request(
                &surface,
                &admin,
                188,
                "signing:publish:1",
                &base64::engine::general_purpose::STANDARD.encode(b"unaudited bytes"),
            )
            .await;
            assert_signature_matches_public(
                &signed,
                &current_signing_public(&store),
                b"unaudited bytes",
            );
        }
        assert_eq!(store.read_audit(None).unwrap(), before);
        let mut record = store.get("signing:publish:1").unwrap();
        record.audit_each_signature = true;
        store
            .overwrite_unconditional_audited(
                "signing:publish:1",
                &record,
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let refused = scoped_sign_request(&surface, &admin, 188, "signing:publish:1", "YQ==").await;
        assert_eq!(
            refused["result"]["error"]["code"], "store_error",
            "off-path signatures must not consume the write fault"
        );
    }

    #[tokio::test]
    async fn signature_audit_write_failure_returns_store_error_and_no_signature() {
        let (surface, admin, store) = signature_audit_rig(true);
        let before = store.read_audit(None).unwrap();
        surface.force_sign_audit_write_fault_for_test();
        let refused = scoped_sign_request(&surface, &admin, 188, "signing:publish:1", "YQ==").await;
        assert_eq!(
            refused["result"],
            json!({ "error": { "code": "store_error", "class": "transient" } })
        );
        assert!(refused["result"].get("signature_b64").is_none());
        assert_eq!(store.read_audit(None).unwrap(), before);
        let recovered =
            scoped_sign_request(&surface, &admin, 188, "signing:publish:1", "YQ==").await;
        assert_signature_matches_public(&recovered, &current_signing_public(&store), b"a");
        assert_eq!(store.read_audit(None).unwrap().len(), before.len() + 1);
        store.verify_audit_chain().unwrap();
    }

    #[tokio::test]
    async fn signature_audit_oversize_payload_is_refused_before_any_row_is_written() {
        use base64::Engine as _;
        let (surface, admin, store) = signature_audit_rig(true);
        let before = store.read_audit(None).unwrap();
        let payload = vec![0x61; credentials_core::signing::MAX_SIGN_PAYLOAD + 1];
        let refused = scoped_sign_request(
            &surface,
            &admin,
            188,
            "signing:publish:1",
            &base64::engine::general_purpose::STANDARD.encode(payload),
        )
        .await;
        assert_eq!(refused["result"]["error"]["code"], "sign_payload_too_large");
        assert!(refused["result"].get("signature_b64").is_none());
        assert_eq!(
            store.read_audit(None).unwrap(),
            before,
            "a refused payload must not look signed"
        );
    }

    #[tokio::test]
    async fn signature_audit_chain_orders_signatures_around_a_key_replacement() {
        let (surface, admin, store) = signature_audit_rig(true);
        let first_public = current_signing_public(&store);
        let first = scoped_sign_request(&surface, &admin, 188, "signing:publish:1", "YQ==").await;
        assert_signature_matches_public(&first, &first_public, b"a");
        let mut replacement = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            test_ed25519_pem().into_bytes(),
            None,
        );
        replacement.audit_each_signature = true;
        store
            .overwrite_unconditional_audited(
                "signing:publish:1",
                &replacement,
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let second_public = current_signing_public(&store);
        let second = scoped_sign_request(&surface, &admin, 188, "signing:publish:1", "YQ==").await;
        assert_signature_matches_public(&second, &second_public, b"a");
        assert_ne!(first["result"]["key_id"], second["result"]["key_id"]);
        let generations: Vec<_> = store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| {
                row.credential_id.as_deref() == Some("signing:publish:1")
                    && matches!(row.op.as_str(), "put" | "overwrite" | "sign")
            })
            .collect();
        assert_eq!(
            generations
                .iter()
                .map(|row| row.op.as_str())
                .collect::<Vec<_>>(),
            ["put", "sign", "overwrite", "sign"]
        );
        assert!(generations.windows(2).all(|pair| pair[0].seq < pair[1].seq));
        store.verify_audit_chain().unwrap();
    }

    #[test]
    fn signature_audit_refuses_a_replaced_generation_without_a_row() {
        let (_surface, _admin, store) = signature_audit_rig(true);
        let incarnation = store.credential_incarnation("signing:publish:1").unwrap();
        let original = store.get("signing:publish:1").unwrap();
        let mut replacement = original.clone();
        replacement.payload = test_ed25519_pem().into_bytes().into();
        store
            .overwrite_unconditional_audited(
                "signing:publish:1",
                &replacement,
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let before = store.read_audit(None).unwrap();
        assert!(matches!(
            store.append_signature_audit(
                "signing:publish:1",
                (original.record_version, &incarnation),
                b"payload",
                "reserved:entorhinal"
            ),
            Err(credentials_core::store::StoreOpError::CasMismatch)
        ));
        assert_eq!(store.read_audit(None).unwrap(), before);
        let current = store.get("signing:publish:1").unwrap();
        store
            .append_signature_audit(
                "signing:publish:1",
                (current.record_version, &incarnation),
                b"payload",
                "reserved:entorhinal",
            )
            .unwrap();
        assert_eq!(store.read_audit(None).unwrap().len(), before.len() + 1);
        store.verify_audit_chain().unwrap();
    }

    #[tokio::test]
    async fn sign_grant_signs_signing_keys_but_not_other_kinds() {
        use base64::Engine as _;

        let (surface, admin, store) = scoped_rig(84);
        let pem = test_ed25519_pem();
        store
            .create(
                "signing:operations:real",
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .expect("create signing key");
        store
            .create(
                "signing:operations:impostor",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", pem.into_bytes(), None),
            )
            .expect("create non-signing credential");
        for credential_id in ["signing:operations:real", "signing:operations:impostor"] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "prefrontal-core",
                    SelectorKind::Exact,
                    credential_id,
                    GrantOperation::Sign,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .expect("create exact sign grant");
        }
        admin.record_bind(
            84,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        let payload = base64::engine::general_purpose::STANDARD.encode(b"granted bytes");

        let signed =
            scoped_sign_request(&surface, &admin, 84, "signing:operations:real", &payload).await;
        assert!(
            signed["result"]["signature_b64"]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "a sign grant must authorize a SigningKey record"
        );

        let refused = scoped_sign_request(
            &surface,
            &admin,
            84,
            "signing:operations:impostor",
            &payload,
        )
        .await;
        assert_eq!(refused["result"]["error"]["code"], "kind_not_signable");
        assert_eq!(refused["result"]["error"]["class"], "permanent");
    }

    #[tokio::test]
    async fn credential_sign_refuses_only_the_complete_agent_policy_prefix() {
        use base64::Engine as _;

        let (surface, store, _, _root) = tmp_surface_with_store(183);
        let id = "signing:policy-prefix-control:1";
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            test_ed25519_pem().into_bytes(),
            None,
        );
        record.audit_each_signature = true;
        store
            .create_audited(id, &record, AuditCtx::admin(AuditOp::Put))
            .unwrap();
        let handle = mint_test_handle(&store, id);
        let caller = crate::federation::ingress::ScopedCaller::hand_only(None);
        let params = |payload: &[u8]| read_surface::SignParams {
            handle: Some(handle.clone()),
            credential_id: None,
            enrollment_token: None,
            payload_b64: base64::engine::general_purpose::STANDARD.encode(payload),
        };
        let control = params(b"ck-agent-policy/v1\x01suffix");
        assert!(!surface
            .sign(183, &caller, &control)
            .await
            .unwrap()
            .signature_b64
            .is_empty());
        let tip = store.audit_tip().unwrap();
        let reserved = params(b"ck-agent-policy/v1\0suffix");
        assert!(matches!(
            surface.sign(183, &caller, &reserved).await,
            Err(read_surface::SignError::InvalidParams)
        ));
        assert_eq!(store.audit_tip().unwrap(), tip);
    }

    #[tokio::test]
    async fn gh_manifest_root_sign_is_not_found_in_every_address_mode_without_writes() {
        assert_root_sign_is_not_found_in_every_address_mode(true).await;
    }

    #[tokio::test]
    async fn policy_root_sign_is_not_found_in_every_address_mode_without_writes() {
        assert_root_sign_is_not_found_in_every_address_mode(false).await;
    }

    async fn assert_root_sign_is_not_found_in_every_address_mode(legacy: bool) {
        use credentials_core::store::{SetCategoryMode, GH_MANIFEST_ROOT_KEY_ID};

        fn snapshot(conn: &rusqlite::Connection) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
            let tables = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
                .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
                .collect::<rusqlite::Result<Vec<_>>>().unwrap();
            tables
                .iter()
                .map(|table| {
                    let mut statement =
                        conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
                    let columns = statement.column_count();
                    statement
                        .query_map([], |row| {
                            (0..columns)
                                .map(|index| row.get(index))
                                .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap()
                })
                .collect()
        }

        let (surface, store, db_path, _root) = tmp_surface_with_store(183);
        let key = MasterKey::from_bytes([183; MASTER_KEY_LEN]);
        let admin = Arc::new(admin_surface::AdminSurface::new(
            Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            )),
            credentials_core::admin_auth::AdminMacKey::derive(&key),
            credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap(),
            key.key_id(),
        ));
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            test_ed25519_pem().into_bytes(),
            None,
        );
        record.audit_each_signature = true;
        let root_id = if legacy {
            store
                .put_legacy_manifest_root_for_tests(&record, AuditCtx::admin(AuditOp::Put))
                .unwrap();
            GH_MANIFEST_ROOT_KEY_ID
        } else {
            use credentials_core::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V1};
            let result = apply(
                &store,
                AdminOpBody::PolicyRootInit {
                    v: ADMIN_OP_SCHEMA_V1,
                },
                "operator",
                credentials_core::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap();
            assert_eq!(result["credential_id"], "signing:policy-root:1");
            "signing:policy-root:1"
        };
        store
            .create("signing:other-manifest-test:1", &record)
            .unwrap();
        for id in [root_id, "signing:other-manifest-test:1"] {
            store
                .set_categories_audited(
                    id,
                    SetCategoryMode::Set,
                    &["monitoring".into()],
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
        }
        let handle = mint_test_handle(&store, root_id);
        let db = rusqlite::Connection::open(db_path).unwrap();
        // Simulate an exact grant inserted before grant creation began refusing
        // root-key Sign grants. Existing rows must not let callers sign with it.
        db.execute("INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) VALUES ('reserved', 'manifest-exact', 'exact', ?1, 'sign', 1)", [root_id]).unwrap();
        admin.record_bind(
            183,
            subc_protocol::Principal::Reserved {
                module_id: "manifest-exact".into(),
            },
        );
        admin.record_bind(
            184,
            subc_protocol::Principal::Reserved {
                module_id: "manifest-category".into(),
            },
        );
        let request_secret = "d1d2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let request = store
            .propose_enrollment(
                "manifest-consumer",
                &credentials_core::enrollment::enrollment_secret_hash(request_secret).unwrap(),
            )
            .unwrap();
        store
            .approve_enrollment(&request.request_id, "manifest-consumer", "operator")
            .unwrap();
        let token = match store
            .poll_enrollment(&request.request_id, request_secret)
            .unwrap()
        {
            credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
            other => panic!("expected an approved enrollment, got {other:?}"),
        };
        for (kind, id) in [
            ("reserved", "manifest-category"),
            ("enrolled", "manifest-consumer"),
        ] {
            store
                .create_read_grant_audited(
                    kind,
                    id,
                    SelectorKind::Category,
                    "monitoring",
                    GrantOperation::Sign,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
            store
                .create_read_grant_audited(
                    kind,
                    id,
                    SelectorKind::Exact,
                    root_id,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
        for (channel, params) in [
            (
                184,
                json!({"credential_id":"signing:other-manifest-test:1","payload_b64":"YQ=="}),
            ),
            (
                185,
                json!({"credential_id":"signing:other-manifest-test:1","enrollment_token":token,"payload_b64":"YQ=="}),
            ),
        ] {
            let (_, body) = routed_reply(&surface, &admin, channel, OP_SIGN, params).await;
            let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(
                reply["result"]["signature_b64"].is_string(),
                "the grant/token control must really authorize signing"
            );
        }
        let unknown = routed_reply(
            &surface,
            &admin,
            183,
            OP_SIGN,
            json!({"handle":"unknown-manifest-handle","payload_b64":"YQ=="}),
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&unknown.1).unwrap()["result"]["error"]
                ["code"],
            "not_found"
        );
        let before = snapshot(&db);
        for (mode, channel, params) in [
            ("handle", 183, json!({"handle":handle,"payload_b64":"YQ=="})),
            (
                "exact",
                183,
                json!({"credential_id":root_id,"payload_b64":"YQ=="}),
            ),
            (
                "category",
                184,
                json!({"credential_id":root_id,"payload_b64":"YQ=="}),
            ),
            (
                "enrollment",
                185,
                json!({"credential_id":root_id,"enrollment_token":token,"payload_b64":"YQ=="}),
            ),
        ] {
            let refused = routed_reply(&surface, &admin, channel, OP_SIGN, params).await;
            assert_eq!(
                refused, unknown,
                "{mode} must be byte-identical to an unknown handle"
            );
            assert_eq!(
                snapshot(&db),
                before,
                "{mode} must write nothing, including first-use diagnostics"
            );
        }
        let record = store.get(root_id).unwrap();
        let expected = credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(record.payload.expose()).unwrap(),
        )
        .unwrap();
        for (channel, params) in [
            (183, json!({"handle":handle})),
            (184, json!({"credential_id":root_id})),
            (
                185,
                json!({"credential_id":root_id,"enrollment_token":token}),
            ),
        ] {
            let (_, body) = routed_reply(&surface, &admin, channel, OP_PUBLIC_KEY, params).await;
            let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(reply["result"]["key_id"], expected.key_id);
            assert_eq!(reply["result"]["public_key_hex"], expected.public_key_hex);
        }
        assert!(!record.operator_sign);
    }

    #[tokio::test]
    async fn read_grant_authorizes_scoped_public_key() {
        let (surface, admin, store) = scoped_rig(86);
        let credential_id = "signing:public-key:read-granted";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            86,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let published = scoped_public_key_request(&surface, &admin, 86, credential_id).await;
        assert_eq!(published["result"]["algorithm"], "ed25519");
        assert!(
            published["result"]["public_key_hex"]
                .as_str()
                .is_some_and(|key| !key.is_empty()),
            "a read grant must publish the signing key's public material"
        );
        // ASSERT ON THE REFUSAL, NOT ON AN EMPTY TABLE. This read `.is_empty()` until a
        // success row existed, which was a valid proxy only while a refusal was the ONLY
        // scoped event -- and it failed the moment first-use recording landed, correctly.
        //
        // The stronger form is here: no refusal AND the success is instrumented. The
        // second half is what this test could never say before, and it is the one that
        // catches a scoped op that authorizes without leaving any trace that it ran.
        let events = store.recent_auth_events(10).expect("read auth events");
        assert!(
            !events
                .iter()
                .any(|e| e.kind == AuthEventKind::ScopedReadRefusal.as_str()),
            "a grant-authorized public-key request must not record a refusal"
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == AuthEventKind::ScopedFirstUse.as_str()),
            "and the first exercise of the grant must be recorded, or an unused grant is \
             indistinguishable from one in constant use"
        );
    }

    #[tokio::test]
    async fn sign_grant_does_not_authorize_scoped_public_key() {
        let (surface, admin, store) = scoped_rig(87);
        let credential_id = "signing:public-key:sign-only";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "signing:public-key:",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create sign grant");
        admin.record_bind(
            87,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refused = scoped_public_key_request(&surface, &admin, 87, credential_id).await;
        assert_scoped_not_found(&refused);
        let event = store
            .recent_auth_events(1)
            .expect("read auth events")
            .remove(0);
        assert_eq!(event.credential_id, credential_id);
        assert_eq!(event.detail.as_deref(), Some("no_grant"));
    }

    #[tokio::test]
    async fn public_key_handle_authorization_remains_available() {
        let (surface, admin, store) = scoped_rig(88);
        let credential_id = "signing:public-key:handle";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                credential_id,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store handle");

        let published = scoped_route_request(
            &surface,
            &admin,
            88,
            OP_PUBLIC_KEY,
            json!({ "handle": handle.raw }),
        )
        .await;
        assert_eq!(published["result"]["algorithm"], "ed25519");
        assert!(
            published["result"]["key_id"]
                .as_str()
                .is_some_and(|key_id| !key_id.is_empty()),
            "the existing handle form must still publish public key material"
        );
    }

    #[tokio::test]
    async fn scoped_public_key_fences_non_signing_records() {
        let (surface, admin, store) = scoped_rig(89);
        let credential_id = "apikey:public-key:impostor";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create non-signing credential");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            89,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let refused = scoped_public_key_request(&surface, &admin, 89, credential_id).await;
        assert_eq!(refused["result"]["error"]["code"], "kind_not_signable");
        assert_eq!(refused["result"]["error"]["class"], "permanent");
        let event = store
            .recent_auth_events(1)
            .expect("read auth events")
            .remove(0);
        assert_eq!(event.credential_id, credential_id);
        assert_eq!(event.detail.as_deref(), Some("wrong_kind"));
        assert_eq!(event.principal_kind.as_deref(), Some("reserved"));
        assert_eq!(event.principal_id.as_deref(), Some("prefrontal-core"));
    }

    #[tokio::test]
    async fn scoped_public_key_refusals_record_auth_events_behind_uniform_wire_bodies() {
        let (surface, admin, store) = scoped_rig(90);
        let uncovered_id = "apikey:public-key:uncovered";
        let unknown_id = "signing:public-key:missing";
        store
            .create(
                uncovered_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create uncovered signing key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "signing:public-key:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            90,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        let no_grant = scoped_public_key_request(&surface, &admin, 90, uncovered_id).await;
        let not_found = scoped_public_key_request(&surface, &admin, 90, unknown_id).await;
        assert_eq!(
            no_grant, not_found,
            "an uncovered credential and an absent credential must have the same wire body"
        );
        let events = store.recent_auth_events(10).expect("read auth events");
        assert_eq!(
            events.len(),
            2,
            "each refused public-key request needs a row"
        );
        assert_eq!(events[0].credential_id, unknown_id);
        assert_eq!(events[0].detail.as_deref(), Some("not_found"));
        assert_eq!(events[1].credential_id, uncovered_id);
        assert_eq!(events[1].detail.as_deref(), Some("no_grant"));
        for event in events {
            assert_eq!(event.kind, "scoped_read_refusal");
            assert_eq!(event.principal_kind.as_deref(), Some("reserved"));
            assert_eq!(event.principal_id.as_deref(), Some("prefrontal-core"));
        }
    }

    #[tokio::test]
    async fn scoped_public_key_grant_lookup_failure_records_store_error() {
        let (surface, admin, store) = scoped_rig(91);
        let credential_id = "signing:public-key:store-error";
        store
            .create(
                credential_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .expect("create signing key");
        store
            .create_read_grant_audited(
                "reserved",
                "prefrontal-core",
                SelectorKind::Exact,
                "signing:public-key:",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("create read grant");
        admin.record_bind(
            91,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );

        surface.force_scoped_grant_lookup_error_for_test();
        let refused = scoped_public_key_request(&surface, &admin, 91, credential_id).await;
        assert_eq!(
            refused,
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
        let event = store
            .recent_auth_events(1)
            .expect("read auth events")
            .remove(0);
        assert_eq!(event.credential_id, credential_id);
        assert_eq!(event.detail.as_deref(), Some("store_error"));
        assert_eq!(event.principal_kind.as_deref(), Some("reserved"));
        assert_eq!(event.principal_id.as_deref(), Some("prefrontal-core"));

        surface.force_scoped_grant_lookup_error_for_test();
        assert_eq!(
            scoped_public_key_request(&surface, &admin, 91, "signing:public-key:missing").await,
            refused
        );
    }

    #[tokio::test]
    async fn account_token_grant_lookup_failure_is_transient() {
        let (surface, admin, _store) = scoped_rig(91);
        admin.record_bind(
            91,
            subc_protocol::Principal::Reserved {
                module_id: "prefrontal-core".into(),
            },
        );
        surface.force_scoped_grant_lookup_error_for_test();
        let reply = scoped_route_request(
            &surface,
            &admin,
            91,
            OP_ACCOUNT_TOKEN,
            json!({"audience": "cortexkit-runners"}),
        )
        .await;
        assert_eq!(
            reply,
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}})
        );
    }

    /// The signing fence: a signing-key credential signs, and EVERY other kind is
    /// refused with a permanent `kind_not_signable`.
    ///
    /// Both arms in one test because the fence is only meaningful as a pair. A test
    /// that only proves signing works would stay green if the kind check were deleted,
    /// and that deletion is precisely what turns this module into a general signing
    /// oracle: a handle for any stored secret could then produce signatures under it.
    ///
    /// The negative uses an API-KEY record holding VALID PEM, so the refusal cannot be
    /// mistaken for a parse failure. If the fence were removed, those bytes would sign
    /// happily -- which is the whole hazard, and a negative built from garbage bytes
    /// would refuse for the wrong reason and prove nothing.
    #[tokio::test]
    async fn signing_is_fenced_to_signing_key_records() {
        use credentials_core::record::CredentialKind;
        let (surface, store, _db, _root) = tmp_surface_with_store(31);

        // One PEM, deposited twice under different kinds. Same bytes, so the ONLY
        // difference between the two arms is the kind.
        let pem = test_ed25519_pem();

        let signer = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "test",
            pem.as_bytes().to_vec(),
            None,
        );
        store.create("sign:root", &signer).expect("create signer");
        let not_signer = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "test",
            pem.as_bytes().to_vec(),
            None,
        );
        store
            .create("apikey:impostor", &not_signer)
            .expect("create impostor");

        let h_sign = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &h_sign.hash,
                "sign:root",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");
        let h_api = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &h_api.hash,
                "apikey:impostor",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        use base64::Engine as _;
        let payload = base64::engine::general_purpose::STANDARD.encode(b"manifest bytes");

        // POSITIVE: the signing-key record signs, and names the key that did it.
        let ok = surface
            .sign(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::SignParams {
                    handle: Some(h_sign.raw.clone()),
                    credential_id: None,
                    payload_b64: payload.clone(),
                    enrollment_token: None,
                },
            )
            .await
            .expect("a SigningKey record must sign");
        assert!(!ok.signature_b64.is_empty(), "a signature must come back");
        assert_eq!(ok.key_id.len(), 16, "key_id is 8 bytes of hex");

        // NEGATIVE: identical bytes under ApiKey are refused, permanently.
        let err = surface
            .sign(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::SignParams {
                    handle: Some(h_api.raw.clone()),
                    credential_id: None,
                    payload_b64: payload,
                    enrollment_token: None,
                },
            )
            .await
            .expect_err("an ApiKey record must NOT sign even holding valid PEM");
        let read_surface::SignError::Credential(err) = err else {
            panic!("a wrong-kind refusal remains a classified credential error");
        };
        assert_eq!(
            err,
            read_surface::ReadError::KindNotSignable,
            "the refusal must name the fence, not a parse failure"
        );
        assert!(
            matches!(err.class(), read_surface::ErrorClass::Permanent),
            "no retry turns an api key into a signing key"
        );
    }

    /// Public material must verify signatures from the same handle while excluding the
    /// private PEM that ordinary `credential.get` would expose.
    ///
    /// The non-signing negative uses valid PEM under `ApiKey`, so deleting the kind
    /// fence makes this test fail by publishing a real key instead of refusing for an
    /// unrelated parse error.
    #[tokio::test]
    async fn public_key_matches_signatures_without_serializing_private_material() {
        use base64::Engine as _;
        use ring::signature::{UnparsedPublicKey, ED25519};

        // A private payload might be serialized as a JSON string or as a byte array;
        // inspect both shapes so a future `Vec<u8>` field cannot bypass the PEM-text
        // check merely because JSON escaped or number-encoded the same bytes.
        fn json_contains_byte_sequence(value: &serde_json::Value, needle: &[u8]) -> bool {
            match value {
                serde_json::Value::String(text) => text
                    .as_bytes()
                    .windows(needle.len())
                    .any(|window| window == needle),
                serde_json::Value::Array(values) => {
                    let encoded_bytes: Option<Vec<u8>> = values
                        .iter()
                        .map(|value| value.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    encoded_bytes.is_some_and(|bytes| {
                        bytes.windows(needle.len()).any(|window| window == needle)
                    }) || values
                        .iter()
                        .any(|value| json_contains_byte_sequence(value, needle))
                }
                serde_json::Value::Object(fields) => fields
                    .values()
                    .any(|value| json_contains_byte_sequence(value, needle)),
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_) => false,
            }
        }

        let (surface, store, _db, _root) = tmp_surface_with_store(32);
        let pem = test_ed25519_pem();
        store
            .create(
                "signing:agent-assertion:7",
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .expect("create signer");
        store
            .create(
                "apikey:valid-pem",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .expect("create non-signer");

        let signer_handle = credentials_core::store::mint_handle().expect("mint signer handle");
        store
            .put_handle_hash(
                &signer_handle.hash,
                "signing:agent-assertion:7",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store signer handle");
        let non_signer_handle =
            credentials_core::store::mint_handle().expect("mint non-signer handle");
        store
            .put_handle_hash(
                &non_signer_handle.hash,
                "apikey:valid-pem",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store non-signer handle");

        let public = surface
            .public_key(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::PublicKeyParams {
                    handle: Some(signer_handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await
            .expect("a signing key must publish its public half");
        assert_eq!(public.algorithm, "ed25519");

        // The outer route body is what a consumer receives. It must contain neither
        // the PEM armour nor the payload bytes, because returning either turns this
        // public-material route into the private `credential.get` disclosure path.
        let serialized = serde_json::to_vec(&wrap_result(&public)).expect("serialize route body");
        let serialized_value: serde_json::Value =
            serde_json::from_slice(&serialized).expect("decode serialized route body");
        assert!(
            !json_contains_byte_sequence(&serialized_value, pem.as_bytes()),
            "the serialized public-key response must not contain private key bytes"
        );
        assert!(
            !String::from_utf8_lossy(&serialized).contains("BEGIN PRIVATE KEY"),
            "the serialized public-key response must not contain PEM armour"
        );

        let payload = b"canonical manifest bytes";
        let signature = surface
            .sign(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::SignParams {
                    handle: Some(signer_handle.raw),
                    credential_id: None,
                    payload_b64: base64::engine::general_purpose::STANDARD.encode(payload),
                    enrollment_token: None,
                },
            )
            .await
            .expect("credential.sign must use the same stored key");
        let public_bytes: Vec<u8> = (0..public.public_key_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).expect("hex"))
            .collect();
        let signature_bytes = base64::engine::general_purpose::STANDARD
            .decode(signature.signature_b64)
            .expect("signature base64");
        UnparsedPublicKey::new(&ED25519, &public_bytes)
            .verify(payload, &signature_bytes)
            .expect("the published public half must verify credential.sign output");
        assert_eq!(public.key_id, signature.key_id);

        let err = surface
            .public_key(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::PublicKeyParams {
                    handle: Some(non_signer_handle.raw),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await
            .expect_err("a non-signing credential must not publish parsed material");
        assert_eq!(err, read_surface::ReadError::KindNotSignable);
    }

    /// A reactivate-based repair moves `ready` and NOT `record_version`.
    ///
    /// Pins the pair, because the two fields answer different questions and a consumer
    /// told "the version is the change cursor" would build on the wrong one. `reactivate`
    /// clears a wrong needs_reauth verdict without touching the stored material, so a
    /// credential goes unusable-to-usable with the version unchanged -- a poller watching
    /// only the version keeps a repaired credential marked dead indefinitely.
    ///
    /// The version CANNOT move here: it is bound into the envelope's AAD, so bumping it
    /// means re-sealing, and a re-seal on the repair path would put decrypt-and-encrypt
    /// on the one route that recovers from a wrong verdict. So this asserts the version
    /// is STABLE as well as that `ready` flipped -- an implementation that "helpfully"
    /// bumped it would be writing a record it can no longer open.
    #[tokio::test]
    async fn a_reactivate_repair_moves_ready_and_leaves_the_version_alone() {
        let (surface, store, _db, _root) = tmp_surface_with_store(29);
        let record = VaultRecord::new_static(
            credentials_core::record::CredentialKind::ApiKey,
            "test",
            b"payload".to_vec(),
            None,
        );
        store.create("apikey:repair", &record).expect("create");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:repair",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        let params = crate::read_surface::StatusParams {
            handle: Some(handle.raw.clone()),
            credential_id: None,
            enrollment_token: None,
        };
        let before = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params,
            )
            .await;
        assert!(before.ready, "seeded credential must start ready");
        let version_before = before
            .record_version
            .expect("a resolved handle has a version");

        store
            .invalidate_and_revoke_all_audited(
                "apikey:repair",
                AuditCtx::admin(AuditOp::Invalidate),
            )
            .expect("invalidate");

        store
            .reactivate_audited("apikey:repair", AuditCtx::admin(AuditOp::Reactivate))
            .expect("reactivate");

        // The handle was revoked by the invalidate, so ask by credential id via meta:
        // the point is the VERSION, and the surface's own view is checked below.
        let meta = store.meta("apikey:repair").expect("meta");
        assert_eq!(
            meta.record_version, version_before,
            "reactivate must NOT bump the version: it is AAD-bound, so moving it without \
             re-sealing writes a record the vault can no longer open"
        );
        assert!(
            matches!(meta.state, credentials_core::store::RecordState::Active),
            "the repair must have landed, or this test proves nothing about the pair"
        );
    }

    /// `status` must NOT consult the refresh path, which is the only reason the version
    /// cursor lives here rather than on `get`.
    ///
    /// THIS FENCES A JUSTIFICATION, NOT A BEHAVIOUR. The cursor exists so a consumer can
    /// poll for a credential coming back WITHOUT buying an upstream token exchange each
    /// time -- `get` mints on a stale record, so polling through it would charge a
    /// provider call per check and a consumer avoiding that cost would notice the repair
    /// late. Every other test here asserts what the field CONTAINS; none asserted what
    /// reading it COSTS, and a plausible consistency refactor routing status through the
    /// engine would keep them all green while silently making repair-polling expensive.
    ///
    /// Discriminated without a network: the record is a STALE OAuth credential and NO
    /// adapter is registered, so anything that reaches the refresh path fails outright.
    /// Metadata-only status answers normally.
    #[tokio::test]
    async fn status_does_not_consult_the_refresh_path() {
        let (surface, store, _db, _root) = tmp_surface_with_store(23);
        // Stale: an OAuth record whose access token expired long ago. Reaching the
        // refresh path with no adapter registered cannot succeed.
        let oauth = credentials_core::oauth::OAuthCredential {
            access_token: "expired".to_string().into(),
            refresh_token: "rt".to_string().into(),
            expires_at_ms: Some(1),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            scopes: Vec::new(),
        };
        let record = VaultRecord::new_oauth("test", "no-such-adapter", oauth, Vec::new());
        store.create("oauth:stale", &record).expect("create");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:stale",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        let result = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;

        assert!(
            result.ready,
            "status must report an Active record as ready from METADATA -- if this fails, \
             status is consulting the refresh path, which no adapter can satisfy here"
        );
        assert!(
            result.record_version.is_some(),
            "status must serve the cursor without a provider call"
        );
        assert!(
            result.last_error_code.is_none(),
            "a stale-but-active credential is not an error to status: staleness is the \
             refresh path's business, and status does not go there"
        );
    }

    /// `status` must carry the record version, because a consumer waiting for a
    /// credential to come back has no other cheap way to see that it did.
    ///
    /// THE VAULT CANNOT PUSH -- subc has no module-to-client relay by design -- so a
    /// consumer must ask. Before this, the only way to observe a change was
    /// `credential.get`, which MINTS on a stale record: polling for repair meant buying
    /// upstream token exchanges, and a consumer avoiding that cost would notice late.
    ///
    /// Asserted as a CURSOR rather than as a field being present: the version must MOVE
    /// across a replace, and must be ABSENT where there is nothing to version. A field
    /// that is always Some(1) would satisfy a presence check and be useless.
    #[tokio::test]
    async fn status_carries_a_record_version_that_moves_on_replace() {
        let (surface, store, _db, _root) = tmp_surface_with_store(16);
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        let before = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        let v_before = before
            .record_version
            .expect("a resolved handle must report its version");

        // A replace is the shape an operator re-auth takes, and the transition a waiting
        // consumer needs to notice.
        store
            .overwrite_unconditional_audited(
                "apikey:active",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k2".to_vec(), None),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("replace");

        let after = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        let v_after = after.record_version.expect("still resolves");
        assert!(
            v_after > v_before,
            "the version must MOVE on replace or it is not a cursor: {v_before} -> {v_after}"
        );

        // ABSENT where there is nothing to version. A sentinel here would compare as
        // older than everything, so a poller would read a dead handle as a pending
        // change forever.
        let overall = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: None,
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(
            overall.record_version.is_none(),
            "overall readiness has no credential to version"
        );
        let unknown = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some("ckh_definitely-not-a-handle".to_string()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(
            unknown.record_version.is_none(),
            "an unresolvable handle must not report a version"
        );
    }

    /// The mark that predicts a SLOW get on a record every other field calls healthy.
    ///
    /// Pins the exact reading that was invisible before this field existed: `ready:
    /// true`, `last_error_code: null`, and the next `get` about to buy an upstream token
    /// exchange. A consumer sizing a startup bound cannot get that from `ready`, because
    /// `ready` is genuinely TRUE -- the mark exists so the next get refreshes rather than
    /// refusing.
    ///
    /// The fixture is `oauth:stub` -- refreshable per `default_refresh_adapter` -- and the
    /// mark is driven through the PUBLIC `report_auth_failure` route, the only call that
    /// can ever set the marker on a real handle. The previous version seeded
    /// `apikey:active` and called `store.mark_stale_if_version_reported` directly, which
    /// constructs a state (non-refreshable + Active + `stale_pending = 1`) the production
    /// path cannot produce: the public route branches on refreshability and the
    /// non-refreshable arm INVALIDATES rather than marks, so the test was passing against
    /// a hand-staged copy of the mark with no assertion behind it.
    #[tokio::test]
    async fn status_publishes_the_stale_mark_without_calling_the_credential_unhealthy() {
        let (surface, store, _db, _root) = tmp_surface_with_store(16);
        store
            .create(
                "oauth:stub",
                &VaultRecord::new_oauth(
                    "test",
                    "stub",
                    OAuthCredential {
                        access_token: "locally-valid".to_string().into(),
                        refresh_token: "rt".to_string().into(),
                        expires_at_ms: Some(i64::MAX),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"locally-valid".to_vec(),
                ),
            )
            .expect("seed refreshable credential");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:stub",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let clean = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert_eq!(
            clean.stale_pending,
            Some(false),
            "a resolved handle must report the mark explicitly, not by omission"
        );
        assert!(clean.ready, "precondition: the record starts healthy");

        // Exactly what a consumer's 401 report does: the public route sees a refreshable
        // id and chooses the stale arm, so the record stays Active and `stale_pending`
        // flips to 1. Going through `report_auth_failure` rather than the store method is
        // the point -- the version-gated invalidate arm on the non-refreshable path is the
        // shape that has to be bypassed for a hand-staged mark to be possible.
        surface
            .report_auth_failure(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("report accepted");

        let marked = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert_eq!(
            marked.stale_pending,
            Some(true),
            "the mark must be visible WITHOUT calling get -- the whole point is to avoid \
             the call whose cost is in question"
        );
        // The load-bearing half. If this ever flips to false, the field has been folded
        // into health and a consumer will start treating a usable credential as broken.
        assert!(
            marked.ready,
            "a stale-marked record is still USABLE -- expensive is not unhealthy"
        );
        assert!(
            marked.last_error_code.is_none(),
            "a pending repair is not an error that has occurred"
        );

        // ABSENT, never defaulted false: claiming "no repair pending" for a record this
        // path could not read would be an assertion with no basis behind it.
        let overall = surface
            .status(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: None,
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(
            overall.stale_pending.is_none(),
            "overall readiness names no credential, so it can report no mark"
        );
        let unknown = surface
            .status(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some("ckh_definitely-not-a-handle".to_string()),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert!(
            unknown.stale_pending.is_none(),
            "an unresolvable handle must not assert anything about a record"
        );
    }

    /// The stale-pending mark must NOT advertise an upstream exchange on a record the
    /// next `get` will refuse out of hand.
    ///
    /// Pins the second half of the field's contract: it is a LATENCY PREDICTOR, not a
    /// claim that anything is happening. A consumer reading `stale_pending: true`
    /// concludes the next get is going to spend seconds on a token exchange -- the very
    /// reason this field exists -- and will SKIP the credential in a startup warm bound.
    /// Skipping is the only safe behaviour when the mark is true, because the alternative
    /// is paying the exchange that the mark warned about.
    ///
    /// The construction reproduces the live shape on this deployment every four hours,
    /// measured 2026-08-27: a consumer 401 marks a refreshable record stale, the forced
    /// refresh fails, the engine latches the record to `needs_reauth`, and `stale_pending`
    /// is left at 1 because none of the seven `UPDATE credentials SET state = ...` paths
    /// in `credentials-core::store` clear the column. The mark is then a five-minute lie:
    /// `stale_pending: true` says "next get pays seconds" while the next get fails fast
    /// with `needs_reauth` without touching the network.
    ///
    /// The state is constructed through the production paths (public `report_auth_failure`
    /// sets the mark, then the engine's version-fenced invalidation after a failed refresh
    /// flips the state), so the test is a real reading of the buggy state rather than a
    /// hand-staged copy of it. A pure store-level construction would pass without ever
    /// proving the public route is part of the path that creates it.
    #[tokio::test]
    async fn status_does_not_publish_a_stale_pending_mark_on_a_non_active_record() {
        // The surface's engine must HOLD the failing adapter -- `tmp_surface_with_store`
        // builds one with an empty adapter list, and a forced refresh against it answers
        // `refresh_unsupported` without ever reaching a provider.
        let (_unused, store, _db, _root) = tmp_surface_with_store(17);
        let surface = Arc::new(ReadSurface::new(
            Arc::new(
                RefreshEngine::new(
                    Arc::clone(&store),
                    vec![Arc::new(InvalidGrantAdapter)],
                    Arc::new(crate::test_support::NoHttp),
                )
                // The credential is created just below and reported at once. Read from a
                // full report cooldown later, so the stale mark is what drives the refresh
                // in step 2 rather than being held back as a just-written version.
                .with_clock(Arc::new(|| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0)
                        + credentials_core::engine::REPORT_REFRESH_COOLDOWN_MS
                })),
            ),
            FetchLimiter::new(Caps::default()),
        ));
        store
            .create(
                "oauth:needs_reauth_after_stale",
                &VaultRecord::new_oauth(
                    "test",
                    "invalid-grant-fixture",
                    OAuthCredential {
                        access_token: "locally-valid".to_string().into(),
                        refresh_token: "rt".to_string().into(),
                        expires_at_ms: Some(i64::MAX),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"locally-valid".to_vec(),
                ),
            )
            .expect("seed refreshable credential");
        let raw = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &raw.hash,
                "oauth:needs_reauth_after_stale",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        // Production step 1: a consumer reports a 401 on the served version. The public
        // route is refreshable, so it MARKS STALE rather than invalidating; the record
        // stays Active and `stale_pending` becomes 1.
        surface
            .report_auth_failure(
                11,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some(raw.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("report accepted");

        // Production step 2: the next get sees `stale_pending` and forces a refresh, the
        // provider refuses with invalid_grant, and the ENGINE latches the record. This runs
        // the real failure path rather than reproducing its outcome: two earlier versions of
        // this test called the store directly -- first unversioned, then version-fenced --
        // and both would have stayed green if the engine's failure arm changed, which is the
        // whole defect they were written to pin. The engine also writes a `refresh_failed`
        // observation here that no direct store call produces.
        let err = surface
            .get(
                11,
                &read_surface::GetParams {
                    handle: raw.raw.clone(),
                    min_ttl_ms: None,
                    // FALSE deliberately. The refresh under test must be driven by the
                    // `stale_pending` mark the report left behind; forcing it here would
                    // make the test pass on a path the consumer never takes.
                    force_refresh: false,
                },
            )
            .await;
        assert!(
            matches!(
                err,
                read_surface::GetOutcome::Err {
                    error: read_surface::ErrorBody {
                        code: read_surface::ReadError::NeedsReauth,
                        ..
                    }
                }
            ),
            "the forced refresh must fail through the engine: {err:?}"
        );

        // The observation, asserted rather than advertised. The comment above claims the
        // engine writes a diagnostic no direct store call produces -- and until this
        // assertion existed that was a claim in prose with nothing behind it, which is the
        // same defect as a guard whose coverage is invisible from its green result. The
        // audit chain records a generic `invalidate` here; only this row says the provider
        // was reached and what it answered.
        let events = store.recent_auth_events(10).expect("read events");
        let refresh_failed: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "refresh_failed")
            .collect();
        assert_eq!(
            refresh_failed.len(),
            1,
            "the engine's invalid_grant arm must leave exactly one refresh_failed row; \
             got {events:?}"
        );
        assert_eq!(
            refresh_failed[0].credential_id, "oauth:needs_reauth_after_stale",
            "the row must name the credential the refresh was attempted for"
        );
        assert_eq!(
            refresh_failed[0].detail.as_deref(),
            Some("invalid_grant"),
            "the row must carry WHICH provider verdict was seen -- a `refresh_failed` with \
             no detail cannot distinguish a terminal invalid_grant from a transient \
             transport failure, and only the terminal one latches"
        );

        // Precondition checks: the construction actually reproduced the live shape, so a
        // green fix can be trusted to mean the fix is real and not a different test
        // passing for a different reason.
        let meta = store.meta("oauth:needs_reauth_after_stale").expect("meta");
        assert_eq!(
            meta.state,
            RecordState::NeedsReauth,
            "precondition: the construction must leave the record latched"
        );
        assert!(
            meta.stale_pending,
            "precondition: the bug is exactly that stale_pending survives a state flip"
        );

        // The pin. Non-Active state => next get performs no upstream exchange, so the
        // field is FALSE regardless of the column. Absent is reserved for "this path
        // could not see the record" and must NOT be used here -- a defaulted false on a
        // known record would be a defensible reading, an absent one would be a missing
        // field that looks like a wire-drift to a consumer.
        let got = surface
            .status(
                11,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &crate::read_surface::StatusParams {
                    handle: Some(raw.raw),
                    credential_id: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert_eq!(
            got.stale_pending,
            Some(false),
            "non-Active state must publish the real (false) prediction, not the column's \
             stale value -- a consumer skipping the credential on stale_pending=true \
             would be skipping a credential whose next get refuses without an exchange"
        );
        assert!(
            !got.ready,
            "a latched record is not ready -- the rest of the contract is unchanged"
        );
        assert_eq!(
            got.last_error_code,
            Some(read_surface::ReadError::NeedsReauth),
            "a needs_reauth record must name the reason"
        );
    }

    #[tokio::test]
    async fn status_handle_probe_runs_the_limiter() {
        let (surface, store, _db, _root) = tmp_surface_with_store(15);
        // Sweep more distinct unknown handles than the distinct ceiling (16) on ONE
        // connection, all via status (not get). None resolve — the probe itself is the
        // signal — so this must still trip the anomaly.
        for i in 0..20 {
            let params = StatusParams {
                handle: Some(format!("ckh_unknown_{i}")),
                credential_id: None,
                enrollment_token: None,
            };
            let _ = surface
                .status(
                    77,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &params,
                )
                .await;
        }
        let alarms = store
            .read_audit(None)
            .expect("read audit")
            .into_iter()
            .filter(|e| e.op == "fetch_anomaly")
            .count();
        assert!(
            alarms >= 1,
            "a status sweep of unknown handles must raise a durable fetch-anomaly alarm"
        );
    }

    /// THE KEY-EXERCISE HANDLE PATH RUNS THE LIMITER, FOR BOTH OPERATIONS AND FROM ONE
    /// PLACE.
    ///
    /// `sign` and `public_key` carried byte-identical address-resolution preambles until
    /// they were extracted into `resolve_key_address`, and the extraction's own comment
    /// claims the limiter position is load-bearing. Nothing defended that claim: removing
    /// the `check_limiter` call from the shared helper left all 134 tests green, so the
    /// property was asserted in prose and nowhere else.
    ///
    /// That is worse after the extraction than before. One helper serving two operations
    /// means one deletion disarms the enumeration detector on BOTH, where previously a
    /// careless edit could only reach one. A shared chokepoint needs a test precisely
    /// because it concentrates the blast radius it was created to reduce.
    ///
    /// Both operations are driven here rather than one, because the helper is reached
    /// through two different `From` conversions and a future edit could plausibly break
    /// only one of them.
    #[tokio::test]
    async fn key_exercise_handle_sweeps_run_the_limiter() {
        use base64::Engine as _;

        for op in ["sign", "public_key"] {
            let (surface, store, _db, _root) =
                tmp_surface_with_store(if op == "sign" { 171 } else { 172 });
            // More distinct unknown handles than the distinct ceiling (16), on ONE
            // connection. None resolve -- the probe is the signal -- so the sweep must
            // still raise the alarm.
            for i in 0..20 {
                let handle = Some(format!("ckh_unknown_{op}_{i}"));
                if op == "sign" {
                    let _ = surface
                        .sign(
                            78,
                            &crate::federation::ingress::ScopedCaller::hand_only(None),
                            &read_surface::SignParams {
                                handle,
                                credential_id: None,
                                payload_b64: base64::engine::general_purpose::STANDARD.encode(b"x"),
                                enrollment_token: None,
                            },
                        )
                        .await;
                } else {
                    let _ = surface
                        .public_key(
                            78,
                            &crate::federation::ingress::ScopedCaller::hand_only(None),
                            &read_surface::PublicKeyParams {
                                handle,
                                credential_id: None,
                                enrollment_token: None,
                            },
                        )
                        .await;
                }
            }
            let alarms = store
                .read_audit(None)
                .expect("read audit")
                .into_iter()
                .filter(|e| e.op == "fetch_anomaly")
                .count();
            assert!(
                alarms >= 1,
                "a {op} sweep of unknown handles must raise a durable fetch-anomaly alarm; \
                 the limiter runs inside resolve_key_address, before resolution"
            );
        }
    }

    #[tokio::test]
    async fn ingress_decodes_the_route_body_once() {
        let (surface, admin, _store, routes) = granted_scoped_rig(23, "callosum");
        bind_reserved_route(&surface, &admin, &routes, 9, 2, "callosum", "local").await;
        let (control, _control_rx) = mpsc::channel(1);
        let (route, mut replies) = mpsc::channel(1);
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            2,
            52,
            serde_json::to_vec(
                &json!({"method":OP_GET_SCOPED, "params":{"credential_id":FORWARDED_TEST_ID}}),
            )
            .unwrap(),
        )
        .unwrap();
        ROUTE_DECODE_COUNT.with(|count| count.set(0));
        handle_frame(
            request,
            &Egress { control, route },
            &surface,
            &admin,
            &routes,
        )
        .await
        .unwrap();
        let reply = replies.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.header.corr, 52);
        assert!(
            serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["result"]["error"]
                .is_null()
        );
        ROUTE_DECODE_COUNT.with(|count| assert_eq!(count.get(), 1));
    }

    /// Wire v2 layer-2 validation (spec §3.3): a route frame whose epoch does not
    /// match the locally-installed binding — or whose slot is unknown — is dropped
    /// silently BEFORE dispatch: no Response, no Error (an Error would inject into
    /// the corr space of the slot's next tenant), and no lifecycle effect (a stale
    /// Goodbye must not tear down the new binding's admin state). Non-vacuous: the
    /// same frame at the CORRECT epoch is answered, so the drop discriminates the
    /// epoch check, not a broken dispatch path.
    #[tokio::test]
    async fn stale_epoch_route_frames_are_dropped_before_dispatch() {
        let (surface, _surface_root) = tmp_surface(21);
        let (admin, _admin_store, _admin_root) = tmp_admin(21);
        let (control_tx, _control_rx) = mpsc::channel::<Frame>(8);
        let (route_tx, mut route_rx) = mpsc::channel::<Frame>(8);
        let egress = Egress {
            control: control_tx,
            route: route_tx,
        };
        let routes = Arc::new(RouteEpochs::default());
        // The binding for channel 9 is at epoch 2 (a rebind after epoch 1 released).
        routes.install(9, 2);

        fn status_request(channel: u16, epoch: u32, corr: u64) -> Frame {
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                corr,
                serde_json::to_vec(&json!({ "method": "credential.status", "params": {} }))
                    .unwrap(),
            )
            .unwrap()
        }

        // (a) Stale epoch (1) on a live slot: dropped, no frame egresses.
        assert!(
            handle_frame(status_request(9, 1, 50), &egress, &surface, &admin, &routes)
                .await
                .unwrap()
        );
        // (b) Unknown slot entirely: dropped too.
        assert!(handle_frame(
            status_request(10, 1, 51),
            &egress,
            &surface,
            &admin,
            &routes
        )
        .await
        .unwrap());
        // (c) A stale-epoch Goodbye must NOT remove the live binding.
        let stale_goodbye = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Goodbye,
            Flags::new(false, Priority::Interactive, false),
            9,
            1,
            0,
            Vec::new(),
        )
        .unwrap();
        assert!(
            handle_frame(stale_goodbye, &egress, &surface, &admin, &routes)
                .await
                .unwrap()
        );
        assert!(
            routes.matches(9, 2),
            "a stale-epoch goodbye must not tear down the live binding"
        );

        // Nothing was dispatched for any of the three stale frames.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            route_rx.try_recv().is_err(),
            "stale frames must produce no response and no error"
        );

        // (d) The SAME request at the correct epoch is answered — the drops above
        // discriminate the epoch check, not a broken dispatch path.
        assert!(
            handle_frame(status_request(9, 2, 52), &egress, &surface, &admin, &routes)
                .await
                .unwrap()
        );
        let answered = tokio::time::timeout(std::time::Duration::from_secs(2), route_rx.recv())
            .await
            .expect("the valid-epoch request must be answered")
            .expect("route lane open");
        assert_eq!(answered.header.channel, 9);
        assert_eq!(
            answered.header.epoch, 2,
            "the response echoes the binding epoch"
        );
        assert_eq!(answered.header.corr, 52);
    }

    /// A cookie header is an opaque request artifact. The storage and read paths must
    /// preserve every byte rather than treating its separators or spaces as structure.
    #[tokio::test]
    async fn cookie_record_round_trips_byte_exact_through_seal_and_serve() {
        let (surface, store, _db, _root) = tmp_surface_with_store(74);
        let payload = b" session=abc=123; preference=space value; ending=%".to_vec();
        store
            .create(
                "cookie:opencode.ai",
                &VaultRecord::new_cookie("operator", payload.clone()),
            )
            .expect("seal cookie record");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "cookie:opencode.ai",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let outcome = surface
            .get(
                78,
                &read_surface::GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(result) = outcome else {
            panic!("a stored cookie must serve through credential.get");
        };
        assert_eq!(
            result.payload, payload,
            "cookie bytes must survive seal and serve"
        );
        assert_eq!(
            result.expires_at_ms, None,
            "cookies carry no declared expiry"
        );
        assert_eq!(result.account_id, None, "cookies do not disclose identity");
        assert_eq!(result.email, None, "cookies do not disclose identity");
        assert_eq!(result.org_name, None, "cookies do not disclose identity");
    }

    /// A legacy malformed row must never become a successful zero-byte credential.
    /// The fixture uses an OAuth-kind record with no refresh state so the current store
    /// can represent the historical bad row without bypassing the new static-write
    /// invariant; removing the read guard makes this test return `Ok([])`.
    #[tokio::test]
    async fn get_quarantines_an_empty_nonrefreshable_record() {
        use credentials_core::store::RecordState;

        let (surface, store, _db, _root) = tmp_surface_with_store(20);
        let mut legacy = VaultRecord::new_oauth(
            "legacy-import",
            "legacy",
            credentials_core::oauth::OAuthCredential {
                access_token: String::new().into(),
                refresh_token: String::new().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                scopes: Vec::new(),
            },
            Vec::new(),
        );
        legacy.refresh_adapter = None;
        legacy.oauth = None;
        store
            .create("oauth:legacy-empty", &legacy)
            .expect("seed representable legacy record");
        let handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:legacy-empty",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        let got = surface
            .get(
                77,
                &read_surface::GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Err { error } = got else {
            panic!("empty legacy payload must not be returned as success");
        };
        assert_eq!(error.code, read_surface::ReadError::Corrupt);
        assert_eq!(error.class, read_surface::ErrorClass::Permanent);
        assert_eq!(
            store.meta("oauth:legacy-empty").expect("meta").state,
            RecordState::Corrupt,
            "the exact inspected version must be quarantined"
        );
    }

    /// A retired credential is not served, but it uses the same consumer-visible
    /// `auth_required` refusal as `needs_reauth`. The distinction is operational state
    /// for the admin surface, not a recovery branch for consumers.
    #[tokio::test]
    async fn retired_reads_use_the_same_auth_required_refusal_as_needs_reauth() {
        let (surface, store, _db, _root) = tmp_surface_with_store(21);
        store
            .create(
                "apikey:retired",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create retired credential");
        store
            .retire_and_revoke_all_audited("apikey:retired", AuditCtx::admin(AuditOp::Invalidate))
            .expect("retire credential");

        let mint_for = |id: &str| {
            let handle = credentials_core::store::mint_handle().expect("mint handle");
            store
                .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
                .expect("store handle");
            handle.raw
        };
        let needs_reauth_handle = mint_for("apikey:dead");
        let retired_handle = mint_for("apikey:retired");

        let needs_reauth = surface
            .get(
                51,
                &read_surface::GetParams {
                    handle: needs_reauth_handle,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Err {
            error: needs_reauth_error,
        } = needs_reauth
        else {
            panic!("needs_reauth credential must refuse reads");
        };

        let retired = surface
            .get(
                52,
                &read_surface::GetParams {
                    handle: retired_handle,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Err {
            error: retired_error,
        } = retired
        else {
            panic!("retired credential must refuse reads");
        };

        assert_eq!(
            needs_reauth_error.code,
            read_surface::ReadError::NeedsReauth
        );
        assert_eq!(
            needs_reauth_error.class,
            read_surface::ErrorClass::AuthRequired
        );
        assert_eq!(retired_error.code, needs_reauth_error.code);
        assert_eq!(retired_error.class, needs_reauth_error.class);
    }

    /// A static record keeps the terminal report-auth-failure behavior: it invalidates
    /// ONLY on 401/403, and ONLY at the record version the consumer was served.
    ///
    /// This is the one read-surface op that MUTATES, and each arm is load-bearing.
    /// Without the accepted arm, an implementation ignoring every report would pass;
    /// without the non-auth-status arm, one invalidating on any status would pass;
    /// without the stale-version arm, one ignoring the version and killing whatever is
    /// current would pass. The three wrong shapes are, respectively: a dead token served
    /// forever, a provider 500 nuking a healthy credential, and a slow consumer's stale
    /// 401 destroying a credential the vault has already repaired.
    #[tokio::test]
    async fn report_auth_failure_invalidates_only_on_auth_status_at_the_served_version() {
        use credentials_core::store::RecordState;

        let (surface, store, _db, _root) = tmp_surface_with_store(31);
        let raw = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &raw.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");
        let handle = raw.raw;

        let state_of = |store: &EncryptedStore| {
            store
                .list_meta()
                .expect("list meta")
                .into_iter()
                .find(|(id, _)| id == "apikey:active")
                .expect("seeded credential is present")
                .1
                .state
        };
        let params = |status: u16, version: u64, reporter_source: Option<&str>| {
            read_surface::ReportAuthFailureParams {
                handle: Some(handle.clone()),
                credential_id: None,
                enrollment_token: None,
                provider_status: status,
                record_version: version,
                reporter_source: reporter_source.map(str::to_owned),
            }
        };

        // A NON-AUTH status must not invalidate: a provider 500 is a hiccup, not a dead
        // credential. It is now REFUSED rather than accepted-and-discarded — the record
        // outcome is the same, and the consumer is told. This assertion used to read
        // `.expect("a non-auth status is accepted")`, which was true and was the defect:
        // a consumer classifying 5xx as a credential death got back success and a mark
        // that did nothing.
        let refusal = surface
            .report_auth_failure(
                7,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params(500, 1, None),
            )
            .await
            .expect_err("a non-auth status is refused, not accepted");
        assert_eq!(
            refusal,
            read_surface::ReadError::ReportStatusNotCredentialDeath,
            "and it refuses with the code that names why"
        );
        assert_eq!(
            state_of(&store),
            RecordState::Active,
            "a 500 must leave the credential serving"
        );

        // A STALE version must be a silent no-op. Bump the record past what our reporter
        // holds, exactly as a refresh would, then report the OLD version.
        store
            .overwrite_unconditional_audited(
                "apikey:active",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k2".to_vec(), None),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("bump the record version");
        surface
            .report_auth_failure(
                7,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params(401, 1, Some("relay_message_parse")),
            )
            .await
            .expect("a stale report is accepted, not errored");
        assert_eq!(
            state_of(&store),
            RecordState::Active,
            "a 401 for a version the vault has moved past must NOT invalidate: that \
             credential was already repaired"
        );
        let events = store.recent_auth_events(10).expect("stale report event");
        assert_eq!(events[0].kind, "consumer_report_latch");
        assert_eq!(
            events[0].reporter_source.as_deref(),
            Some("relay_message_parse")
        );
        assert!(
            !events[0].applied,
            "a state no-op still records a diagnostic observation"
        );

        // THE ACCEPTED ARM. Without it, an implementation that ignored every report
        // satisfies both assertions above.
        surface
            .report_auth_failure(
                7,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &params(401, 2, Some(&"a".repeat(40))),
            )
            .await
            .expect("a current-version 401 is accepted");
        assert_eq!(
            state_of(&store),
            RecordState::NeedsReauth,
            "a 401 at the served version must stop the vault serving that token"
        );
        assert!(
            !store.meta("apikey:active").expect("meta").stale_pending,
            "a non-refreshable record must latch rather than setting a useless stale marker"
        );
        let health = credentials_core::health::VaultHealth::summarize(
            &store.list_meta().expect("list reported credential"),
            0,
            false,
        );
        assert_eq!(
            health.status,
            credentials_core::health::VaultHealthStatus::Degraded,
            "a consumer-discovered failure must remain an alarm, not become retired"
        );
        let events = store.recent_auth_events(10).expect("events");
        assert_eq!(events[0].kind, "consumer_report_latch");
        assert_eq!(events[0].reporter_source.as_deref(), Some("unrecognised"));
        let raw = "a".repeat(40);
        assert!(
            events.iter().all(|event| {
                event.credential_id != raw
                    && event.kind != raw
                    && event.detail.as_deref() != Some(raw.as_str())
                    && event.reporter_source.as_deref() != Some(raw.as_str())
                    && event.principal_kind.as_deref() != Some(raw.as_str())
                    && event.principal_id.as_deref() != Some(raw.as_str())
            }),
            "the raw reporter source must never appear in any string column of \
             auth_events -- not merely mapped out of reporter_source itself, but not \
             displaced into detail or the principal fields either"
        );
        assert!(
            events[0].applied,
            "the current static report must be recorded as applied"
        );

        // An unknown handle gets the same refusal as a revoked one, so a caller cannot
        // use this endpoint to discover which handles exist.
        let unknown = surface
            .report_auth_failure(
                7,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some("ckh_not_a_handle".to_string()),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await;
        assert!(
            matches!(unknown, Err(read_surface::ReadError::NotFound)),
            "an unknown handle must be a uniform not_found, got {unknown:?}"
        );
    }

    /// THE LOAD-BEARING TEST OF THE SCOPED ADDRESS: both addressing forms produce ONE
    /// store outcome.
    ///
    /// Written this way because the failure it guards is not a wrong answer, it is
    /// DRIFT. Two addresses reaching two code paths that each look correct is how one
    /// of them silently stops fencing on version, or stops marking stale, or starts
    /// latching where the other marks -- and nothing fails, because each path has its
    /// own test asserting its own behaviour. Asserting the two outcomes are EQUAL is
    /// the only shape that cannot be satisfied by two correct-looking implementations.
    #[tokio::test]
    async fn a_scoped_report_and_a_handle_report_reach_the_same_store_outcome() {
        use credentials_core::oauth::OAuthCredential;

        // Two identical credentials so each address can be exercised on its own record
        // without the first report changing what the second one sees.
        let (surface, store, _db, _root) = tmp_surface_with_store(191);
        let record = || {
            VaultRecord::new_oauth(
                "stub",
                "stub",
                OAuthCredential {
                    access_token: "live".to_string().into(),
                    refresh_token: "refresh".to_string().into(),
                    expires_at_ms: Some(i64::MAX),
                    token_url: "https://example.invalid/token".into(),
                    client_id: None,
                    client_secret: None,
                    scopes: Vec::new(),
                },
                b"live".to_vec(),
            )
        };
        store
            .create("oauth:twin-handle", &record())
            .expect("create handle-addressed twin");
        store
            .create("oauth:twin-scoped", &record())
            .expect("create scope-addressed twin");

        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:twin-handle",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");
        store
            .create_read_grant_audited(
                "reserved",
                "twin-reporter",
                credentials_core::store::SelectorKind::Exact,
                "oauth:twin-scoped",
                credentials_core::store::GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant read on the scoped twin");
        let principal = subc_protocol::Principal::Reserved {
            module_id: "twin-reporter".into(),
        };

        surface
            .report_auth_failure(
                1,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some(handle.raw),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("handle-addressed report");
        surface
            .report_auth_failure(
                2,
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &read_surface::ReportAuthFailureParams {
                    handle: None,
                    credential_id: Some("oauth:twin-scoped".to_owned()),
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("scope-addressed report");

        let by_handle = store.meta("oauth:twin-handle").expect("handle twin meta");
        let by_scope = store.meta("oauth:twin-scoped").expect("scoped twin meta");
        assert_eq!(
            (by_handle.state, by_handle.record_version),
            (by_scope.state, by_scope.record_version),
            "the two addressing forms must reach one store outcome; if they diverge, one \
             of them has stopped fencing or stopped marking and no single-path test can \
             see it"
        );
    }

    /// A status the contract does not treat as a credential death is REFUSED, and the
    /// two that are stay honoured.
    ///
    /// The refusing half is the new behaviour; the honouring half is what stops a future
    /// tidy-up from collapsing this into "401 only". 403 is genuinely ambiguous across
    /// providers — GitHub uses it for permission refusals on a live token, and xAI has
    /// used it for a real death. Measured on the live store 2026-09-19: of 72 consumer
    /// reports ever taken, exactly one was a real 403, on `oauth:xai`, and it WAS a death
    /// — an operator re-logged in three hours later and it has refreshed cleanly since.
    /// Refusing 403 would fail toward a dead credential that looks healthy.
    #[tokio::test]
    async fn a_report_status_outside_the_contract_is_refused_and_401_403_are_not() {
        let (surface, store, _db, _root) = tmp_surface_with_store(196);
        store
            .create(
                "apikey:status-gate",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create record");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:status-gate",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        let report = |status: u16| {
            let raw = handle.raw.clone();
            let surface = &surface;
            async move {
                surface
                    .report_auth_failure(
                        6,
                        &crate::federation::ingress::ScopedCaller::hand_only(None),
                        &read_surface::ReportAuthFailureParams {
                            handle: Some(raw),
                            credential_id: None,
                            enrollment_token: None,
                            provider_status: status,
                            record_version: 1,
                            reporter_source: None,
                        },
                    )
                    .await
            }
        };

        for status in [429, 402, 500, 200, 404] {
            let refusal = report(status)
                .await
                .expect_err("a status the contract does not treat as a death must refuse");
            assert_eq!(
                refusal,
                read_surface::ReadError::ReportStatusNotCredentialDeath,
                "status {status} must refuse with the naming code, not be accepted and \
                 discarded: a consumer whose classification is wrong learns nothing from \
                 a success that did nothing"
            );
            assert_eq!(
                refusal.class(),
                read_surface::ErrorClass::Permanent,
                "the same status will never become a credential death, so a retry cannot \
                 succeed and the class must say so"
            );
        }

        for status in [401, 403] {
            report(status)
                .await
                .unwrap_or_else(|e| panic!("status {status} must still be honoured, got {e:?}"));
        }
    }

    /// The audit row for a scoped report names the PRINCIPAL, not the route channel.
    ///
    /// This exists because mutation found nothing guarding it: replacing the principal
    /// arm with `conn-N` left the entire suite green. The handle form legitimately
    /// writes `conn-N` -- a handle holder is anonymous by design and the channel number
    /// is all there is -- but a scoped caller's identity is what AUTHORIZED the write,
    /// read one line above by the grant lookup that admitted the call. Writing `conn-N`
    /// there would discard a value already in hand, which is a defect this repo has met
    /// three times (mint rows naming a credential but not which handle, a peer's limiter
    /// holding a principal and writing `conn-N`, a pin recording a slot rather than its
    /// occupant). All three were found by accident, months later, from the outside.
    #[tokio::test]
    async fn a_scoped_report_audits_under_the_principal_not_the_channel() {
        let (surface, store, _db, _root) = tmp_surface_with_store(195);
        store
            .create(
                "apikey:audited-scope",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create record");
        store
            .create_read_grant_audited(
                "reserved",
                "named-reporter",
                credentials_core::store::SelectorKind::Exact,
                "apikey:audited-scope",
                credentials_core::store::GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant read");

        surface
            .report_auth_failure(
                // A channel number that would be unmistakable in the row if it leaked in.
                4242,
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&subc_protocol::Principal::Reserved {
                        module_id: "named-reporter".into(),
                    }))
                    .cloned(),
                ),
                &read_surface::ReportAuthFailureParams {
                    handle: None,
                    credential_id: Some("apikey:audited-scope".to_owned()),
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("scoped report");

        let entry = store
            .read_audit(None)
            .expect("read chain")
            .into_iter()
            .find(|e| {
                e.credential_id.as_deref() == Some("apikey:audited-scope")
                    && e.op == AuditOp::ReportAuthFailure.as_str()
            })
            .expect("the scoped report appended a chain row");
        assert_eq!(
            entry.actor, "named-reporter",
            "a scoped report must be attributable to the principal that authorized it; \
             `conn-4242` here would mean the identity was held and thrown away"
        );
    }

    /// A scoped report at a version the caller was NOT served changes nothing and the
    /// credential keeps serving. The fence is the whole defence against a buggy retry
    /// EVERY SCOPED SURFACE MUST READ THE PRESENTED IDENTITY, AND THIS IS THE TEST THAT
    /// CATCHES THE NEXT ONE THAT DOES NOT.
    ///
    /// The `status` gap survived because the absolute test is blind to it: an
    /// unauthorized scoped call and a surface that CANNOT READ IDENTITY AT ALL return the
    /// same body, so "refuses without a token" passes in both worlds -- and that is the
    /// test anyone writes. Three of six surfaces had the field, three did not, and every
    /// per-surface test was green.
    ///
    /// The property that separates them is DIFFERENTIAL rather than absolute: the same
    /// call, made twice with two identities, must produce two different answers. Where it
    /// does not, either the surface ignores the token or the fixture is wrong, and both
    /// are worth failing on.
    ///
    /// Table-driven on purpose. A judgement per surface is what let three drift; this
    /// fails for a seventh surface the day it is added, without anyone remembering to
    /// think about it.
    ///
    /// The differential is the half that proves the guard READS something. Keep the
    /// absolute arms beside it (`an_enrolled_token_authorizes_scoped_status`), because
    /// those prove the guard EXISTS -- neither direction is sufficient alone. Property
    /// from the opencode seat, after they read the status fix.
    #[tokio::test]
    async fn every_scoped_surface_answers_an_enrolled_token_differently_than_no_token() {
        use base64::Engine as _;

        let (surface, store, _db, _root) = tmp_surface_with_store(164);
        let api_id = "apikey:differential";
        let sign_id = "signing:agent-assertion:differential";
        store
            .create_audited(
                api_id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"material".to_vec(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed api key");
        store
            .create_audited(
                sign_id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().as_bytes().to_vec(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("seed signing key");

        let request_secret = "d1d2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret_hash = credentials_core::enrollment::enrollment_secret_hash(request_secret)
            .expect("hashable secret");
        let request = store
            .propose_enrollment("differential-consumer", &secret_hash)
            .expect("propose");
        store
            .approve_enrollment(&request.request_id, "differential-consumer", "operator")
            .expect("approve");
        let token = match store
            .poll_enrollment(&request.request_id, request_secret)
            .expect("poll")
        {
            credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
            other => panic!("an approved request must poll Approved, got {other:?}"),
        };
        for (selector, operation) in [
            (api_id, GrantOperation::Read),
            (sign_id, GrantOperation::Read),
            (sign_id, GrantOperation::Sign),
        ] {
            store
                .create_read_grant_audited(
                    "enrolled",
                    "differential-consumer",
                    credentials_core::store::SelectorKind::Exact,
                    selector,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .expect("grant");
        }

        let version = store
            .list_meta()
            .expect("meta")
            .into_iter()
            .find(|(id, _)| id == api_id)
            .expect("the seeded api key")
            .1
            .record_version;
        // BOTH WIRE-REACHABLE SHAPES. `admin.principal(channel)` returns `Option`, and the
        // dispatcher passes it straight through -- a channel with no recorded bind arrives
        // as `None`, not as `Direct`. The token path returns before either is read, so the
        // two must behave identically; asserting it is what makes that a property rather
        // than an implementation detail one refactor away from changing.
        for direct in [Some(&subc_protocol::Principal::Direct), None] {
            let caller = federation::ingress::ScopedCaller::hand_only(direct.cloned());
            let direct = &caller;
            // Each arm renders its answer to a string so two identities can be compared
            // without every surface needing a bespoke assertion.
            let mut surfaces: Vec<(&str, String, String)> = Vec::new();

            for (name, tok) in [("with", Some(token.clone())), ("without", None)] {
                let _ = name;
                let _ = tok;
            }

            macro_rules! differential {
                ($label:expr, $call:expr) => {{
                    let with = {
                        let enrollment_token = Some(token.clone());
                        format!("{:?}", $call(enrollment_token).await)
                    };
                    let without = {
                        let enrollment_token: Option<String> = None;
                        format!("{:?}", $call(enrollment_token).await)
                    };
                    surfaces.push(($label, with, without));
                }};
            }

            differential!("credential.get_scoped", |t: Option<String>| {
                let s = &surface;
                async move {
                    match s
                        .get_scoped(
                            direct,
                            &read_surface::GetScopedParams {
                                scope: None,
                                credential_id: api_id.to_owned(),
                                enrollment_token: t,
                                min_ttl_ms: None,
                            },
                        )
                        .await
                    {
                        read_surface::GetOutcome::Ok(r) => format!("ok:{}", r.record_version),
                        read_surface::GetOutcome::Err { error } => format!("err:{:?}", error.code),
                        read_surface::GetOutcome::RemoteErr { error } => format!("err:{error}"),
                    }
                }
            });

            differential!("credential.list_scoped", |t: Option<String>| {
                let s = &surface;
                async move {
                    s.list_scoped(
                        direct,
                        &read_surface::ListScopedParams {
                            enrollment_token: t,
                        },
                    )
                    .map(|r| r.credentials.len())
                }
            });

            differential!("credential.status", |t: Option<String>| {
                let s = &surface;
                async move {
                    let r = s
                        .status(
                            3,
                            direct,
                            &read_surface::StatusParams {
                                handle: None,
                                credential_id: Some(api_id.to_owned()),
                                enrollment_token: t,
                            },
                        )
                        .await;
                    (r.ready, r.credential_id)
                }
            });

            differential!("credential.public_key", |t: Option<String>| {
                let s = &surface;
                async move {
                    s.public_key(
                        4,
                        direct,
                        &read_surface::PublicKeyParams {
                            handle: None,
                            credential_id: Some(sign_id.to_owned()),
                            enrollment_token: t,
                        },
                    )
                    .await
                    .map(|r| r.key_id)
                }
            });

            differential!("credential.sign", |t: Option<String>| {
                let s = &surface;
                async move {
                    s.sign(
                        5,
                        direct,
                        &read_surface::SignParams {
                            handle: None,
                            credential_id: Some(sign_id.to_owned()),
                            payload_b64: base64::engine::general_purpose::STANDARD.encode(b"x"),
                            enrollment_token: t,
                        },
                    )
                    .await
                    .map(|r| r.key_id)
                }
            });

            differential!("credential.report_auth_failure", |t: Option<String>| {
                let s = &surface;
                async move {
                    s.report_auth_failure(
                        6,
                        direct,
                        &read_surface::ReportAuthFailureParams {
                            handle: None,
                            credential_id: Some(api_id.to_owned()),
                            enrollment_token: t,
                            provider_status: 401,
                            record_version: version,
                            reporter_source: None,
                        },
                    )
                    .await
                    .is_ok()
                }
            });

            assert_eq!(
                surfaces.len(),
                6,
                "every scoped surface must be covered; add the new one to this table"
            );
            for (label, with, without) in &surfaces {
                assert_ne!(
                    with, without,
                    "{label} answered a valid enrollment token the same as no token at all, \
                 with bus principal {direct:?}. Either it never reads `enrollment_token` \
                 (the defect this test exists for -- see StatusParams), or the fixture \
                 does not grant it."
                );
            }
        }
    }

    /// AN ENROLLED CONSUMER CAN ASK AFTER A CREDENTIAL IT IS ALREADY ENTITLED TO READ.
    ///
    /// `status` was the ONE scoped surface with no `enrollment_token` field. A
    /// host-launched consumer could enumerate with `list_scoped`, fetch with
    /// `get_scoped` and report a death with `report_auth_failure` -- and could not ask
    /// whether one credential was healthy, because status resolved only the bus
    /// principal, which for that consumer class is always `Direct`.
    ///
    /// The failure was invisible by construction: an unauthorized scoped status returns
    /// the SAME body as a nonexistent credential (the enumeration guard), so a consumer
    /// holding a valid grant and a valid token read `unavailable` and could not tell
    /// that the surface simply had nowhere to put its identity.
    ///
    /// Not a design decision -- the field was added to three of four surfaces as each
    /// one acquired a caller that needed it.
    #[tokio::test]
    async fn an_enrolled_token_authorizes_scoped_status() {
        let (surface, store, _db, _root) = tmp_surface_with_store(163);
        let credential_id = "apikey:enrolled-status";
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"material".to_vec(), None);
        store
            .create_audited(credential_id, &record, AuditCtx::admin(AuditOp::Put))
            .expect("seed");

        let request_secret = "c1c2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret_hash = credentials_core::enrollment::enrollment_secret_hash(request_secret)
            .expect("hashable secret");
        let request = store
            .propose_enrollment("status-consumer", &secret_hash)
            .expect("propose");
        store
            .approve_enrollment(&request.request_id, "status-consumer", "operator")
            .expect("approve");
        let token = match store
            .poll_enrollment(&request.request_id, request_secret)
            .expect("poll")
        {
            credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
            other => panic!("an approved request must poll Approved, got {other:?}"),
        };
        store
            .create_read_grant_audited(
                "enrolled",
                "status-consumer",
                credentials_core::store::SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");

        // The caller arrives as Direct, which is what a host-launched consumer always is.
        let with_token = surface
            .status(
                91,
                &crate::federation::ingress::ScopedCaller::hand_only(Some(
                    subc_protocol::Principal::Direct,
                )),
                &read_surface::StatusParams {
                    handle: None,
                    credential_id: Some(credential_id.to_owned()),
                    enrollment_token: Some(token.clone()),
                },
            )
            .await;
        assert!(
            with_token.ready,
            "a consumer holding a covering grant and a valid token must be able to ask \
             after a credential it may already read; got {with_token:?}"
        );
        assert_eq!(
            with_token.credential_id.as_deref(),
            Some(credential_id),
            "a resolved scoped status echoes the id for binding verification"
        );

        // CONTROL, because 'ready' alone would also pass if the token were ignored and
        // some other path had authorized it: the SAME call without the token must refuse.
        let without_token = surface
            .status(
                92,
                &crate::federation::ingress::ScopedCaller::hand_only(Some(
                    subc_protocol::Principal::Direct,
                )),
                &read_surface::StatusParams {
                    handle: None,
                    credential_id: Some(credential_id.to_owned()),
                    enrollment_token: None,
                },
            )
            .await;
        assert!(
            !without_token.ready && without_token.credential_id.is_none(),
            "without the token the caller is Direct, holds no grant, and must get the \
             uniform unavailable body; got {without_token:?}"
        );
    }

    /// loop killing a token that refreshed while it was failing, so it must hold on the
    /// AN ENROLLED REPORT NAMES THE CONSUMER, NOT THE SOCKET IT ARRIVED ON.
    ///
    /// A host-launched consumer binds as `Direct` and proves who it is with its token, so
    /// reading the bus principal here logged `direct` with NO id for a report that was
    /// authorized as `enrolled:<name>`. An operator asking "who said this credential was
    /// dead" got the transport instead of the caller -- and the first-use path one
    /// function away already records the resolved principal, so the two disagreed.
    ///
    /// Found by the anthropic-auth seat auditing the live seven-leg acceptance, where a
    /// report authorized by `enrolled:acc-probe-consumer` recorded `direct:-`.
    #[tokio::test]
    async fn an_enrolled_report_is_audited_under_the_consumer_not_the_transport() {
        for principal in [
            subc_protocol::Principal::Direct,
            subc_protocol::Principal::Reserved {
                module_id: "ambient-module".into(),
            },
        ] {
            let (surface, store, _db, _root) = tmp_surface_with_store(151);
            let credential_id = "apikey:enrolled-report-attribution";
            let record =
                VaultRecord::new_static(CredentialKind::ApiKey, "test", b"material".to_vec(), None);
            store
                .create_audited(credential_id, &record, AuditCtx::admin(AuditOp::Put))
                .expect("seed");

            let request_secret = "b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
            let secret_hash = credentials_core::enrollment::enrollment_secret_hash(request_secret)
                .expect("hashable secret");
            let request = store
                .propose_enrollment("reporting-consumer", &secret_hash)
                .expect("propose");
            store
                .approve_enrollment(&request.request_id, "reporting-consumer", "operator")
                .expect("approve");
            let token = match store
                .poll_enrollment(&request.request_id, request_secret)
                .expect("poll")
            {
                credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
                other => panic!("an approved request must poll Approved, got {other:?}"),
            };
            store
                .create_read_grant_audited(
                    "enrolled",
                    "reporting-consumer",
                    credentials_core::store::SelectorKind::Exact,
                    credential_id,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .expect("grant");

            let version = store.list_meta().expect("meta")[0].1.record_version;
            surface
                .report_auth_failure(
                    77,
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &read_surface::ReportAuthFailureParams {
                        handle: None,
                        credential_id: Some(credential_id.to_owned()),
                        enrollment_token: Some(token),
                        provider_status: 401,
                        record_version: version,
                        reporter_source: Some("direct".to_owned()),
                    },
                )
                .await
                .expect("an enrolled consumer may report a credential its grant covers");

            let report = store
                .read_audit(None)
                .expect("audit log")
                .into_iter()
                .find(|entry| entry.op == "report_auth_failure")
                .expect("report audit");
            assert_eq!(report.actor, "enrolled:reporting-consumer");
            let event = store
                .recent_auth_events(10)
                .expect("events")
                .into_iter()
                .find(|e| e.credential_id == credential_id && e.principal_kind.is_some())
                .expect("the report must record a principal");
            assert_eq!(
                (
                    event.principal_kind.as_deref(),
                    event.principal_id.as_deref()
                ),
                (Some("enrolled"), Some("reporting-consumer")),
                "the audit row must name the consumer that authorized the report, not the \
             Direct transport it arrived on"
            );
        }
    }

    /// new address exactly as it does on the old one.
    #[tokio::test]
    async fn a_scoped_report_at_a_stale_version_is_a_no_op() {
        use credentials_core::oauth::OAuthCredential;
        use credentials_core::store::RecordState;

        let (surface, store, _db, _root) = tmp_surface_with_store(192);
        store
            .create(
                "oauth:fenced",
                &VaultRecord::new_oauth(
                    "stub",
                    "stub",
                    OAuthCredential {
                        access_token: "live".to_string().into(),
                        refresh_token: "refresh".to_string().into(),
                        expires_at_ms: Some(i64::MAX),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"live".to_vec(),
                ),
            )
            .expect("create record");
        store
            .create_read_grant_audited(
                "reserved",
                "fence-reporter",
                credentials_core::store::SelectorKind::Exact,
                "oauth:fenced",
                credentials_core::store::GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant read");

        surface
            .report_auth_failure(
                3,
                &crate::federation::ingress::ScopedCaller::hand_only(
                    (Some(&subc_protocol::Principal::Reserved {
                        module_id: "fence-reporter".into(),
                    }))
                    .cloned(),
                ),
                &read_surface::ReportAuthFailureParams {
                    handle: None,
                    credential_id: Some("oauth:fenced".to_owned()),
                    enrollment_token: None,
                    provider_status: 401,
                    // The record is at version 1; the caller claims it was served 99.
                    record_version: 99,
                    reporter_source: None,
                },
            )
            .await
            .expect("a stale report is accepted and ignored, never an error");

        // ASSERTED ON stale_pending, NOT ON state, AND THAT IS THE WHOLE TEST.
        //
        // The first version of this asserted `state == Active` and PASSED under a mutant
        // that bypassed the fence entirely -- because an applied report on a refreshable
        // record does not change `state` at all: it sets `stale_pending` and lets the
        // next get do the work. So `state` reads Active in both the fenced and the
        // unfenced world, and the assertion could not fail. Caught by mutation, not by
        // review, and it is the exact defect this repo keeps meeting: an assertion on a
        // value the mechanism does not move.
        let meta = store.meta("oauth:fenced").expect("meta");
        assert!(
            !meta.stale_pending,
            "a report carrying a version the caller was never served must not mark the \
             record stale: that is what stops a buggy retry loop from killing a token \
             that refreshed while it was failing"
        );
        assert_eq!(
            meta.state,
            RecordState::Active,
            "and it must not latch the record either"
        );
        assert_eq!(meta.record_version, 1, "and it must not bump the version");
    }

    /// An unknown credential id and one the caller holds no grant for must be
    /// INDISTINGUISHABLE. Asserted on the error values themselves rather than on both
    /// merely being errors: two different refusals are still two refusals, and the
    /// difference is exactly what turns this surface into an inventory oracle.
    #[tokio::test]
    async fn a_scoped_report_cannot_tell_unknown_from_ungranted() {
        let (surface, store, _db, _root) = tmp_surface_with_store(193);
        store
            .create(
                "apikey:exists-but-ungranted",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .expect("create an ungranted credential");
        let principal = subc_protocol::Principal::Reserved {
            module_id: "no-grants-at-all".into(),
        };
        let mut refusals = Vec::new();
        for id in [
            "apikey:exists-but-ungranted",
            "apikey:no-such-credential-anywhere",
        ] {
            refusals.push(
                surface
                    .report_auth_failure(
                        4,
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned(),
                        ),
                        &read_surface::ReportAuthFailureParams {
                            handle: None,
                            credential_id: Some(id.to_owned()),
                            enrollment_token: None,
                            provider_status: 401,
                            record_version: 1,
                            reporter_source: None,
                        },
                    )
                    .await
                    .expect_err("both must refuse"),
            );
        }
        let (ungranted, unknown) = (refusals[0], refusals[1]);
        assert_eq!(
            format!("{ungranted:?}"),
            format!("{unknown:?}"),
            "an existing-but-ungranted id and a nonexistent one must answer identically; \
             a caller that can tell them apart can enumerate the vault one guess at a time"
        );
    }

    /// Both addresses, and neither, are malformed requests rather than addressing
    /// questions.
    #[tokio::test]
    async fn a_report_supplying_both_addresses_or_neither_is_refused() {
        let (surface, _store, _db, _root) = tmp_surface_with_store(194);
        for (handle, credential_id) in [
            (Some("ckh_whatever".to_owned()), Some("apikey:x".to_owned())),
            (None, None),
        ] {
            surface
                .report_auth_failure(
                    5,
                    &crate::federation::ingress::ScopedCaller::hand_only(None),
                    &read_surface::ReportAuthFailureParams {
                        handle,
                        credential_id,
                        enrollment_token: None,
                        provider_status: 401,
                        record_version: 1,
                        reporter_source: None,
                    },
                )
                .await
                .expect_err("exactly one address, or the request is malformed");
        }
    }

    /// A refreshable report keeps the credential active and schedules its existing
    /// refresh-on-read path instead of terminally latching it.
    #[tokio::test]
    async fn report_auth_failure_marks_a_refreshable_record_stale() {
        use credentials_core::oauth::OAuthCredential;
        use credentials_core::store::RecordState;

        let (surface, store, _db, _root) = tmp_surface_with_store(85);
        store
            .create(
                "oauth:stub",
                &VaultRecord::new_oauth(
                    "stub",
                    "stub",
                    OAuthCredential {
                        access_token: "still-locally-valid".to_string().into(),
                        refresh_token: "refresh".to_string().into(),
                        expires_at_ms: Some(i64::MAX),
                        token_url: "https://example.invalid/token".into(),
                        client_id: None,
                        client_secret: None,
                        scopes: Vec::new(),
                    },
                    b"still-locally-valid".to_vec(),
                ),
            )
            .expect("create refreshable record");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:stub",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        surface
            .report_auth_failure(
                8,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some(handle.raw),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("report succeeds with its existing wire reply");

        let meta = store.meta("oauth:stub").expect("meta");
        assert_eq!(meta.state, RecordState::Active);
        assert!(
            meta.stale_pending,
            "the next get must be driven through refresh"
        );
        assert_eq!(
            meta.record_version, 1,
            "a local stale marker must not move the version"
        );
        let events = store.recent_auth_events(10).expect("events");
        assert_eq!(events[0].kind, "consumer_report_stale");
        assert!(
            events[0].applied,
            "the current refreshable report must apply"
        );
    }

    /// An `oauth:` spelling does not make a static record refreshable. The report first
    /// reaches the ID-derived stale arm, then the engine must use the opened record's
    /// authoritative predicate and terminally latch it rather than serving it again.
    #[tokio::test]
    async fn report_on_a_static_oauth_shaped_id_latches_on_the_next_get() {
        use credentials_core::store::RecordState;

        let (surface, store, _db, _root) = tmp_surface_with_store(86);
        store
            .create(
                "oauth:anthropic",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "put",
                    b"static-key".to_vec(),
                    None,
                ),
            )
            .expect("put static record with oauth-shaped id");
        let handle = credentials_core::store::mint_handle().expect("mint handle");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:anthropic",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("bind handle");

        surface
            .report_auth_failure(
                9,
                &crate::federation::ingress::ScopedCaller::hand_only(None),
                &read_surface::ReportAuthFailureParams {
                    handle: Some(handle.raw.clone()),
                    credential_id: None,
                    enrollment_token: None,
                    provider_status: 401,
                    record_version: 1,
                    reporter_source: None,
                },
            )
            .await
            .expect("report succeeds");
        assert!(
            store.meta("oauth:anthropic").expect("meta").stale_pending,
            "the ID-derived report arm sets the marker before the engine opens the record"
        );

        let result = surface
            .get(
                9,
                &read_surface::GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Err { error } = result else {
            panic!("a reported static record must not be served again");
        };
        assert_eq!(error.code, read_surface::ReadError::NeedsReauth);
        let meta = store.meta("oauth:anthropic").expect("meta");
        assert_eq!(meta.state, RecordState::NeedsReauth);
        let events = store.recent_auth_events(10).expect("events");
        assert_eq!(events[0].kind, "stale_nonrefreshable_latch");
        assert!(
            events[0].applied,
            "the engine backstop must make the terminal transition"
        );
    }

    /// `get_many` serves a batch at the cap and refuses one item past it, WHOLE rather
    /// than truncated. The at-cap arm is what gives the over-cap arm its meaning: a
    /// `get_many` that refused unconditionally would satisfy every over-cap assertion in
    /// this repo, since nothing else calls it with an accepted batch.
    #[tokio::test]
    async fn get_many_serves_at_the_cap_and_refuses_whole_past_it() {
        use crate::limiter::GET_MANY_MAX;

        let (surface, store, _db, _root) = tmp_surface_with_store(24);
        let mut handles = Vec::new();
        for i in 0..GET_MANY_MAX {
            let id = format!("apikey:batch-{i}");
            let payload = format!("secret-{i}").into_bytes();
            store
                .create(
                    &id,
                    &VaultRecord::new_static(
                        credentials_core::record::CredentialKind::ApiKey,
                        "test",
                        payload,
                        None,
                    ),
                )
                .expect("seed batch record");
            let handle = credentials_core::store::mint_handle().expect("mint");
            store
                .put_handle_hash(&handle.hash, &id, AuditCtx::admin(AuditOp::MintHandle))
                .expect("put handle");
            handles.push(handle.raw);
        }
        let params = |raws: &[String]| read_surface::GetManyParams {
            items: raws
                .iter()
                .map(|raw| read_surface::GetParams {
                    handle: raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                })
                .collect(),
        };

        // AT the cap: every item is served, with its own payload — so the batch path
        // works and the refusal below is about the bound, not about get_many at all.
        //
        // WHAT THIS TEST CANNOT PROVE, stated so nobody reads it as covering more: it
        // seeds GET_MANY_MAX handles and asserts against GET_MANY_MAX, so both sides
        // move together and the cap's VALUE is invisible here — measured, widening it
        // to 1000 leaves this green. That is the correct scope for a unit test of the
        // batch path, but it means the value is pinned elsewhere: the e2e arm
        // `real_daemon_over_cap_get_many_is_rejected` sends a literal 9 items over the
        // wire and fails if the cap moves. Deleting that arm would leave the bound
        // unproven while this test stays green.
        let served = surface.get_many(81, &params(&handles)).await;
        assert_eq!(served.len(), GET_MANY_MAX, "a batch at the cap is served");
        for (i, outcome) in served.iter().enumerate() {
            let read_surface::GetOutcome::Ok(result) = outcome else {
                panic!("item {i} must serve at the cap, got {outcome:?}");
            };
            assert_eq!(result.payload, format!("secret-{i}").into_bytes());
        }

        // ONE past the cap: a single refusal for the whole call. A truncating
        // implementation would return GET_MANY_MAX outcomes here instead.
        let mut over = handles.clone();
        over.push(handles[0].clone());
        let refused = surface.get_many(81, &params(&over)).await;
        assert_eq!(refused.len(), 1, "over-cap is refused whole, not truncated");
        let read_surface::GetOutcome::Err { error } = &refused[0] else {
            panic!("over-cap must refuse");
        };
        assert_eq!(error.code, read_surface::ReadError::TooManyItems);
        assert_eq!(error.class, read_surface::ErrorClass::ContextOverflow);
    }

    /// End-to-end: `get` surfaces the provider account identity for a chatgpt:openai
    /// record, parsed LIVE from the served access token's claim, and returns None for a
    /// record whose provider has no account claim (here an api-key with no adapter). This
    /// is the vault leg of account-scoped routing: the consumer joins (handle,
    /// record_version) -> account_id on this field. Non-vacuous — a real seeded oauth
    /// record flows through the real ReadSurface::get path, and the negative arm proves
    /// the field is not unconditionally populated.
    #[tokio::test]
    async fn get_surfaces_account_id_for_chatgpt_openai_and_none_otherwise() {
        use credentials_core::oauth::OAuthCredential;

        let (surface, store, _db, _root) = tmp_surface_with_store(21);

        // A faithful OpenAI access-token JWT carrying the nested claim path
        // "https://api.openai.com/auth"."chatgpt_account_id" = "acct-e2e-7". Unsigned
        // (claims decoding never verifies the signature; transport is the trust anchor).
        let access_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.\
             eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdC1lMmUtNyJ9fQ.\
             sig";
        let oauth = OAuthCredential {
            access_token: access_jwt.to_string().into(),
            refresh_token: "ref".to_string().into(),
            // Far-future expiry so the record is not stale and `get` serves it as-is
            // (no refresh, no network) — isolating the account_id surfacing.
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://auth.openai.com/oauth/token".to_string(),
            client_id: Some("app_x".to_string()),
            client_secret: None,
            scopes: Vec::new(),
        };
        let record =
            VaultRecord::new_oauth("login", "openai", oauth, access_jwt.as_bytes().to_vec());
        store
            .create("chatgpt:openai", &record)
            .expect("create chatgpt record");
        let oauth_handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &oauth_handle.hash,
                "chatgpt:openai",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put oauth handle");

        // A handle for the seeded api-key record (no adapter → no account claim).
        let apikey_handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &apikey_handle.hash,
                "apikey:active",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put apikey handle");

        let got = surface
            .get(
                1,
                &read_surface::GetParams {
                    handle: oauth_handle.raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(result) = got else {
            panic!("expected an Ok get for the chatgpt:openai handle");
        };
        assert_eq!(
            result.account_id.as_deref(),
            Some("acct-e2e-7"),
            "get must surface the ChatGPT account id parsed from the served access token"
        );

        let got_apikey = surface
            .get(
                1,
                &read_surface::GetParams {
                    handle: apikey_handle.raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(apikey_result) = got_apikey else {
            panic!("expected an Ok get for the api-key handle");
        };
        assert_eq!(
            apikey_result.account_id, None,
            "a record with no account-claim provider must not carry an account_id"
        );
    }

    /// End-to-end: `get` serves stored login-time identity (email + org_name +
    /// account_id fallback) for an opaque-token provider (anthropic), and serves NO
    /// identity fields for a pre-identity record (the additive-schema arm: old
    /// records decode with an empty identity and the wire omits the fields). This is
    /// the QTA display-label leg: email must ride WITH account_id, both from the
    /// stored identity, because an opaque access token has no live-parse path.
    #[tokio::test]
    async fn get_serves_stored_identity_for_anthropic_and_none_for_legacy_records() {
        use credentials_core::oauth::OAuthCredential;
        use credentials_core::record::RecordIdentity;

        let (surface, store, _db, _root) = tmp_surface_with_store(22);

        let oauth = OAuthCredential {
            // Opaque (non-JWT) access token — the live claim parse yields nothing,
            // so any served identity provably comes from the stored RecordIdentity.
            access_token: "sk-ant-oat01-opaque".to_string().into(),
            refresh_token: "ref".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://api.anthropic.com/v1/oauth/token".to_string(),
            client_id: Some("client".to_string()),
            client_secret: None,
            scopes: Vec::new(),
        };
        let record = VaultRecord::new_oauth(
            "login",
            "anthropic",
            oauth.clone(),
            b"sk-ant-oat01-opaque".to_vec(),
        )
        .with_identity(RecordIdentity {
            account_id: Some("anthropic-acct-uuid".to_string()),
            email: Some("op@example.com".to_string()),
            org_name: Some("op@example.com's Organization".to_string()),
        });
        store
            .create("oauth:anthropic:work", &record)
            .expect("create labeled anthropic record");
        let handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:anthropic:work",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put handle");

        // A legacy-shaped record with NO identity (pre-identity mint).
        let legacy = VaultRecord::new_oauth("login", "anthropic", oauth, b"tok".to_vec());
        store
            .create("oauth:anthropic", &legacy)
            .expect("create legacy record");
        let legacy_handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &legacy_handle.hash,
                "oauth:anthropic",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("put legacy handle");

        let got = surface
            .get(
                1,
                &read_surface::GetParams {
                    handle: handle.raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(result) = got else {
            panic!("expected an Ok get for the labeled anthropic handle");
        };
        assert_eq!(result.email.as_deref(), Some("op@example.com"));
        assert_eq!(
            result.org_name.as_deref(),
            Some("op@example.com's Organization")
        );
        assert_eq!(
            result.account_id.as_deref(),
            Some("anthropic-acct-uuid"),
            "account_id must fall back to stored identity for opaque tokens \
             (QTA invariant: email never ships without account_id)"
        );

        let got_legacy = surface
            .get(
                1,
                &read_surface::GetParams {
                    handle: legacy_handle.raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let read_surface::GetOutcome::Ok(legacy_result) = got_legacy else {
            panic!("expected an Ok get for the legacy handle");
        };
        assert_eq!(legacy_result.email, None);
        assert_eq!(legacy_result.org_name, None);
        assert_eq!(legacy_result.account_id, None);
    }

    #[tokio::test]
    async fn get_serves_identity_attached_after_an_oauth_record_was_created() {
        use credentials_core::oauth::OAuthCredential;
        use credentials_core::record::RecordIdentity;

        let (surface, store, _db, _root) = tmp_surface_with_store(31);
        let oauth = OAuthCredential {
            access_token: "opaque-access".to_string().into(),
            refresh_token: "refresh-secret".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://example.invalid/token".to_string(),
            client_id: None,
            client_secret: None,
            scopes: Vec::new(),
        };
        store
            .create(
                "oauth:anthropic:late-labelled",
                &VaultRecord::new_oauth("import", "anthropic", oauth, b"opaque-access".to_vec()),
            )
            .expect("create OAuth record");
        let handle = credentials_core::store::mint_handle().expect("mint");
        store
            .put_handle_hash(
                &handle.hash,
                "oauth:anthropic:late-labelled",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .expect("store handle");
        store
            .set_identity_audited(
                "oauth:anthropic:late-labelled",
                RecordIdentity {
                    account_id: Some("acct-late".to_string()),
                    email: None,
                    org_name: None,
                },
                AuditCtx::admin(AuditOp::SetIdentity),
            )
            .expect("set identity");

        let read_surface::GetOutcome::Ok(result) = surface
            .get(
                1,
                &read_surface::GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await
        else {
            panic!("expected a served OAuth record");
        };
        assert_eq!(result.account_id.as_deref(), Some("acct-late"));
    }

    /// `wrap_result` is the single seam that produces the route reply envelope
    /// `{"result": ...}`. Every route op must go through it so a future envelope change
    /// moves every operation at once instead of silently leaving some ops on the old
    /// shape (a partially-applied wire change fails per-operation and looks like a
    /// consumer bug).
    ///
    /// This is a source-level guard, not a behaviour test: it scans the file text and
    /// asserts the wrapper literal appears exactly once — inside `wrap_result` itself.
    ///
    /// What it proves: no site hand-rolls the wrapper literal form (the `json!` macro
    /// with a single `result` key).
    /// What it CANNOT prove: a site that builds the same JSON by another route — a
    /// `Map::insert`, a different macro, or differing whitespace — would pass this scan
    /// while still bypassing the seam. A green run here is evidence the literal form is
    /// gone, not proof that every reply is wrapped.
    ///
    /// The positive control is load-bearing: an all-absent scan is the most convincing
    /// vacuous pass there is (a wrong path, a renamed file, or a broken matcher all
    /// report clean). Asserting a string we KNOW is present (`fn wrap_result`) is found
    /// by the same scan makes the absence assertion mean something.
    #[test]
    fn wrap_result_is_the_only_route_reply_wrapper() {
        let source = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"));

        let wrapper_literal = "json!({ \"result\":";
        let occurrences = source.matches(wrapper_literal).count();
        assert_eq!(
            occurrences, 1,
            "the `json!({{ \"result\": ... }})` wrapper literal must appear exactly once, \
             inside `wrap_result` itself; found {occurrences}. Route every reply through \
             `wrap_result` so the envelope has a single seam."
        );

        // Positive control, and what it actually guards is NARROWER than the usual
        // formulation: `include_str!` resolves at COMPILE time, so a wrong path or a
        // renamed file is a build error rather than a clean-reporting empty scan. The
        // hazard those words describe cannot reach runtime here.
        //
        // What it does catch is the scan's PREMISE moving: rename or delete
        // `wrap_result` and the absence assertion above starts passing for the wrong
        // reason -- zero hand-rolled wrappers because the seam itself is gone. The
        // control turns that into a failure that says so.
        //
        // Built by concatenation on purpose, though note this test's own NAME contains
        // the same substring, so the control is not fully self-exclusive. Kept anyway:
        // it is honest about the premise check, and the alternative (renaming the test
        // to dodge its own scan) trades a clearer name for a weaker one.
        let control = format!("fn {}", "wrap_result");
        assert!(
            source.contains(&control),
            "positive control failed: the scan could not find `fn wrap_result` in the \
             source it read; the absence assertion above is therefore meaningless"
        );
    }

    /// AN ENROLLMENT EVENT NAMES THE BUS IDENTITY THAT SENT IT.
    ///
    /// Every other `auth_events` kind records its caller; enrollment was the exception,
    /// writing NULL for both principal columns. Seven proposals for an already-enrolled
    /// name arrived at this vault overnight and nothing could say whether a supervised
    /// module or something running beside one had sent them.
    ///
    /// Drives the real read surface with two different principals so the recorded value
    /// has to come from the caller rather than from a constant; a store call that ignored
    /// its argument would write the same pair for both.
    #[tokio::test]
    async fn enrollment_events_record_the_bus_principal_that_sent_them() {
        let (surface, _store, db_path, _root) = tmp_surface_with_store(164);
        let secret = "d1d2d3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret_hash =
            credentials_core::enrollment::enrollment_secret_hash(secret).expect("hashable secret");

        let reserved = subc_protocol::Principal::Reserved {
            module_id: "a-supervised-module".into(),
        };
        let proposal = surface
            .enroll_propose(
                Some(&reserved),
                &read_surface::EnrollProposeParams {
                    proposed_name: "attributed-consumer".into(),
                    request_secret_hash: secret_hash,
                    display_name: None,
                    requested_grants: None,
                },
            )
            .expect("propose");
        let wrong = "0000000000000000000000000000000000000000000000000000000000000001";
        let refused = surface.enroll_poll(
            Some(&subc_protocol::Principal::Direct),
            &read_surface::EnrollPollParams {
                request_id: proposal.request_id,
                request_secret: wrong.into(),
            },
        );
        assert!(refused.is_err(), "a wrong secret must be refused");

        // A raw read, because the module crate cannot reach core's test-only accessor.
        let conn = rusqlite::Connection::open(&db_path).expect("open raw db");
        let mut stmt = conn
            .prepare(
                "SELECT credential_id, detail, principal_kind, principal_id FROM auth_events \
                 WHERE kind = 'enrollment' ORDER BY seq",
            )
            .expect("prepare");
        let rows: Vec<(String, String, Option<String>, Option<String>)> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(
            rows,
            vec![
                (
                    "auth.enroll_propose".to_owned(),
                    "accepted".to_owned(),
                    Some("reserved".to_owned()),
                    Some("a-supervised-module".to_owned()),
                ),
                (
                    "auth.enroll_poll".to_owned(),
                    "not_found".to_owned(),
                    Some("direct".to_owned()),
                    None,
                ),
            ],
            "each enrollment event must carry the principal of the call that wrote it"
        );
    }

    include!("../tests/support/daemon_regressions.rs");

    #[test]
    fn corrupt_kem_diagnostic_never_prints_payload() {
        const CHILD: &str = "CK_TEST_CORRUPT_KEM_DIAGNOSTIC";
        const MARKER: &str = "SYNTHETIC_PRIVATE_PAYLOAD_MARKER";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::corrupt_kem_diagnostic_never_prints_payload",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "diagnostic child failed");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                stderr.matches("kem credential").count(),
                3,
                "the corrupt-key diagnostic must run"
            );
            for captured in [&stdout, &stderr] {
                assert!(
                    !captured.contains(MARKER),
                    "stored payload reached captured output"
                );
                assert!(
                    !captured.contains('\u{1b}'),
                    "stored control character reached captured output"
                );
            }
            return;
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (surface, _admin, store) = scoped_rig(91);
            let id = "kem:corrupt:diagnostic";
            store
                .create_read_grant_audited(
                    "reserved",
                    "entorhinal",
                    SelectorKind::Exact,
                    id,
                    GrantOperation::Open,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
            let params = serde_json::from_value(json!({
                "credential_id":id, "enc_b64":"", "ciphertext_b64":"", "info_b64":"", "aad_b64":""
            }))
            .unwrap();
            for payload in [
                format!("-----BEGIN {MARKER}\u{1b}[31m\tPRIVATE KEY-----\nbody").into_bytes(),
                format!("-----BEGIN PRIVATE KEY-----\n{MARKER}\n-----END PRIVATE KEY-----")
                    .into_bytes(),
                [MARKER.as_bytes(), &[0xff]].concat(),
            ] {
                store
                    .create(
                        id,
                        &VaultRecord::new_static(CredentialKind::KemKey, "test", payload, None),
                    )
                    .unwrap();
                assert_eq!(
                    surface
                        .open(
                            77,
                            &crate::federation::ingress::ScopedCaller::hand_only(
                                (Some(&reserved("entorhinal"))).cloned()
                            ),
                            &params
                        )
                        .await
                        .err(),
                    Some(read_surface::ReadError::OpenFailed)
                );
                store
                    .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
            }
        });
    }

    #[test]
    fn architecture_distinguishes_envelope_binding_from_record_freshness() {
        let architecture = include_str!("../../../docs/architecture.md");
        let architecture = architecture
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!architecture.contains("rolled back to an earlier version of itself"));
        assert!(architecture.contains("does not independently detect restoring older ciphertext"));
        assert!(architecture.contains("matching identity and version"));
        assert!(architecture.contains("not a general record-freshness guarantee"));
    }

    /// EVERY LINE THIS DAEMON CAN WRITE, ENUMERATED -- so a new one needs a reviewer.
    ///
    /// The read surface is anonymous and its callers carry bearer material: capability
    /// handles, enrollment tokens, and credential ids that are not secrets but are what an
    /// attacker would enumerate. A log line is DURABLE once written to disk (a dated
    /// segment on disk, fourteen days by default), so a formatting mistake that used to be
    /// ephemeral stderr is now a file. The fleet redactor catches credential SHAPES; it
    /// cannot catch a handle that has been truncated, a token in an unfamiliar encoding,
    /// or an id that is sensitive only because of where it appeared.
    ///
    /// So the policy is structural rather than filter-based: ordinary consumer bytes
    /// never reach a log line. Exceptions record a bounded, escaped credential id
    /// for a corrupt stored KEM payload or an unmapped subscription plan, so operators
    /// can repair the record or update the pricing map without exposing private bytes.
    /// The sites are:
    ///
    ///   println!  `--version`, before any connection exists
    ///   println!  constant `--help` usage, before any connection exists
    ///   println!  `--manifest`: the registration manifest JSON (module id, operation
    ///             names and titles), before any connection exists; no store is read
    ///   writeln!  startup thread protection failed; reports only the OS error
    ///   eprintln! launch refusal: the offending argument text and fixed usage words
    ///             only, before any connection exists; never store or secret bytes
    ///   eprintln! the logger failed to install (no request has been read yet)
    ///   eprintln! a corrupt KEM record's capped escaped id and fixed text only
    ///   warn!     route-epoch drop: frame-header integers and a value this module chose
    ///   warn!     undecodable channel-0 request: fixed text only, no body or decode error
    ///   warn!     route bind refused under a flow scope: fixed text and the daemon-chosen
    ///             route channel number, never the stamp, its flow id, or the principal
    ///   warn!     invalid peer build on route bind: fixed text and route channel only,
    ///             once per bind, never the supplied build value or phone fingerprint
    ///   info!     phone route bound: route_channel and production_build boolean only,
    ///             once per bind, never the phone-identifying route label or fingerprint
    ///   warn!     engram-catalog.json could not be written: fixed text and the io error
    ///             KIND only (never its message, which can carry a path)
    ///   warn!     recovery maintenance failed: fixed operator advice for the failure class,
    ///             never a key, file path or underlying error
    ///   warn!     obsolete recovery wraps could not be pruned: fixed text only
    ///   warn!     permanent account exchange failure: fixed text only, never the JWT,
    ///             challenge, upstream body or signer material
    ///   info!     admitted development desktop approval (including `policy.approve_action`):
    ///             fixed text only, no ids
    ///   warn!     a plugin's last-use time could not be recorded: fixed text only, never
    ///             the enrollment token, consumer name or store error
    ///   warn/debug! hub login reconciliation: fixed text and home/row ids only,
    ///               never a login value, condition or underlying error
    ///   warn!     manifest activation downgrade: member id and two version integers,
    ///             never manifest bytes, hashes or the caller's reason
    ///   warn!     unmapped subscription plan: bounded escaped credential id and raw
    ///             provider plan, plus the fixed provider family; never token fields
    ///   warn/info! OAuth refresh failure and recovery in the core engine: bounded escaped
    ///             credential id, fixed error kind or duration and attempt count only
    ///   warn!     login-sharing config: path and resolver-redacted location/reason,
    ///             or fixed apply-failure text; never config bytes or parser messages
    ///   warn!     daemon lacks the config gate: fixed text only; no setting names or values
    ///   warn!     config delivery did not complete: fixed refusal code only; never
    ///             daemon error details, config bytes, or setting names or values
    ///   warn!     organization probe failure: bounded escaped credential id, optional
    ///             status and a fixed reason; never any header, response body or error text
    ///   warn!     skipped declaration: module id and digest from the daemon's bind attestation, fixed reasons and indices; never entry values, grants_json or request fields
    ///   warn!     declaration persistence failure: module id and digest from the daemon's bind attestation and fixed text; never entry values, grants_json or request fields
    ///   warn!     invalid settings references: module id, approved generation and
    ///             fixed text only; never reference values
    ///   warn!     settings reference persistence failure: module id and approved
    ///             generation only; never reference values or store error details
    ///   warn!     incomplete declared inventory: fixed text only; no module id, digest, entry values, grants_json or request fields
    ///   warn!     fleet removal persistence failure: fixed retry text only, never
    ///             member ids, removal ids, wraps or error details
    ///   warn!     Callosum self member mismatch: fixed text only, never either member id
    ///   warn!     fleet refusal: canonical operation, code and class only, with fixed
    ///             text distinguishing an operation refusal from a batch item refusal
    ///   info!     hub sharing off on the legacy launch path: fixed text only
    ///   warn/info! hub connection: missing ck-bus grant, or hub unavailable and
    ///             retrying; fixed text only, never credential or connection details
    ///   info!     hub change queued publication of login lists and the local report:
    ///             fixed text and hub generation only
    ///   warn!     hub login value over its size or generation limit, or unsealable:
    ///             fixed text, member id and a limit boolean; never the value
    ///   warn!     hub manifest report persistence, admission reconcile or activation
    ///             write failure: fixed text and member id only; never report bytes
    ///   warn!     unverified recovery key fingerprint: a validated box id, if available,
    ///             and a fixed reason; never the fingerprint or the signed bytes
    ///   warn!     hub value older than the one already accepted, or newer than the
    ///             local store (login list or manifest report): fixed text, member or
    ///             home id and generation/sequence integers only; never the value
    ///   warn!     hub login pairing removal failed: fixed retry text only
    ///   error!    hub login writer for a recipient stopped and restarted: fixed text
    ///             and member id only
    ///   info!     login-sharing config apply recovered: path and fixed text only
    ///   debug!    building a paired computer's GitHub-manifest change notice timed
    ///             out or failed: fixed text and member id only, never the notice or
    ///             its error
    ///
    /// `policy.request_action` and `credential.policy_token` have no log sites. Phone
    /// approvals have no operation-specific logs; `policy.approve_action` uses the
    /// same fixed admission message as other approvals on the development desktop.
    /// GitHub repository access warns on a malformed outbound request (code and
    /// status only) or a rejected clone token (code, installation id, validated
    /// repository name only). Neither site includes the relay body or token.
    ///
    /// The count makes a new site impossible to add without editing this test, which puts
    /// the question in front of whoever does it. The count alone cannot see what an
    /// EXISTING site logs, so the test also reads every site's arguments and refuses any
    /// that call `.expose(`: a `Secret` can be read only through `expose()`, so that is
    /// the one shape every secret read must take. Covers the fleet boundary and sharing
    /// reconciler as well as the read, admin and agent-secret source files. The phone,
    /// secret sender and fleet boundary each pin the scanned file's identity and
    /// verify that a planted secret read is detected.
    ///
    /// Patterns are built by concatenation so this test's own text is not counted, and
    /// `println!` is counted net of `eprintln!` because one contains the other.
    #[test]
    fn every_daemon_output_site_is_enumerated() {
        let request_action = include_str!("broker_action.rs");
        let policy_token = include_str!("policy_token.rs");
        let hub_tasks = include_str!("federation/hub_tasks.rs");
        let hub_recovery_key = include_str!("federation/hub_recovery_key.rs");
        let recovery_create = include_str!("recovery_create_route.rs");
        let login_daemon = include_str!("login_daemon.rs");
        let login_shared = include_str!("login_shared.rs");
        let operator_admission = include_str!("operator_admission.rs");
        let github_installations = include_str!("github_installations.rs");
        let config_gate = include_str!("config_gate.rs");
        let sources = [
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/read_surface.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/admin_surface.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/limiter.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/watch_scoped.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/account_token_mint.rs"
            )),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/secret_phone.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/secret_use.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/connectors.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/hub_member_watcher.rs"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/manifest_active_report.rs"
            )),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/manifest.rs")),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/plan_warnings.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/login_sharing.rs"
            )),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/fleet_ops.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/sharing.rs"
            )),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/module_secret.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/hub_nats.rs"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/hub_home_writer.rs"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/hub_manifest_reporter.rs"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/federation/hub_manifest_collector.rs"
            )),
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/account_token.rs")),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/github_app_admin.rs"
            )),
            request_action,
            policy_token,
            hub_tasks,
            include_str!("org_learner.rs"),
            login_daemon,
            login_shared,
            operator_admission,
            include_str!("plugin_reads.rs"),
            github_installations,
            config_gate,
            hub_recovery_key,
            recovery_create,
        ];
        let count = |shape: &str| -> usize {
            let pattern = format!("{shape}{}", "!(");
            sources.iter().map(|s| s.matches(&pattern).count()).sum()
        };
        let eprintln = count("eprintln");
        let println = count("println") - eprintln;
        let writeln = count("writeln");
        let tracing: usize = ["trace", "debug", "info", "warn", "error"]
            .iter()
            .map(|level| count(level))
            .sum();
        let other = count("print") + count("eprint") + count("dbg");

        let observed = (println, eprintln, writeln, tracing, other);
        assert_eq!(
            observed,
            (3, 3, 1, 49, 0),
            "the daemon's output sites changed (println, eprintln, writeln, tracing, other). Before \
             updating this count, confirm the new site logs no secret and bounds any \
             request field -- then add it to the list in \
             this test's doc comment. Log lines are durable files since fleet-logging r2."
        );

        // Positive control: the one route-path line must be FOUND by the same scan, or a
        // broken pattern would report every count as zero and read as "no new sites".
        assert!(
            sources[0].contains("route-epoch drop"),
            "positive control failed: the scan could not see the route-epoch drop line"
        );

        // WHAT each site logs: no argument may read a secret.
        let shapes = [
            "println", "eprintln", "writeln", "trace", "debug", "info", "warn", "error",
        ];
        assert_eq!(
            output_site_arguments(recovery_create, &shapes),
            vec![(
                "warn".into(),
                "target: \"claustrum.recovery\", \"could not prune obsolete recovery wraps\""
                    .into()
            )]
        );
        assert_eq!(
            output_site_arguments(hub_recovery_key, &shapes),
            vec![(
                "warn".into(),
                "target: \"federation\", box_id = logged_box.as_deref(), reason, \"unverified hub recovery key fingerprint ignored\"".into()
            )]
        );
        assert_eq!(
            output_site_arguments(config_gate, &shapes),
            vec![(
                "warn".into(),
                "target: \"federation\", %code, \"config gate did not complete delivery\"".into()
            )]
        );
        assert_eq!(
            output_site_arguments(sources[0], &shapes)
                .into_iter()
                .filter(|(_, args)| args.contains("daemon does not support config.gate"))
                .collect::<Vec<_>>(),
            vec![(
                "warn".into(),
                "target: \"federation\", \"daemon does not support config.gate; recorded safety settings retained\"".into()
            )]
        );
        for (source, marker) in [
            (login_daemon, "fn complete_claimed("),
            (login_shared, "fn probe_api_key("),
            (operator_admission, "fn execute_operator_op("),
        ] {
            assert!(
                source.contains(marker),
                "the daemon output pin must scan {marker}"
            );
            assert!(output_site_arguments(source, &shapes).is_empty());
            let planted = format!(
                "{source}\n{}{}",
                "tracing::warn", "!(diagnostic = SENTINEL);"
            );
            assert!(!output_site_arguments(&planted, &shapes).is_empty());
        }
        let account_sites = output_site_arguments(sources[5], &shapes);
        assert_eq!(output_site_arguments(github_installations, &shapes).into_iter().map(|(level, args)| (level, args.split_whitespace().collect::<Vec<_>>().join(" "))).collect::<Vec<_>>(), vec![
            ("warn".into(), "code = \"invalid_request\", status, \"GitHub relay refused the vault's request\"".into()),
            ("warn".into(), "code = \"scope_mismatch\", installation_id = params.installation_id.get(), repository = %params.repository, \"GitHub relay returned an unusable clone token\",".into()),
        ]);
        assert_eq!(
            output_site_arguments(hub_tasks, &shapes),
            vec![(
                "info".into(),
                "target: \"federation\", generation, \"new hub id recorded; queued vault re-seed\""
                    .into()
            )]
        );
        assert_eq!(
            output_site_arguments(sources[6], &shapes),
            vec![(
                "info".into(),
                "target: \"approvals\", \"admitted development desktop approval\"".into()
            )]
        );
        for (source, op) in [
            (request_action, "policy.request_action"),
            (policy_token, "credential.policy_token"),
        ] {
            assert!(
                source.contains(&format!("\"{op}\"")),
                "missing source for {op}"
            );
            assert!(
                output_site_arguments(source, &shapes).is_empty(),
                "{op} must not log request or reply data"
            );
        }
        assert_eq!(
            output_site_arguments(sources[14], &shapes),
            vec![(
                "warn".into(),
                "target: \"fleet\", %op, %code, class = %error.class(), \"{message}\"".into(),
            )]
        );
        assert_eq!(output_site_arguments(sources[15], &shapes), vec![
            ("info".into(), "target: \"federation\", \"vault sharing snapshot reconciliation recovered\"".into()),
            ("warn".into(), "target: \"federation\", \"Callosum self member differs from the vault setting; keeping the stored member\"".into()),
            ("warn".into(), "target: \"federation\", \"fleet removals not recorded; retrying\"".into()),
            ("warn".into(), "target: \"federation\", %error, \"vault sharing unchanged until Callosum supplies a valid snapshot\"".into()),
        ]);
        assert_eq!(output_site_arguments(sources[13], &shapes).into_iter().map(|(level, args)| (level, args.split_whitespace().collect::<Vec<_>>().join(" "))).collect::<Vec<_>>(), vec![
            ("info".into(), "target: \"federation\", path = %self.path.display(), \"login sharing configuration apply recovered\"".into()),
            ("warn".into(), "target: \"federation\", path = %self.path.display(), %reason, \"invalid login sharing configuration; applied value retained or off at startup\"".into()),
            ("warn".into(), "target: \"federation\", path = %self.path.display(), \"login sharing configuration apply failed; retrying\"".into()),
        ]);

        // The core engine also runs inside the daemon. Pin its tracing sites without
        // counting its existing stderr output as daemon tracing output.
        let engine = include_str!("../../credentials-core/src/engine.rs");
        let refresh_sites = |source| {
            output_site_arguments(source, &["trace", "debug", "info", "warn", "error"])
                .into_iter()
                .map(|(level, args)| (level, args.split_whitespace().collect::<Vec<_>>().join(" ")))
                .collect::<Vec<_>>()
        };
        let expected = vec![
            ("info".into(), "target: \"claustrum.refresh\", credential_id = %credential_id, duration_ms, attempts = outage.attempts, \"credential refresh recovered\"".into()),
            ("warn".into(), "target: \"claustrum.refresh\", credential_id = %credential_id, error_kind, \"credential refresh started failing\"".into()),
        ];
        let secret_read = format!("{}{}", ".expose", "(");
        let sites = refresh_sites(engine);
        assert!(
            sites.iter().all(|(_, args)| !args.contains(&secret_read)),
            "refresh logs read a secret"
        );
        assert_eq!(sites, expected);
        let with_token = engine.replacen(
            "attempts = outage.attempts,",
            &format!("attempts = outage.attempts, token = ?new_record.payload{secret_read}),"),
            1,
        );
        let planted_sites = refresh_sites(&with_token);
        assert!(
            planted_sites
                .iter()
                .any(|(_, args)| args.contains(&secret_read)),
            "control: a token field planted in the recovery log was not detected"
        );
        assert_ne!(
            planted_sites, expected,
            "control: the recovery log no longer pins its fields"
        );
        // Pin every argument, not just secret reads: a token field must fail even
        // when its value was prepared outside the logging macro.
        let plan_sites: Vec<_> = output_site_arguments(sources[12], &shapes)
            .into_iter()
            .map(|(level, args)| (level, args.split_whitespace().collect::<Vec<_>>().join(" ")))
            .collect();
        assert_eq!(plan_sites, vec![("warn".into(), "target: \"claustrum.plan\", credential_id = %credential_id, provider = observation.provider, raw = %raw, \"provider reported a plan the vault cannot map\"".into())]);
        assert_eq!(output_site_arguments(sources[10], &shapes).into_iter().map(|(level, args)| (level, args.split_whitespace().collect::<Vec<_>>().join(" "))).collect::<Vec<_>>(), vec![("warn".into(), "member_id, reported = lower.reported, active = lower.active, \"lower manifest version reported\"".into())]);
        assert_eq!(output_site_arguments(sources[9], &shapes), vec![
            ("debug".into(), "target: \"federation\", home = %aad.home, %id, \"hub login row rejected; existing row unchanged\"".into()),
            ("warn".into(), "target: \"federation\", \"hub login pairing removal failed; retrying\"".into()),
            ("warn".into(), "target: \"federation\", %home, \"hub login pairing removal failed; retrying\"".into()),
            ("warn".into(), "target: \"federation\", %home, generation = generation.get(), accepted = state.generation.get(), \"hub login list older than the accepted one; dropped\"".into()),
            ("warn".into(), "target: \"federation\", %home, \"hub login apply failed; retrying\"".into()),
        ]);
        assert_eq!(account_sites, vec![("warn".into(), "\"account worker exchange refused permanently; signer or contract vector may be wrong\"".into())]);
        assert_eq!(
            output_site_arguments(include_str!("plugin_reads.rs"), &shapes),
            vec![(
                "warn".into(),
                "target: \"enrollment\", \"plugin last-use time not recorded\"".into()
            )]
        );
        let mut sites = 0;
        for source in sources {
            for (call, args) in output_site_arguments(source, &shapes) {
                sites += 1;
                assert!(
                    !args.contains(&format!("{}{}", ".expose", "(")),
                    "a daemon output site reads a secret: {call}!({args})"
                );
            }
        }
        // The argument reader must see exactly the sites the count saw, or it could be
        // passing because it read nothing. `println!` sites include `eprintln!` ones here,
        // so the total is the sum of the per-shape counts above.
        assert_eq!(
            sites,
            println + eprintln + writeln + tracing,
            "control: the argument reader missed output sites the count found"
        );
        // And it must flag a planted read, so a reader that never matches cannot pass.
        let planted = format!(
            "{}{}{}",
            "eprintln", "!(\"x {}\", record.payload.expose", "());"
        );
        let flagged = output_site_arguments(&planted, &shapes)
            .into_iter()
            .any(|(_, args)| args.contains(&format!("{}{}", ".expose", "(")));
        assert!(flagged, "control: a planted secret read was not flagged");

        // The agent-secret daemon files are new, so each one gets its own controls: its
        // slot must hold that file (its module doc line is found there), and the same
        // planted secret read appended to that file's own text must be flagged. Without
        // these a mis-pointed include could scan another file twice and still pass.
        for (slot, file, module_doc) in [
            (
                6,
                "secret_phone.rs",
                "//! The isolated phone channel: grammar, an uncached pairing lookup",
            ),
            (
                7,
                "secret_use.rs",
                "//! The trusted sender boundary for secret release.",
            ),
            (
                9,
                "hub_member_watcher.rs",
                "//! Apply authenticated login inventories",
            ),
            (14, "fleet_ops.rs", "//! Fleet boundary:"),
            (
                16,
                "module_secret.rs",
                "//! Private, attested module-owned secret operations.",
            ),
        ] {
            assert!(
                sources[slot].starts_with(module_doc),
                "positive control: slot {slot} does not hold {file}"
            );
            let with_plant = format!("{}\n{planted}\n", sources[slot]);
            assert!(
                output_site_arguments(&with_plant, &shapes)
                    .into_iter()
                    .any(|(_, args)| args.contains(&format!("{}{}", ".expose", "("))),
                "control: a secret read planted in {file} was not flagged"
            );
            assert!(
                !output_site_arguments(sources[slot], &shapes)
                    .into_iter()
                    .any(|(_, args)| args.contains(&format!("{}{}", ".expose", "("))),
                "{file} logs a secret"
            );
        }
    }

    /// Each `<shape>!(` call in `source` and the text of its arguments, read up to the
    /// matching close paren so multi-line format arguments are included. A shape is
    /// matched only at a word boundary, so `eprintln` is not also counted as `println`.
    fn output_site_arguments(source: &str, shapes: &[&str]) -> Vec<(String, String)> {
        let bytes = source.as_bytes();
        let mut found = Vec::new();
        for shape in shapes {
            let pattern = format!("{shape}{}", "!(");
            for (at, _) in source.match_indices(&pattern) {
                if at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_') {
                    continue;
                }
                let open = at + pattern.len();
                let mut depth = 1usize;
                let mut end = open;
                for (offset, byte) in source[open..].bytes().enumerate() {
                    match byte {
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = open + offset;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                found.push(((*shape).to_string(), source[open..end].to_string()));
            }
        }
        found
    }
}

#[cfg(test)]
mod engram_catalog_tests {
    use super::{place_engram_catalog, ENGRAM_CATALOG_JSON};
    use credentials_core::test_support::TestTempDir;

    fn temp_dir(tag: &str) -> TestTempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        TestTempDir::new(format!(
            "ck-cred-catalog-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// The engram backup descriptor must name this module and every path the vault keeps
    /// in its data dir. An omitted directory is the defect this constant replaced: the
    /// descriptor that used to be placed by hand never listed `signed-envelopes/`, so
    /// those files were never backed up, and nothing reported it.
    #[test]
    fn catalog_declares_the_store_and_every_retained_directory() {
        let catalog: serde_json::Value =
            serde_json::from_str(ENGRAM_CATALOG_JSON).expect("catalog parses");
        assert_eq!(catalog["schema_version"], 1);
        assert_eq!(catalog["module_id"], credentials_core::contract::MODULE_ID);
        let entries = catalog["entries"].as_array().expect("entries array");
        let declared = |path: &str, mechanism: &str| {
            entries
                .iter()
                .any(|entry| entry["path"] == path && entry["mechanism"] == mechanism)
        };
        assert!(
            declared("store.db", "whole-db"),
            "the store must be captured"
        );
        for retained in ["signed-payloads", "signed-envelopes"] {
            assert!(
                declared(retained, "filetree"),
                "{retained}/ is kept in the data dir and must be backed up"
            );
        }
        let recovery = entries
            .iter()
            .find(|entry| entry["entry_id"] == "claustrum/recovery")
            .expect("the recovery wraps must be captured");
        assert_eq!(
            *recovery,
            serde_json::json!({
                "entry_id": "claustrum/recovery",
                "class": "portable",
                "mechanism": "filetree",
                "path": "recovery",
                "writer_interaction": "none"
            })
        );
    }

    /// The first start writes `engram-catalog.json` at mode 0600 (owner-only); a second
    /// start with the same bytes on disk writes nothing; a file with different bytes,
    /// such as an old hand-written descriptor, is replaced.
    #[test]
    fn placement_writes_owner_only_and_is_idempotent() {
        let dir = temp_dir("place");
        let path = dir.join("engram-catalog.json");

        assert!(place_engram_catalog(&dir).expect("first write"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), ENGRAM_CATALOG_JSON);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the descriptor is owner-only");
        }
        assert!(
            !dir.join("engram-catalog.json.tmp").exists(),
            "no temp file left behind"
        );

        assert!(
            !place_engram_catalog(&dir).expect("second start"),
            "unchanged bytes: no write"
        );

        std::fs::write(
            &path,
            b"{\"schema_version\":1,\"module_id\":\"claustrum\",\"entries\":[]}",
        )
        .unwrap();
        assert!(
            place_engram_catalog(&dir).expect("stale copy"),
            "a stale copy is replaced"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), ENGRAM_CATALOG_JSON);
        assert!(
            !dir.join("engram-catalog.json.tmp").exists(),
            "replacing an existing descriptor leaves no temp file behind"
        );
    }
}
