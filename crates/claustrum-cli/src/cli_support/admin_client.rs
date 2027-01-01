//! The CLI's route-plane admin client: commit an admin op to the RUNNING module.
//!
//! When the daemon is up it holds the single-writer lease, so the offline path
//! (which takes the lease) cannot write. This client talks to the running module
//! over the subc route plane instead, authenticating each op with a master-key
//! challenge-response: the module checks a message authentication code (MAC) over
//! the exact operation bytes. The CLI resolves the SAME master key
//! from the keychain WITHOUT opening the database or taking the lease — the
//! challenge returns the module's `key_id`. A login carries its preflighted key and
//! signs with it when that fingerprint still matches; if a rotation landed meanwhile,
//! `resolver::resolve_for_db` loads the matching slot. BOTH slots are searched: a
//! rotation that crashed before its promote leaves the live key in `Next`, and it
//! stays there until someone rotates again.
//!
//! Fallback discipline: the caller falls back to the offline
//! lease path ONLY when no live module is reachable. Once an `admin.op` has been
//! sent, a lost response is INDETERMINATE — the op may have committed — so this
//! never silently retries or falls back after dispatch; it returns a distinct error
//! the CLI surfaces as "verify with list/verify-audit before retrying".

use std::time::Duration;

use credentials_core::admin_approval::OPERATOR_CONFIRM_DEADLINE;
use credentials_core::admin_auth::{AdminMacKey, TranscriptParts, ADMIN_NONCE_LEN, VAULT_ID_LEN};
use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2};
use credentials_core::key::{KeyId, MasterKey};
use credentials_core::resolver::{self, MasterKeyError, ResolverConfig, StartLook};
use credentials_core::secret::Secret;
use credentials_core::vault_id_for;
use serde::Serialize;
use serde_json::{json, Value};
use subc_protocol::{
    decode_header, EnvelopeHeader, Flags, FrameType, Priority, HEADER_LEN, MAX_FRAME_BODY_LEN,
    PROTOCOL_VERSION,
};
use subc_transport::write_frame;
use tokio::io::AsyncWriteExt;

use crate::route_client;

// Cover the vault's 10-second admin operation budget and allow for transit and scheduling.
const APPROVAL_RPC_MARGIN_SECS: u64 = 40;
pub(super) const APPROVAL_RPC_MAX_WAIT: Duration =
    Duration::from_secs(OPERATOR_CONFIRM_DEADLINE.as_secs() + APPROVAL_RPC_MARGIN_SECS);

/// Resolve the master key this client signs the admin plane's MAC (over the exact
/// operation bytes) with, classifying a failure as LOCAL rather than as the module
/// refusing.
///
/// EXTRACTED SO A TEST CAN REACH THE DECISION. Left inline as a match arm, the only
/// testable surface was `CliError`'s Display on a hand-built variant -- which verifies
/// the test's own copy of the classification and passes just as well when the production
/// arm picks the wrong one: putting this back on `RouteCommit::Refused` would leave the
/// whole bin target green while the operator-facing attribution was wrong.
pub fn resolve_signing_key(
    config: &ResolverConfig,
    custody: &resolver::Custody,
    key_id: KeyId,
) -> Result<MasterKey, RouteCommit> {
    custody
        .resolve(config, Some(key_id))
        .map_err(signing_key_failure)
}

pub(super) fn signing_key_failure(error: MasterKeyError) -> RouteCommit {
    RouteCommit::LocalFailure(format!(
        "cannot resolve the master key to authorize this op: {error}"
    ))
}

enum SigningKey<'a> {
    Preflighted(&'a MasterKey),
    Resolved(MasterKey),
}

impl SigningKey<'_> {
    fn as_master_key(&self) -> &MasterKey {
        match self {
            Self::Preflighted(key) => key,
            Self::Resolved(key) => key,
        }
    }
}

fn signing_key_for_challenge_with<'a, F>(
    key_id: KeyId,
    preflighted_key: Option<&'a MasterKey>,
    resolve: F,
) -> Result<SigningKey<'a>, RouteCommit>
where
    F: FnOnce(KeyId) -> Result<MasterKey, RouteCommit>,
{
    if let Some(key) = preflighted_key.filter(|key| key.key_id() == key_id) {
        return Ok(SigningKey::Preflighted(key));
    }
    resolve(key_id).map(SigningKey::Resolved)
}

/// The outcome of attempting a route-plane commit.
#[derive(Debug)]
pub enum RouteCommit {
    /// The op committed on the running module; carries its JSON result.
    Committed(Value),
    /// No live module was reachable (no connection file, no daemon, or the vault
    /// module is not in the catalog). The caller MAY fall back to the offline path
    /// — nothing was dispatched.
    NoLiveModule(String),
    /// The vault module is `restarting` or `starting`: the daemon still holds
    /// its single-writer lease, so the offline path cannot write either. The
    /// caller must refuse with a try-again message and MUST NOT fall back —
    /// nothing was dispatched.
    VaultRestarting(String),
    /// The module runs, but the vault is closed: its key is missing or it waits for its
    /// password. Carries the sentence that says what to do. Nothing was changed, and the
    /// offline path needs the same key.
    VaultClosed(String),
    /// The module refused the op (auth, gate, or a store error). Terminal — do NOT
    /// fall back (the module is alive and said no).
    ///
    /// ONLY CONSTRUCT THIS WHEN THE MODULE ACTUALLY ANSWERED. Its Display says "the
    /// vault refused this", so using it for a client-side failure puts
    /// words in the daemon's mouth and sends the operator to the wrong machine. Local
    /// failures use [`RouteCommit::LocalFailure`].
    Refused(String),
    /// THIS CLIENT could not build or sign the request. Terminal for the same reason
    /// `Refused` is — the offline path needs the same master key, so falling back
    /// would fail identically — but the cause is HERE, not on the module.
    ///
    /// Without it, a locked keychain prints `the vault refused this: cannot
    /// resolve the master key ...`, which reads as the daemon refusing. In fact the CLI
    /// could not resolve its own key to sign the admin plane's MAC, nothing was sent,
    /// and the remedy is local (unlock the keychain, or pass `--key-path`).
    ///
    /// Other failures have this shape too, including "op body is not valid utf-8" and
    /// "encoding op" — failures where the module was never asked.
    LocalFailure(String),
    /// The op was dispatched but the outcome is UNKNOWN (connection dropped after
    /// send). Do NOT fall back or retry blindly — the op may have committed.
    Indeterminate(String),
}

/// Try to commit `op` to a running module. `data_dir` locates the vault (for the
/// key resolution and vault-id derivation); `config` is the key-source resolver;
/// `conn_path` is the subc connection file (from `--subc`, or the default probe
/// path). `preflighted_key` lets login reuse the key it already proved readable;
/// absence of the file ⇒ no daemon ⇒ the caller may go offline.
pub fn commit(
    data_dir: &std::path::Path,
    config: &ResolverConfig,
    custody: &resolver::Custody,
    conn_path: &std::path::Path,
    op: &AdminOpBody,
    preflighted_key: Option<&MasterKey>,
) -> RouteCommit {
    if let Err(error) = custody.recheck(data_dir) {
        return signing_key_failure(error);
    }
    let mut resolved_key = None;
    run_async(commit_async(
        data_dir,
        conn_path,
        op,
        preflighted_key,
        &mut resolved_key,
        |key_id| resolve_signing_key(config, custody, key_id),
    ))
}

/// Read the same page as the desktop through the operator's authenticated route.
/// This request has no offline writer and never asks to widen access.
pub(super) fn secret_list(
    global: &crate::GlobalArgs,
    conn_path: &std::path::Path,
    key: Option<&MasterKey>,
) -> RouteCommit {
    let request = PreparedOp {
        bytes: Secret::new(br#"{"op":"secret.list","v":1}"#.to_vec()),
        preview: None,
        timeout: route_client::RPC_TIMEOUT,
    };
    run_async(commit_prepared(
        &global.data_dir,
        conn_path,
        Ok(request),
        key,
        &mut None,
        |id| resolve_signing_key(&crate::resolver_config(global), &global.custody, id),
    ))
}

pub(super) fn secret_copies(
    global: &crate::GlobalArgs,
    conn: &std::path::Path,
    body: Value,
) -> RouteCommit {
    let request = PreparedOp {
        bytes: Secret::new(body.to_string().into_bytes()),
        preview: None,
        timeout: route_client::RPC_TIMEOUT,
    };
    run_async(commit_prepared(
        &global.data_dir,
        conn,
        Ok(request),
        None,
        &mut None,
        |id| resolve_signing_key(&crate::resolver_config(global), &global.custody, id),
    ))
}

pub(super) fn secret_program(
    global: &crate::GlobalArgs,
    conn_path: &std::path::Path,
    op: &credentials_core::store::secret_program_places::AdminSecretProgramOp,
) -> RouteCommit {
    use credentials_core::store::secret_program_places::AdminSecretProgramOp::{Add, Confirm};
    let request = serde_json::to_vec(op)
        .map(|bytes| PreparedOp {
            bytes: Secret::new(bytes),
            preview: None,
            timeout: if matches!(op, Add { .. } | Confirm { .. }) {
                APPROVAL_RPC_MAX_WAIT
            } else {
                route_client::RPC_TIMEOUT
            },
        })
        .map_err(|error| RouteCommit::LocalFailure(format!("encoding program op: {error}")));
    run_async(commit_prepared(
        &global.data_dir,
        conn_path,
        request,
        None,
        &mut None,
        |id| resolve_signing_key(&crate::resolver_config(global), &global.custody, id),
    ))
}

/// How often a finished sign-in asks a restarting vault again. A vault may take half a
/// minute to stop, and then opens its store.
const RESTART_MAX_RETRIES: u32 = 60;
const RESTART_PAUSE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 1 });

/// As [`commit`], for a finished sign-in. Its code or key can't be used or typed again,
/// so this waits for a restarting vault. That answer means that nothing was sent.
pub fn commit_sign_in(
    data_dir: &std::path::Path,
    config: &ResolverConfig,
    custody: &resolver::Custody,
    conn_path: &std::path::Path,
    op: &AdminOpBody,
    preflighted_key: Option<&MasterKey>,
) -> RouteCommit {
    after_restart(|| commit(data_dir, config, custody, conn_path, op, preflighted_key))
}

fn after_restart(mut attempt: impl FnMut() -> RouteCommit) -> RouteCommit {
    for retry in 0..RESTART_MAX_RETRIES {
        let outcome = attempt();
        if !matches!(outcome, RouteCommit::VaultRestarting(_)) {
            return outcome;
        }
        if retry == 0 {
            eprintln!("The vault is restarting. Your sign-in is saved as soon as it is back.");
        }
        std::thread::sleep(RESTART_PAUSE);
    }
    attempt()
}

/// Commit on the caller's runtime. Keep the resolved key for the next operation,
/// re-resolving only if the daemon challenges with a different fingerprint.
pub(super) async fn commit_async(
    data_dir: &std::path::Path,
    conn_path: &std::path::Path,
    op: &AdminOpBody,
    preflighted_key: Option<&MasterKey>,
    resolved_key: &mut Option<MasterKey>,
    resolve: impl Fn(KeyId) -> Result<MasterKey, RouteCommit>,
) -> RouteCommit {
    commit_prepared(
        data_dir,
        conn_path,
        PreparedOp::encode(op),
        preflighted_key,
        resolved_key,
        resolve,
    )
    .await
}

pub(super) fn commit_recovery_password_file(
    data_dir: &std::path::Path,
    config: &ResolverConfig,
    custody: &resolver::Custody,
    conn_path: &std::path::Path,
    password: &Secret<String>,
    create_request_id: Option<String>,
) -> RouteCommit {
    let op = AdminOpBody::RecoveryPasswordFileCreate {
        v: ADMIN_OP_SCHEMA_V2,
        password: password.expose().clone(),
        create_request_id,
    };
    let prepared = PreparedOp::encode(&op);
    // The wire type carries a String. Wipe it as soon as the protected op bytes
    // have been encoded, even if encoding failed and nothing will be sent.
    if let AdminOpBody::RecoveryPasswordFileCreate { password, .. } = op {
        drop(Secret::new(password));
    }
    run_async(commit_prepared(
        data_dir,
        conn_path,
        prepared,
        None,
        &mut None,
        |key_id| resolve_signing_key(config, custody, key_id),
    ))
}

pub(super) fn confirm_recovery_lock(
    config: &ResolverConfig,
    custody: &resolver::Custody,
    conn_path: &std::path::Path,
    recovery_key_id: &str,
    entry_sha256: &str,
) -> RouteCommit {
    if let Err(error) = custody.recheck(&config.data_dir) {
        return signing_key_failure(error);
    }
    let request = PreparedOp {
        bytes: Secret::new(
            json!({
                "op": "admin.recovery_lock_confirm", "v": 1,
                "recovery_key_id": recovery_key_id, "entry_sha256": entry_sha256,
            })
            .to_string()
            .into_bytes(),
        ),
        preview: None,
        timeout: APPROVAL_RPC_MAX_WAIT,
    };
    run_async(commit_prepared(
        &config.data_dir,
        conn_path,
        Ok(request),
        None,
        &mut None,
        |key_id| resolve_signing_key(config, custody, key_id),
    ))
}

fn recovery_approval_wait(op: &AdminOpBody) -> bool {
    matches!(
        op,
        AdminOpBody::RecoveryKeyCreatePrepare { .. }
            | AdminOpBody::RecoveryPasswordFileCreate { .. }
            | AdminOpBody::RecoveryKeyCreateConfirm { .. }
            | AdminOpBody::RecoveryTransferStart(_)
    )
}

struct PreparedOp {
    bytes: Secret<Vec<u8>>,
    preview: Option<Secret<Vec<u8>>>,
    timeout: Duration,
}

impl PreparedOp {
    fn encode(op: &AdminOpBody) -> Result<Self, RouteCommit> {
        let bytes = op
            .to_bytes()
            .map(Secret::new)
            .map_err(|e| RouteCommit::LocalFailure(format!("encoding op: {e}")))?;
        let recovery_wait = recovery_approval_wait(op);
        let preview = match op {
            _ if recovery_wait => None,
            // This op only asks, so it has no access of its own to preview. The vault
            // previews the question it would put to the person.
            AdminOpBody::GitHubAppCreateApprove { .. } => Some(AdminOpBody::ApprovalPreview {
                v: ADMIN_OP_SCHEMA_V2,
                body: Box::new(op.clone()),
            }),
            _ => op.approval_preview(),
        };
        let timeout = if matches!(op, AdminOpBody::RelayKey(_)) {
            Duration::from_secs(60)
        } else if recovery_wait
            || preview.is_some()
            || matches!(
                op,
                AdminOpBody::SecretEdit(_) | AdminOpBody::ModuleSecretSetAside { .. }
            )
        {
            APPROVAL_RPC_MAX_WAIT
        } else {
            route_client::RPC_TIMEOUT
        };
        let preview = preview.and_then(|op| op.to_bytes().ok()).map(Secret::new);
        Ok(Self {
            bytes,
            preview,
            timeout,
        })
    }
}

async fn commit_prepared(
    data_dir: &std::path::Path,
    conn_path: &std::path::Path,
    prepared: Result<PreparedOp, RouteCommit>,
    preflighted_key: Option<&MasterKey>,
    resolved_key: &mut Option<MasterKey>,
    resolve: impl Fn(KeyId) -> Result<MasterKey, RouteCommit>,
) -> RouteCommit {
    let vault_id = match vault_id_for(data_dir) {
        Some(v) => v,
        None => return RouteCommit::NoLiveModule("cannot derive vault id".into()),
    };
    let PreparedOp {
        bytes,
        preview,
        timeout,
    } = match prepared {
        Ok(op) => op,
        Err(error) => return error,
    };
    if let Some(preview_bytes) = preview {
        // Use a separate route so a refused, dropped or partially read preview
        // cannot interfere with the real operation's challenge or response.
        let outcome = commit_route(
            conn_path,
            data_dir,
            &vault_id,
            preview_bytes,
            preflighted_key,
            resolved_key,
            &resolve,
            route_client::RPC_TIMEOUT,
        )
        .await;
        if let Some(summary) = preview_summary(&outcome) {
            eprintln!("waiting for you to verify it's you: {summary}");
        }
    }
    commit_route(
        conn_path,
        data_dir,
        &vault_id,
        bytes,
        preflighted_key,
        resolved_key,
        &resolve,
        timeout,
    )
    .await
}

/// A separate authenticated route for each transfer call. Only start may take the
/// terminal for local confirmation; status reads can run alongside that question.
pub(super) async fn transfer_call(
    config: &ResolverConfig,
    custody: &resolver::Custody,
    conn_path: &std::path::Path,
    op: &AdminOpBody,
    preflighted_key: Option<&MasterKey>,
    resolved_key: &mut Option<MasterKey>,
    on_send: Option<&dyn Fn()>,
) -> RouteCommit {
    let Some(vault_id) = vault_id_for(&config.data_dir) else {
        return RouteCommit::NoLiveModule("cannot derive vault id".into());
    };
    let prepared = match PreparedOp::encode(op) {
        Ok(prepared) => prepared,
        Err(failure) => return failure,
    };
    commit_route(
        conn_path,
        &config.data_dir,
        &vault_id,
        prepared.bytes,
        preflighted_key,
        resolved_key,
        |key_id| resolve_signing_key(config, custody, key_id),
        RouteOptions {
            timeout: prepared.timeout,
            transfer: true,
            on_send,
        },
    )
    .await
}

struct RouteOptions<'a> {
    timeout: Duration,
    transfer: bool,
    on_send: Option<&'a dyn Fn()>,
}

impl From<Duration> for RouteOptions<'_> {
    fn from(timeout: Duration) -> Self {
        Self {
            timeout,
            transfer: false,
            on_send: None,
        }
    }
}

fn preview_summary(outcome: &RouteCommit) -> Option<&str> {
    match outcome {
        RouteCommit::Committed(value) if value["confirm"].as_bool() == Some(true) => {
            value["summary"].as_str()
        }
        _ => None,
    }
}

fn run_async<F: std::future::Future<Output = RouteCommit>>(fut: F) -> RouteCommit {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return RouteCommit::NoLiveModule(format!("runtime: {e}")),
    };
    rt.block_on(fut)
}

#[allow(clippy::too_many_arguments)]
async fn commit_route<'a>(
    conn_path: &std::path::Path,
    data_dir: &std::path::Path,
    vault_id: &[u8; VAULT_ID_LEN],
    op_bytes: Secret<Vec<u8>>,
    preflighted_key: Option<&MasterKey>,
    resolved_key: &mut Option<MasterKey>,
    resolve: impl FnOnce(KeyId) -> Result<MasterKey, RouteCommit>,
    options: impl Into<RouteOptions<'a>>,
) -> RouteCommit {
    let options = options.into();
    let mut stream = match route_client::connect_local_or_tcp(conn_path).await {
        Ok(stream) => stream,
        Err(e) => return RouteCommit::NoLiveModule(e),
    };

    // The vault module must be catalog-live; otherwise there is no module to admin.
    // A restarting or starting vault is present but not serving: refuse with a
    // try-again message instead of falling back offline, where the lease the
    // draining vault still holds would refuse with a "stop the daemon" message
    // for a daemon that is already on its way back.
    match route_client::catalog_vault_presence(&mut stream).await {
        Ok(route_client::ModulePresence::Present) => {}
        Ok(route_client::ModulePresence::Restarting) => {
            return RouteCommit::VaultRestarting(
                "the vault is restarting; try again in a few seconds".into(),
            );
        }
        Ok(route_client::ModulePresence::Absent) => {
            return RouteCommit::NoLiveModule("vault module not in catalog".into());
        }
        Err(e) => return RouteCommit::NoLiveModule(format!("catalog.list: {e}")),
    }

    // Wire v2: route identity is (channel, epoch); every route frame must carry
    // the epoch the route was opened under, or the daemon's relay drops it.
    let route =
        match route_client::open_route(stream, credentials_core::MODULE_ID, "ck-auth", "admin")
            .await
        {
            Ok(route) => route,
            Err(e) => return RouteCommit::NoLiveModule(format!("route.open: {e}")),
        };
    let route_channel = route.channel;
    let route_epoch = route.epoch;
    let mut stream = route.stream;

    // admin.challenge: fetch a nonce + the module's key_id (so we resolve the SAME
    // key) + its vault_id (so we confirm we are talking to the intended vault).
    let (nonce, key_id_hex, module_vault_id_hex) =
        match challenge(&mut stream, route_channel, route_epoch).await {
            Ok(v) => v,
            // Only a closed vault refuses a challenge this way.
            Err(RpcFail::Refused(m)) if !options.transfer && m == "vault_locked/transient" => {
                return closed_vault(data_dir);
            }
            Err(RpcFail::Refused(m)) => return RouteCommit::Refused(m),
            Err(RpcFail::Transport(m)) => return RouteCommit::NoLiveModule(m),
        };

    // Confirm the module's vault identity matches the vault we were pointed at. A
    // mismatch means the connection file points at a DIFFERENT vault's module — do
    // not sign an op for it.
    if module_vault_id_hex != hex(vault_id) {
        return RouteCommit::Refused(
            "the running module is a different vault (vault-id mismatch); not committing".into(),
        );
    }

    // Reuse a preflighted key while the module reports the same fingerprint. Besides
    // avoiding a second keychain prompt or key-file read, this keeps a knowable local
    // failure ahead of the single-use login flow. A different fingerprint means a
    // rotation landed between preflight and commit, so resolve against the challenge.
    //
    // `resolve_for_db` rather than `resolve`, and the name understates it here: it
    // takes the fingerprint as an argument and never touches the database, so the
    // module's challenge reply serves as the anchor exactly as the DB row does for
    // the daemon. The difference that matters is that it searches BOTH key slots.
    //
    // This used to be `resolve`, justified by "rotation is offline-only, so the live
    // key is the Current slot". That reasoning is sound and the conclusion is still
    // wrong: a rotation that crashed after the rewrap and before the promote leaves
    // the vault sealed under `Next`, and it STAYS there. The daemon boots fine --
    // it resolves against the DB fingerprint and finds `Next` -- so the vault serves
    // normally while every online admin op is refused for a key mismatch, which is
    // the worst shape for diagnosis: healthy reads, dead writes, and an error naming
    // keys rather than rotation. Proven in resolver.rs by
    // `a_crashed_rotation_makes_resolve_and_resolve_for_db_disagree`.
    let key_id = match credentials_core::key::KeyId::from_hex(&key_id_hex) {
        Some(k) => k,
        // The module ANSWERED and its answer is unusable, so the fault is genuinely
        // remote even though this client is the one that noticed.
        None => return RouteCommit::Refused("module returned a malformed key_id".into()),
    };
    let key = match signing_key_for_challenge_with(
        key_id,
        preflighted_key
            .filter(|key| key.key_id() == key_id)
            .or(resolved_key.as_ref()),
        resolve,
    ) {
        Ok(key) => key,
        Err(refusal) => return refusal,
    };
    let mac_key = AdminMacKey::derive(key.as_master_key());
    let tag = mac_key.sign(&TranscriptParts {
        vault_id,
        key_id,
        nonce: &nonce,
        op_body: op_bytes.expose(),
    });
    if let SigningKey::Resolved(key) = key {
        *resolved_key = Some(key);
    }

    // The vault may ask "Verify it's you" before it commits this op. On a Linux computer
    // without a screen, that question needs this command's own terminal. Give the terminal
    // back before the caller prints the outcome.
    let confirm = (!options.transfer || options.on_send.is_some())
        .then(subc_client_rs::terminal_confirm::enable);
    // admin.op: send the exact op bytes + tag. After THIS send, a lost response is
    // indeterminate (the op may have committed).
    let outcome = admin_op(
        &mut stream,
        route_channel,
        route_epoch,
        op_bytes,
        &hex(&tag),
        options,
    )
    .await;
    drop(confirm);
    outcome
}

/// Why the running vault is closed. Its refusals don't say it, so that all of them look
/// alike to every caller. This command looks for the key in the same way as the vault.
fn closed_vault(data_dir: &std::path::Path) -> RouteCommit {
    let look = crate::custody_for(data_dir).look_before_start(None);
    match look {
        Ok(StartLook::Closed(vault, _)) => RouteCommit::VaultClosed(vault.sentence()),
        // The key may have just come back, or the database may be damaged in a place that
        // the cheap read above cannot see. Neither calls for unlocking the key.
        Ok(StartLook::KeyFound) => RouteCommit::VaultRestarting(
            "The Credential Vault isn't open, although its key is available. Wait a minute and try again. If it stays closed, run `ck doctor`.".into(),
        ),
        Ok(StartLook::NotSetUp) => {
            RouteCommit::VaultRestarting("the vault is opening; try again in a few seconds".into())
        }
        Err(resolver::MasterKeyError::StoreDamaged(_)) => {
            RouteCommit::VaultClosed(credentials_core::store::STORE_DAMAGE_ADVICE.into())
        }
        Err(error) => RouteCommit::VaultClosed(format!("The vault is closed: {error}")),
    }
}

/// Human advice after a live refusal, for commands that keep their own error codes.
pub(crate) fn closed_vault_sentence(data_dir: &std::path::Path) -> String {
    match closed_vault(data_dir) {
        RouteCommit::VaultClosed(message) | RouteCommit::VaultRestarting(message) => message,
        _ => unreachable!("a closed vault cannot commit"),
    }
}

enum RpcFail {
    Refused(String),
    Transport(String),
}

async fn challenge(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    route_channel: u16,
    route_epoch: u32,
) -> Result<([u8; ADMIN_NONCE_LEN], String, String), RpcFail> {
    let frame = route_client::route_request(
        route_channel,
        route_epoch,
        100,
        json!({ "method": "admin.challenge" }),
    );
    if let Err(e) = write_frame(stream, &frame).await {
        return Err(RpcFail::Transport(format!("write admin.challenge: {e}")));
    }
    let resp = route_client::read_route_response(stream, route_channel, route_epoch, 100)
        .await
        .map_err(RpcFail::Transport)?;
    if resp.header.ty == FrameType::Error {
        return Err(RpcFail::Refused(route_client::error_reason(&resp.body)));
    }
    let value: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| RpcFail::Transport(format!("decode challenge: {e}")))?;
    let result = &value["result"];
    let nonce_hex = result["nonce_hex"].as_str().unwrap_or_default();
    let nonce_vec =
        decode_hex(nonce_hex).ok_or_else(|| RpcFail::Transport("bad nonce hex".into()))?;
    let nonce: [u8; ADMIN_NONCE_LEN] = nonce_vec
        .as_slice()
        .try_into()
        .map_err(|_| RpcFail::Transport("nonce wrong length".into()))?;
    let key_id_hex = result["key_id_hex"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let vault_id_hex = result["vault_id_hex"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    Ok((nonce, key_id_hex, vault_id_hex))
}

async fn admin_op<'a>(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    route_channel: u16,
    route_epoch: u32,
    op_bytes: Secret<Vec<u8>>,
    tag_hex: &str,
    options: impl Into<RouteOptions<'a>>,
) -> RouteCommit {
    let options = options.into();
    let written = {
        let mut frame = Secret::new(Vec::new()).into_inner();
        if let Err(message) = encode_admin_op_frame(
            &mut frame,
            route_channel,
            route_epoch,
            op_bytes.expose(),
            tag_hex,
        ) {
            return RouteCommit::LocalFailure(message.into());
        }
        drop(op_bytes);
        if let Some(on_send) = options.on_send {
            on_send();
        }
        stream.write_all(&frame).await
    };
    if let Err(e) = written {
        if options.transfer {
            // A transfer write can fail after part of the frame has already left.
            return RouteCommit::Indeterminate(format!("write admin.op: {e}"));
        }
        // Failed BEFORE the bytes left us: safe to treat as not-dispatched.
        return RouteCommit::NoLiveModule(format!("write admin.op: {e}"));
    }
    match route_client::read_route_response_with_timeout(
        stream,
        route_channel,
        route_epoch,
        101,
        options.timeout,
    )
    .await
    {
        Ok(resp) if resp.header.ty == FrameType::Error => {
            RouteCommit::Refused(route_client::error_reason(&resp.body))
        }
        Ok(resp) => {
            let body = Secret::new(resp.body);
            match serde_json::from_slice::<Value>(body.expose()) {
                Ok(mut v) => RouteCommit::Committed(v.get_mut("result").map_or(Value::Null, Value::take)),
                Err(e) => RouteCommit::Indeterminate(format!(
                    "op was sent but its response did not decode ({e}); verify with `list`/`verify-audit`"
                )),
            }
        }
        // The op was already on the wire; a missing reply is INDETERMINATE.
        Err(e) => RouteCommit::Indeterminate(format!(
            "op was sent but no response arrived ({e}); it may have committed — verify with `list`/`verify-audit` before retrying"
        )),
    }
}

fn encode_admin_op_frame(
    frame: &mut Vec<u8>,
    channel: u16,
    epoch: u32,
    op_bytes: &[u8],
    tag_hex: &str,
) -> Result<(), &'static str> {
    #[derive(Serialize)]
    struct Request<'a> {
        method: &'static str,
        params: Params<'a>,
    }
    #[derive(Serialize)]
    struct Params<'a> {
        op_body: &'a str,
        tag_hex: &'a str,
    }
    // Borrow the exact authenticated bytes as a string, without decoding the inner
    // JSON. Serialize directly into the caller's zeroizing wire buffer, which is
    // wiped after the write. write_frame would copy it into a plain Vec instead.
    let op_body = std::str::from_utf8(op_bytes).map_err(|_| "op body is not valid utf-8")?;
    let request = Request {
        method: "admin.op",
        params: Params { op_body, tag_hex },
    };
    // JSON escapes can occupy six bytes per input byte. Reserve up front so an
    // allocation holding part of a password is not freed during serialization.
    frame.reserve_exact(HEADER_LEN + 64 + 6 * (op_body.len() + tag_hex.len()));
    frame.resize(HEADER_LEN, 0);
    serde_json::to_writer(&mut *frame, &request).map_err(|_| "encoding admin.op frame")?;
    let len = frame.len() - HEADER_LEN;
    if len > MAX_FRAME_BODY_LEN as usize {
        return Err("admin.op frame body too large");
    }
    let header = EnvelopeHeader {
        len: len as u32,
        ver: PROTOCOL_VERSION,
        ty: FrameType::Request,
        flags: Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr: 101,
    }
    .encode();
    decode_header(&header).map_err(|_| "invalid admin.op frame header")?;
    frame[..HEADER_LEN].copy_from_slice(&header);
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn secret_edit_uses_the_approval_wait_without_a_preview() {
        use credentials_core::admin_ops::SecretEditArgs;

        let op = AdminOpBody::SecretEdit(SecretEditArgs {
            v: 1,
            edit_id: "1".repeat(32),
            name: "fixture".into(),
            incarnation: "2".repeat(32),
            revision: 1,
            scope: None,
            material_b64url: Some("Zml4dHVyZQ".into()),
            items: None,
        });
        let prepared = PreparedOp::encode(&op).unwrap_or_else(|_| panic!("encode secret edit"));
        assert!(prepared.preview.is_none());
        assert_eq!(prepared.timeout, APPROVAL_RPC_MAX_WAIT);
    }

    #[tokio::test]
    async fn malformed_admin_body_is_written_verbatim_and_the_refusal_is_preserved() {
        // The inner JSON is malformed, but the outer frame must carry the exact
        // bytes that were signed, including quotes and escapes in the password.
        let body = br#"{"op":"recovery.password_file_create","v":2,"password":"fixture\"password""#;
        let message = "admin op body not decodable: malformed fixture";
        let (mut client, mut server) = tokio::io::duplex(512);
        let peer = async {
            let request = subc_transport::read_frame(&mut server)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.header.ty, FrameType::Request);
            assert_eq!(
                (
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr
                ),
                (4, 17, 101)
            );
            let request_body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(request_body["method"], "admin.op");
            assert_eq!(request_body["params"]["tag_hex"], "tag");
            assert!(
                request_body["params"]["op_body"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    == body
            );
            let error = subc_protocol::Frame::build(
                FrameType::Error,
                request.header.flags,
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                serde_json::to_vec(&json!({"code":"admin_refused", "message":message})).unwrap(),
            )
            .unwrap();
            write_frame(&mut server, &error).await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(route_client::RPC_TIMEOUT, async {
            tokio::join!(
                admin_op(
                    &mut client,
                    4,
                    17,
                    Secret::new(body.to_vec()),
                    "tag",
                    APPROVAL_RPC_MAX_WAIT
                ),
                peer,
            )
        })
        .await
        .expect("the malformed request and refusal must cross the wire");
        assert!(matches!(result, RouteCommit::Refused(text) if text == message));
    }

    #[test]
    fn setting_an_identity_aside_waits_as_long_as_the_person_may_take() {
        let v = ADMIN_OP_SCHEMA_V2;
        let (module, name) = ("callosum".to_owned(), "identity".to_owned());
        let op = AdminOpBody::ModuleSecretSetAside {
            v,
            module,
            name,
            expected_version: 1,
        };
        let Ok(prepared) = PreparedOp::encode(&op) else {
            panic!("the op encodes");
        };
        assert_eq!(prepared.timeout, APPROVAL_RPC_MAX_WAIT);
        // The vault asks by itself, so nothing is previewed first.
        assert!(prepared.preview.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_mutations_wait_past_the_normal_reply_deadline_without_preview() {
        use credentials_core::admin_ops::RecoveryTransferStartArgs;

        for op in [
            AdminOpBody::RecoveryKeyCreatePrepare {
                v: ADMIN_OP_SCHEMA_V2,
                replace: false,
            },
            AdminOpBody::RecoveryPasswordFileCreate {
                v: ADMIN_OP_SCHEMA_V2,
                password: "synthetic file password".into(),
                create_request_id: None,
            },
            AdminOpBody::RecoveryKeyCreateConfirm {
                v: ADMIN_OP_SCHEMA_V2,
                request_id: "0".repeat(32),
                recovery_key_id: "1".repeat(32),
            },
            AdminOpBody::RecoveryTransferStart(RecoveryTransferStartArgs {
                v: ADMIN_OP_SCHEMA_V2,
                from: format!("fed-computer:{}", "2".repeat(32)),
                expect_id: "1".repeat(32),
                replace: false,
                start_id: "3".repeat(32),
            }),
        ] {
            let prepared = PreparedOp::encode(&op).unwrap_or_else(|_| panic!("encode recovery op"));
            assert!(
                prepared.preview.is_none(),
                "recovery ops never send a preview"
            );
            assert_eq!(prepared.timeout, APPROVAL_RPC_MAX_WAIT);
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = async {
                let request = subc_transport::read_frame(&mut server)
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::sleep(route_client::RPC_TIMEOUT + Duration::from_millis(1)).await;
                let reply = subc_protocol::Frame::build(
                    FrameType::Response,
                    request.header.flags,
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    br#"{"result":true}"#.to_vec(),
                )
                .unwrap();
                write_frame(&mut server, &reply).await.unwrap();
            };
            let (result, ()) = tokio::join!(
                admin_op(&mut client, 4, 17, prepared.bytes, "tag", prepared.timeout),
                peer,
            );
            assert!(matches!(result, RouteCommit::Committed(Value::Bool(true))));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn approval_rpc_reply_deadline_accepts_before_and_is_indeterminate_after() {
        for (delay_ms, in_time) in [(329_999, true), (330_001, false)] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = async {
                let request = subc_transport::read_frame(&mut server)
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let response = subc_protocol::Frame::build(
                    FrameType::Response,
                    request.header.flags,
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    br#"{"result":{"stored":true}}"#.to_vec(),
                )
                .unwrap();
                write_frame(&mut server, &response).await.unwrap();
            };
            let (result, ()) = tokio::join!(
                admin_op(
                    &mut client,
                    4,
                    17,
                    Secret::new(b"{}".to_vec()),
                    "tag",
                    APPROVAL_RPC_MAX_WAIT
                ),
                peer,
            );
            if in_time {
                assert!(matches!(result, RouteCommit::Committed(value) if value["stored"] == true));
            } else {
                assert!(
                    matches!(result, RouteCommit::Indeterminate(reason) if reason.contains("response timed out"))
                );
            }
        }
    }

    #[test]
    fn a_matching_preflighted_key_does_not_call_the_resolver() {
        let preflighted = MasterKey::from_bytes([17; 32]);
        let calls = Cell::new(0);

        let selected =
            match signing_key_for_challenge_with(preflighted.key_id(), Some(&preflighted), |_| {
                calls.set(calls.get() + 1);
                Ok(MasterKey::from_bytes([23; 32]))
            }) {
                Ok(key) => key,
                Err(_) => panic!("the matching preflighted key must be usable"),
            };

        assert_eq!(calls.get(), 0, "a matching key must not be resolved twice");
        assert_eq!(selected.as_master_key().key_id(), preflighted.key_id());
    }

    /// A daemon that answers each connection with the next catalog and then expects the
    /// client to go away without opening a route.
    pub(crate) fn serve_catalogs(
        root: &std::path::Path,
        catalogs: Vec<Vec<u8>>,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<()>) {
        use subc_protocol::{Flags, Frame, FrameType, Priority};
        use subc_transport::{
            authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
        };

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let transport_key = vec![9; 32];
        let daemon_id = [4; 16];
        let conn = root.join("subc-connection.json");
        connection_file::write_atomic(
            &conn,
            &ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![Endpoint {
                    host: "127.0.0.1".into(),
                    port,
                }],
                key: transport_key.clone(),
                daemon_id,
                pid: std::process::id(),
                daemon_ver: "test".into(),
            },
        )
        .unwrap();
        let serve = async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            for catalog in catalogs {
                let (mut stream, _) = listener.accept().await.unwrap();
                authenticate_server(
                    &mut stream,
                    &transport_key,
                    &daemon_id,
                    "test",
                    std::time::Duration::from_secs(3),
                )
                .await
                .unwrap();
                let request = read_frame(&mut stream)
                    .await
                    .unwrap()
                    .expect("catalog.list");
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body, json!({ "op": "catalog.list" }));
                let reply = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    catalog,
                )
                .unwrap();
                write_frame(&mut stream, &reply).await.unwrap();
                // The refusal must come before route.open: the next read sees
                // the client going away, not an admin route open.
                assert!(read_frame(&mut stream).await.unwrap().is_none());
            }
        };
        let peer = std::thread::spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(serve)
        });
        (conn, peer)
    }

    /// The catalog of a daemon whose vault is on its way back.
    pub(crate) fn restarting_catalog(sample: &str) -> Vec<u8> {
        // The vendored drain names an invented module; point its entry at the
        // vault so the decision under test sees the states the daemon records.
        let mut catalog: Value = serde_json::from_str(sample).unwrap();
        catalog["modules"][0]["module_id"] = json!(credentials_core::MODULE_ID);
        serde_json::to_vec(&catalog).unwrap()
    }

    pub(crate) const DRAINING: &str =
        include_str!("../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.accepting.reply.json");

    /// A restarting vault refuses before `route.open`: the offline fallback must
    /// never see this outcome, so the test serves the vendored drain replies
    /// (with the vault's own module id) and then proves the peer sees the
    /// client go away instead of opening a route.
    #[tokio::test]
    async fn restarting_catalog_refuses_without_opening_a_route() {
        use credentials_core::test_support::TestTempDir;

        for sample in [
            DRAINING,
            include_str!(
                "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.warming.reply.json"
            ),
        ] {
            let scratch = TestTempDir::new("admin-restarting-catalog");
            let vault_id = vault_id_for(scratch.path()).expect("vault id for a scratch dir");
            let (conn, peer) = serve_catalogs(scratch.path(), vec![restarting_catalog(sample)]);

            let outcome = commit_route(
                &conn,
                scratch.path(),
                &vault_id,
                Secret::new(b"{}".to_vec()),
                None,
                &mut None,
                |_: KeyId| -> Result<MasterKey, RouteCommit> {
                    panic!("no challenge is fetched while the vault is restarting")
                },
                route_client::RPC_TIMEOUT,
            )
            .await;
            assert!(
                matches!(outcome, RouteCommit::VaultRestarting(_)),
                "a restarting vault must not read as no-live-module"
            );
            peer.join().unwrap();
        }
    }

    /// The last retry still counts, and one restart more gives up without sending.
    #[test]
    fn a_sign_in_asks_a_restarting_vault_sixty_times_again() {
        for (restarts, saved) in [(60, true), (61, false)] {
            let mut left = restarts;
            let outcome = after_restart(|| {
                if left == 0 {
                    return RouteCommit::Committed(json!({"stored": true}));
                }
                left -= 1;
                RouteCommit::VaultRestarting("restarting".into())
            });
            assert_eq!(matches!(outcome, RouteCommit::Committed(_)), saved);
            assert_eq!(left, 0);
        }
    }
}
