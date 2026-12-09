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
use credentials_core::admin_ops::AdminOpBody;
use credentials_core::key::{KeyId, MasterKey};
use credentials_core::resolver::{self, MasterKeyError, ResolverConfig};
use credentials_core::vault_id_for;
use serde_json::{json, Value};
use subc_protocol::FrameType;
use subc_transport::write_frame;
use tokio::net::TcpStream;

use crate::route_client;

// Cover the vault's 10-second admin operation budget and allow for transit and scheduling.
const APPROVAL_RPC_MARGIN_SECS: u64 = 40;
const APPROVAL_RPC_MAX_WAIT: Duration =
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
    key_id: KeyId,
) -> Result<MasterKey, RouteCommit> {
    resolver::resolve_for_db(config, key_id).map_err(signing_key_failure)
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
pub enum RouteCommit {
    /// The op committed on the running module; carries its JSON result.
    Committed(Value),
    /// No live module was reachable (no connection file, no daemon, or the vault
    /// module is not in the catalog). The caller MAY fall back to the offline path
    /// — nothing was dispatched.
    NoLiveModule(String),
    /// The module refused the op (auth, gate, or a store error). Terminal — do NOT
    /// fall back (the module is alive and said no).
    ///
    /// ONLY CONSTRUCT THIS WHEN THE MODULE ACTUALLY ANSWERED. Its Display says "the
    /// running module refused the op", so using it for a client-side failure puts
    /// words in the daemon's mouth and sends the operator to the wrong machine. Local
    /// failures use [`RouteCommit::LocalFailure`].
    Refused(String),
    /// THIS CLIENT could not build or sign the request. Terminal for the same reason
    /// `Refused` is — the offline path needs the same master key, so falling back
    /// would fail identically — but the cause is HERE, not on the module.
    ///
    /// Without it, a locked keychain prints `the running module refused the op: cannot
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
    conn_path: &std::path::Path,
    op: &AdminOpBody,
    preflighted_key: Option<&MasterKey>,
) -> RouteCommit {
    let mut resolved_key = None;
    run_async(commit_async(
        data_dir,
        conn_path,
        op,
        preflighted_key,
        &mut resolved_key,
        |key_id| resolve_signing_key(config, key_id),
    ))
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
    let vault_id = match vault_id_for(data_dir) {
        Some(v) => v,
        None => return RouteCommit::NoLiveModule("cannot derive vault id".into()),
    };
    let op_bytes = match op.to_bytes() {
        Ok(b) => b,
        Err(e) => return RouteCommit::LocalFailure(format!("encoding op: {e}")),
    };

    let preview = op.approval_preview();
    if let Some(preview_bytes) = preview.as_ref().and_then(|op| op.to_bytes().ok()) {
        // Use a separate route so a refused, dropped or partially read preview
        // cannot interfere with the real operation's challenge or response.
        let outcome = commit_route(
            conn_path,
            &vault_id,
            &preview_bytes,
            preflighted_key,
            resolved_key,
            &resolve,
            route_client::RPC_TIMEOUT,
        )
        .await;
        if let Some(summary) = preview_summary(&outcome) {
            eprintln!("waiting for this computer's check: {summary}");
        }
    }
    let timeout = if preview.is_some() {
        APPROVAL_RPC_MAX_WAIT
    } else {
        route_client::RPC_TIMEOUT
    };
    commit_route(
        conn_path,
        &vault_id,
        &op_bytes,
        preflighted_key,
        resolved_key,
        &resolve,
        timeout,
    )
    .await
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

async fn commit_route(
    conn_path: &std::path::Path,
    vault_id: &[u8; VAULT_ID_LEN],
    op_bytes: &[u8],
    preflighted_key: Option<&MasterKey>,
    resolved_key: &mut Option<MasterKey>,
    resolve: impl FnOnce(KeyId) -> Result<MasterKey, RouteCommit>,
    timeout: Duration,
) -> RouteCommit {
    let mut stream = match route_client::connect(conn_path).await {
        Ok(stream) => stream,
        Err(e) => return RouteCommit::NoLiveModule(e),
    };

    // The vault module must be catalog-live; otherwise there is no module to admin.
    match route_client::catalog_has_module(&mut stream).await {
        Ok(true) => {}
        Ok(false) => {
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
        op_body: op_bytes,
    });
    if let SigningKey::Resolved(key) = key {
        *resolved_key = Some(key);
    }

    // admin.op: send the exact op bytes + tag. After THIS send, a lost response is
    // indeterminate (the op may have committed).
    admin_op(
        &mut stream,
        route_channel,
        route_epoch,
        op_bytes,
        &hex(&tag),
        timeout,
    )
    .await
}

enum RpcFail {
    Refused(String),
    Transport(String),
}

async fn challenge(
    stream: &mut TcpStream,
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

async fn admin_op(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    route_channel: u16,
    route_epoch: u32,
    op_bytes: &[u8],
    tag_hex: &str,
    timeout: Duration,
) -> RouteCommit {
    // The op body rides as a STRING so the exact MAC'd bytes survive the outer
    // envelope verbatim (no JSON re-encoding of the authenticated bytes).
    let op_body_str = match std::str::from_utf8(op_bytes) {
        Ok(s) => s.to_string(),
        Err(_) => return RouteCommit::LocalFailure("op body is not valid utf-8".into()),
    };
    let frame = route_client::route_request(
        route_channel,
        route_epoch,
        101,
        json!({
            "method": "admin.op",
            "params": { "op_body": op_body_str, "tag_hex": tag_hex },
        }),
    );
    if let Err(e) = write_frame(stream, &frame).await {
        // Failed BEFORE the bytes left us: safe to treat as not-dispatched.
        return RouteCommit::NoLiveModule(format!("write admin.op: {e}"));
    }
    match route_client::read_route_response_with_timeout(
        stream,
        route_channel,
        route_epoch,
        101,
        timeout,
    )
    .await
    {
        Ok(resp) if resp.header.ty == FrameType::Error => {
            RouteCommit::Refused(route_client::error_reason(&resp.body))
        }
        Ok(resp) => match serde_json::from_slice::<Value>(&resp.body) {
            Ok(v) => RouteCommit::Committed(v["result"].clone()),
            Err(e) => RouteCommit::Indeterminate(format!(
                "op was sent but its response did not decode ({e}); verify with `list`/`verify-audit`"
            )),
        },
        // The op was already on the wire; a missing reply is INDETERMINATE.
        Err(e) => RouteCommit::Indeterminate(format!(
            "op was sent but no response arrived ({e}); it may have committed — verify with `list`/`verify-audit` before retrying"
        )),
    }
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
mod tests {
    use std::cell::Cell;

    use super::*;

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
                admin_op(&mut client, 4, 17, b"{}", "tag", APPROVAL_RPC_MAX_WAIT),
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
}
