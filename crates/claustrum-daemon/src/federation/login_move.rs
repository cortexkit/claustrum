//! Moving a login to another of the person's computers, so that its vault holds it, and
//! renews it if it can be renewed, from then on.
//!
//! The store decides who may renew the login (`credentials_core::store`, `login_moves`).
//! This file carries the login across. Its rules follow from one fact: an answer can get
//! lost, and then the old home can't know whether the new one has the login.
//!
//! - Nothing is sent before the store has recorded that the login is leaving, and after
//!   that this vault renews it no more, whatever happens here.
//! - Without a clear answer the old home asks again, also after a restart, until it hears
//!   "taken" or "cancelled". It never decides alone that a delivery didn't arrive.
//! - The new home recognises a move by its id and not by its bytes, so a repeat may be
//!   sealed anew after either vault replaced its key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use credentials_core::engine::RefreshEngine;
use credentials_core::federation::{
    is_lower_hex_16_bytes, is_vault_transfer_id, valid_member_id, MemberGrantOperation,
};
use credentials_core::secret::Secret;
use credentials_core::store::{
    check_movable, login_has_ended, EncryptedStore, IncomingLoginMove, LoginMoveBeginError,
    LoginMoveBody, LoginMoveOut, LoginMoveRefusal, LoginMoveState, LoginMoveTake,
    ReplacementLoginBlock, StoreOpError, LOGIN_MOVE_BODY_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::hub::Backoff;
use super::ingress::{
    callosum_lookup, HomeVault, Lookup, Refusal, NEEDS_REAUTH, OP_LOGIN_MOVE_CANCEL,
    OP_LOGIN_MOVE_READY, OP_LOGIN_MOVE_TAKE, REFRESH_UNSUPPORTED, STORE_ERROR,
};
use super::outbound::{management_surface, OutboundClient, OutboundError, RouteCall};
use super::remote_read::fed_provider_module;
use super::sharing::decode_snapshot;
use super::transfer::{own_key, random_transfer_id, safe_code};
use super::ADMIN_OP_BUDGET;
use crate::manage_phone::{decode_computer_names, ComputerNames};

/// The HPKE `info` of a login on its way. Its own literal, so that no other sealed value
/// can be opened as a login or the other way round.
pub const LOGIN_MOVE_INFO: &[u8] = b"cortexkit/claustrum/login-move/v1";

/// The longest pause between two attempts to finish an open move. A person who turns the
/// other computer on again sees the move end within this time.
// THRESHOLD: the longest pause between two attempts of an open login move, in seconds.
const MAX_LOGIN_MOVE_PAUSE_SECONDS: u64 = 60;

/// How many open moves the background task works on at once. A computer that is switched
/// off holds one of these places until the attempt's time is over.
// THRESHOLD: the most login moves attempted at once in the background.
const MAX_LOGIN_MOVES_AT_ONCE: usize = 4;

/// Room for everything besides the record in the sealed body.
const BODY_MARGIN: usize = 16 * 1024;

/// What the seal binds: which login goes from whom to whom, in which move, to which key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginMoveAad {
    pub move_id: String,
    pub credential_id: String,
    pub sender: String,
    pub receiver: String,
    pub recipient_key_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadyParams {
    credential_id: String,
    refresh_adapter: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TakeParams {
    enc: String,
    ciphertext: String,
    aad: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelParams {
    move_id: String,
}

// ---------------------------------------------------------------------------------
// The new home
// ---------------------------------------------------------------------------------

const SEAL_INVALID: Refusal = Refusal::Local("remote_seal_invalid", "permanent");
const MOVE_CANCELLED: Refusal = Refusal::Local("login_move_cancelled", "permanent");

fn malformed(_: impl std::fmt::Display) -> Refusal {
    // A decoder's message can repeat what the peer sent.
    Refusal::InvalidParams("invalid login move parameters".into())
}

fn map_move_error(error: StoreOpError) -> Refusal {
    match error {
        StoreOpError::NeedsReauth => NEEDS_REAUTH,
        StoreOpError::LoginMove(refusal) => Refusal::Local(refusal.code(), "permanent"),
        StoreOpError::CredentialIdIsLocal => Refusal::Local("credential_id_is_local", "permanent"),
        _ => STORE_ERROR,
    }
}

fn known_answer(known: IncomingLoginMove) -> Result<Value, Refusal> {
    match known {
        IncomingLoginMove::Taken => Ok(json!({ "state": known.as_str() })),
        IncomingLoginMove::Cancelled => Err(MOVE_CANCELLED),
    }
}

impl HomeVault {
    /// The three calls of a move, as the vault that shall renew the login from then on.
    /// All need the member grant that also admits transfers, made under the sender's
    /// current pairing.
    pub(super) async fn login_move(
        &self,
        member: &str,
        method: &str,
        params: &Value,
        budget: Instant,
    ) -> Result<Value, Refusal> {
        let pairing_id = self.current_pairing(member, method, budget).await?;
        let store = self.engine.store();
        let granted = store
            .list_member_grants()
            .map_err(|_| STORE_ERROR)?
            .iter()
            .any(|grant| {
                grant.member_id == member
                    && grant.operation == MemberGrantOperation::TransferDeliver
                    && grant.pairing_id == pairing_id
            });
        if !granted {
            self.note_refusal(method, member, "no_grant");
            return Err(Refusal::NotFound);
        }
        match method {
            OP_LOGIN_MOVE_READY => {
                let request: ReadyParams =
                    serde_json::from_value(params.clone()).map_err(malformed)?;
                if request.credential_id.is_empty() || is_vault_transfer_id(&request.credential_id)
                {
                    return Err(malformed(""));
                }
                match own_key(store) {
                    Ok(Ok(_)) => {}
                    Ok(Err(own)) => {
                        return Err(Refusal::SetupIncomplete(own.unwrap_or_default()));
                    }
                    Err(_) => return Err(STORE_ERROR),
                }
                if !self.engine.knows_adapter(&request.refresh_adapter) {
                    return Err(REFRESH_UNSUPPORTED);
                }
                store
                    .check_login_move_ready(member, &pairing_id, &request.credential_id)
                    .map_err(map_move_error)?;
                Ok(json!({ "ready": true }))
            }
            OP_LOGIN_MOVE_TAKE => {
                let request: TakeParams =
                    serde_json::from_value(params.clone()).map_err(malformed)?;
                self.take_login(member, &pairing_id, request, budget).await
            }
            _ => {
                let request: CancelParams =
                    serde_json::from_value(params.clone()).map_err(malformed)?;
                if !is_lower_hex_16_bytes(&request.move_id) {
                    return Err(malformed(""));
                }
                let state = store
                    .cancel_incoming_login_move_audited(member, &request.move_id)
                    .map_err(|_| STORE_ERROR)?;
                Ok(json!({ "state": state.as_str() }))
            }
        }
    }

    async fn take_login(
        &self,
        member: &str,
        pairing_id: &str,
        request: TakeParams,
        budget: Instant,
    ) -> Result<Value, Refusal> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let (Ok(enc), Ok(ciphertext)) = (
            b64.decode(request.enc.as_bytes()),
            b64.decode(request.ciphertext.as_bytes()),
        ) else {
            return Err(malformed(""));
        };
        if request.aad.len() > credentials_core::kem::MAX_SEAL_AAD {
            return Err(malformed(""));
        }
        let aad: LoginMoveAad = serde_json::from_str(&request.aad).map_err(malformed)?;
        if !is_lower_hex_16_bytes(&aad.move_id) || aad.credential_id.is_empty() {
            return Err(malformed(""));
        }
        let store = self.engine.store();
        // Before anything is opened: a repeat of a finished move gets its answer also when
        // this vault has replaced the key that it was sealed to. The sender is the one the
        // route attests, so it learns only about its own moves.
        if let Some(known) = store
            .incoming_login_move(member, &aad.move_id)
            .map_err(|_| STORE_ERROR)?
        {
            return known_answer(known);
        }
        let own = match own_key(store) {
            Ok(Ok(own)) => own,
            Ok(Err(own)) => return Err(Refusal::SetupIncomplete(own.unwrap_or_default())),
            Err(_) => return Err(STORE_ERROR),
        };
        let sender_key = self.peer_key(member, budget).await?;
        if aad.sender != member || aad.receiver != own.self_id || aad.recipient_key_id != own.key_id
        {
            return Err(SEAL_INVALID);
        }
        let plaintext = Secret::new(
            credentials_core::kem::open_auth(
                own.pem.expose(),
                &sender_key.public,
                &enc,
                &ciphertext,
                LOGIN_MOVE_INFO,
                request.aad.as_bytes(),
            )
            .map_err(|_| SEAL_INVALID)?,
        );
        let unusable = || map_move_error(StoreOpError::LoginMove(LoginMoveRefusal::BodyInvalid));
        let body: LoginMoveBody =
            serde_json::from_slice(plaintext.expose()).map_err(|_| unusable())?;
        if body.v != LOGIN_MOVE_BODY_VERSION {
            return Err(unusable());
        }
        let known = body
            .record
            .refresh_adapter
            .as_deref()
            .is_some_and(|name| self.engine.knows_adapter(name));
        if !known {
            return Err(REFRESH_UNSUPPORTED);
        }
        let taken = self
            .engine
            .with_admin_lock(&aad.credential_id, |store| {
                store.take_login_move_audited(&LoginMoveTake {
                    move_id: &aad.move_id,
                    credential_id: &aad.credential_id,
                    sender: member,
                    pairing_id,
                    body: &body,
                })
            })
            .await
            .map_err(map_move_error)?;
        known_answer(taken)
    }
}

// ---------------------------------------------------------------------------------
// The old home
// ---------------------------------------------------------------------------------

/// Why a move can't start or be cancelled, in the terms of the operator's answer.
#[derive(Debug)]
pub enum LoginMoveStop {
    Store(StoreOpError),
    Refused {
        code: String,
        class: &'static str,
        remedy_member: Option<String>,
        origin: LoginMoveRefusalOrigin,
    },
}

#[derive(Debug)]
pub enum LoginMoveRefusalOrigin {
    Local,
    Replacement(ReplacementLoginBlock),
    Remote,
}

impl From<StoreOpError> for LoginMoveStop {
    fn from(error: StoreOpError) -> Self {
        match error {
            // The store has no wire code of its own for this one, and `--all` goes on to
            // the next login only after a refusal that has a code.
            StoreOpError::NeedsReauth => stop("needs_reauth", "auth_required"),
            error => Self::Store(error),
        }
    }
}

impl From<LoginMoveBeginError> for LoginMoveStop {
    fn from(error: LoginMoveBeginError) -> Self {
        match error {
            LoginMoveBeginError::Store(error) => error.into(),
            LoginMoveBeginError::Replacement(block) => Self::replacement(block),
        }
    }
}

impl LoginMoveStop {
    fn replacement(block: ReplacementLoginBlock) -> Self {
        stop_at(
            "needs_reauth",
            "auth_required",
            LoginMoveRefusalOrigin::Replacement(block),
        )
    }
}

pub(crate) fn stop(code: &str, class: &'static str) -> LoginMoveStop {
    stop_at(code, class, LoginMoveRefusalOrigin::Local)
}

fn stop_at(code: &str, class: &'static str, origin: LoginMoveRefusalOrigin) -> LoginMoveStop {
    LoginMoveStop::Refused {
        code: safe_code(code).to_owned(),
        class,
        remedy_member: None,
        origin,
    }
}

/// Where a move stands after this vault did what it could.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginMoveProgress {
    /// The other vault has the login.
    Moved,
    /// The login stays here.
    Cancelled,
    /// Still open. `code` says why the last attempt didn't finish.
    Open { code: String },
    /// A new sign-in took the login's place meanwhile.
    Replaced,
}

/// A checked request to move a login, before anything was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMovePlan {
    pub move_id: String,
    pub credential_id: String,
    pub to: String,
}

/// What came back from the other vault, or from the way to it.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Answer(Value),
    /// The other vault, or Connected Devices for it, refused. A refusal from the other
    /// vault is about this very call; an earlier delivery may still be on its way.
    Refused {
        code: String,
        class: &'static str,
    },
    NoAnswer,
}

/// Connected Devices refuses these before it passes a call on, so the other vault never
/// saw it. After every other failure the call may have run.
fn certainly_not_run(code: &str) -> bool {
    matches!(
        code,
        "fed_busy"
            | "fed_not_exposed"
            | "fed_not_ready"
            | "fed_unknown_module"
            | "fed_target_unavailable"
    )
}

fn classify(reply: Result<Value, OutboundError>) -> Reply {
    let refused = |code: &str, class| Reply::Refused {
        code: safe_code(code).to_owned(),
        class,
    };
    match reply {
        Ok(body) => {
            let error = body.get("error").filter(|error| error.is_object());
            let code = |value: &Value| value.get("code").and_then(Value::as_str).map(str::to_owned);
            match (error, code(&body)) {
                (Some(error), _) => refused(
                    &code(error).unwrap_or_default(),
                    match error.get("class").and_then(Value::as_str) {
                        Some("auth_required") => "auth_required",
                        Some("permanent") => "permanent",
                        _ => "transient",
                    },
                ),
                (None, Some(code)) => refused(&code, "transient"),
                (None, None) => Reply::Answer(body),
            }
        }
        Err(OutboundError::Refused { code, .. } | OutboundError::ModuleRefused { code, .. }) => {
            refused(&code, "transient")
        }
        Err(OutboundError::Unavailable(_)) => Reply::NoAnswer,
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use super::remote_read::RouteStub;

/// This vault's moves of its own logins to other computers.
pub struct LoginMoves {
    engine: Arc<RefreshEngine>,
    outbound: OnceLock<OutboundClient>,
    /// One attempt or cancel at a time for each login, so that the background task and the
    /// person's command never act on two answers for one move at once. Different logins
    /// don't wait for each other: one may be on its way to a computer that is switched off.
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    budget: Duration,
    #[cfg(any(test, feature = "test-support"))]
    route_stub: OnceLock<RouteStub>,
}

impl std::fmt::Debug for LoginMoves {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginMoves").finish_non_exhaustive()
    }
}

impl LoginMoves {
    pub fn new(engine: Arc<RefreshEngine>) -> Self {
        Self {
            engine,
            outbound: OnceLock::new(),
            turns: Mutex::default(),
            budget: ADMIN_OP_BUDGET,
            #[cfg(any(test, feature = "test-support"))]
            route_stub: OnceLock::new(),
        }
    }

    pub fn attach_outbound(&self, client: OutboundClient) -> bool {
        self.outbound.set(client).is_ok()
    }

    /// Answer every call from `stub` instead of the outbound client. Only tests set it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn attach_route_stub(&self, stub: RouteStub) -> bool {
        self.route_stub.set(stub).is_ok()
    }

    fn store(&self) -> &Arc<EncryptedStore> {
        self.engine.store()
    }

    /// Wait until nothing else works on this login's move. `None` when that takes until
    /// `budget`: then the other computer isn't answering what is being asked now.
    async fn turn(
        &self,
        credential_id: &str,
        budget: Instant,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let lock = {
            let mut turns = self.turns.lock().unwrap_or_else(|p| p.into_inner());
            // Nobody holds or awaits a lock that only this map still has.
            turns.retain(|_, lock| Arc::strong_count(lock) > 1);
            Arc::clone(turns.entry(credential_id.to_owned()).or_default())
        };
        tokio::time::timeout_at(budget, lock.lock_owned())
            .await
            .ok()
    }

    async fn lookup(&self, method: &str, budget: Instant) -> Result<Value, OutboundError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(stub) = self.route_stub.get() {
            return stub("callosum", json!({ "method": method, "params": {} })).await;
        }
        callosum_lookup(self.outbound.get(), method, budget).await
    }

    /// The names of the person's computers, as Connected Devices knows them.
    pub(crate) async fn computer_names(&self, budget: Instant) -> ComputerNames {
        match self.lookup("callosum.computers_read", budget).await {
            Ok(reply) => decode_computer_names(&reply),
            Err(_) => ComputerNames::default(),
        }
    }

    /// One of the three calls to the vault of `to`.
    async fn call(&self, to: &str, method: &str, params: Value, budget: Instant) -> Reply {
        let request = json!({ "method": method, "params": params });
        let Some(left) = budget
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            return Reply::NoAnswer;
        };
        let route = format!("home:{to}");
        #[cfg(any(test, feature = "test-support"))]
        if let Some(stub) = self.route_stub.get() {
            return classify(
                tokio::time::timeout(left, stub(&route, request))
                    .await
                    .unwrap_or_else(|_| Err(OutboundError::Unavailable("no reply".into()))),
            );
        }
        let Some(client) = self.outbound.get() else {
            return Reply::NoAnswer;
        };
        let call = RouteCall {
            target: management_surface(&fed_provider_module(to)),
            prelude: None,
            request,
        };
        classify(client.call(&route, call, left).await)
    }

    /// The current pairing with `to`, if this computer's own switch for it is on. Without
    /// the switch that computer has no copy to take the login's place.
    async fn shared_pairing(&self, to: &str, budget: Instant) -> Result<String, LoginMoveStop> {
        let body = self
            .lookup("callosum.paired_devices_read", budget)
            .await
            .map_err(|_| stop("callosum_unavailable", "transient"))?;
        let devices =
            decode_snapshot(&body).ok_or_else(|| stop("callosum_unavailable", "transient"))?;
        if let Some(member) = devices.members.iter().find(|member| member.member_id == to) {
            return Ok(member.pairing_id.clone());
        }
        let fingerprint = to.trim_start_matches("fed-computer:");
        let paired = devices
            .computers
            .iter()
            .any(|(computer, _)| computer == fingerprint);
        Err(stop(
            if paired {
                "login_move_own_sharing_off"
            } else {
                "member_not_paired"
            },
            "permanent",
        ))
    }

    pub fn check_handles(&self, credential_id: &str, drop: bool) -> Result<(), LoginMoveStop> {
        Ok(self.store().check_login_move_handles(credential_id, drop)?)
    }

    /// Everything that can be checked before the login starts its way: this vault holds
    /// it, both computers share their sign-ins with each other, and the other vault would
    /// take it. Writes nothing.
    pub async fn prepare(
        &self,
        credential_id: &str,
        to: &str,
        budget: Instant,
    ) -> Result<LoginMovePlan, LoginMoveStop> {
        if !valid_member_id(to) || credential_id.is_empty() {
            return Err(stop("invalid_params", "permanent"));
        }
        let store = self.store();
        if let Some(copy) = store.remote_record(credential_id)? {
            return Err(StoreOpError::ManageHomeElsewhere {
                home_member: copy.home_member,
            }
            .into());
        }
        if let Some(open) = store.open_login_move_of(credential_id)? {
            // Asking again for the same way goes on with it.
            return if open.peer_member == to {
                Ok(LoginMovePlan {
                    move_id: open.move_id,
                    credential_id: credential_id.to_owned(),
                    to: to.to_owned(),
                })
            } else {
                Err(StoreOpError::CredentialMoving.into())
            };
        }
        let record = store.get(credential_id).map_err(|error| {
            if matches!(error, StoreOpError::NeedsReauth) {
                // A failed lookup doesn't change the refusal or prove replacement.
                if let Ok(Some(block)) = store.login_move_replacement_block(credential_id) {
                    return LoginMoveStop::replacement(block);
                }
            }
            error.into()
        })?;
        let not_movable = || StoreOpError::LoginMove(LoginMoveRefusal::NotMovable);
        check_movable(&record).map_err(StoreOpError::LoginMove)?;
        if login_has_ended(&record, false, super::transfer::wall_now_ms()) {
            return Err(StoreOpError::NeedsReauth.into());
        }
        let Some(adapter) = record.refresh_adapter.clone() else {
            return Err(not_movable().into());
        };
        let size = Secret::new(record.encode().map_err(|_| not_movable())?)
            .expose()
            .len();
        if size + BODY_MARGIN > credentials_core::kem::MAX_SEAL_PLAINTEXT {
            return Err(not_movable().into());
        }
        match own_key(store) {
            Ok(Ok(own)) if own.self_id == to => return Err(stop("invalid_params", "permanent")),
            Ok(Ok(_)) => {}
            Ok(Err(own)) => {
                return Err(LoginMoveStop::Refused {
                    code: "transfer_key_missing".into(),
                    class: "permanent",
                    remedy_member: own,
                    origin: LoginMoveRefusalOrigin::Local,
                })
            }
            Err(error) => return Err(error.into()),
        }
        self.shared_pairing(to, budget).await?;
        let params = json!({ "credential_id": credential_id, "refresh_adapter": adapter });
        match self.call(to, OP_LOGIN_MOVE_READY, params, budget).await {
            Reply::Answer(body) if body.get("ready") == Some(&Value::Bool(true)) => {}
            Reply::Answer(_) => return Err(stop("remote_reply_invalid", "permanent")),
            Reply::NoAnswer => return Err(stop("home_unreachable", "transient")),
            // The route to that vault exists, but its version doesn't offer the call.
            Reply::Refused { code, .. } if code == "fed_not_exposed" => {
                return Err(stop("vault_update_needed", "permanent"))
            }
            Reply::Refused { code, .. } if code.starts_with("fed_") => {
                return Err(stop("home_unreachable", "transient"))
            }
            // That vault tells a computer without its permission nothing more than this.
            // The sharing switch there gives the permission.
            Reply::Refused { code, .. } if code == "not_found" => {
                return Err(StoreOpError::LoginMove(LoginMoveRefusal::SharingOff).into())
            }
            Reply::Refused { code, class } => {
                return Err(stop_at(&code, class, LoginMoveRefusalOrigin::Remote))
            }
        }
        Ok(LoginMovePlan {
            move_id: random_transfer_id()
                .ok_or_else(|| StoreOpError::Encode("no random bytes".into()))?,
            credential_id: credential_id.to_owned(),
            to: to.to_owned(),
        })
    }

    /// Try once to bring an open move to its end.
    pub async fn attempt(&self, move_id: &str, budget: Instant) -> LoginMoveProgress {
        let open = |code: &str| LoginMoveProgress::Open {
            code: safe_code(code).to_owned(),
        };
        let read = || self.store().login_move_out(move_id).ok().flatten();
        let Some(row) = read() else {
            return open("store_error");
        };
        if let Some(ended) = ended(&row) {
            return ended;
        }
        let Some(_turn) = self.turn(&row.credential_id, budget).await else {
            return open("home_unreachable");
        };
        // The move may have ended while this one waited for its turn.
        let Some(row) = read() else {
            return open("store_error");
        };
        if let Some(ended) = ended(&row) {
            return ended;
        }
        match self.deliver(&row, budget).await {
            Ok(progress) => progress,
            Err(code) => {
                let _ = self.store().note_login_move_code(move_id, &code);
                open(&code)
            }
        }
    }

    async fn deliver(
        &self,
        row: &LoginMoveOut,
        budget: Instant,
    ) -> Result<LoginMoveProgress, String> {
        let store = self.store();
        let store_error = |_| "store_error".to_owned();
        let to = row.peer_member.as_str();
        // The pairing is needed to end the move, so look it up before the login goes out.
        let pairing_id = match self.shared_pairing(to, budget).await {
            Ok(pairing_id) => pairing_id,
            Err(LoginMoveStop::Refused { code, .. }) => return Err(code),
            Err(LoginMoveStop::Store(_)) => return Err("store_error".into()),
        };
        let keys = self.lookup("callosum.peer_keys_read", budget).await;
        let peer = match super::ingress::lookup_peer_transfer_key(&keys, to) {
            Lookup::Found(key) => key,
            Lookup::Absent => return Err("remote_setup_incomplete".into()),
            Lookup::Unavailable => return Err("callosum_unavailable".into()),
        };
        let own = own_key(store)
            .map_err(store_error)?
            .map_err(|_| "transfer_key_missing".to_owned())?;
        // Sealed anew for each attempt: either vault may have replaced its key.
        let Some(body) = store.login_move_body(&row.move_id).map_err(store_error)? else {
            return self.after(&row.move_id);
        };
        let aad = serde_json::to_string(&LoginMoveAad {
            move_id: row.move_id.clone(),
            credential_id: row.credential_id.clone(),
            sender: own.self_id.clone(),
            receiver: to.to_owned(),
            recipient_key_id: peer.key_id.clone(),
        })
        .map_err(|_| "store_error".to_owned())?;
        let plaintext =
            Secret::new(serde_json::to_vec(&body).map_err(|_| "store_error".to_owned())?);
        drop(body);
        let (enc, ciphertext) = credentials_core::kem::seal_auth(
            own.pem.expose(),
            &peer.public,
            plaintext.expose(),
            LOGIN_MOVE_INFO,
            aad.as_bytes(),
        )
        .map_err(|_| "seal_failed".to_owned())?;
        drop(plaintext);
        // Recorded before the first byte leaves, so that a later cancel knows of it.
        match store.note_login_move_attempt(&row.move_id) {
            Ok(true) => {}
            Ok(false) => return self.after(&row.move_id),
            Err(StoreOpError::NeedsReauth) => return Err("needs_reauth".into()),
            // A store error admitted no delivery. Report it without changing the open move.
            Err(_) => {
                return Ok(LoginMoveProgress::Open {
                    code: "store_error".into(),
                });
            }
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let params = json!({
            "enc": b64.encode(enc),
            "ciphertext": b64.encode(ciphertext),
            "aad": aad,
        });
        match self.call(to, OP_LOGIN_MOVE_TAKE, params, budget).await {
            Reply::Answer(body) if body.get("state").and_then(Value::as_str) == Some("taken") => {
                store
                    .finish_login_move_audited(&row.move_id, &pairing_id)
                    .map_err(store_error)?;
                self.after(&row.move_id)
            }
            // An earlier cancel arrived and its answer was lost. The other vault will never
            // take this move, so the login may stay.
            Reply::Refused { code, .. } if code == "login_move_cancelled" => {
                store
                    .end_cancelled_login_move_audited(&row.move_id, to)
                    .map_err(store_error)?;
                self.after(&row.move_id)
            }
            Reply::Refused { code, .. } => {
                if row.last_attempt_at_ms.is_none() && certainly_not_run(&code) {
                    store
                        .note_login_move_never_sent(&row.move_id)
                        .map_err(store_error)?;
                }
                Err(if code == "fed_not_exposed" {
                    "vault_update_needed".into()
                } else if code.starts_with("fed_") {
                    "home_unreachable".into()
                } else {
                    code
                })
            }
            Reply::Answer(_) => Err("remote_reply_invalid".into()),
            Reply::NoAnswer => Err("home_unreachable".into()),
        }
    }

    /// Where the move stands in the store now.
    fn after(&self, move_id: &str) -> Result<LoginMoveProgress, String> {
        self.store()
            .login_move_out(move_id)
            .ok()
            .flatten()
            .as_ref()
            .and_then(ended)
            .ok_or_else(|| "store_error".to_owned())
    }

    /// Stop a move. Before the first delivery this vault decides alone. Afterwards only
    /// the other one knows whether it has the login, so without its answer the move stays
    /// open.
    pub async fn cancel(
        &self,
        credential_id: &str,
        actor: &str,
        budget: Instant,
    ) -> Result<(LoginMoveOut, LoginMoveProgress), LoginMoveStop> {
        let store = self.store();
        let Some(row) = store.open_login_move_of(credential_id)? else {
            return Err(stop("login_move_not_found", "permanent"));
        };
        let Some(_turn) = self.turn(credential_id, budget).await else {
            let code = "home_unreachable".into();
            return Ok((row, LoginMoveProgress::Open { code }));
        };
        // Read again: an attempt that ran until now may have ended the move or sent it.
        let row = store.login_move_out(&row.move_id)?.unwrap_or(row);
        if let Some(ended) = ended(&row) {
            return Ok((row, ended));
        }
        if store.cancel_unsent_login_move_audited(&row.move_id, actor)? {
            return Ok((row, LoginMoveProgress::Cancelled));
        }
        let open = |code: &str| {
            let _ = store.note_login_move_code(&row.move_id, code);
            LoginMoveProgress::Open {
                code: safe_code(code).to_owned(),
            }
        };
        let to = row.peer_member.clone();
        let pairing = self.shared_pairing(&to, budget).await;
        let params = json!({ "move_id": row.move_id });
        let progress = match self.call(&to, OP_LOGIN_MOVE_CANCEL, params, budget).await {
            Reply::Answer(body) => match (body.get("state").and_then(Value::as_str), pairing) {
                (Some("cancelled"), _) => {
                    store.end_cancelled_login_move_audited(&row.move_id, actor)?;
                    LoginMoveProgress::Cancelled
                }
                (Some("taken"), Ok(pairing_id)) => {
                    store.finish_login_move_audited(&row.move_id, &pairing_id)?;
                    LoginMoveProgress::Moved
                }
                // It has the login. The next attempt ends the move.
                (Some("taken"), Err(_)) => open("callosum_unavailable"),
                _ => open("remote_reply_invalid"),
            },
            Reply::Refused { code, .. } if !code.starts_with("fed_") => open(&code),
            Reply::Refused { .. } | Reply::NoAnswer => open("home_unreachable"),
        };
        Ok((row, progress))
    }

    /// Finish the moves that are open: all of them at the start, for a login that was on
    /// its way when this vault stopped, and each again after growing pauses. At most
    /// [`MAX_LOGIN_MOVES_AT_ONCE`] are tried at once, the one that has waited longest first,
    /// so a computer that doesn't answer never holds up a move to another one.
    pub async fn run(self: Arc<Self>) {
        let mut writes = self.store().subscribe_writes();
        let mut waiting: HashMap<String, Waiting> = HashMap::new();
        let mut attempts = JoinSet::new();
        let mut starting = true;
        let mut unread = Backoff::default();
        loop {
            writes.borrow_and_update();
            let mut next = None;
            match self.store().open_login_moves() {
                Ok(open) => {
                    waiting.retain(|move_id, wait| {
                        wait.attempt.is_some() || open.iter().any(|row| row.move_id == *move_id)
                    });
                    for row in &open {
                        waiting.entry(row.move_id.clone()).or_insert_with(|| {
                            let mut wait = Waiting::now();
                            // The person's command makes the first attempt of a new move itself.
                            if !starting {
                                wait.later();
                            }
                            wait
                        });
                    }
                    starting = false;
                    unread.reset();
                }
                // Nobody could look, so nothing is known about new or ended moves. Those that
                // wait go on, and the list is read again without a write that asks for it.
                Err(_) => {
                    let pause = unread.next_delay_capped(MAX_LOGIN_MOVE_PAUSE_SECONDS);
                    next = Some(Instant::now() + pause);
                }
            }

            let mut idle: Vec<_> = waiting
                .iter_mut()
                .filter(|(_, wait)| wait.attempt.is_none())
                .collect();
            idle.sort_by_key(|(_, wait)| wait.due);
            for (move_id, wait) in idle {
                if attempts.len() >= MAX_LOGIN_MOVES_AT_ONCE {
                    // The end of an attempt wakes this loop.
                    break;
                }
                if wait.due > Instant::now() {
                    next = Some(next.map_or(wait.due, |read: Instant| read.min(wait.due)));
                    break;
                }
                let (moves, move_id) = (Arc::clone(&self), move_id.clone());
                let attempt = attempts.spawn(async move {
                    moves.attempt(&move_id, Instant::now() + moves.budget).await;
                });
                wait.attempt = Some(attempt.id());
            }

            tokio::select! {
                changed = writes.changed() => if changed.is_err() { return },
                Some(done) = attempts.join_next_with_id(), if !attempts.is_empty() => {
                    let id = match done {
                        Ok((id, ())) => id,
                        Err(failed) => failed.id(),
                    };
                    for wait in waiting.values_mut().filter(|wait| wait.attempt == Some(id)) {
                        wait.attempt = None;
                        wait.later();
                    }
                }
                () = async {
                    match next {
                        Some(due) => tokio::time::sleep_until(due).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }
}

/// An open move in the background task.
struct Waiting {
    backoff: Backoff,
    due: Instant,
    /// The attempt that runs now.
    attempt: Option<tokio::task::Id>,
}

impl Waiting {
    fn now() -> Self {
        Self {
            backoff: Backoff::default(),
            due: Instant::now(),
            attempt: None,
        }
    }

    fn later(&mut self) {
        self.due = Instant::now() + self.backoff.next_delay_capped(MAX_LOGIN_MOVE_PAUSE_SECONDS);
    }
}

/// How a move ended, or `None` while it is open.
fn ended(row: &LoginMoveOut) -> Option<LoginMoveProgress> {
    match row.state {
        LoginMoveState::Leaving => None,
        LoginMoveState::Cancelled => Some(LoginMoveProgress::Cancelled),
        LoginMoveState::Replaced => Some(LoginMoveProgress::Replaced),
        LoginMoveState::Moved | LoginMoveState::Taken => Some(LoginMoveProgress::Moved),
    }
}

#[cfg(test)]
#[path = "login_move_tests.rs"]
pub(crate) mod tests;
