//! In-memory requests for passkey recovery files sealed by a signed approver.

use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use credentials_core::{
    agent_secret::SecretError,
    federation::{is_lower_hex_16_bytes, ApproverClass, ApproverDevice},
    recovery::passkey_phone::{
        evaluated_prf_input, statement_sha256, Answer, DecapsulationKey, Envelope, EnvelopeChecks,
        SealParams, Statement, REQUEST_LIFETIME_MS,
    },
    recovery::recovery_key_id,
    store::{EncryptedStore, SecretHomeRole},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use tokio::{sync::Notify, time::Instant as OpDeadline};

use crate::{
    access_cingulate::{card_check::CardCheck, Cingulate},
    admin_surface::{refused, AdminOutcome, PhoneRecoveryAdmin},
    federation::{self, Lookup, OutboundClient},
    recovery_passkey_route as passkey_file,
    secret_phone::{answer, approval_clock, PhoneAnswer},
    RouteEpochs,
};

const PHONE_FILINGS_MAX: usize = 4;
const PHONE_OPEN_MAX: usize = 4;
const PHONE_FINAL_MAX: usize = 4;
const PHONE_WITHDRAWALS_MAX: usize = 16;
const PHONE_LIFETIME_LIMIT: Duration = Duration::from_millis(REQUEST_LIFETIME_MS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Busy,
    Unknown,
    InProgress,
    CardUnavailable,
    ApprovalInvalid,
    StoreError,
}

impl Refusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Busy => "request_busy",
            Self::Unknown => "request_unknown",
            Self::InProgress => "request_in_progress",
            Self::CardUnavailable => "card_unavailable",
            Self::ApprovalInvalid => "approval_invalid",
            Self::StoreError => "store_error",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::Unknown | Self::ApprovalInvalid => "permanent",
            Self::Busy | Self::InProgress | Self::CardUnavailable | Self::StoreError => "transient",
        }
    }

    fn body(self) -> Value {
        json!({"error": {"code": self.code(), "class": self.class()}})
    }

    fn admin(self) -> AdminOutcome {
        refused(self.code(), self.class(), None)
    }
}

#[async_trait::async_trait]
impl PhoneRecoveryAdmin for PhoneRequests {
    async fn request_file(
        self: Arc<Self>,
        store: &Arc<EncryptedStore>,
        outbound: Option<&OutboundClient>,
        deadline: OpDeadline,
    ) -> AdminOutcome {
        match request_phone_file(store, &self, outbound, deadline).await {
            Ok(request) => AdminOutcome::Ok(json!(request)),
            Err(refusal) => refusal,
        }
    }

    fn request_status(&self, request_id: &str) -> AdminOutcome {
        if !is_lower_hex_id(request_id) {
            return refused("invalid_params", "permanent", None);
        }
        let outcome = match self.status(request_id) {
            Ok(Status::Pending) => "pending",
            Ok(Status::Sealing) => "sealing",
            Ok(Status::Sealed) => "sealed",
            Ok(Status::Declined) => "declined",
            Ok(Status::Expired) => "expired",
            Ok(Status::Failed(code)) => {
                return AdminOutcome::Ok(json!({"outcome":"failed", "code":code}))
            }
            Err(error) => return error.admin(),
        };
        AdminOutcome::Ok(json!({"outcome":outcome}))
    }

    fn wake_card_pass(&self) {
        self.wake().notify_one();
    }
}

async fn request_phone_file(
    store: &Arc<EncryptedStore>,
    requests: &Arc<PhoneRequests>,
    outbound: Option<&OutboundClient>,
    deadline: OpDeadline,
) -> Result<Request, AdminOutcome> {
    let clock = approval_clock();
    let key_id = request_store_read(store, deadline, |store| {
        passkey_file::read_key(store)
            .map(|key| recovery_key_id(&key))
            .map_err(|error| {
                let (code, class, reason) = error.parts();
                refused(code, class, reason)
            })
    })
    .await??;

    let phone_unavailable = || refused("phone_unavailable", "transient", None);
    if store.cached_mapping_gates() != Some((true, Some(true))) {
        return Err(phone_unavailable());
    }

    match request_store_read(store, deadline, EncryptedStore::secret_serving_role).await? {
        SecretHomeRole::Single | SecretHomeRole::Home { .. } => {}
        SecretHomeRole::Remote { home_member } => {
            return Err(refused(
                "secret_home_elsewhere",
                "permanent",
                Some(&home_member),
            ));
        }
        SecretHomeRole::RemoteSetupIncomplete { self_member } => {
            return Err(refused(
                "remote_setup_incomplete",
                "permanent",
                self_member.as_deref(),
            ));
        }
        SecretHomeRole::StoreError => return Err(Refusal::StoreError.admin()),
    }

    let roster = request_await(
        deadline,
        federation::callosum_lookup(outbound, "callosum.paired_devices_read", deadline),
    )
    .await?;
    let body = roster.as_ref().map_err(|_| phone_unavailable())?;
    let devices = body
        .get("devices")
        .and_then(Value::as_array)
        .ok_or_else(phone_unavailable)?;
    let pairings: Vec<_> = devices
        .iter()
        .filter_map(|device| {
            let class = ApproverClass::from_roster(device.get("class")?.as_str()?)?;
            let fingerprint = device.get("fingerprint")?.as_str()?;
            if !is_lower_hex_16_bytes(fingerprint) {
                return None;
            }
            let device = ApproverDevice { class, fingerprint };
            let Lookup::Found(pairing) = federation::ingress::decode_approver_pairing(body, device)
            else {
                return None;
            };
            Some((class, fingerprint.to_owned(), pairing))
        })
        .collect();
    let registered = request_store_read(store, deadline, move |store| {
        for (class, fingerprint, pairing) in pairings {
            if OpDeadline::now() >= deadline {
                return Err(Refusal::CardUnavailable.admin());
            }
            if store
                .secret_approver_keys_registered(
                    ApproverDevice {
                        class,
                        fingerprint: &fingerprint,
                    },
                    &pairing,
                )
                .map_err(|_| Refusal::StoreError.admin())?
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await??;
    if !registered {
        return Err(phone_unavailable());
    }

    let Lookup::Found(computer) = federation::decode_self_member(body) else {
        return Err(refused("computer_unavailable", "transient", None));
    };
    let cingulate = Cingulate::new(outbound.ok_or_else(|| Refusal::CardUnavailable.admin())?);
    let filing = requests
        .insert(key_id, &computer, clock(), deadline)
        .map_err(Refusal::admin)?;
    cingulate
        .file_phone(filing, deadline)
        .await
        .map_err(Refusal::admin)
}

async fn request_store_read<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    deadline: OpDeadline,
    read: impl FnOnce(&EncryptedStore) -> T + Send + 'static,
) -> Result<T, AdminOutcome> {
    let store = Arc::clone(store);
    request_await(deadline, async move {
        // A running blocking read may finish after timeout. It has no request table
        // or outbound client, so it cannot insert or file after the caller gives up.
        tokio::task::spawn_blocking(move || read(&store)).await
    })
    .await?
    .map_err(|_| Refusal::StoreError.admin())
}

async fn request_await<T>(
    deadline: OpDeadline,
    future: impl Future<Output = T>,
) -> Result<T, AdminOutcome> {
    if OpDeadline::now() < deadline {
        if let Ok(result) = tokio::time::timeout_at(deadline, future).await {
            if OpDeadline::now() < deadline {
                return Ok(result);
            }
        }
    }
    Err(Refusal::CardUnavailable.admin())
}

fn is_lower_hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) async fn seal_from_local_desktop(
    store: Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    actor: &'static str,
    params: &Value,
) -> PhoneAnswer {
    let params = match SealParams::parse(params) {
        Ok(params) => params,
        Err(error) => return answer(Err(error)),
    };
    let clock = approval_clock();
    let read = Arc::clone(&store);
    let (approval_key, fingerprint) =
        match tokio::task::spawn_blocking(move || read.recovery_passkey_desktop_key()).await {
            Ok(Ok(key)) => key,
            Ok(Err(refusal)) => return PhoneAnswer::Reply(refusal),
            Err(_) => return answer(Err(SecretError::StoreError)),
        };
    let reply = seal_for_approver(
        store,
        routes,
        &fingerprint,
        actor.to_owned(),
        params,
        approval_key,
        clock,
    )
    .await;
    PhoneAnswer::Reply(reply.unwrap_or_else(|refusal| refusal))
}

pub(crate) async fn seal(
    store: Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    device: ApproverDevice<'_>,
    params: SealParams,
    approval_key: Vec<u8>,
    clock: impl FnOnce() -> i64,
) -> Result<Value, Value> {
    seal_for_approver(
        store,
        routes,
        device.fingerprint,
        device.route_id(),
        params,
        approval_key,
        clock,
    )
    .await
}

async fn seal_for_approver(
    store: Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    fingerprint: &str,
    actor: String,
    params: SealParams,
    approval_key: Vec<u8>,
    clock: impl FnOnce() -> i64,
) -> Result<Value, Value> {
    let envelope = Envelope::verify_for_replay(&params, &approval_key, fingerprint)
        .map_err(SecretError::body)?;
    envelope
        .check_payload(&params.payload)
        .map_err(SecretError::body)?;
    match routes
        .phone_requests()
        .claim(&envelope, params, clock())
        .map_err(Refusal::body)?
    {
        Claim::Replay(reply) => {
            serde_json::from_slice(&reply).map_err(|_| Refusal::StoreError.body())
        }
        Claim::Started(claim, material) => {
            let routes = Arc::clone(routes);
            // The blocking task owns the claim, so dropping the route cannot lose
            // the reply after an export commits. The guard also covers unwinding.
            tokio::task::spawn_blocking(move || {
                complete_seal(&store, &routes, &actor, claim, material)
            })
            .await
            .map_err(|_| Refusal::StoreError.body())?
        }
    }
}

fn complete_seal(
    store: &EncryptedStore,
    routes: &RouteEpochs,
    actor: &str,
    claim: ClaimGuard,
    material: ClaimMaterial,
) -> Result<Value, Value> {
    let prf_output = match material
        .key
        .open(&material.statement_sha256, &material.payload)
    {
        Ok(prf_output) => prf_output,
        Err(_) => {
            claim.fail("transport_invalid");
            return Err(json!({"error": {"code": "transport_invalid", "class": "permanent"}}));
        }
    };
    let result = (|| {
        let _lock = routes
            .recovery_change_lock()
            .lock()
            .map_err(|_| crate::recovery_create_route::Refusal::Store)?;
        let key = passkey_file::read_matching_key(store, &material.recovery_key_id)?;
        passkey_file::seal_and_record(
            store,
            actor,
            &material.recovery_key_id,
            &material.evaluated_prf_input,
            material.payload.credential_id(),
            &prf_output,
            &key,
        )
    })();
    match result {
        Ok(reply) => {
            claim.save(reply.to_string().into_bytes());
            Ok(reply)
        }
        Err(refusal) => {
            claim.fail(refusal.parts().0);
            Err(refusal.body())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Pending,
    Sealing,
    Sealed,
    Declined,
    Expired,
    Failed(&'static str),
}

enum Outcome {
    Sealed(Vec<u8>),
    Declined,
    Expired,
    Failed(&'static str),
}

enum State {
    Pending(DecapsulationKey),
    Sealing,
    Final { outcome: Outcome, at: Instant },
}

impl State {
    fn pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }
}

struct Replay {
    envelope: Vec<u8>,
    payload: Arc<Answer>,
}

#[derive(PartialEq, Eq)]
enum Withdrawal {
    None,
    Owed,
    Sent,
}

struct Entry {
    request: Request,
    evaluated_prf_input: [u8; 32],
    // The card carries these exact bytes; settlements match their hash, not parsed JSON.
    statement: Vec<u8>,
    statement_sha256: [u8; 32],
    issued_at_ms: u64,
    created: Instant,
    elicitation_id: Option<String>,
    filing_returned: bool,
    state: State,
    replay: Option<Replay>,
    withdrawal: Withdrawal,
}

impl Entry {
    fn owed(&self) -> Option<&str> {
        if self.withdrawal == Withdrawal::Owed {
            self.elicitation_id.as_deref()
        } else {
            None
        }
    }

    fn prunable(&self) -> bool {
        self.filing_returned && matches!(self.state, State::Final { .. })
    }
}

#[derive(Default)]
struct Table {
    // Open entries keep insertion order; final entries keep transition order.
    entries: VecDeque<Entry>,
    withdrawals: VecDeque<(String, Instant)>,
}

impl Table {
    fn find(&self, request_id: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.request.request_id == request_id)
    }

    fn finish(&mut self, index: usize, outcome: Outcome, at: Instant, owe: bool) {
        let mut entry = self.entries.remove(index).expect("entry index under lock");
        entry.state = State::Final { outcome, at };
        if owe {
            entry.withdrawal = Withdrawal::Owed;
        }
        self.entries.push_back(entry);
    }

    fn prune_final(&mut self, now: Instant) {
        let mut count = self.entries.iter().filter(|entry| entry.prunable()).count();
        while let Some(index) = self.entries.iter().position(|entry| {
            entry.prunable()
                && (count > PHONE_FINAL_MAX
                    || matches!(entry.state, State::Final { at, .. } if now.duration_since(at) >= PHONE_LIFETIME_LIMIT))
        }) {
            let entry = self.entries.remove(index).expect("entry index under lock");
            if let Some(id) = entry.owed() {
                if self.withdrawals.len() == PHONE_WITHDRAWALS_MAX {
                    self.withdrawals.pop_front();
                }
                self.withdrawals.push_back((id.to_owned(), now));
            }
            count -= 1;
        }
    }

    fn advance(&mut self, now: Instant, wake: &Notify) {
        self.withdrawals
            .retain(|(_, queued)| now.duration_since(*queued) < PHONE_LIFETIME_LIMIT);
        while let Some(index) = self.entries.iter().position(|entry| {
            entry.state.pending() && now.duration_since(entry.created) >= PHONE_LIFETIME_LIMIT
        }) {
            self.finish(index, Outcome::Expired, now, true);
            wake.notify_one();
        }
        self.prune_final(now);
    }
}

type Draw = dyn Fn() -> Result<([u8; 16], [u8; 32]), Refusal> + Send + Sync;

/// Shared by the recovery operations and the single Cingulate feed task.
pub(crate) struct PhoneRequests {
    table: Mutex<Table>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    draw: Box<Draw>,
    wake: Arc<Notify>,
    pub(crate) answers_lock: tokio::sync::Mutex<()>,
    pub(crate) proposal_filing_lock: tokio::sync::Mutex<()>,
    pub(crate) card_check: tokio::sync::Mutex<CardCheck>,
}

impl fmt::Debug for PhoneRequests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneRequests").finish_non_exhaustive()
    }
}

impl Default for PhoneRequests {
    fn default() -> Self {
        Self::new(Instant::now, draw_request)
    }
}

impl PhoneRequests {
    pub(crate) fn new(
        clock: impl Fn() -> Instant + Send + Sync + 'static,
        draw: impl Fn() -> Result<([u8; 16], [u8; 32]), Refusal> + Send + Sync + 'static,
    ) -> Self {
        Self {
            table: Mutex::default(),
            clock: Box::new(clock),
            draw: Box::new(draw),
            wake: Arc::default(),
            answers_lock: tokio::sync::Mutex::default(),
            proposal_filing_lock: tokio::sync::Mutex::default(),
            card_check: tokio::sync::Mutex::default(),
        }
    }

    pub(crate) fn wake(&self) -> &Arc<Notify> {
        &self.wake
    }

    fn lock(&self) -> (Instant, MutexGuard<'_, Table>) {
        let mut table = self.table.lock().unwrap_or_else(|p| p.into_inner());
        let now = (self.clock)();
        table.advance(now, &self.wake);
        (now, table)
    }

    pub(crate) fn insert(
        self: &Arc<Self>,
        recovery_key_id: String,
        computer: &str,
        issued_at_ms: i64,
        deadline: OpDeadline,
    ) -> Result<Filing, Refusal> {
        let (now, mut table) = self.lock();
        if OpDeadline::now() >= deadline {
            return Err(Refusal::CardUnavailable);
        }
        if table
            .entries
            .iter()
            .filter(|entry| !entry.filing_returned)
            .count()
            >= PHONE_FILINGS_MAX
        {
            return Err(Refusal::Busy);
        }
        let evict = if table
            .entries
            .iter()
            .filter(|entry| !matches!(entry.state, State::Final { .. }))
            .count()
            >= PHONE_OPEN_MAX
        {
            Some(
                table
                    .entries
                    .iter()
                    .position(|entry| entry.state.pending())
                    .ok_or(Refusal::Busy)?,
            )
        } else {
            None
        };
        let (id, prf_input) = (self.draw)()?;
        let request_id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        if table.find(&request_id).is_some() {
            return Err(Refusal::StoreError);
        }
        let (key, public) = DecapsulationKey::generate().map_err(|_| Refusal::StoreError)?;
        let statement = Statement::new(
            &request_id,
            computer,
            &recovery_key_id,
            &prf_input,
            &public,
            issued_at_ms,
        )
        .map_err(|_| Refusal::StoreError)?;
        let evaluated_prf_input = evaluated_prf_input(&statement.computer, &prf_input);
        let issued_at_ms = statement.issued_at_ms;
        let request = Request {
            request_id,
            recovery_key_id,
            expires_at_ms: statement.expires_at_ms,
        };
        let statement = statement.encode().map_err(|_| Refusal::StoreError)?;
        if OpDeadline::now() >= deadline {
            return Err(Refusal::CardUnavailable);
        }
        if let Some(index) = evict {
            table.finish(index, Outcome::Failed("request_replaced"), now, true);
            table.prune_final(now);
            self.wake.notify_one();
        }
        table.entries.push_back(Entry {
            request: request.clone(),
            evaluated_prf_input,
            statement_sha256: statement_sha256(&statement),
            statement,
            issued_at_ms,
            created: now,
            elicitation_id: None,
            filing_returned: false,
            state: State::Pending(key),
            replay: None,
            withdrawal: Withdrawal::None,
        });
        let statement_b64url = BASE64_URL_SAFE_NO_PAD
            .encode(&table.entries.back().expect("inserted under lock").statement);
        Ok(Filing {
            table: Arc::clone(self),
            request: Some(request),
            statement_b64url,
        })
    }

    pub(crate) fn status(&self, request_id: &str) -> Result<Status, Refusal> {
        let (_, table) = self.lock();
        let entry = &table.entries[table.find(request_id).ok_or(Refusal::Unknown)?];
        Ok(match &entry.state {
            State::Pending(_) => Status::Pending,
            State::Sealing => Status::Sealing,
            State::Final { outcome, .. } => match outcome {
                Outcome::Sealed(_) => Status::Sealed,
                Outcome::Declined => Status::Declined,
                Outcome::Expired => Status::Expired,
                Outcome::Failed(code) => Status::Failed(code),
            },
        })
    }

    fn finish_filing(&self, request_id: &str, result: Option<(String, OpDeadline)>) -> bool {
        let (now, mut table) = self.lock();
        let Some(index) = table.find(request_id) else {
            return false;
        };
        let entry = &mut table.entries[index];
        let id = result.and_then(|(id, deadline)| (OpDeadline::now() < deadline).then_some(id));
        let filed = id.is_some();
        if !filed && entry.state.pending() {
            table.entries.remove(index);
        } else {
            entry.elicitation_id = id;
            entry.filing_returned = true;
            if filed {
                self.wake.notify_one();
            } else {
                entry.withdrawal = Withdrawal::None;
            }
            table.prune_final(now);
        }
        filed
    }

    pub(crate) fn claim(
        self: &Arc<Self>,
        envelope: &Envelope,
        params: SealParams,
        now_ms: i64,
    ) -> Result<Claim, Refusal> {
        let (_, mut table) = self.lock();
        let index = table.find(&envelope.request_id).ok_or(Refusal::Unknown)?;
        let entry = &mut table.entries[index];
        if !entry.state.pending() {
            let identical = entry.replay.as_ref().is_some_and(|prior| {
                prior.envelope == params.envelope && *prior.payload == params.payload
            });
            return match &entry.state {
                State::Sealing if identical => Err(Refusal::InProgress),
                State::Final {
                    outcome: Outcome::Sealed(reply),
                    ..
                } if identical => Ok(Claim::Replay(reply.clone())),
                _ => Err(Refusal::Unknown),
            };
        }
        envelope
            .check_pending(
                &entry.statement_sha256,
                entry.issued_at_ms,
                entry.request.expires_at_ms,
                now_ms,
            )
            .map_err(|_| Refusal::ApprovalInvalid)?;
        let State::Pending(key) = std::mem::replace(&mut entry.state, State::Sealing) else {
            unreachable!("pending checked under lock");
        };
        let payload = Arc::new(params.payload);
        entry.replay = Some(Replay {
            envelope: params.envelope,
            payload: Arc::clone(&payload),
        });
        entry.withdrawal = Withdrawal::Owed;
        self.wake.notify_one();
        Ok(Claim::Started(
            ClaimGuard {
                table: Arc::clone(self),
                request_id: Some(envelope.request_id.clone()),
            },
            ClaimMaterial {
                key,
                evaluated_prf_input: entry.evaluated_prf_input,
                recovery_key_id: entry.request.recovery_key_id.clone(),
                statement_sha256: entry.statement_sha256,
                payload,
            },
        ))
    }

    fn finish_claim(&self, request_id: &str, outcome: Outcome) {
        let (now, mut table) = self.lock();
        if let Some(index) = table.find(request_id) {
            if matches!(table.entries[index].state, State::Sealing) {
                table.finish(index, outcome, now, false);
                table.prune_final(now);
            }
        }
    }

    pub(crate) fn apply_settlements<'a>(
        &self,
        settlements: impl IntoIterator<Item = Settlement<'a>>,
    ) {
        let (now, mut table) = self.lock();
        for settlement in settlements {
            let (index, outcome) = match settlement {
                Settlement::Declined(bytes) => {
                    let hash = statement_sha256(bytes);
                    (
                        table.entries.iter().position(|entry| {
                            entry.state.pending() && entry.statement_sha256 == hash
                        }),
                        Outcome::Declined,
                    )
                }
                Settlement::Tombstone(id) => (
                    table.entries.iter().position(|entry| {
                        entry.state.pending() && entry.elicitation_id.as_deref() == Some(id)
                    }),
                    Outcome::Expired,
                ),
            };
            if let Some(index) = index {
                table.finish(index, outcome, now, false);
            }
        }
        table.prune_final(now);
    }

    pub(crate) fn advance(&self) {
        drop(self.lock());
    }

    pub(crate) fn has_work(&self) -> bool {
        let (_, table) = self.lock();
        !table.withdrawals.is_empty()
            || table
                .entries
                .iter()
                .any(|entry| entry.state.pending() || entry.owed().is_some())
    }

    pub(crate) fn withdrawals(&self) -> Vec<String> {
        let (_, table) = self.lock();
        let mut ids = Vec::new();
        for id in table
            .entries
            .iter()
            .filter_map(Entry::owed)
            .chain(table.withdrawals.iter().map(|(id, _)| id.as_str()))
        {
            if !ids.iter().any(|other| other == id) {
                ids.push(id.to_owned());
            }
        }
        ids
    }

    pub(crate) fn confirm_withdrawal(&self, elicitation_id: &str) {
        let (_, mut table) = self.lock();
        for entry in &mut table.entries {
            if entry.owed() == Some(elicitation_id) {
                entry.withdrawal = Withdrawal::Sent;
            }
        }
        table.withdrawals.retain(|(id, _)| id != elicitation_id);
    }
}

pub(crate) enum Settlement<'a> {
    Declined(&'a [u8]),
    Tombstone(&'a str),
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct Request {
    pub(crate) request_id: String,
    pub(crate) recovery_key_id: String,
    pub(crate) expires_at_ms: u64,
}

/// Owns the unfinished filing across awaits. Cancelling it cannot leave a pending key.
pub(crate) struct Filing {
    table: Arc<PhoneRequests>,
    request: Option<Request>,
    pub(crate) statement_b64url: String,
}

impl Filing {
    pub(crate) fn complete(
        mut self,
        id: Option<String>,
        deadline: OpDeadline,
    ) -> Result<Request, Refusal> {
        let request = self.request.take().expect("one filing result");
        if self
            .table
            .finish_filing(&request.request_id, id.map(|id| (id, deadline)))
        {
            Ok(request)
        } else {
            Err(Refusal::CardUnavailable)
        }
    }
}

impl Drop for Filing {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            self.table.finish_filing(&request.request_id, None);
        }
    }
}

pub(crate) enum Claim {
    Started(ClaimGuard, ClaimMaterial),
    Replay(Vec<u8>),
}

pub(crate) struct ClaimMaterial {
    pub(crate) key: DecapsulationKey,
    pub(crate) evaluated_prf_input: [u8; 32],
    pub(crate) recovery_key_id: String,
    pub(crate) statement_sha256: [u8; 32],
    pub(crate) payload: Arc<Answer>,
}

/// Move this guard into the blocking task, so it records the outcome even if the caller goes away.
pub(crate) struct ClaimGuard {
    table: Arc<PhoneRequests>,
    request_id: Option<String>,
}

impl ClaimGuard {
    pub(crate) fn save(mut self, reply: Vec<u8>) {
        self.finish(Outcome::Sealed(reply));
    }

    pub(crate) fn fail(mut self, code: &'static str) {
        self.finish(Outcome::Failed(code));
    }

    fn finish(&mut self, outcome: Outcome) {
        if let Some(request_id) = self.request_id.take() {
            self.table.finish_claim(&request_id, outcome);
        }
    }
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.finish(Outcome::Failed(Refusal::StoreError.code()));
    }
}

fn draw_request() -> Result<([u8; 16], [u8; 32]), Refusal> {
    let rng = SystemRandom::new();
    let (mut id, mut prf_input) = ([0; 16], [0; 32]);
    rng.fill(&mut id).map_err(|_| Refusal::StoreError)?;
    rng.fill(&mut prf_input).map_err(|_| Refusal::StoreError)?;
    Ok((id, prf_input))
}

#[cfg(test)]
mod admin_tests {
    use super::*;
    use crate::{
        admin_surface::REQUEST_OP_LIMIT,
        operator_confirmation::{confirmed, StandIn},
        operator_op_tests::Rig,
        tests::federation_fixture_support::{
            self as support, poll_once, resolved_after_advance, wait_for_signal, Held, Ledger,
            Reply, SharedCallosumStandIn,
        },
        OP_ADMIN_OP,
    };
    use credentials_core::{
        admin_ops::ADMIN_OP_SCHEMA_V2,
        audit::{AuditCtx, AuditOp},
        recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
        test_support::TestTempDir,
    };
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use subc_protocol::{Frame, FrameType, Principal};

    const REQUEST: &str = "recovery.passkey_phone_request";
    const STATUS: &str = "recovery.passkey_phone_status";
    const ROSTER: &str = "callosum.paired_devices_read";
    const FILE: &str = "consent.request";
    const PHONE: &str = "fedcba9876543210fedcba9876543210";
    const HOME: &str = "fed-computer:22222222222222222222222222222222";
    const ID: &str = "00112233445566778899aabbccddeeff";

    fn request_body() -> Value {
        json!({"op": REQUEST, "v": ADMIN_OP_SCHEMA_V2})
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x72; 32]).unwrap()
    }

    fn card_reply() -> Reply {
        Reply::Ok(json!({"elicitation_id":"phone-card"}))
    }

    fn paired_devices(pairing: &str, with_self: bool) -> Value {
        let mut reply =
            json!({"devices":[{"class":"phone", "fingerprint":PHONE, "pairing_id":pairing}]});
        if with_self {
            reply["self"] = json!({"static_public_key_hex": "ab".repeat(32)});
        }
        reply
    }

    struct Fixture {
        rig: Arc<Rig>,
        stand: SharedCallosumStandIn,
        _root: TestTempDir,
    }

    impl Fixture {
        async fn new() -> Self {
            let rig = Arc::new(Rig::new(vec![]));
            let root = support::temp_root("phone-admin");
            let stand = SharedCallosumStandIn::start(&root).await;
            assert!(rig.admin.home().attach_outbound(OutboundClient::for_daemon(
                stand.connection_file(),
                "claustrum",
                Some("phone-admin"),
            )));
            assert!(rig
                .admin
                .attach_phone_requests(rig.routes.phone_requests().clone()));
            let f = Self {
                rig,
                stand,
                _root: root,
            };
            f.rig.bind_desktop().await;
            f.rig
                .store
                .set_secret_phone_mapping_audited(
                    true,
                    AuditCtx::admin(AuditOp::SecretPhoneGateSet),
                )
                .unwrap();
            f.member_mapping(true);
            let approval = signing_key().verifying_key().to_encoded_point(false);
            f.rig.db().execute(
                "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
                 VALUES (?1, 'pair-A', zeroblob(32), ?2, 0)",
                rusqlite::params![PHONE, approval.as_bytes()],
            ).unwrap();
            f.answer(ROSTER, Reply::Ok(paired_devices("pair-A", true)));
            f.answer(FILE, card_reply());
            f
        }

        fn table(&self) -> &Arc<PhoneRequests> {
            self.rig.routes.phone_requests()
        }

        fn answer(&self, method: &str, reply: Reply) {
            self.stand.answer(support::TARGET_MODULE, method, reply);
        }

        fn member_mapping(&self, enabled: bool) {
            self.rig
                .store
                .set_federation_member_mapping_audited(
                    enabled,
                    AuditCtx::admin(AuditOp::FederationGateSet),
                )
                .unwrap();
        }

        fn install_key(&self) -> String {
            let key = RecoveryKey::new([7; 32]);
            self.rig
                .store
                .stage_recovery_key(RecoveryChange::Created, &key)
                .unwrap();
            self.rig
                .store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
            recovery_key_id(&key)
        }

        async fn call(&self, body: Value) -> Frame {
            wait_for_signal(call_admin(&self.rig, body)).await
        }

        async fn status(&self, id: &str) -> Frame {
            self.call(json!({"op": STATUS, "v": ADMIN_OP_SCHEMA_V2, "request_id": id}))
                .await
        }

        fn launch(&self) -> tokio::task::JoinHandle<Frame> {
            let rig = Arc::clone(&self.rig);
            tokio::spawn(async move { call_admin(&rig, request_body()).await })
        }

        async fn launch_cancellable(&self) -> tokio::task::JoinHandle<AdminOutcome> {
            let p = self.rig.signed_admin_params(&request_body()).await;
            let admin = Arc::clone(&self.rig.admin);
            tokio::spawn(async move {
                // Aborting this task cancels execute_as, not just a caller waiting for its reply.
                admin
                    .execute_as(
                        7,
                        1,
                        Some(&Principal::Direct),
                        p["op_body"].as_str().unwrap().as_bytes(),
                        p["tag_hex"].as_str().unwrap(),
                    )
                    .await
            })
        }

        fn filings(&self) -> Vec<Value> {
            self.stand
                .ledger()
                .into_iter()
                .filter_map(|row| match row {
                    Ledger::Request {
                        target,
                        method,
                        params,
                    } if target == "cingulate" && method == FILE => Some(params),
                    _ => None,
                })
                .collect()
        }

        fn latest_statement(&self) -> String {
            self.filings().last().unwrap()["vault_recovery_passkey"]["statement_b64url"]
                .as_str()
                .unwrap()
                .to_owned()
        }

        fn hold_filing(&self) -> Held {
            let held = Held::new();
            self.answer(FILE, Reply::Hold(held.clone()));
            held
        }
    }

    async fn call_admin(rig: &Rig, body: Value) -> Frame {
        rig.request(OP_ADMIN_OP, rig.signed_admin_params(&body).await)
            .await
    }

    fn result(frame: Frame) -> Value {
        assert_eq!(frame.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    }

    fn assert_refused(frame: Frame, reason: &str) {
        assert_eq!(frame.header.ty, FrameType::Error, "expected {reason}");
        let error: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(error["code"], "admin_refused");
        assert_eq!(error["message"], reason);
    }

    fn seal_params(statement: &str) -> Value {
        use credentials_core::recovery::passkey_phone::{envelope_bytes, seal_answer};
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(statement).unwrap();
        let issued_at_ms = Statement::decode_for_any_computer(statement)
            .unwrap()
            .issued_at_ms;
        let payload = seal_answer(&bytes, &[1, 0, 3], &[19; 32]).unwrap();
        let envelope = envelope_bytes(&bytes, &payload, PHONE, issued_at_ms).unwrap();
        let signature: Signature = signing_key().sign(&envelope);
        json!({
            "envelope_b64url":BASE64_URL_SAFE_NO_PAD.encode(&envelope),
            "signature_b64url":BASE64_URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            "credential_id_b64url":BASE64_URL_SAFE_NO_PAD.encode(payload.credential_id()),
            "kem_ciphertext_b64url":BASE64_URL_SAFE_NO_PAD.encode(payload.kem_ciphertext()),
            "sealed_prf_b64url":BASE64_URL_SAFE_NO_PAD.encode(payload.sealed_prf()),
        })
    }

    async fn seal_statement(f: &Fixture, statement: &str, params: &Value) -> Result<Value, Value> {
        let approval = signing_key().verifying_key().to_encoded_point(false);
        let issued = Statement::decode_for_any_computer(statement)
            .unwrap()
            .issued_at_ms as i64;
        seal(
            Arc::clone(&f.rig.store),
            &f.rig.routes,
            ApproverDevice {
                class: ApproverClass::Phone,
                fingerprint: PHONE,
            },
            SealParams::parse(params).unwrap(),
            approval.as_bytes().to_vec(),
            || issued,
        )
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn admin_request_and_status_do_not_confirm_or_write() {
        let f = Fixture::new().await;
        let key_id = f.install_key();
        let desktop = StandIn::attach(&f.rig.admin, Ok(confirmed()), None);
        let store_observation = || {
            let db = f.rig.db();
            let bytes = std::fs::read(db.path().unwrap()).unwrap();
            (
                ring::digest::digest(&ring::digest::SHA256, &bytes)
                    .as_ref()
                    .to_vec(),
                f.rig.store.audit_tip().unwrap(),
                f.rig.store.verify_audit_chain().unwrap(),
            )
        };
        let before = store_observation();
        let reply = result(f.call(request_body()).await);
        let statement = Statement::decode_for_any_computer(&f.latest_statement()).unwrap();
        let Lookup::Found(computer) =
            federation::decode_self_member(&paired_devices("pair-A", true))
        else {
            panic!("the stand-in supplied a self key");
        };
        assert_eq!(statement.computer, computer);
        assert_eq!(
            reply,
            json!({"request_id":statement.request_id, "recovery_key_id":key_id,
            "expires_at_ms":statement.expires_at_ms})
        );
        assert_eq!(
            f.filings(),
            vec![json!({"kind":"vault_recovery_passkey",
            "vault_recovery_passkey":{"statement_b64url":f.latest_statement()}})]
        );
        assert_eq!(store_observation(), before);

        let outbound_before = f.stand.ledger().len();
        assert_eq!(
            result(f.status(&statement.request_id).await),
            json!({"outcome":"pending"})
        );
        assert_refused(
            f.status("00112233445566778899AABBCCDDEEFF").await,
            "invalid_params/permanent",
        );
        assert_refused(f.status(ID).await, "request_unknown/permanent");
        assert_eq!(f.stand.ledger().len(), outbound_before);
        assert_eq!(store_observation(), before);
        assert!(desktop.requests.lock().unwrap().is_empty());

        let manifest = crate::manifest("claustrum", None);
        let crate::ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0]
        else {
            panic!("expected a management surface");
        };
        for op in [REQUEST, STATUS] {
            assert!(!operations.iter().any(|entry| entry.name == op));
            // The route resolver has no entry for either name. The fixture injects a
            // request on an existing bind, bypassing that resolver and its not_found.
            let raw = f.rig.request(op, json!({})).await;
            assert_eq!(raw.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<Value>(&raw.body).unwrap()["code"],
                "unknown_method"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn admin_request_files_one_card_when_an_app_is_eligible() {
        use sha2::{Digest, Sha256};

        let f = Fixture::new().await;
        let key_id = f.install_key();
        let approval = signing_key().verifying_key().to_encoded_point(false);
        let proof = format!("{:x}", Sha256::digest(approval.as_bytes()));
        let app_roster = |proof: &str| {
            json!({
                "devices":[
                    {"class":"phone", "fingerprint":"11111111111111111111111111111111", "pairing_id":"unregistered"},
                    {"class":"app", "fingerprint":PHONE, "pairing_id":"pair-A", "approval_key_fingerprint":proof},
                ],
                "self":{"static_public_key_hex":"ab".repeat(32)},
            })
        };
        f.answer(ROSTER, Reply::Ok(app_roster(&"0".repeat(64))));
        assert_refused(f.call(request_body()).await, "phone_unavailable/transient");
        assert!(f.filings().is_empty());

        f.answer(ROSTER, Reply::Ok(app_roster(&proof)));
        let reply = result(f.call(request_body()).await);
        assert_eq!(reply["recovery_key_id"], key_id);
        assert_eq!(f.filings().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn admin_request_checks_key_gates_role_pairing_and_self_in_order() {
        let f = Fixture::new().await;
        f.member_mapping(false);
        assert_refused(f.call(request_body()).await, "no_recovery_key/permanent");
        f.rig
            .store
            .stage_recovery_key(RecoveryChange::Created, &RecoveryKey::new([7; 32]))
            .unwrap();
        assert_refused(
            f.call(request_body()).await,
            "recovery_change_unfinished/transient",
        );
        f.rig
            .store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        f.rig
            .store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let set_role = |home| {
            f.rig
                .store
                .set_secret_home_audited(home, AuditCtx::admin(AuditOp::SecretHomeSet))
                .unwrap()
        };
        set_role(Some(HOME));
        assert_refused(f.call(request_body()).await, "phone_unavailable/transient");
        f.member_mapping(true);
        assert_refused(
            f.call(request_body()).await,
            &format!("secret_home_elsewhere/permanent: remedy_member={HOME}"),
        );
        assert!(f.stand.methods("callosum").is_empty());
        // After the switch to permissions for all computers there is no home, so the old
        // setting stops nothing and the request goes on to the pairings below.
        f.rig
            .db()
            .execute("UPDATE secret_permission_state SET mode='fleet'", [])
            .unwrap();

        for (reply, reason) in [
            (
                Reply::RouteRefusal("fed_not_ready".into()),
                "phone_unavailable/transient",
            ),
            (
                Reply::Ok(paired_devices("stale", false)),
                "phone_unavailable/transient",
            ),
            (
                Reply::Ok(paired_devices("pair-A", false)),
                "computer_unavailable/transient",
            ),
        ] {
            f.answer(ROSTER, reply);
            assert_refused(f.call(request_body()).await, reason);
        }
        assert_eq!(f.stand.methods("callosum"), vec![ROSTER; 3]);
        assert!(f.filings().is_empty());
        assert!(f.table().lock().1.entries.is_empty());
    }

    /// After the move to permissions for all computers every vault serves itself, so an old
    /// setting that names another computer no longer refuses.
    #[tokio::test(start_paused = true)]
    async fn an_old_home_setting_refuses_the_request_only_before_the_switch() {
        let f = Fixture::new().await;
        f.install_key();
        f.rig
            .store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        f.rig
            .store
            .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        assert_refused(
            f.call(request_body()).await,
            &format!("secret_home_elsewhere/permanent: remedy_member={HOME}"),
        );
        assert!(f.table().lock().1.entries.is_empty());

        f.rig
            .db()
            .execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
            .unwrap();
        f.call(request_body()).await;
        assert_eq!(f.table().lock().1.entries.len(), 1);
        assert_eq!(f.filings().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn phone_request_deadline_includes_lookup_and_filing() {
        let f = Fixture::new().await;
        f.install_key();
        for overrun in [false, true] {
            let roster = Held::new();
            f.answer(ROSTER, Reply::Hold(roster.clone()));
            let filing = f.hold_filing();
            let mut call = f.launch();
            roster.arrived_before(&mut call).await;
            tokio::time::advance(Duration::from_millis(8_000)).await;
            roster.release(Reply::Ok(paired_devices("pair-A", true)));
            filing.arrived_before(&mut call).await;
            tokio::time::advance(Duration::from_millis(1_999)).await;
            let statement = Statement::decode_for_any_computer(&f.latest_statement()).unwrap();
            if overrun {
                assert!(poll_once(&mut call).await.is_none());
                assert_refused(
                    resolved_after_advance(call, Duration::from_millis(1)).await,
                    "card_unavailable/transient",
                );
                assert_refused(
                    f.status(&statement.request_id).await,
                    "request_unknown/permanent",
                );
                filing.release(card_reply());
            } else {
                filing.release(card_reply());
                assert_eq!(
                    result(wait_for_signal(call).await.unwrap())["request_id"],
                    statement.request_id
                );
            }
        }
        assert_eq!(f.stand.methods("callosum"), vec![ROSTER; 2]);
        assert_eq!(f.stand.methods("cingulate"), vec![FILE; 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn phone_request_timeout_during_store_read_cannot_insert_or_file() {
        let f = Fixture::new().await;
        f.install_key();
        let pending = tests::new_filing(f.table())
            .complete(Some("existing-card".into()), tests::deadline())
            .unwrap();
        let store = Arc::clone(&f.rig.store);
        let (locked, wait_for_lock) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let transaction = tokio::task::spawn_blocking(move || {
            store
                .with_recovery_transaction(|_| {
                    locked.send(()).unwrap();
                    let _ = held.recv();
                    Ok(())
                })
                .unwrap();
        });
        wait_for_signal(wait_for_lock).await.unwrap();
        let mut call = std::pin::pin!(Arc::clone(f.table()).request_file(
            &f.rig.store,
            f.rig.admin.home().outbound(),
            OpDeadline::now() + REQUEST_OP_LIMIT,
        ));
        assert!(poll_once(&mut call).await.is_none());
        // Status resolves while the same store connection remains held.
        assert_eq!(
            result(f.status(&pending.request_id).await),
            json!({"outcome":"pending"})
        );
        tokio::time::advance(Duration::from_millis(10_000)).await;
        let AdminOutcome::Refused(reason) = wait_for_signal(&mut call).await else {
            panic!("timed-out request was not refused");
        };
        assert_eq!(reason, "card_unavailable/transient");
        release.send(()).unwrap();
        wait_for_signal(transaction).await.unwrap();
        assert!(f.stand.methods("callosum").is_empty());
        assert!(f.stand.methods("cingulate").is_empty());
        assert_eq!(f.table().lock().1.entries.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_and_cancelled_filings_remove_pending_requests() {
        let f = Fixture::new().await;
        f.install_key();
        f.answer(FILE, Reply::RouteRefusal("kind_unavailable".into()));
        assert_refused(f.call(request_body()).await, "card_unavailable/transient");
        let statement = f.latest_statement();
        let id = Statement::decode_for_any_computer(&statement)
            .unwrap()
            .request_id;
        assert_refused(f.status(&id).await, "request_unknown/permanent");

        let filing = f.hold_filing();
        let mut cancelled = wait_for_signal(f.launch_cancellable()).await;
        filing.arrived_before(&mut cancelled).await;
        let statement = f.latest_statement();
        let id = Statement::decode_for_any_computer(&statement)
            .unwrap()
            .request_id;
        assert_eq!(result(f.status(&id).await), json!({"outcome":"pending"}));
        cancelled.abort();
        assert!(matches!(wait_for_signal(cancelled).await, Err(error) if error.is_cancelled()));
        assert_refused(f.status(&id).await, "request_unknown/permanent");
        assert_eq!(
            seal_statement(&f, &statement, &seal_params(&statement))
                .await
                .unwrap_err()["error"]["code"],
            "request_unknown"
        );
        assert!(f.table().lock().1.entries.is_empty());
        assert!(f.table().withdrawals().is_empty());
        filing.release(card_reply());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_filing_after_claim_keeps_seal_and_replay() {
        let f = Fixture::new().await;
        f.install_key();
        let filing = f.hold_filing();
        let mut cancelled = wait_for_signal(f.launch_cancellable()).await;
        filing.arrived_before(&mut cancelled).await;
        let statement = f.latest_statement();
        let id = Statement::decode_for_any_computer(&statement)
            .unwrap()
            .request_id;
        let params = seal_params(&statement);
        let (locked, wait_for_lock) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let routes = Arc::clone(&f.rig.routes);
        let hold_key = tokio::task::spawn_blocking(move || {
            let _guard = routes.recovery_change_lock().lock().unwrap();
            locked.send(()).unwrap();
            let _ = held.recv();
        });
        wait_for_signal(wait_for_lock).await.unwrap();
        let mut sealing = std::pin::pin!(seal_statement(&f, &statement, &params));
        assert!(poll_once(&mut sealing).await.is_none());
        assert_eq!(result(f.status(&id).await), json!({"outcome":"sealing"}));
        cancelled.abort();
        assert!(matches!(wait_for_signal(cancelled).await, Err(error) if error.is_cancelled()));
        assert_eq!(
            seal_statement(&f, &statement, &params).await.unwrap_err()["error"]["code"],
            "request_in_progress"
        );

        release.send(()).unwrap();
        wait_for_signal(hold_key).await.unwrap();
        let reply = wait_for_signal(&mut sealing).await.unwrap();
        assert_eq!(result(f.status(&id).await), json!({"outcome":"sealed"}));
        assert_eq!(
            seal_statement(&f, &statement, &params).await.unwrap(),
            reply
        );
        assert!(f.table().withdrawals().is_empty());
        assert_eq!(f.stand.methods("cingulate"), vec![FILE]);
        filing.release(card_reply());
    }

    #[tokio::test(start_paused = true)]
    async fn admin_request_refuses_a_fifth_held_filing_without_eviction() {
        let f = Fixture::new().await;
        f.install_key();
        let filing = f.hold_filing();
        let mut calls = Vec::new();
        for n in 1..=4 {
            calls.push(wait_for_signal(f.launch_cancellable()).await);
            support::wait_until(|| f.filings().len() == n).await;
        }
        assert_refused(f.call(request_body()).await, "request_busy/transient");
        let filings = f.filings();
        assert_eq!(filings.len(), 4);
        for params in filings {
            let statement = Statement::decode_for_any_computer(
                params["vault_recovery_passkey"]["statement_b64url"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                result(f.status(&statement.request_id).await),
                json!({"outcome":"pending"})
            );
        }
        for call in calls {
            call.abort();
            assert!(matches!(wait_for_signal(call).await, Err(error) if error.is_cancelled()));
        }
        filing.release(card_reply());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use credentials_core::recovery::passkey_phone::{KEM_CIPHERTEXT_BYTES, SEALED_PRF_BYTES};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::SeqCst};

    const COMPUTER: &str = "fed-computer:0123456789abcdef0123456789abcdef";
    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210";
    pub(crate) const ISSUE: i64 = 123;

    pub(crate) fn fixture() -> (Arc<PhoneRequests>, Arc<AtomicU64>) {
        let time = Arc::new(AtomicU64::default());
        let clock = Arc::clone(&time);
        let epoch = Instant::now();
        let sequence = AtomicU8::default();
        let table = PhoneRequests::new(
            move || epoch + Duration::from_millis(clock.load(SeqCst)),
            move || Ok(([sequence.fetch_add(1, SeqCst); 16], [0xfa; 32])),
        );
        (Arc::new(table), time)
    }

    pub(crate) fn new_filing(table: &Arc<PhoneRequests>) -> Filing {
        table
            .insert("phone-test-key".into(), COMPUTER, ISSUE, deadline())
            .unwrap()
    }

    pub(crate) fn deadline() -> OpDeadline {
        OpDeadline::now() + Duration::from_secs(60)
    }

    pub(crate) fn call_for(statement: &str) -> (Envelope, SealParams) {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(statement).unwrap();
        let request_id = &Statement::decode_for_any_computer(statement)
            .unwrap()
            .request_id;
        let mut wire = json!({
            "envelope_b64url": "AA", "signature_b64url": "AA", "credential_id_b64url": "AQ",
            "kem_ciphertext_b64url": BASE64_URL_SAFE_NO_PAD.encode([2; KEM_CIPHERTEXT_BYTES]),
            "sealed_prf_b64url": BASE64_URL_SAFE_NO_PAD.encode([3; SEALED_PRF_BYTES]),
        });
        let payload = SealParams::parse(&wire).unwrap().payload;
        let bytes = serde_json::to_vec(&json!({
            "decision": "allow", "device_fingerprint": FINGERPRINT, "issued_at_ms": ISSUE,
            "payload_sha256": hex(&payload.payload_sha256()), "request_id": request_id,
            "statement_sha256": hex(&statement_sha256(&bytes)), "v": "ck-vault-recovery-passkey-envelope/v1",
        })).unwrap();
        let signing_key = SigningKey::from_slice(&[0x72; 32]).unwrap();
        let signature: Signature = signing_key.sign(&bytes);
        wire["envelope_b64url"] = json!(BASE64_URL_SAFE_NO_PAD.encode(&bytes));
        wire["signature_b64url"] =
            json!(BASE64_URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()));
        let params = SealParams::parse(&wire).unwrap();
        let key = signing_key.verifying_key().to_encoded_point(false);
        let envelope = Envelope::verify_for_replay(&params, key.as_bytes(), FINGERPRINT).unwrap();
        (envelope, params)
    }

    fn filed(table: &Arc<PhoneRequests>, id: &str) -> (Request, String) {
        let filing = new_filing(table);
        let statement = filing.statement_b64url.clone();
        (
            filing.complete(Some(id.into()), deadline()).unwrap(),
            statement,
        )
    }

    pub(crate) fn start_claim(table: &Arc<PhoneRequests>, statement: &str) -> ClaimGuard {
        let (envelope, params) = call_for(statement);
        let Claim::Started(guard, _) = table.claim(&envelope, params, ISSUE).unwrap() else {
            panic!("expected a new claim");
        };
        guard
    }

    #[test]
    fn fifth_open_evicts_oldest_pending_unless_all_four_are_sealing() {
        let (table, _) = fixture();
        let first = filed(&table, "first");
        let first_claim = start_claim(&table, &first.1);
        let second = filed(&table, "second");
        let third = filed(&table, "third");
        let fourth = filed(&table, "fourth");
        let fifth = filed(&table, "fifth");
        assert_eq!(
            table.status(&second.0.request_id),
            Ok(Status::Failed("request_replaced"))
        );
        assert_eq!(table.status(&first.0.request_id), Ok(Status::Sealing));
        let _claims = [
            first_claim,
            start_claim(&table, &third.1),
            start_claim(&table, &fourth.1),
            start_claim(&table, &fifth.1),
        ];
        let refusal = table
            .insert("key".into(), COMPUTER, ISSUE, deadline())
            .err()
            .unwrap();
        assert_eq!(refusal.code(), "request_busy");
        let (_, locked) = table.lock();
        assert_eq!(
            locked
                .entries
                .iter()
                .filter(|entry| matches!(entry.state, State::Sealing))
                .count(),
            4
        );
    }

    #[test]
    fn draw_failure_and_id_collision_do_not_replace_an_entry() {
        let next = AtomicU8::default();
        let table = Arc::new(PhoneRequests::new(Instant::now, move || {
            match next.fetch_add(1, SeqCst) {
                n @ 0..=3 => Ok(([n; 16], [0xfa; 32])),
                4 => Err(Refusal::StoreError),
                _ => Ok(([0; 16], [0xfa; 32])),
            }
        }));
        let first = filed(&table, "first").0;
        for id in ["second", "third", "fourth"] {
            filed(&table, id);
        }
        for _ in 0..2 {
            let refusal = table
                .insert("key".into(), COMPUTER, ISSUE, deadline())
                .err()
                .unwrap();
            assert_eq!(refusal.code(), "store_error");
            assert_eq!(table.status(&first.request_id), Ok(Status::Pending));
            assert!(table.withdrawals().is_empty());
            assert_eq!(table.lock().1.entries.len(), 4);
        }
    }

    #[test]
    fn deadline_and_final_retention_include_599999_but_not_600000_ms() {
        let (table, time) = fixture();
        let request = filed(&table, "card").0;
        time.store(599_999, SeqCst);
        assert_eq!(table.status(&request.request_id), Ok(Status::Pending));
        time.store(600_000, SeqCst);
        assert_eq!(table.status(&request.request_id), Ok(Status::Expired));
        assert_eq!(table.withdrawals(), ["card"]);
        time.store(1_199_999, SeqCst);
        assert_eq!(table.status(&request.request_id), Ok(Status::Expired));
        time.store(1_200_000, SeqCst);
        assert_eq!(table.status(&request.request_id), Err(Refusal::Unknown));
        assert_eq!(table.withdrawals(), ["card"]);
    }

    #[test]
    fn fifth_prunable_final_drops_oldest_final_but_unreturned_filings_survive() {
        let (table, time) = fixture();
        let delayed = new_filing(&table);
        let delayed_id = delayed.request.as_ref().unwrap().request_id.clone();
        time.store(600_000, SeqCst);
        assert_eq!(table.status(&delayed_id), Ok(Status::Expired));
        let mut finals = Vec::new();
        for n in 0..5 {
            let (request, statement) = filed(&table, &format!("card-{n}"));
            let bytes = BASE64_URL_SAFE_NO_PAD.decode(statement).unwrap();
            table.apply_settlements([Settlement::Declined(&bytes)]);
            finals.push(request.request_id);
            assert_eq!(table.lock().1.entries.len(), 1 + (n + 1).min(4));
        }
        assert_eq!(table.status(&finals[0]), Err(Refusal::Unknown));
        for id in &finals[1..] {
            assert_eq!(table.status(id), Ok(Status::Declined));
        }
        time.store(1_200_000, SeqCst);
        assert_eq!(table.status(&delayed_id), Ok(Status::Expired));
        delayed
            .complete(Some("delayed-card".into()), deadline())
            .unwrap();
        assert_eq!(table.status(&delayed_id), Err(Refusal::Unknown));
        assert_eq!(table.withdrawals(), ["delayed-card"]);
    }

    #[test]
    fn withdrawal_queue_keeps_16_ids_and_expires_at_600000_ms() {
        let (table, time) = fixture();
        for n in 0usize..21 {
            let (_, statement) = filed(&table, &format!("card-{n}"));
            drop(start_claim(&table, &statement));
            let (_, locked) = table.lock();
            assert_eq!(locked.withdrawals.len(), n.saturating_sub(3usize).min(16));
        }
        for n in 17..21 {
            table.confirm_withdrawal(&format!("card-{n}"));
        }
        let expected: Vec<_> = (1..17).map(|n| format!("card-{n}")).collect();
        assert_eq!(table.withdrawals(), expected);
        time.store(599_999, SeqCst);
        assert_eq!(table.withdrawals(), expected);
        time.store(600_000, SeqCst);
        assert!(table.withdrawals().is_empty());
        assert!(!table.has_work());
    }

    #[test]
    fn concurrent_approvals_claim_once_and_drop_before_handoff_fails() {
        let (table, _) = fixture();
        let (request, statement) = filed(&table, "card");
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let callers = std::array::from_fn::<_, 2, _>(|_| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            let (envelope, params) = call_for(&statement);
            std::thread::spawn(move || {
                barrier.wait();
                table.claim(&envelope, params, ISSUE)
            })
        });
        barrier.wait();
        let mut winner = None;
        let mut in_progress = 0;
        for caller in callers {
            match caller.join().unwrap() {
                Ok(Claim::Started(guard, material)) => {
                    assert!(winner.replace(guard).is_none());
                    assert_eq!(material.recovery_key_id, "phone-test-key");
                    assert_eq!(
                        material.evaluated_prf_input,
                        evaluated_prf_input(COMPUTER, &[0xfa; 32])
                    );
                    assert_eq!(material.payload.credential_id(), [1]);
                    assert_eq!(
                        material.statement_sha256,
                        statement_sha256(&BASE64_URL_SAFE_NO_PAD.decode(&statement).unwrap())
                    );
                    assert_eq!(format!("{:?}", material.key), "DecapsulationKey { .. }");
                }
                Err(Refusal::InProgress) => in_progress += 1,
                _ => panic!("expected a claim or request_in_progress"),
            }
        }
        assert_eq!(in_progress, 1);
        assert_eq!(table.status(&request.request_id), Ok(Status::Sealing));
        assert!(matches!(table.lock().1.entries[0].state, State::Sealing));
        assert_eq!(format!("{table:?}"), "PhoneRequests { .. }");
        drop(winner.take().unwrap());
        assert_eq!(
            table.status(&request.request_id),
            Ok(Status::Failed("store_error"))
        );
    }

    #[tokio::test]
    async fn blocking_claim_saves_after_awaiter_cancels_and_replays() {
        let (table, _) = fixture();
        let (request, statement) = filed(&table, "card");
        let guard = start_claim(&table, &statement);
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let (done, finished) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                released.recv().unwrap();
                guard.save(b"saved reply".to_vec());
                done.send(()).unwrap();
            })
            .await
            .unwrap();
        });
        running.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        finished.await.unwrap();
        assert_eq!(table.status(&request.request_id), Ok(Status::Sealed));
        let (envelope, params) = call_for(&statement);
        let Ok(Claim::Replay(reply)) = table.claim(&envelope, params, i64::MAX) else {
            panic!("expected replay even beyond the approval window");
        };
        assert_eq!(reply, b"saved reply");
    }

    #[tokio::test]
    async fn blocking_claim_panic_fails_with_store_error() {
        let (table, _) = fixture();
        let (request, statement) = filed(&table, "card");
        let guard = start_claim(&table, &statement);
        let err = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            panic!("test blocking task panic");
        })
        .await
        .unwrap_err();
        assert!(err.is_panic());
        assert_eq!(
            table.status(&request.request_id),
            Ok(Status::Failed("store_error"))
        );
    }
}
