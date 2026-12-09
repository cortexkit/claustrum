//! In-memory requests for passkey recovery files sealed by a paired phone.

use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use credentials_core::{
    agent_secret::SecretError,
    recovery::passkey_phone::{
        statement_sha256, DecapsulationKey, Envelope, SealParams, SealPayload, Statement,
        REQUEST_LIFETIME_MS,
    },
    store::EncryptedStore,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use tokio::{sync::Notify, time::Instant as OpDeadline};

use crate::{recovery_passkey_route as passkey_file, RouteEpochs};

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

    fn body(self) -> Value {
        let class = match self {
            Self::Unknown | Self::ApprovalInvalid => "permanent",
            Self::Busy | Self::InProgress | Self::CardUnavailable | Self::StoreError => "transient",
        };
        json!({"error": {"code": self.code(), "class": class}})
    }
}

pub(crate) async fn seal(
    store: Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    fingerprint: &str,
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
            let actor = format!("fed-phone:{fingerprint}");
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
            .map_err(|_| passkey_file::Refusal::Store)?;
        let key = passkey_file::read_matching_key(store, &material.recovery_key_id)?;
        passkey_file::seal_and_record(
            store,
            actor,
            &material.recovery_key_id,
            &material.prf_input,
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
            claim.fail(refusal.code());
            Err(refusal.body())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Pending,
    Sealing,
    Saved,
    Declined,
    Expired,
    Failed(&'static str),
}

enum Outcome {
    Saved(Vec<u8>),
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
    payload: Arc<SealPayload>,
}

#[derive(PartialEq, Eq)]
enum Withdrawal {
    None,
    Owed,
    Sent,
}

struct Entry {
    request: Request,
    prf_input: [u8; 32],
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

    // Used by recovery.passkey_phone_request after the store and Callosum checks.
    #[allow(dead_code)]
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
            prf_input,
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

    // Used by recovery.passkey_phone_status to read the outcome without a store call.
    #[allow(dead_code)]
    pub(crate) fn status(&self, request_id: &str) -> Result<Status, Refusal> {
        let (_, table) = self.lock();
        let entry = &table.entries[table.find(request_id).ok_or(Refusal::Unknown)?];
        Ok(match &entry.state {
            State::Pending(_) => Status::Pending,
            State::Sealing => Status::Sealing,
            State::Final { outcome, .. } => match outcome {
                Outcome::Saved(_) => Status::Saved,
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
                    outcome: Outcome::Saved(reply),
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
                prf_input: entry.prf_input,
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
    pub(crate) prf_input: [u8; 32],
    pub(crate) recovery_key_id: String,
    pub(crate) statement_sha256: [u8; 32],
    pub(crate) payload: Arc<SealPayload>,
}

/// Move this guard into the blocking task, so it records the outcome even if the caller goes away.
pub(crate) struct ClaimGuard {
    table: Arc<PhoneRequests>,
    request_id: Option<String>,
}

impl ClaimGuard {
    pub(crate) fn save(mut self, reply: Vec<u8>) {
        self.finish(Outcome::Saved(reply));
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
        let request_id = &Statement::decode(statement).unwrap().request_id;
        let mut wire = json!({
            "envelope_b64url": "AA", "signature_b64url": "AA", "credential_id_b64url": "AQ",
            "kem_ciphertext_b64url": BASE64_URL_SAFE_NO_PAD.encode([2; KEM_CIPHERTEXT_BYTES]),
            "sealed_prf_b64url": BASE64_URL_SAFE_NO_PAD.encode([3; SEALED_PRF_BYTES]),
        });
        let payload = SealParams::parse(&wire).unwrap().payload;
        let bytes = serde_json::to_vec(&json!({
            "decision": "allow", "device_fingerprint": FINGERPRINT, "issued_at_ms": ISSUE,
            "payload_sha256": hex(&payload.sha256()), "request_id": request_id,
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
                    assert_eq!(material.prf_input, [0xfa; 32]);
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
        assert_eq!(table.status(&request.request_id), Ok(Status::Saved));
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
