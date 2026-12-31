//! Keep restore keys for a run and release only the account key to Backup and Restore.

mod state;

use std::{sync::Arc, time::Duration};

use claustrum_outbound::outbound::{
    management_surface, serialize_wiping_json, OutboundClient, OutboundError, RouteCall,
};
use cortexkit_restore::run::{RestoreRunReply, RestoreRunRequest, RunState};
use credentials_core::{
    recovery::{read_words, restore_context::RestoreRunId, RecoveryAudit, RecoveryKey},
    secret::{Secret, SecretBytes},
    store::EncryptedStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::{sync::mpsc, time::Instant};

use crate::{
    account_token_mint::CandidateError, blocking_task, federation::RouteCaller,
    managed_restore::Material, module_secret, operator_admission, recovery_route::PURPOSE,
    route_result_frame, send_route_result, uniform_not_found, wrap_result, ModuleError,
    ReadSurface, RouteEpochs,
};

pub(crate) use self::state::State;
use self::state::{Binding, Snapshot, Ticket};

pub(crate) const ENTER: &str = "recovery.restore_key_enter";
pub(crate) const SKIP: &str = "recovery.restore_key_skip";
pub(crate) const FETCH: &str = "recovery.restore_key";
const TRY: &str = "engram.restore_key_try";
pub(crate) const WORDS_MAX_BYTES: usize = 4096;
const TRY_TIME: Duration = Duration::from_secs(60);
const RUN_QUERY_TIME: Duration = Duration::from_secs(15);
const ACCOUNT_AND_RUN_POLL: Duration = Duration::from_secs(60);

pub(crate) fn entry_bind(principal: &Principal, scoped: bool, harness: &str) -> bool {
    matches!(principal, Principal::Direct) && !scoped && !harness.starts_with("fed-")
}

pub(crate) fn names_request(body: &[u8], method: &str) -> bool {
    #[derive(Deserialize)]
    struct Method {
        method: String,
    }
    serde_json::from_slice::<Method>(body).is_ok_and(|request| request.method == method)
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    device: String,
    manifest_id: String,
    commit_hash: String,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Backup {
    fn valid(&self) -> bool {
        lower_hex(&self.device, 32)
            && !self.manifest_id.is_empty()
            && lower_hex(&self.commit_hash, 64)
    }
}

pub(super) enum Fetch {
    Try(String),
    List,
    Backup(Backup),
    Run(String),
}

#[derive(Deserialize)]
struct Request<P> {
    params: P,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    purpose: String,
    #[serde(default, deserialize_with = "present")]
    backup: Option<Backup>,
    #[serde(default, deserialize_with = "present")]
    run: Option<String>,
    #[serde(default, rename = "try", deserialize_with = "present")]
    try_id: Option<String>,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

impl Fetch {
    fn parse(raw: &[u8]) -> Result<Self, Refusal> {
        let Request { params } =
            serde_json::from_slice::<Request<Params>>(raw).map_err(|_| Refusal::InvalidParams)?;
        if params.purpose != PURPOSE {
            return Err(Refusal::InvalidParams);
        }
        match (params.backup, params.run, params.try_id) {
            (None, None, None) => Ok(Self::List),
            (Some(backup), None, None) if backup.valid() => Ok(Self::Backup(backup)),
            (None, Some(run), None) if RestoreRunId::new(&run).is_ok() => Ok(Self::Run(run)),
            (None, None, Some(id)) if lower_hex(&id, 32) => Ok(Self::Try(id)),
            _ => Err(Refusal::InvalidParams),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Refusal {
    InvalidParams,
    NeedsKey,
    RunNotActive,
    PlanChanged,
    ServiceUnavailable,
    Store,
}

impl Refusal {
    fn body(self) -> Value {
        let (code, class) = match self {
            Self::InvalidParams => ("invalid_params", "permanent"),
            Self::NeedsKey => ("needs_recovery_key", "permanent"),
            Self::RunNotActive => ("restore_run_not_active", "permanent"),
            Self::PlanChanged => ("plan_changed", "permanent"),
            Self::ServiceUnavailable => ("restore_service_unavailable", "transient"),
            Self::Store => ("store_error", "transient"),
        };
        json!({"error":{"code":code,"class":class}})
    }
}

pub(crate) fn locked_fetch(body: &[u8], caller: Option<&RouteCaller>) -> Value {
    let Some(caller) = caller else {
        return uniform_not_found();
    };
    let raw: Value = serde_json::from_slice(body).unwrap_or_default();
    if !module_secret::admit(caller, &raw["params"]).is_some_and(|owner| owner.as_str() == "engram")
    {
        return uniform_not_found();
    }
    let refusal = Fetch::parse(body).err().unwrap_or(Refusal::NeedsKey);
    wrap_result(refusal.body())
}

pub(crate) fn locked_entry(body: &[u8], admitted: bool, skip: bool) -> Value {
    if !admitted {
        return uniform_not_found();
    }
    #[derive(Deserialize)]
    struct Selector {
        #[serde(default, deserialize_with = "present")]
        run: Option<serde::de::IgnoredAny>,
    }
    let earlier = skip
        || serde_json::from_slice::<Request<Selector>>(body)
            .is_ok_and(|request| request.params.run.is_some());
    let answer = if earlier {
        EntryAnswer::unavailable()
    } else {
        EntryAnswer::refused("vault_locked")
    };
    wrap_result(answer.body())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnterParams {
    words: Secret<String>,
    #[serde(default, deserialize_with = "present")]
    run: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SkipParams {
    run: String,
}

pub(crate) fn words_line(text: &str) -> Option<&str> {
    if text.len() > WORDS_MAX_BYTES {
        return None;
    }
    let text = text
        .strip_suffix('\n')
        .map_or(text, |line| line.strip_suffix('\r').unwrap_or(line));
    (!text.contains(['\n', '\r'])).then_some(text)
}

fn decode_words(words: Secret<String>) -> Option<RecoveryKey> {
    let mut words = words.into_inner();
    words_line(&words)?;
    read_words(|line| {
        std::mem::swap(line, &mut *words);
        Ok(line.len())
    })
    .ok()
}

pub(crate) enum EntryAnswer {
    Accepted,
    Refused(&'static str, Option<String>),
}

impl EntryAnswer {
    pub(crate) fn refused(code: &'static str) -> Self {
        Self::Refused(code, None)
    }

    pub(crate) fn unavailable() -> Self {
        Self::refused("recovery_unavailable")
    }

    pub(crate) fn from_route(body: &[u8]) -> Self {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reply {
            result: Line,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Line {
            result: String,
            #[serde(default, deserialize_with = "present")]
            code: Option<String>,
            #[serde(default, deserialize_with = "present")]
            needs_key_id: Option<String>,
        }
        let Ok(Reply { result }) = serde_json::from_slice::<Reply>(body) else {
            return Self::unavailable();
        };
        match result.result.as_str() {
            "accepted" if result.code.is_none() && result.needs_key_id.is_none() => Self::Accepted,
            "refused" => match result.code.as_deref() {
                Some("recovery_key_wrong") => Self::refused("recovery_key_wrong"),
                Some("needs_sign_in") => Self::refused("needs_sign_in"),
                Some("vault_locked") => Self::refused("vault_locked"),
                Some("recovery_not_set_up") => Self::refused("recovery_not_set_up"),
                Some("recovery_unreachable") => Self::refused("recovery_unreachable"),
                Some("recovery_uses_old_code") => Self::refused("recovery_uses_old_code"),
                Some("recovery_incomplete") => Self::refused("recovery_incomplete"),
                Some("recovery_other_key") => Self::Refused(
                    "recovery_other_key",
                    result.needs_key_id.filter(|hint| lower_hex(hint, 32)),
                ),
                _ => Self::unavailable(),
            },
            _ => Self::unavailable(),
        }
    }

    pub(crate) fn body(&self) -> Value {
        match self {
            Self::Accepted => json!({"result":"accepted"}),
            Self::Refused(code, Some(id)) => {
                json!({"result":"refused","code":code,"needs_key_id":id})
            }
            Self::Refused(code, None) => json!({"result":"refused","code":code}),
        }
    }
}

fn try_answer(body: &[u8]) -> EntryAnswer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TryReply {
        state: String,
        needs_key_id: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        result: TryReply,
    }
    let Ok(Envelope { result: reply }) = serde_json::from_slice(body) else {
        return EntryAnswer::unavailable();
    };
    match (reply.state.as_str(), reply.needs_key_id) {
        ("opens", None) => EntryAnswer::Accepted,
        ("other_key", hint) => EntryAnswer::Refused(
            "recovery_other_key",
            hint.filter(|hint| lower_hex(hint, 32)),
        ),
        ("old_form", None) => EntryAnswer::refused("recovery_uses_old_code"),
        ("not_set_up", None) => EntryAnswer::refused("recovery_not_set_up"),
        ("incomplete", None) => EntryAnswer::refused("recovery_incomplete"),
        ("unreachable", None) => EntryAnswer::refused("recovery_unreachable"),
        _ => EntryAnswer::unavailable(),
    }
}

fn try_call(id: &str) -> RouteCall {
    RouteCall {
        target: management_surface("engram"),
        prelude: None,
        request: json!({"method": TRY, "params": {"try": id}}),
    }
}

enum RunStatus {
    Active {
        account: String,
        binding: Binding,
        machine: String,
        plan: String,
    },
    /// Not running now, but the person can continue it.
    Stopped,
    Ended,
    Inactive,
    Unavailable,
}

fn run_status(run: &str, body: &[u8]) -> RunStatus {
    let Ok(reply) = crate::managed_restore::decode_run_reply(body) else {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ErrorReply {
            op: String,
            run: String,
            error: ErrorCode,
        }
        #[derive(Deserialize)]
        struct ErrorCode {
            code: String,
        }
        if serde_json::from_slice::<ErrorReply>(body).is_ok_and(|reply| {
            reply.op == cortexkit_restore::run::OP_RESTORE_RUN
                && reply.run == run
                && reply.error.code == "run_unknown"
        }) {
            return RunStatus::Ended;
        }
        return RunStatus::Inactive;
    };
    if reply.run != run {
        return RunStatus::Inactive;
    }
    match reply.state {
        RunState::Running => (),
        RunState::Stopped => return RunStatus::Stopped,
        _ => return RunStatus::Ended,
    }
    let RestoreRunReply {
        confirmed_at_ms: Some(1..),
        plan: Some(plan),
        plan_sha256: Some(digest),
        ..
    } = reply
    else {
        return RunStatus::Inactive;
    };
    if plan.canonical_digest().as_deref().ok() != Some(digest.as_str()) {
        return RunStatus::Inactive;
    }
    let backup = Backup {
        device: plan.backup.device,
        manifest_id: plan.backup.manifest_id,
        commit_hash: plan.backup.commit_hash,
    };
    if !backup.valid() {
        return RunStatus::Inactive;
    }
    RunStatus::Active {
        account: plan.backup.account_id,
        machine: plan.here.machine_id,
        plan: digest,
        binding: Binding {
            run: run.into(),
            backup,
        },
    }
}

#[async_trait::async_trait]
trait Services: Send + Sync + 'static {
    fn try_id(&self) -> Option<String> {
        random_try()
    }
    fn now_ms(&self) -> i64 {
        crate::read_surface::now_ms()
    }
    fn account(&self) -> Result<String, CandidateError>;
    fn machine(&self) -> Option<String>;
    fn store(&self) -> Option<Arc<EncryptedStore>>;
    fn audit(&self, event: credentials_core::recovery::RestoreKeyAudit) -> Result<(), Refusal>;
    async fn try_key(&self, id: &str) -> EntryAnswer;
    async fn run(&self, run: &str) -> RunStatus;
}

struct Live {
    surface: Arc<ReadSurface>,
    outbound: Option<OutboundClient>,
}

#[async_trait::async_trait]
impl Services for Live {
    fn account(&self) -> Result<String, CandidateError> {
        self.surface.verified_local_account()
    }

    fn machine(&self) -> Option<String> {
        self.surface
            .fleet_record_guard()
            .map(|guard| guard.machine_id().to_owned())
    }

    fn store(&self) -> Option<Arc<EncryptedStore>> {
        Some(Arc::clone(self.surface.store()))
    }

    fn audit(&self, event: credentials_core::recovery::RestoreKeyAudit) -> Result<(), Refusal> {
        self.surface
            .store()
            .append_recovery_audit(RecoveryAudit::RestoreKeyServed(event))
            .map(|_| ())
            .map_err(|_| Refusal::Store)
    }

    async fn try_key(&self, id: &str) -> EntryAnswer {
        let Some(outbound) = &self.outbound else {
            return EntryAnswer::unavailable();
        };
        outbound
            .call_raw("engram-restore-key", try_call(id), TRY_TIME)
            .await
            .map_or_else(
                |_| EntryAnswer::unavailable(),
                |body| try_answer(body.expose()),
            )
    }

    async fn run(&self, run: &str) -> RunStatus {
        let Some(outbound) = &self.outbound else {
            return RunStatus::Unavailable;
        };
        match outbound
            .control_request_raw(&json!(RestoreRunRequest::new(run)), RUN_QUERY_TIME)
            .await
        {
            Ok(body) => run_status(run, body.expose()),
            Err(OutboundError::Refused { code, .. }) if code == "run_unknown" => RunStatus::Ended,
            Err(OutboundError::Refused { .. }) => RunStatus::Inactive,
            Err(_) => RunStatus::Unavailable,
        }
    }
}

/// The entered key for a step of the restore that `reply` describes. `Ok(None)` when no key
/// was entered or the run doesn't allow one, `Err` when it was entered for another backup.
pub(crate) fn material_for_step(
    state: &State,
    account: &str,
    run: &str,
    reply: Option<&[u8]>,
) -> Result<Option<Material>, ()> {
    let Some(RunStatus::Active {
        account: planned,
        binding,
        plan,
        ..
    }) = reply.map(|body| run_status(run, body))
    else {
        return Ok(None);
    };
    if planned != account {
        return Ok(None);
    }
    match state.key_for_step(account, &binding, &plan) {
        Ok((key, earlier)) => Ok(Some(Material {
            key,
            earlier,
            device: binding.backup.device,
            manifest_id: binding.backup.manifest_id,
            commit_hash: binding.backup.commit_hash,
        })),
        Err(Refusal::NeedsKey) => Ok(None),
        Err(_) => Err(()),
    }
}

struct Handler<S> {
    routes: Arc<RouteEpochs>,
    services: Arc<S>,
}

impl Handler<Live> {
    fn live(
        routes: &Arc<RouteEpochs>,
        surface: &Arc<ReadSurface>,
        outbound: Option<&OutboundClient>,
    ) -> Self {
        Self {
            routes: Arc::clone(routes),
            services: Arc::new(Live {
                surface: Arc::clone(surface),
                outbound: outbound.cloned(),
            }),
        }
    }
}

impl<S: Services> Handler<S> {
    async fn skip(&self, header: EnvelopeHeader, raw: &[u8]) -> Result<EntryAnswer, ModuleError> {
        let Ok(Request {
            params: SkipParams { run },
        }) = serde_json::from_slice(raw)
        else {
            return Ok(EntryAnswer::unavailable());
        };
        if RestoreRunId::new(&run).is_err() {
            return Ok(EntryAnswer::unavailable());
        }
        let pending = self.routes.restore_keys().steps().begin_skip().await;
        let RunStatus::Active {
            account,
            machine,
            plan,
            ..
        } = self.services.run(&run).await
        else {
            return Ok(EntryAnswer::unavailable());
        };
        let routes = Arc::clone(&self.routes);
        let services = Arc::clone(&self.services);
        blocking_task(move || {
            let Some(earlier) = pending.earlier(&run, &plan, &account, &machine) else {
                return EntryAnswer::unavailable();
            };
            if services.machine().as_deref() != Some(&machine)
                || services.account().as_deref().ok() != Some(account.as_str())
            {
                return EntryAnswer::unavailable();
            }
            let Some(store) = services.store() else {
                return EntryAnswer::unavailable();
            };
            let live =
                operator_admission::while_live(&routes.0, header.channel, header.epoch, || {
                    !routes.restore_keys().is_closed()
                });
            if live != Some(true) {
                return EntryAnswer::unavailable();
            }
            match store.skip_restore_earlier_key(&earlier.context, earlier.needs_key_id.as_deref())
            {
                Ok(true) => EntryAnswer::Accepted,
                _ => EntryAnswer::unavailable(),
            }
        })
        .await
    }
}

struct Pending<'a> {
    state: &'a State,
    revision: u64,
    accepted: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.accepted {
            self.state.forget(self.revision);
        }
    }
}

fn random_try() -> Option<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(bytes)))
}

impl<S: Services> Handler<S> {
    async fn account(&self) -> Result<Result<String, CandidateError>, ModuleError> {
        let services = Arc::clone(&self.services);
        blocking_task(move || services.account()).await
    }

    async fn enter(
        &self,
        header: EnvelopeHeader,
        raw: SecretBytes,
    ) -> Result<EntryAnswer, ModuleError> {
        let Ok(Request { params }) = serde_json::from_slice::<Request<EnterParams>>(raw.expose())
        else {
            return Ok(EntryAnswer::refused("recovery_key_wrong"));
        };
        drop(raw);
        if let Some(run) = params.run {
            return self.enter_earlier(header, run, params.words).await;
        }
        self.enter_account(header, params.words).await
    }

    async fn enter_earlier(
        &self,
        header: EnvelopeHeader,
        run: String,
        words: Secret<String>,
    ) -> Result<EntryAnswer, ModuleError> {
        if RestoreRunId::new(&run).is_err() {
            return Ok(EntryAnswer::unavailable());
        }
        let state = self.routes.restore_keys();
        let revision = state.revision();
        let account = self.account().await?.ok();
        let Ok(snapshot) = state.snapshot(revision, account.as_deref(), None) else {
            return Ok(EntryAnswer::unavailable());
        };
        if snapshot
            .binding
            .as_ref()
            .is_none_or(|bound| bound.run != run)
        {
            return Ok(EntryAnswer::unavailable());
        }
        let status = self.services.run(&run).await;
        state.apply_run_status(&snapshot, &status);
        let RunStatus::Active {
            account,
            binding,
            machine,
            plan,
        } = status
        else {
            return Ok(EntryAnswer::unavailable());
        };
        if snapshot.binding.as_ref() != Some(&binding) {
            return Ok(EntryAnswer::unavailable());
        }
        let Some(earlier) = state.steps().earlier(&run, &plan, &account, &machine).await else {
            return Ok(EntryAnswer::unavailable());
        };
        let current = self.account().await?.ok();
        if current.as_deref() != Some(&account) {
            let _ = state.snapshot(revision, current.as_deref(), None);
            return Ok(EntryAnswer::unavailable());
        }
        Ok(
            operator_admission::while_live(&self.routes.0, header.channel, header.epoch, || {
                state.accept_earlier(
                    &snapshot,
                    current.as_deref(),
                    plan,
                    earlier.needs_key_id.as_deref(),
                    words,
                )
            })
            .unwrap_or_else(EntryAnswer::unavailable),
        )
    }

    async fn enter_account(
        &self,
        header: EnvelopeHeader,
        words: Secret<String>,
    ) -> Result<EntryAnswer, ModuleError> {
        let state = self.routes.restore_keys();
        let source = (header.channel, header.epoch);
        let Some(Ticket {
            revision,
            mut cancelled,
        }) = operator_admission::while_live(&self.routes.0, source.0, source.1, || {
            state.begin(source)
        })
        .flatten()
        else {
            return Ok(EntryAnswer::unavailable());
        };
        let mut pending = Pending {
            state,
            revision,
            accepted: false,
        };
        let now = Instant::now();
        let now_ms = self.services.now_ms();
        let Some(key) = decode_words(words) else {
            return Ok(EntryAnswer::refused("recovery_key_wrong"));
        };
        let account = match self.account().await? {
            Ok(account) => account,
            Err(CandidateError::NoMachineKey | CandidateError::Unusable) => {
                return Ok(EntryAnswer::refused("needs_sign_in"))
            }
            Err(CandidateError::Store) => return Ok(EntryAnswer::unavailable()),
        };
        let Some(id) = self.services.try_id() else {
            return Ok(EntryAnswer::unavailable());
        };
        if !operator_admission::while_live(&self.routes.0, source.0, source.1, || {
            state.install(revision, id.clone(), key, account.clone(), now_ms, now)
        })
        .unwrap_or(false)
        {
            return Ok(EntryAnswer::unavailable());
        }

        let answer = tokio::select! {
            biased;
            _ = cancelled.changed() => EntryAnswer::unavailable(),
            reply = tokio::time::timeout_at(now + TRY_TIME, self.services.try_key(&id)) =>
                reply.unwrap_or_else(|_| EntryAnswer::unavailable()),
        };
        if Instant::now() >= now + TRY_TIME || cancelled.has_changed().is_err() {
            return Ok(EntryAnswer::unavailable());
        }
        if !matches!(answer, EntryAnswer::Accepted) {
            return Ok(answer);
        }
        // The service's `opens` reply is valid only after Engram fetches this candidate.
        if !state.try_was_fetched(revision) {
            return Ok(EntryAnswer::unavailable());
        }
        let current = self.account().await?.ok();
        if !operator_admission::while_live(&self.routes.0, source.0, source.1, || {
            state.accept(revision, current.as_deref())
        })
        .unwrap_or(false)
        {
            return Ok(EntryAnswer::unavailable());
        }
        pending.accepted = true;
        let monitor = Self {
            routes: Arc::clone(&self.routes),
            services: Arc::clone(&self.services),
        };
        tokio::spawn(async move { monitor.monitor(revision, cancelled).await });
        Ok(EntryAnswer::Accepted)
    }

    async fn monitor(&self, revision: u64, mut cancelled: tokio::sync::watch::Receiver<()>) {
        let state = self.routes.restore_keys();
        loop {
            let account = self.account().await.ok().and_then(Result::ok);
            let Ok(snapshot) = state.snapshot(revision, account.as_deref(), None) else {
                return;
            };
            let mut next = Instant::now() + ACCOUNT_AND_RUN_POLL;
            if snapshot.binding.is_none() {
                next = next.min(snapshot.preview_end);
            }
            tokio::select! {
                biased;
                _ = cancelled.changed() => return,
                () = tokio::time::sleep_until(next) => (),
            }
            let account = self.account().await.ok().and_then(Result::ok);
            let Ok(snapshot) = state.snapshot(revision, account.as_deref(), None) else {
                return;
            };
            if let Some(binding) = &snapshot.binding {
                let status = tokio::select! {
                    biased;
                    _ = cancelled.changed() => return,
                    status = self.services.run(&binding.run) => status,
                };
                state.apply_run_status(&snapshot, &status);
            }
        }
    }

    async fn check(&self, request: &Fetch) -> Result<(Snapshot, Option<Binding>), Refusal> {
        let state = self.routes.restore_keys();
        let revision = state.revision();
        let account = self.account().await.map_err(|_| Refusal::Store)?.ok();
        let snapshot = state.snapshot(revision, account.as_deref(), Some(request))?;
        let run = snapshot
            .binding
            .as_ref()
            .map(|b| b.run.as_str())
            .or(match request {
                Fetch::Run(run) => Some(run),
                _ => None,
            });
        let Some(run) = run else {
            return Ok((snapshot, None));
        };
        let status = self.services.run(run).await;
        let current = self.account().await.map_err(|_| Refusal::Store)?.ok();
        state.snapshot(revision, current.as_deref(), Some(request))?;
        state.apply_run_status(&snapshot, &status);
        match status {
            RunStatus::Active {
                account: plan_account,
                binding,
                ..
            } if current.as_deref() == Some(&plan_account) => Ok((snapshot, Some(binding))),
            RunStatus::Active { .. } => Err(Refusal::PlanChanged),
            RunStatus::Stopped | RunStatus::Ended | RunStatus::Inactive => {
                Err(Refusal::RunNotActive)
            }
            RunStatus::Unavailable => Err(Refusal::ServiceUnavailable),
        }
    }

    async fn fetch(
        &self,
        header: EnvelopeHeader,
        writer: &mpsc::Sender<Frame>,
        request: Fetch,
    ) -> Result<(), ModuleError> {
        let state = self.routes.restore_keys();
        // Reserve room to send the reply before asking the service for the run.
        let _handoff = state.handoff.lock().await;
        let permit = writer
            .clone()
            .reserve_owned()
            .await
            .map_err(|_| ModuleError::Message("route closed".into()))?;
        let (snapshot, active) = match self.check(&request).await {
            Ok(value) => value,
            Err(refusal) => {
                permit.send(route_result_frame(header, wrap_result(refusal.body()))?);
                return Ok(());
            }
        };
        let routes = Arc::clone(&self.routes);
        let services = Arc::clone(&self.services);
        blocking_task(move || {
            let state = routes.restore_keys();
            let account = services.account().ok();
            let outcome = state
                .audit_event(&snapshot, account.as_deref(), &request, active.as_ref())
                .and_then(|event| services.audit(event));
            let current = services.account().ok();
            operator_admission::while_live(&routes.0, header.channel, header.epoch, || {
                let mut permit = Some(permit);
                let outcome = state
                    .snapshot(snapshot.revision, current.as_deref(), Some(&request))
                    .and(outcome);
                let answer = outcome.and_then(|()| {
                    state.release(
                        &snapshot,
                        current.as_deref(),
                        &request,
                        active.as_ref(),
                        |release| {
                            #[derive(Serialize)]
                            struct Reply<'a> {
                                result: state::Release<'a>,
                            }
                            let body = serialize_wiping_json(&Reply { result: release })
                                .map_err(ModuleError::Json)?;
                            let frame = crate::route_response_bytes(header, body)?;
                            permit.take().expect("only one frame is sent").send(frame);
                            Ok(())
                        },
                    )
                });
                match answer {
                    Ok(sent) => sent,
                    Err(refusal) => {
                        let frame = route_result_frame(header, wrap_result(refusal.body()))?;
                        permit.expect("no success frame was sent").send(frame);
                        Ok(())
                    }
                }
            })
            .unwrap_or(Ok(()))
        })
        .await?
    }

    async fn dispatch_fetch(
        &self,
        header: EnvelopeHeader,
        writer: &mpsc::Sender<Frame>,
        caller: &RouteCaller,
        params: &Value,
        raw: &[u8],
    ) -> Result<(), ModuleError> {
        if !module_secret::admit(caller, params).is_some_and(|owner| owner.as_str() == "engram") {
            return send_route_result(writer, header, uniform_not_found()).await;
        }
        let request = match Fetch::parse(raw) {
            Ok(request) => request,
            Err(refusal) => {
                return send_route_result(writer, header, wrap_result(refusal.body())).await
            }
        };
        self.fetch(header, writer, request).await
    }
}

pub(crate) async fn serve_enter(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    routes: &Arc<RouteEpochs>,
    surface: &Arc<ReadSurface>,
    outbound: Option<&OutboundClient>,
    admitted: bool,
    raw: SecretBytes,
) -> Result<(), ModuleError> {
    if !admitted {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    let answer = Handler::live(routes, surface, outbound)
        .enter(header, raw)
        .await?;
    send_route_result(writer, header, wrap_result(answer.body())).await
}

pub(crate) async fn serve_skip(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    routes: &Arc<RouteEpochs>,
    surface: &Arc<ReadSurface>,
    outbound: Option<&OutboundClient>,
    admitted: bool,
    raw: &[u8],
) -> Result<(), ModuleError> {
    if !admitted {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    let answer = Handler::live(routes, surface, outbound)
        .skip(header, raw)
        .await?;
    send_route_result(writer, header, wrap_result(answer.body())).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_fetch(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    routes: &Arc<RouteEpochs>,
    surface: &Arc<ReadSurface>,
    outbound: Option<&OutboundClient>,
    caller: &RouteCaller,
    params: &Value,
    raw: &[u8],
) -> Result<(), ModuleError> {
    Handler::live(routes, surface, outbound)
        .dispatch_fetch(header, writer, caller, params, raw)
        .await
}

#[cfg(test)]
mod tests;
