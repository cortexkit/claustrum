//! The trusted sender boundary for secret release. Scope authority comes only from ScopeStamp.
use crate::{blocking_task, ModuleError};
use base64::Engine as _;
use credentials_core::store::{
    secret_program_places::ProgramPlaceOperationError,
    secret_program_use::{
        ProgramFileRefusal, ProgramInputError, ProgramInputFiling, ProgramInputFilingOutcome,
        ProgramInputKey, ProgramInputPause, ProgramInputRead, ProgramInputTarget, ProgramStart,
    },
};
use credentials_core::{
    agent_secret::*,
    federation::is_lower_hex_16_bytes,
    fleet_record_guard::VerifiedAgentStamp,
    secret::SecretString,
    store::{
        EncryptedStore, FleetAgentUse, FleetAgentUseAttempt, FleetCardMode, ForwardedUse,
        LocalUseOutcome, OpenCard, OwnCardLifetime, ReleaseRequest, SealedRelease, SecretHomeRole,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;
use subc_protocol::{
    scope::{ParentState, ScopeKind, ScopeStamp},
    Principal,
};

#[path = "secret_flow.rs"]
mod flow;
#[allow(unused_imports)] // Used by tests and the library's integration tests, not the binary.
pub use flow::serve_approval as serve_flow_approval;
pub(crate) use flow::{is_local_entry_call, revoke_only_local_entries, strip_forwarded_name_query};
pub use flow::{
    serve_approval_forwarded as serve_flow_approval_forwarded,
    serve_approval_on_machine as serve_flow_approval_on_machine,
    serve_install_status as serve_flow_install_status, serve_revoke as serve_revoke_flow_grants,
    serve_revoke_forwarded as serve_revoke_flow_grants_forwarded,
};

pub enum UseAnswer {
    Reply(Value),
    InvalidParams,
}

/// A new request needs a capability check before the vault can save it.
#[derive(Debug)]
pub(crate) enum CardLookup {
    OwnLifetime,
    FleetMode,
}

/// Separate readings for a caller-filed card in forwarded mode and a vault-filed fleet card.
/// A retry can find the vault in a different mode, but neither result answers the other check.
#[derive(Clone, Copy)]
pub(crate) struct CardReadiness {
    pub(crate) own: OwnCardLifetime,
    pub(crate) fleet: FleetCardMode,
    pub(crate) wait_for_shared_fleet: bool,
}

/// A call refused before the store decides it. The checks are shared with SSH signing and
/// with calls another computer forwarded, and neither may answer with a reason, so it
/// stays beside the answer until the local agent `secret.use` adds it.
struct Refused {
    answer: UseAnswer,
    reason: Option<UseRefusalReason>,
}

impl Refused {
    fn not_found(reason: UseRefusalReason) -> Self {
        Self {
            answer: UseAnswer::Reply(SecretError::NotFound.body()),
            reason: Some(reason),
        }
    }

    fn explained(self) -> UseAnswer {
        match self.answer {
            UseAnswer::Reply(body) => UseAnswer::Reply(with_reason(body, self.reason)),
            UseAnswer::InvalidParams => UseAnswer::InvalidParams,
        }
    }
}

impl From<UseAnswer> for Refused {
    fn from(answer: UseAnswer) -> Self {
        Self {
            answer,
            reason: None,
        }
    }
}

fn with_reason(mut body: Value, reason: Option<UseRefusalReason>) -> Value {
    if let Some(reason) = reason {
        body["error"]["reason"] = reason.as_str().into();
    }
    body
}

enum ParsedUse {
    Named(SecretUse),
    ByTarget(SecretUseByTarget),
}

fn is_target_only(params: &Value) -> bool {
    params.get("name").is_none() && params.get("target").is_some()
}

fn is_flow_addressed(params: &Value) -> bool {
    params.get("provider").is_some()
        || params
            .pointer("/stamp/attributes")
            .is_some_and(|attributes| {
                [
                    "flow_id",
                    "flow_version",
                    "flow_code_hash",
                    "flow_install_id",
                ]
                .iter()
                .all(|key| attributes.get(*key).is_some())
            })
}

/// Declared by a vault where the coverage `agent_and_workers` only ever adds a choice to the
/// card. An older one could offer nothing but a lasting yes for it.
pub(crate) const WORKERS_CHOICE_CAPABILITY: &str = "secret-workers-choice/v1";
/// `expects` may be empty for `sudo` and `program_input`. Earlier vaults refuse the call.
pub(crate) const EXPECTS_EMPTY_CAPABILITY: &str = "secret-expects-empty/v1";
pub(crate) const SUDO_START_CAPABILITY: &str = "sudo-start/v1";

/// The closed `secret.use` key set. There is deliberately no caller-supplied agent name:
/// a sender has no trusted human name for an agent, and the approval statement is
/// signed, so the statement names the agent only by the stamp's attribution: a worker's
/// `on_behalf_of_agent`, otherwise `agent_id`. The approval card shows a person-readable
/// name. A sender that still passes `display_name` is refused as an unknown field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    name: Option<String>,
    #[serde(default = "default_coverage")]
    coverage: String,
    stamp: Value,
    target: Target,
}
fn default_coverage() -> String {
    "scope".to_owned()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Target {
    Api(ApiTarget),
    Login(LoginTarget),
    Local(LocalTarget),
}
impl Target {
    fn into_use_target(self) -> Result<UseTarget, ValidationError> {
        match self {
            Self::Api(t) => Ok(t.into_use_target()),
            Self::Login(t) => Ok(UseTarget::SiteLogin { origin: t.origin }),
            Self::Local(_) => Err(ValidationError::InvalidParams),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiTarget {
    scheme: String,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    path: String,
    #[serde(default, deserialize_with = "deserialize_present_string")]
    query: Option<String>,
}

impl ApiTarget {
    fn into_use_target(self) -> UseTarget {
        UseTarget::ApiKey {
            scheme: self.scheme,
            host: self.host,
            port: self.port,
            path: self.path,
            query: self.query.map(SecretString::new),
        }
    }
}

fn deserialize_present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn default_port() -> u16 {
    443
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginTarget {
    origin: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalTarget {
    program: String,
    r#use: String,
    target: Value,
    command: String,
    workdir: String,
    purpose: String,
    expects: String,
    undoable: String,
    // The request-only ID is parsed separately and never serialized as reviewed members.
    #[serde(rename = "start_id", skip_serializing)]
    _start_id: Option<String>,
}

impl LocalTarget {
    fn reviewed(&self) -> Result<LocalUse, SecretError> {
        LocalUse::from_value(&serde_json::to_value(self).expect("local target serializes"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshParams {
    key: String,
    stamp: Value,
    #[serde(default = "default_coverage")]
    coverage: String,
    target: Value,
    command: String,
    workdir: String,
    data: String,
}

pub(crate) fn is_local_use(params: &Value) -> bool {
    params
        .get("target")
        .and_then(Value::as_object)
        .is_some_and(|t| {
            t.contains_key("program")
                || t.contains_key("use")
                || (!t.contains_key("scheme")
                    && !t.contains_key("origin")
                    && [
                        "target", "command", "workdir", "purpose", "expects", "undoable",
                    ]
                    .iter()
                    .any(|key| t.contains_key(*key)))
        })
}

fn sudo_start_id(params: &Value) -> Result<Option<SudoStartId>, UseAnswer> {
    let target = &params["target"];
    let Some(id) = target.get("start_id") else {
        return Ok(None);
    };
    if target["program"] != "sudo" || target["use"] != "sudo_password" {
        return Err(UseAnswer::InvalidParams);
    }
    let id = id.as_str().ok_or(UseAnswer::InvalidParams)?;
    SudoStartId::parse(id)
        .map(Some)
        .map_err(|_| UseAnswer::InvalidParams)
}

/// A home with a closed pre-start-ID parser rejects even a well-formed bound
/// call. Do not treat other recognizable grammar errors as an upgrade problem.
pub(crate) fn well_formed_sudo_start(params: &Value) -> bool {
    if !matches!(sudo_start_id(params), Ok(Some(_))) {
        return false;
    }
    let Ok(Params {
        name: Some(name),
        coverage,
        stamp,
        target: Target::Local(target),
    }) = serde_json::from_value(params.clone())
    else {
        return false;
    };
    coverage == "scope"
        && validate_name(&name).is_ok()
        && target.reviewed().is_ok()
        && decode_stamp(stamp)
            .ok()
            .and_then(|stamp| asking(&stamp))
            .is_some()
}

fn aft(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "aft")
}

pub(crate) fn is_program_input(params: &Value) -> bool {
    params.pointer("/target/use").and_then(Value::as_str) == Some("program_input")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelProgramInputParams {
    start_id: String,
    stamp: Value,
}

pub(crate) fn serve_program_input_cancel(
    store: &EncryptedStore,
    principal: Option<&Principal>,
    bound_stamp: Option<&Value>,
    params: Value,
    now: i64,
) -> UseAnswer {
    if !aft(principal) {
        return UseAnswer::Reply(SecretError::NotFound.body());
    }
    let Ok(CancelProgramInputParams { start_id, stamp }) = serde_json::from_value(params) else {
        return UseAnswer::InvalidParams;
    };
    if !is_lower_hex_16_bytes(&start_id) {
        return UseAnswer::InvalidParams;
    }
    let Ok(Some(stamp)) = decode_program_input_stamp(stamp) else {
        return UseAnswer::InvalidParams;
    };
    let Some((scope, _)) = program_input_asker(&stamp) else {
        return Refused::not_found(UseRefusalReason::NoFonso).explained();
    };
    // After its own restart, Code Tools ends the starts it had noted. It may then have no
    // route in the name of the Fonso, or one with a newer epoch. It can still take back a
    // request that is open. A start that never asked is noted only over its exact route.
    let exact = serde_json::to_value(&stamp).ok().as_ref() == bound_stamp;
    if !exact && bound_stamp.is_some_and(|bound| !same_asker(bound, &stamp)) {
        return UseAnswer::Reply(serde_json::json!({"status":"not_open"}));
    }
    match store.cancel_program_start(&scope, &start_id, exact, now) {
        Ok(true) => UseAnswer::Reply(serde_json::json!({"status":"cancelled"})),
        Ok(false) => UseAnswer::Reply(serde_json::json!({"status":"not_open"})),
        Err(error) => UseAnswer::Reply(error.body()),
    }
}

/// Whether a route's scope names the same Fonso session as `stamp`, in any epoch.
fn same_asker(bound: &Value, stamp: &ScopeStamp) -> bool {
    let Ok(bound) = serde_json::from_value::<ScopeStamp>(bound.clone()) else {
        return false;
    };
    let (Some((bound_scope, bound_agent)), Some((scope, agent))) =
        (program_input_asker(&bound), program_input_asker(stamp))
    else {
        return false;
    };
    bound_agent == agent
        && (
            &bound_scope.owner,
            &bound_scope.kind,
            &bound_scope.scope_ref,
        ) == (&scope.owner, &scope.kind, &scope.scope_ref)
}

fn decode_program_input_stamp(value: Value) -> Result<Option<ScopeStamp>, UseAnswer> {
    match decode_stamp(value) {
        Ok(stamp) if stamp.kind != ScopeKind::Federated => Ok(Some(stamp)),
        Err(StampError::Unmapped) => Ok(None),
        Ok(_) | Err(StampError::Invalid) => Err(UseAnswer::InvalidParams),
    }
}

fn program_input_asker(stamp: &ScopeStamp) -> Option<(AskingScope, &str)> {
    let agent_id = stamp_agent(stamp).filter(|agent| !agent.is_empty())?;
    Some((asking(stamp)?.0, agent_id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgramInputParams {
    name: String,
    #[serde(default = "default_coverage")]
    coverage: String,
    stamp: Value,
    target: ProgramInputTarget,
}

struct PreparedProgramInput {
    target: ProgramInputTarget,
    key: ProgramInputKey,
    scope: AskingScope,
    agent_id: String,
    request_id: Option<String>,
}

fn preflight_program_input(
    store: &EncryptedStore,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    platform_supported: bool,
    clock: impl Fn() -> i64,
) -> Result<ControlFlow<ProgramInputPause, PreparedProgramInput>, Refused> {
    if !aft(principal) {
        return Err(UseAnswer::Reply(SecretError::NotFound.body()).into());
    }
    let ProgramInputParams {
        name,
        coverage,
        stamp,
        target,
    } = serde_json::from_value(params.clone()).map_err(|_| UseAnswer::InvalidParams)?;
    if validate_name(&name).is_err() || !target.valid_start_id() {
        return Err(UseAnswer::InvalidParams.into());
    }
    let stamp = decode_program_input_stamp(stamp)?;
    let asker = stamp.as_ref().and_then(program_input_asker);
    let end_on_refusal = |refused: Refused| {
        if let Some((scope, _)) = &asker {
            store
                .end_refused_program_start(scope, &name, &target)
                .map_err(|error| UseAnswer::Reply(error.body()))?;
        }
        Err(refused)
    };
    if let Err(answer) = program_input_gates(store, platform_supported) {
        return end_on_refusal(answer.into());
    }
    let Some((scope, agent_id)) = &asker else {
        store.record_secret_use_refusal(SecretSender::Aft, Some(&name), "unmapped");
        return Err(Refused::not_found(UseRefusalReason::NoFonso));
    };
    if coverage != "scope" {
        return end_on_refusal(local_error(store, &name, SecretError::InvalidParams).into());
    }
    if let Err(error) = target.validate_card_members() {
        return end_on_refusal(local_error(store, &name, error).into());
    }

    match store.preflight_program_start(&name, machine, scope, &target, clock()) {
        Err(SecretError::NotFound) => {
            end_on_refusal(Refused::not_found(UseRefusalReason::UnknownName))
        }
        Err(SecretError::SecretSetupIncomplete) => {
            end_on_refusal(UseAnswer::Reply(SecretError::SecretSetupIncomplete.body()).into())
        }
        Err(error) => Err(UseAnswer::Reply(error.body()).into()),
        Ok((ProgramStart::Used, _)) => Err(program_start_used().into()),
        Ok((ProgramStart::Paused(pause), _)) => Ok(Break(pause)),
        Ok((start, key)) => Ok(Continue(PreparedProgramInput {
            target,
            key,
            scope: scope.clone(),
            agent_id: (*agent_id).to_owned(),
            request_id: match start {
                ProgramStart::Matching { request_id } => Some(request_id),
                _ => None,
            },
        })),
    }
}

fn program_input_gates(store: &EncryptedStore, platform_supported: bool) -> Result<(), UseAnswer> {
    if !platform_supported {
        return Err(UseAnswer::Reply(
            ProgramPlaceOperationError::UnsupportedPlatform.body(),
        ));
    }
    let home_error = match store.secret_serving_role() {
        SecretHomeRole::Single | SecretHomeRole::Home { .. } => None,
        SecretHomeRole::Remote { home_member } => {
            Some(ProgramPlaceOperationError::HomeElsewhere(home_member))
        }
        SecretHomeRole::RemoteSetupIncomplete { self_member } => Some(
            ProgramPlaceOperationError::RemoteSetupIncomplete(self_member),
        ),
        SecretHomeRole::StoreError => return Err(UseAnswer::Reply(SecretError::StoreError.body())),
    };
    if let Some(error) = home_error {
        return Err(UseAnswer::Reply(error.body()));
    }
    local_enabled(store)
}

/// Whether a person can be asked about a program that wants a saved key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProgramInputReadiness {
    Ready,
    /// Approvals takes the card, but no app it knows can show it. An app needs an update, or
    /// has to be opened.
    NoAppCanShow,
    /// Approvals didn't answer, doesn't take the card, or its answer can't be read.
    Unavailable,
}

pub(crate) async fn serve_program_input(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64 + Send + Sync + 'static,
    readiness: impl std::future::Future<Output = ProgramInputReadiness>,
) -> Result<UseAnswer, ModuleError> {
    let clock = Arc::new(clock);
    let mut readiness = Some(readiness);
    let mut ready = ProgramInputReadiness::Ready;
    let mut waited_for_book = false;
    loop {
        let prep_store = Arc::clone(store);
        let prep_clock = Arc::clone(&clock);
        let machine = machine.map(str::to_owned);
        let principal = principal.cloned();
        let params = params.clone();
        let prepared = blocking_task(move || {
            let prepared = match preflight_program_input(
                &prep_store,
                machine.as_deref(),
                principal.as_ref(),
                &params,
                cfg!(any(target_os = "linux", target_os = "macos")),
                || prep_clock(),
            )? {
                Continue(prepared) => prepared,
                Break(pause) => return Ok(Break(pause)),
            };
            let previous = prepared
                .request_id
                .as_ref()
                .map(|id| prep_store.program_input_open_inspection(id, &prepared.target))
                .transpose()
                .map_err(|e| UseAnswer::Reply(e.body()))?
                .flatten();
            Ok::<_, Refused>(Continue((prepared, previous)))
        })
        .await?;
        let (
            PreparedProgramInput {
                target,
                key,
                scope,
                agent_id,
                request_id,
            },
            previous,
        ) = match prepared {
            Ok(Continue(prepared)) => prepared,
            Ok(Break(pause)) => {
                match program_input_pause_reply(store, pause, &mut waited_for_book).await {
                    Some(reply) => return Ok(reply),
                    None => continue,
                }
            }
            Err(refused) => return Ok(refused.explained()),
        };
        if request_id.is_some() && previous.is_none() {
            continue;
        }
        let reading = previous
            .as_ref()
            .map_or(ProgramInputRead::First, |open| open.read_mode());
        let inspection = match store
            .check_program_input_file(key.clone(), &target, reading)
            .await
        {
            Ok(inspection) => inspection,
            Err(error @ ProgramInputError::Key(SecretError::StoreError)) => {
                return Ok(program_input_check_error(error));
            }
            Err(error) => {
                let refusal_store = Arc::clone(store);
                let clock = Arc::clone(&clock);
                match blocking_task(move || {
                    refusal_store.finish_program_file_refusal(
                        &scope,
                        &key,
                        &target,
                        request_id.as_deref(),
                        || clock(),
                    )
                })
                .await?
                {
                    Ok(ProgramFileRefusal::Apply) => return Ok(program_input_check_error(error)),
                    Ok(ProgramFileRefusal::Retry) => continue,
                    Ok(ProgramFileRefusal::Paused(pause)) => {
                        match program_input_pause_reply(store, pause, &mut waited_for_book).await {
                            Some(reply) => return Ok(reply),
                            None => continue,
                        }
                    }
                    Err(error) => return Ok(UseAnswer::Reply(error.body())),
                }
            }
        };
        if let Some(readiness) = request_id.is_none().then(|| readiness.take()).flatten() {
            ready = readiness.await;
        }
        let filing_store = Arc::clone(store);
        let clock = Arc::clone(&clock);
        let outcome = blocking_task(move || {
            filing_store.file_program_input(
                &ProgramInputFiling {
                    scope: &scope,
                    agent_id: &agent_id,
                    key: &key,
                    target: &target,
                    inspection: &inspection,
                    expected_request: request_id.as_deref(),
                    ready_to_file: ready == ProgramInputReadiness::Ready,
                },
                || clock(),
            )
        })
        .await?;
        match outcome {
            Ok(ProgramInputFilingOutcome::Retry) => continue,
            Ok(ProgramInputFilingOutcome::Reply(reply)) => return Ok(UseAnswer::Reply(reply)),
            Ok(ProgramInputFilingOutcome::NotReady) => {
                let mut reply = OpenCard::approval_required(None);
                if ready == ProgramInputReadiness::NoAppCanShow {
                    reply["reason"] = "no_app_can_show".into();
                }
                return Ok(UseAnswer::Reply(reply));
            }
            Ok(ProgramInputFilingOutcome::FleetCard(card)) => {
                return Ok(UseAnswer::Reply(OpenCard::approval_required(Some(&card))));
            }
            Ok(ProgramInputFilingOutcome::StartUsed) => return Ok(program_start_used()),
            Ok(ProgramInputFilingOutcome::Paused(pause)) => {
                match program_input_pause_reply(store, pause, &mut waited_for_book).await {
                    Some(reply) => return Ok(reply),
                    None => continue,
                }
            }
            Ok(ProgramInputFilingOutcome::Released(value)) => {
                // The commit checks that the bytes are a valid one-line key
                // before it spends the start. Only the reply carries the value.
                let value = std::str::from_utf8(value.expose()).expect("validated program key");
                return Ok(UseAnswer::Reply(serde_json::json!({
                    "status": "released", "kind": "agent_api_key", "use": "program_input", "value": value,
                })));
            }
            Err(SecretError::NotFound) => {
                return Ok(Refused::not_found(UseRefusalReason::UnknownName).explained())
            }
            Err(error) => return Ok(UseAnswer::Reply(error.body())),
        }
    }
}

/// If startup is waiting for the first Connected Devices key book, wait just as for an
/// ordinary key request. If the wait ends, retry admission and read the program again.
async fn program_input_pause_reply(
    store: &EncryptedStore,
    pause: ProgramInputPause,
    waited_for_book: &mut bool,
) -> Option<UseAnswer> {
    Some(match pause {
        ProgramInputPause::StartUsed => program_start_used(),
        ProgramInputPause::ValueUnusable => {
            program_input_check_error(ProgramInputError::ValueUnusable)
        }
        ProgramInputPause::Setup(error) => UseAnswer::Reply(error.body()),
        ProgramInputPause::SharedPaused => {
            if !*waited_for_book && store.fleet_guard_waiting_for_first_book() {
                *waited_for_book = true;
                if crate::callosum_fleet::Carrier::wait_for_first_book(store).await {
                    return None;
                }
            }
            AgentUseAnswer::SharedPaused.into_reply()
        }
    })
}

fn program_start_used() -> UseAnswer {
    UseAnswer::Reply(serde_json::json!({"error": {"code": "start_used", "class": "permanent"}}))
}

fn program_input_check_error(error: ProgramInputError) -> UseAnswer {
    let answer = match error {
        ProgramInputError::Stale => serde_json::json!({"error": {
            "code": "program_stale", "class": "transient"
        }}),
        ProgramInputError::NotListed => serde_json::json!({"error": {
            "code": "program_not_listed", "class": "permanent"
        }}),
        ProgramInputError::Changed => serde_json::json!({"error": {
            "code": "program_changed", "class": "permanent"
        }}),
        ProgramInputError::Refused(reason) => ProgramPlaceOperationError::Refused(reason).body(),
        ProgramInputError::ValueUnusable => ProgramPlaceOperationError::ValueUnusable.body(),
        ProgramInputError::Key(SecretError::NotFound) => {
            return Refused::not_found(UseRefusalReason::UnknownName).explained();
        }
        ProgramInputError::Key(error) => error.body(),
    };
    UseAnswer::Reply(answer)
}

fn local_body(error: SecretError) -> Value {
    let mut body = error.body();
    if error == SecretError::LimitExceeded {
        body["error"]["class"] = "permanent".into();
    }
    body
}

fn local_error(store: &EncryptedStore, name: &str, error: SecretError) -> UseAnswer {
    store.record_secret_use_refusal(
        SecretSender::Aft,
        Some(name),
        if error == SecretError::LimitExceeded {
            "limit"
        } else {
            "grammar"
        },
    );
    match error {
        SecretError::InvalidParams => UseAnswer::InvalidParams,
        _ => UseAnswer::Reply(local_body(error)),
    }
}

fn local_enabled(store: &EncryptedStore) -> Result<(), UseAnswer> {
    // This early refusal avoids parsing or forwarding while off. The store's
    // in-transaction check remains authoritative if the switch changes meanwhile.
    match store.secret_local_programs_enabled() {
        Ok(true) => Ok(()),
        Ok(false) => Err(UseAnswer::Reply(
            SecretError::SecretLocalProgramsDisabled.body(),
        )),
        Err(error) => Err(UseAnswer::Reply(error.body())),
    }
}

fn local_scope(
    store: &EncryptedStore,
    name: &str,
    stamp: Value,
    coverage: &str,
) -> Result<(AskingScope, Option<AskingScope>, Option<String>), Refused> {
    if coverage != "scope" {
        return Err(local_error(store, name, SecretError::InvalidParams).into());
    }
    let stamp = match decode_stamp(stamp) {
        Ok(s) => s,
        Err(StampError::Unmapped) => {
            store.record_secret_use_refusal(SecretSender::Aft, Some(name), "unmapped");
            return Err(Refused::not_found(UseRefusalReason::NoFonso));
        }
        Err(StampError::Invalid) => {
            return Err(local_error(store, name, SecretError::InvalidParams).into())
        }
    };
    let Some((scope, parent)) = asking(&stamp) else {
        store.record_secret_use_refusal(SecretSender::Aft, Some(name), "unmapped");
        return Err(Refused::not_found(UseRefusalReason::NoFonso));
    };
    Ok((scope, parent, stamp_agent(&stamp).map(str::to_owned)))
}

fn parse_local_use(
    store: &EncryptedStore,
    sender: SecretSender,
    params: &Value,
) -> Result<SecretUse, Refused> {
    if sender != SecretSender::Aft {
        return Err(UseAnswer::Reply(SecretError::NotFound.body()).into());
    }
    let start_id = sudo_start_id(params)?;
    let params: Params =
        serde_json::from_value(params.clone()).map_err(|_| UseAnswer::InvalidParams)?;
    let name = params.name.ok_or(UseAnswer::InvalidParams)?;
    validate_name(&name).map_err(|_| UseAnswer::InvalidParams)?;
    let Target::Local(target) = params.target else {
        return Err(UseAnswer::InvalidParams.into());
    };
    local_enabled(store)?;
    let (scope, worker_parent, agent_id) =
        local_scope(store, &name, params.stamp, &params.coverage)?;
    let local = target
        .reviewed()
        .map_err(|e| local_error(store, &name, e))?;
    if local.is_ssh() {
        return Err(local_error(store, &name, SecretError::InvalidParams).into());
    }
    let local = match start_id {
        Some(id) => local
            .with_sudo_start_id(id)
            .map_err(|_| UseAnswer::InvalidParams)?,
        None => local,
    };
    Ok(SecretUse {
        name,
        sender,
        scope,
        worker_parent,
        coverage: params.coverage,
        agent_id,
        target: UseTarget::LocalProgram(local),
    })
}

pub(crate) fn parse_ssh_sign(
    store: &EncryptedStore,
    params: &Value,
) -> Result<SecretSshSign, UseAnswer> {
    let params: SshParams =
        serde_json::from_value(params.clone()).map_err(|_| UseAnswer::InvalidParams)?;
    credentials_core::agent_secret::validate_ssh_card_key_id(&params.key)
        .map_err(|_| UseAnswer::InvalidParams)?;
    local_enabled(store)?;
    let (scope, worker_parent, agent_id) =
        local_scope(store, &params.key, params.stamp, &params.coverage)
            .map_err(|refused| refused.answer)?;
    let local_use = LocalUse::from_value(&serde_json::json!({"program":"ssh","use":"ssh_sign","target":params.target,"command":params.command,"workdir":params.workdir}))
        .map_err(|e| local_error(store, &params.key, e))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&params.data)
        .map_err(|_| local_error(store, &params.key, SecretError::InvalidParams))?;
    let data = SshUserauth::parse(bytes).map_err(|e| local_error(store, &params.key, e))?;
    if data.user() != local_use.user() {
        return Err(local_error(store, &params.key, SecretError::InvalidParams));
    }
    Ok(SecretSshSign {
        key: params.key,
        sender: SecretSender::Aft,
        scope,
        worker_parent,
        coverage: params.coverage,
        agent_id,
        local_use,
        data,
    })
}

#[cfg(test)]
pub fn serve_ssh_sign(
    store: &Arc<EncryptedStore>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    serve_ssh_sign_on_machine(store, None, principal, params, clock)
}

/// `secret.ssh_sign` on a vault that knows its computer id `machine`. A fleet vault then
/// files a local-only card for a signature it holds no grant for, naming the caller's own
/// scope as `serve_on_machine` does for sudo.
pub fn serve_ssh_sign_on_machine(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    serve_ssh_sign_attempt(store, machine, principal, params, false, clock)
}

pub(crate) fn serve_ssh_sign_attempt(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    fresh_card: bool,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    if !aft(principal) {
        return UseAnswer::Reply(SecretError::NotFound.body());
    }
    let stamp = match admit_agent_stamp(store, params) {
        Ok(stamp) => stamp,
        Err(refused) => return refused.answer,
    };
    let call = match parse_ssh_sign(store, params) {
        Ok(call) => call,
        Err(answer) => return answer,
    };
    let asking = machine
        .zip(stamp)
        .map(|(_, stamp)| card_asking(stamp, &call.scope));
    let signed = match machine.zip(asking.as_ref()) {
        fleet if fresh_card => store.secret_ssh_sign_fresh_card(&call, fleet, clock),
        Some((machine, asking)) => store.secret_ssh_sign_on_machine(&call, machine, asking, clock),
        None => store.secret_ssh_sign(&call, clock).map_err(Into::into),
    };
    match signed {
        Ok(outcome) => UseAnswer::Reply(outcome.reply),
        Err(refusal) => match refusal.error {
            SecretError::InvalidParams => UseAnswer::InvalidParams,
            error => UseAnswer::Reply(with_reason(local_body(error), refusal.reason)),
        },
    }
}

/// The scope a local fleet card names: the caller's own stamp, even when an ephemeral
/// scope maps to its parent head (`mapped`) for approvals.
fn card_asking(stamp: ScopeStamp, mapped: &AskingScope) -> AskingScope {
    AskingScope {
        owner: owner(&stamp.owner),
        kind: if stamp.kind == ScopeKind::Ephemeral {
            "ephemeral".into()
        } else {
            mapped.kind.clone()
        },
        scope_ref: stamp.scope_ref,
        epoch: stamp.scope_epoch,
    }
}

pub fn serve_ssh_sign_forwarded<E>(
    store: &Arc<EncryptedStore>,
    sender: SecretSender,
    params: &Value,
    request: &ReleaseRequest<'_>,
    seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
    clock: impl Fn() -> i64,
) -> ForwardedUseAnswer<E> {
    serve_ssh_sign_forwarded_attempt(store, sender, params, request, None, seal, clock)
}

pub(crate) fn serve_ssh_sign_forwarded_attempt<E>(
    store: &Arc<EncryptedStore>,
    sender: SecretSender,
    params: &Value,
    request: &ReleaseRequest<'_>,
    fresh_card_until: Option<tokio::time::Instant>,
    seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
    clock: impl Fn() -> i64,
) -> ForwardedUseAnswer<E> {
    if sender != SecretSender::Aft {
        return ForwardedUseAnswer::Reply(SecretError::NotFound.body());
    }
    let call = match parse_ssh_sign(store, params) {
        Ok(call) => call,
        Err(answer) => return answer.into(),
    };
    local_forwarded_answer(store.secret_ssh_sign_sealed_attempt(
        &call,
        request,
        fresh_card_until,
        seal,
        clock,
    ))
}

// THRESHOLD: names one `secret.targets` may ask about.
pub const MAX_SECRET_TARGET_NAMES: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetsParams {
    names: Vec<String>,
    stamp: Value,
}

impl TargetsParams {
    fn parse(params: &Value) -> Option<Self> {
        let params: Self = serde_json::from_value(params.clone()).ok()?;
        (params.names.len() <= MAX_SECRET_TARGET_NAMES
            && params.names.iter().all(|name| validate_name(name).is_ok()))
        .then_some(params)
    }
}

#[allow(
    dead_code,
    reason = "only the daemon forwards a call from its own route"
)]
pub(crate) fn well_formed_targets(params: &Value) -> bool {
    TargetsParams::parse(params).is_some()
}

/// `secret.targets` from Agent Foundational Toolkit on this computer. It admits the caller and the stamp
/// as `secret.use` does, but records nothing: it releases nothing and files no card.
pub fn serve_targets(
    store: &EncryptedStore,
    principal: Option<&Principal>,
    params: &Value,
) -> UseAnswer {
    if !aft(principal) {
        return UseAnswer::Reply(SecretError::NotFound.body());
    }
    answer_targets(store, params).unwrap_or_else(Refused::explained)
}

/// [`serve_targets`] for a paired computer that forwarded a call from Agent Foundational Toolkit. The caller
/// has already authenticated that computer and checked its `secret_use` member grant.
pub fn serve_targets_forwarded(store: &EncryptedStore, params: &Value) -> UseAnswer {
    answer_targets(store, params).unwrap_or_else(|refused| refused.answer)
}

fn answer_targets(store: &EncryptedStore, params: &Value) -> Result<UseAnswer, Refused> {
    let params = TargetsParams::parse(params).ok_or(UseAnswer::InvalidParams)?;
    admit_agent_stamp(store, &serde_json::json!({"stamp": params.stamp}))?;
    let stamp = decode_stamp(params.stamp).map_err(|error| match error {
        StampError::Unmapped => Refused::not_found(UseRefusalReason::NoFonso),
        StampError::Invalid => UseAnswer::InvalidParams.into(),
    })?;
    if asking(&stamp).is_none() {
        return Err(Refused::not_found(UseRefusalReason::NoFonso));
    }
    let targets = store
        .secret_port_targets(&params.names)
        .map_err(|error| UseAnswer::Reply(error.body()))?;
    let targets: Vec<_> = targets
        .into_iter()
        .map(|(host, port)| serde_json::json!({"host": host, "port": port}))
        .collect();
    Ok(UseAnswer::Reply(serde_json::json!({"targets": targets})))
}

pub(crate) fn preflight_forward(
    store: &EncryptedStore,
    sender: SecretSender,
    params: &Value,
    ssh: bool,
) -> Result<(), UseAnswer> {
    if !ssh {
        sudo_start_id(params)?;
    }
    if ssh {
        let p: SshParams =
            serde_json::from_value(params.clone()).map_err(|_| UseAnswer::InvalidParams)?;
        if !p.key.starts_with("signing:")
            || credentials_core::store::validate_deposit_credential_id(&p.key).is_err()
        {
            return Err(UseAnswer::InvalidParams);
        }
    } else if is_local_use(params) {
        if sender != SecretSender::Aft {
            return Err(UseAnswer::Reply(SecretError::NotFound.body()));
        }
        let p: Params =
            serde_json::from_value(params.clone()).map_err(|_| UseAnswer::InvalidParams)?;
        let name = p.name.ok_or(UseAnswer::InvalidParams)?;
        validate_name(&name).map_err(|_| UseAnswer::InvalidParams)?;
        if !matches!(p.target, Target::Local(_)) {
            return Err(UseAnswer::InvalidParams);
        }
    } else {
        return Ok(());
    }
    // The asking computer performs only admission, closed params and its switch.
    // Stamp, target and data checks belong to the home after its own switch check.
    local_enabled(store)
}

pub(crate) fn owner(principal: &Principal) -> String {
    match principal {
        Principal::Reserved { module_id } => format!("reserved:{module_id}"),
        Principal::Direct => "direct".into(),
        Principal::Unverified => "unverified".into(),
    }
}

pub(crate) enum StampError {
    Unmapped,
    Invalid,
}

pub(crate) fn decode_stamp(value: Value) -> Result<ScopeStamp, StampError> {
    // Missing required members are unmapped, not an invitation to infer authority.
    let stamp: ScopeStamp = serde_json::from_value(value).map_err(|error| {
        if error.to_string().starts_with("missing field ") {
            StampError::Unmapped
        } else {
            StampError::Invalid
        }
    })?;
    if stamp.scope_epoch > MAX_SECRET_JSON_INTEGER
        || stamp
            .parent
            .as_ref()
            .is_some_and(|p| p.scope_epoch > MAX_SECRET_JSON_INTEGER)
    {
        return Err(StampError::Invalid);
    }
    Ok(stamp)
}

pub(crate) fn stamp_agent(stamp: &ScopeStamp) -> Option<&str> {
    if stamp.kind == ScopeKind::Worker {
        stamp.attributes.on_behalf_of_agent.as_deref()
    } else {
        stamp.attributes.agent_id.as_deref()
    }
}

fn admit_agent_stamp(
    store: &EncryptedStore,
    params: &Value,
) -> Result<Option<ScopeStamp>, Refused> {
    // Leave missing or malformed stamps to the endpoint parsers.
    let stamp = params
        .get("stamp")
        .and_then(|v| decode_stamp(v.clone()).ok());
    if let Some(stamp) = &stamp {
        if stamp_agent(stamp).is_none()
            && store
                .secret_permissions_fleet()
                .map_err(|_| UseAnswer::Reply(SecretError::StoreError.body()))?
        {
            // Refuse before observing the scope or looking up the secret, even if a
            // local grant would match the scope alone.
            return Err(Refused::not_found(UseRefusalReason::NoFonso));
        }
    }
    Ok(stamp)
}

fn asking(stamp: &ScopeStamp) -> Option<(AskingScope, Option<AskingScope>)> {
    if stamp.attributes.flow_id.is_some() {
        return None;
    }
    // Approvals bind to a head, worker or ephemeral scope on this computer. Any other
    // kind, such as a federated agent identity from another computer, has no approval
    // shape yet, so it maps to nothing and the use is refused as unmapped.
    let kind = match stamp.kind {
        ScopeKind::Head => "head",
        ScopeKind::Worker => "worker",
        ScopeKind::Ephemeral => "ephemeral",
        _ => return None,
    };
    let scope = AskingScope {
        owner: owner(&stamp.owner),
        kind: kind.into(),
        scope_ref: stamp.scope_ref.clone(),
        epoch: stamp.scope_epoch,
    };
    let parent = stamp
        .parent
        .as_ref()
        .filter(|parent| {
            stamp.parent_state == Some(ParentState::Linked)
                && parent.scope_epoch == stamp.scope_epoch
        })
        .map(|parent| AskingScope {
            owner: owner(&parent.owner),
            kind: "head".into(),
            scope_ref: parent.scope_ref.clone(),
            epoch: parent.scope_epoch,
        });
    match stamp.kind {
        ScopeKind::Head => Some((scope, None)),
        ScopeKind::Worker => Some((scope, parent)),
        ScopeKind::Ephemeral => parent
            .filter(|p| p.owner == PREFRONTAL_OWNER)
            .map(|p| (p, None)),
        _ => None,
    }
}

/// The module that owns agent heads. Its id before the rename, `reserved:prefrontal-core`,
/// is refused: a scope still stamped with that owner is left over from before the rename
/// and ends at the next daemon restart.
const PREFRONTAL_OWNER: &str = "reserved:prefrontal";

fn observe_head_stamp(store: &EncryptedStore, stamp: &ScopeStamp) -> Result<(), SecretError> {
    // The vault could switch to fleet mode after admitting a forwarded-mode call.
    if stamp_agent(stamp).is_none() {
        return Ok(());
    }
    let Some((scope, parent)) = asking(stamp) else {
        return Ok(());
    };
    let Some(identity) = fleet_stamp(stamp, &scope, parent.as_ref()) else {
        return Ok(());
    };
    store.record_secret_head_stamp(identity)
}

fn fleet_stamp<'a>(
    stamp: &'a ScopeStamp,
    scope: &'a AskingScope,
    linked_parent: Option<&'a AskingScope>,
) -> Option<VerifiedAgentStamp<'a>> {
    // A linked ephemeral can map to a head scope for local approvals. Only
    // the original stamp can attest to the caller's kind.
    match stamp.kind {
        ScopeKind::Head => Some(VerifiedAgentStamp::Head {
            scope,
            agent_id: stamp.attributes.agent_id.as_deref(),
        }),
        ScopeKind::Worker => Some(VerifiedAgentStamp::Worker {
            scope,
            linked_parent,
            on_behalf_of_agent: stamp.attributes.on_behalf_of_agent.as_deref(),
        }),
        ScopeKind::Ephemeral => Some(VerifiedAgentStamp::Ephemeral),
        _ => None,
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn serve(
    store: &Arc<EncryptedStore>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    serve_on_machine(store, None, principal, params, clock)
}

#[cfg(any(test, feature = "test-support"))]
pub fn serve_on_machine(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    serve_agent_use_attempt(store, machine, principal, params, false, clock)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn serve_agent_use_attempt(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    fresh_card: bool,
    clock: impl Fn() -> i64,
) -> UseAnswer {
    let readiness = CardReadiness {
        own: OwnCardLifetime::TenMinutes,
        fleet: FleetCardMode::Old,
        wait_for_shared_fleet: false,
    };
    serve_agent_use(
        store, machine, principal, params, fresh_card, readiness, clock,
    )
    .map(AgentUseAnswer::into_reply)
    .unwrap_or_else(|_| UseAnswer::Reply(SecretError::StoreError.body()))
}

pub(crate) enum AgentUseAnswer {
    Answer(UseAnswer),
    /// The same wire refusal as an unread local queue, without the fresh-card fallback.
    SharedPaused,
    WaitForSharedFleet(tokio::time::Instant),
}

impl AgentUseAnswer {
    pub(crate) fn into_reply(self) -> UseAnswer {
        match self {
            Self::Answer(answer) => answer,
            Self::SharedPaused | Self::WaitForSharedFleet(_) => {
                UseAnswer::Reply(SecretError::GrantRevocationsPending.body())
            }
        }
    }

    pub(crate) fn pending_queue(&self) -> bool {
        matches!(self, Self::Answer(UseAnswer::Reply(reply)) if crate::grant_revoke_wait::pending_body(reply))
    }
}

/// Caller admission precedes parsing and diagnostics. Only Agent Foundational Toolkit and Browser and
/// Computer Use learn why a use was refused. A new card can ask the route to look up
/// capabilities and retry the use before returning an approval request.
pub(crate) fn serve_agent_use(
    store: &Arc<EncryptedStore>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
    fresh_card: bool,
    readiness: CardReadiness,
    clock: impl Fn() -> i64,
) -> Result<AgentUseAnswer, CardLookup> {
    use AgentUseAnswer::Answer;

    let basal_flow = matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "basal")
        && is_flow_addressed(params);
    if (is_local_use(params) || (is_target_only(params) && !basal_flow)) && !aft(principal) {
        return Ok(Answer(UseAnswer::Reply(SecretError::NotFound.body())));
    }
    let sender = match principal {
        Some(Principal::Reserved { module_id }) if module_id == "basal" => SecretSender::Basal,
        Some(Principal::Reserved { module_id }) if module_id == "aft" => SecretSender::Aft,
        Some(Principal::Reserved { module_id }) if module_id == "cerebellum" => {
            SecretSender::Cerebellum
        }
        _ => return Ok(Answer(UseAnswer::Reply(SecretError::NotFound.body()))),
    };
    if let Err(answer) = sudo_start_id(params) {
        return Ok(Answer(answer));
    }
    if sender == SecretSender::Basal {
        return Ok(Answer(flow::serve_use(store, machine, params, clock)));
    }
    let stamp = match admit_agent_stamp(store, params) {
        Ok(stamp) => stamp,
        Err(refused) => return Ok(Answer(refused.explained())),
    };
    // Record admitted local observations even if the target or grant later refuses use.
    if let Some(stamp) = &stamp {
        if let Err(error) = observe_head_stamp(store, stamp) {
            return Ok(Answer(UseAnswer::Reply(error.body())));
        }
    }
    let call = match parse_use(store, sender, params) {
        Ok(call) => call,
        Err(refused) => return Ok(Answer(refused.explained())),
    };
    let (scope, parent) = match &call {
        ParsedUse::Named(call) => (&call.scope, call.worker_parent.as_ref()),
        ParsedUse::ByTarget(call) => (&call.scope, call.worker_parent.as_ref()),
    };
    let original_asking = stamp.as_ref().map(|stamp| AskingScope {
        owner: owner(&stamp.owner),
        kind: if stamp.kind == ScopeKind::Ephemeral {
            "ephemeral".into()
        } else {
            scope.kind.clone()
        },
        scope_ref: stamp.scope_ref.clone(),
        epoch: stamp.scope_epoch,
    });
    let stamp = stamp
        .as_ref()
        .and_then(|stamp| fleet_stamp(stamp, scope, parent))
        .unwrap_or(VerifiedAgentStamp::Ephemeral);
    let policy = if readiness.wait_for_shared_fleet {
        readiness.fleet.wait_for_shared_fleet()
    } else {
        readiness.fleet.into()
    };
    let fleet = match (&call, machine.zip(original_asking.as_ref())) {
        (_, None) if fresh_card => match store.secret_release_mode_is_fleet() {
            Ok(true) => return Ok(Answer(UseAnswer::Reply(OpenCard::approval_required(None)))),
            Ok(false) => Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ForwardedMode)),
            Err(_) => Err(SecretError::StoreError.into()),
        },
        (ParsedUse::Named(call), Some((machine, asking))) => store.fleet_agent_use_with_card_mode(
            machine, stamp, asking, call, fresh_card, policy, &clock,
        ),
        (ParsedUse::ByTarget(call), Some((machine, asking))) => store
            .fleet_agent_use_by_target_with_card_mode(
                machine, stamp, asking, call, fresh_card, policy, &clock,
            ),
        (ParsedUse::Named(call), None) => store
            .fleet_agent_use(machine, stamp, call, &clock)
            .map(FleetAgentUseAttempt::Done),
        (ParsedUse::ByTarget(call), None) => store
            .fleet_agent_use_by_target(machine, stamp, call, &clock)
            .map(FleetAgentUseAttempt::Done),
    };
    let result = match fleet {
        Ok(FleetAgentUseAttempt::SharedPaused) => return Ok(AgentUseAnswer::SharedPaused),
        Ok(FleetAgentUseAttempt::WaitForSharedFleet(until)) => {
            return Ok(AgentUseAnswer::WaitForSharedFleet(until));
        }
        Ok(FleetAgentUseAttempt::NeedsCardMode) => return Err(CardLookup::FleetMode),
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ForwardedMode)) => {
            let used = match call {
                ParsedUse::Named(call) => {
                    store.secret_use_with_own_card(&call, fresh_card, readiness.own, clock)
                }
                ParsedUse::ByTarget(call) => store.secret_use_by_target_with_own_card(
                    &call,
                    fresh_card,
                    readiness.own,
                    clock,
                ),
            };
            match used {
                Ok(LocalUseOutcome::Done(outcome)) => Ok(outcome),
                Ok(LocalUseOutcome::NeedsCardLifetime) => return Err(CardLookup::OwnLifetime),
                Err(refusal) => Err(refusal),
            }
        }
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::Released(outcome))) => Ok(outcome),
        // The vault files the card itself; the caller learns only which one to wait for.
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired { card, .. })) => {
            return Ok(Answer(UseAnswer::Reply(OpenCard::approval_required(
                card.as_ref(),
            ))));
        }
        Err(error) => Err(error),
    };
    Ok(Answer(match result {
        Ok(outcome) => {
            if let Some((id, now)) = outcome.last_use {
                let store = Arc::clone(store);
                tokio::task::spawn_blocking(move || store.secret_use_last_use(&id, now));
            }
            UseAnswer::Reply(outcome.reply)
        }
        Err(refusal) if is_local_use(params) => match refusal.error {
            SecretError::InvalidParams => UseAnswer::InvalidParams,
            error => UseAnswer::Reply(with_reason(local_body(error), refusal.reason)),
        },
        Err(refusal) => UseAnswer::Reply(with_reason(refusal.error.body(), refusal.reason)),
    }))
}

/// The forwardable form of a secret call from `principal`, or `None` for program input or
/// a caller that the local handler refuses. Admission is the local one: `secret.use` from AFT,
/// Cerebellum or basal, `secret.ssh_sign` from AFT only, and the two flow ops from basal only.
pub fn sender_call<'a>(
    method: &str,
    principal: Option<&Principal>,
    params: &'a Value,
) -> Option<crate::federation::remote_read::SecretCall<'a>> {
    use crate::federation::remote_read::SecretCall;
    if method == "secret.use" && is_program_input(params) {
        return None;
    }
    let Some(Principal::Reserved { module_id }) = principal else {
        return None;
    };
    let provider_flow = module_id == "basal" && is_flow_addressed(params);
    if method == "secret.use"
        && (is_local_use(params) || (is_target_only(params) && !provider_flow))
        && module_id != "aft"
    {
        return None;
    }
    match (method, module_id.as_str()) {
        ("secret.ssh_sign", "aft") => Some(SecretCall::SshSign(params)),
        ("secret.targets", "aft") => Some(SecretCall::Targets(params)),
        ("secret.use", "aft") => Some(SecretCall::Use {
            sender: SecretSender::Aft,
            call: params,
        }),
        ("secret.use", "cerebellum") => Some(SecretCall::Use {
            sender: SecretSender::Cerebellum,
            call: params,
        }),
        ("secret.use", "basal") => Some(SecretCall::Use {
            sender: SecretSender::Basal,
            call: params,
        }),
        ("secret.request_flow_approval", "basal") => Some(SecretCall::RequestFlowApproval(params)),
        ("secret.revoke_flow_grants", "basal") => Some(SecretCall::RevokeFlowGrants(params)),
        _ => None,
    }
}

/// Parse and validate `secret.use` params from an agent sender (AFT or Cerebellum) into
/// the call the store authorizes, or the answer that ends the request. Every refusal
/// on the legacy path writes its diagnostic under `sender`. Local targets have silent
/// admission, closed-params and feature-switch checks before scope diagnostics.
fn parse_use(
    store: &EncryptedStore,
    sender: SecretSender,
    params: &Value,
) -> Result<ParsedUse, Refused> {
    if is_local_use(params) {
        return parse_local_use(store, sender, params).map(ParsedUse::Named);
    }
    let invalid = |error: ValidationError| {
        store.record_secret_use_refusal(
            sender,
            None,
            if error == ValidationError::LimitExceeded {
                "limit"
            } else {
                "grammar"
            },
        );
        Refused::from(match error {
            ValidationError::InvalidParams => UseAnswer::InvalidParams,
            ValidationError::LimitExceeded => UseAnswer::Reply(SecretError::LimitExceeded.body()),
        })
    };
    if params.get("name").is_some_and(|name| !name.is_string()) {
        return Err(invalid(ValidationError::InvalidParams));
    }
    let params: Params = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(_) => return Err(invalid(ValidationError::InvalidParams)),
    };
    if let Some(name) = &params.name {
        if let Err(e) = validate_name(name) {
            return Err(invalid(e));
        }
    }
    if !matches!(params.coverage.as_str(), "scope" | "agent_and_workers") {
        return Err(invalid(ValidationError::InvalidParams));
    }
    let target = match params.target.into_use_target() {
        Ok(target) => target,
        Err(error) => return Err(invalid(error)),
    };
    if let Err(e) = target.validate() {
        return Err(invalid(e));
    }
    let stamp = match decode_stamp(params.stamp) {
        Ok(s) => s,
        Err(StampError::Unmapped) => {
            store.record_secret_use_refusal(sender, None, "unmapped");
            return Err(Refused::not_found(UseRefusalReason::NoFonso));
        }
        Err(StampError::Invalid) => return Err(invalid(ValidationError::InvalidParams)),
    };
    let Some((scope, worker_parent)) = asking(&stamp) else {
        store.record_secret_use_refusal(sender, None, "unmapped");
        return Err(Refused::not_found(UseRefusalReason::NoFonso));
    };
    if params.coverage == "agent_and_workers" && scope.kind != "head" {
        store.record_secret_use_refusal(sender, None, "coverage");
        return Err(UseAnswer::InvalidParams.into());
    }
    // Until this vault switches to fleet permissions, a yes that covers the workers can only be
    // a lasting one, so asking for it would take the shorter choices off the card. A caller asks
    // for an additional choice and can't tell the two modes apart.
    let coverage = if params.coverage == "agent_and_workers"
        && !store
            .secret_release_mode_is_fleet()
            .map_err(|error| UseAnswer::Reply(error.body()))?
    {
        default_coverage()
    } else {
        params.coverage
    };
    let call = SecretUseByTarget {
        sender,
        scope,
        worker_parent,
        coverage,
        // Worker attribution names its head for display, without inheriting the
        // head's identity or changing the scope to which approval is bound.
        agent_id: stamp_agent(&stamp).map(str::to_owned),
        target,
    };
    match params.name {
        Some(name) => Ok(ParsedUse::Named(call.with_name(name))),
        None if sender == SecretSender::Aft && matches!(call.target, UseTarget::ApiKey { .. }) => {
            Ok(ParsedUse::ByTarget(call))
        }
        // Only Basic sign-in keys can be used without a name, and none of those covers
        // a site login.
        None => Err(Refused::not_found(UseRefusalReason::UnknownName)),
    }
}

/// The home's answer to a `secret.use` that a paired computer forwarded, before the
/// federation layer renders it.
#[derive(Debug)]
pub enum ForwardedUseAnswer<E> {
    /// The secret was released, sealed to the asking computer: sealed just now, or the
    /// stored bytes answering a retry of the same request.
    Sealed(SealedRelease),
    /// `approval_required` or a refusal body. It never holds secret material.
    Reply(Value),
    /// The call params are malformed.
    InvalidParams,
    /// Sealing failed. Nothing was consumed, audited or stored.
    SealFailed(E),
}

/// Serve a `secret.use` that `request.requester`, a paired computer, forwarded on
/// behalf of its local `sender`, parsed from `call` exactly as a local call from that
/// sender is. AFT and Cerebellum take the agent path with a required `ScopeStamp`;
/// basal takes the flow path, whose stamp must carry the flow attributes. Only grants
/// made for the asking computer release, and a release crosses only through `seal`.
///
/// The caller must already have authenticated the requester and checked its pairing,
/// its `secret_use` member grant and its announced key, on every request.
pub fn serve_forwarded<E>(
    store: &Arc<EncryptedStore>,
    sender: SecretSender,
    call: &Value,
    request: &ReleaseRequest<'_>,
    seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
    clock: impl Fn() -> i64,
) -> ForwardedUseAnswer<E> {
    serve_forwarded_attempt(store, sender, call, request, None, seal, clock)
}

pub(crate) fn serve_forwarded_attempt<E>(
    store: &Arc<EncryptedStore>,
    sender: SecretSender,
    call: &Value,
    request: &ReleaseRequest<'_>,
    fresh_card_until: Option<tokio::time::Instant>,
    seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
    clock: impl Fn() -> i64,
) -> ForwardedUseAnswer<E> {
    if is_program_input(call) {
        return if sender == SecretSender::Aft {
            ForwardedUseAnswer::InvalidParams
        } else {
            ForwardedUseAnswer::Reply(SecretError::NotFound.body())
        };
    }
    if is_target_only(call)
        && sender != SecretSender::Aft
        && !(sender == SecretSender::Basal && is_flow_addressed(call))
    {
        return ForwardedUseAnswer::Reply(SecretError::NotFound.body());
    }
    if let Err(answer) = sudo_start_id(call) {
        return answer.into();
    }
    if is_local_use(call) {
        let call = match parse_local_use(store, sender, call) {
            Ok(call) => call,
            Err(refused) => return refused.answer.into(),
        };
        return local_forwarded_answer(store.secret_use_sealed_attempt(
            &call,
            request,
            fresh_card_until,
            seal,
            clock,
        ));
    }
    if sender == SecretSender::Basal {
        return flow::serve_use_forwarded(store, call, request, seal, clock);
    }
    let call = match parse_use(store, sender, call) {
        Ok(call) => call,
        Err(refused) => return refused.answer.into(),
    };
    forwarded_answer(match call {
        ParsedUse::Named(call) => {
            store.secret_use_sealed_attempt(&call, request, fresh_card_until, seal, clock)
        }
        ParsedUse::ByTarget(call) => {
            store.secret_use_by_target_sealed_attempt(&call, request, fresh_card_until, seal, clock)
        }
    })
}

impl<E> From<UseAnswer> for ForwardedUseAnswer<E> {
    fn from(answer: UseAnswer) -> Self {
        match answer {
            UseAnswer::Reply(reply) => Self::Reply(reply),
            UseAnswer::InvalidParams => Self::InvalidParams,
        }
    }
}

fn forwarded_answer<E>(
    result: Result<Result<ForwardedUse, E>, SecretError>,
) -> ForwardedUseAnswer<E> {
    match result {
        Ok(Ok(ForwardedUse::Sealed(sealed))) => ForwardedUseAnswer::Sealed(sealed),
        Ok(Ok(ForwardedUse::Reply(reply))) => ForwardedUseAnswer::Reply(reply),
        Ok(Err(error)) => ForwardedUseAnswer::SealFailed(error),
        Err(error) => ForwardedUseAnswer::Reply(error.body()),
    }
}

fn local_forwarded_answer<E>(
    result: Result<Result<ForwardedUse, E>, SecretError>,
) -> ForwardedUseAnswer<E> {
    match result {
        Err(SecretError::InvalidParams) => ForwardedUseAnswer::InvalidParams,
        Err(error) => ForwardedUseAnswer::Reply(local_body(error)),
        result => forwarded_answer(result),
    }
}

#[cfg(test)]
#[path = "secret_use_tests.rs"]
mod tests;

#[cfg(test)]
mod fleet_head_stamp_tests {
    use super::*;
    use credentials_core::{key::MasterKey, test_support::TestTempDir};
    use serde_json::json;
    use subc_protocol::scope::{ScopeAttributes, ScopeParent};

    #[test]
    fn fleet_use_records_verified_local_heads_even_when_answered_with_a_refusal() {
        let root = TestTempDir::new("fleet-use-head-stamps");
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store =
            Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([91; 32])).unwrap());
        let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
        let aft = Principal::Reserved {
            module_id: "aft".into(),
        };
        let owner = Principal::Reserved {
            module_id: "prefrontal".into(),
        };
        let head = |epoch, id: &str| {
            ScopeStamp::new(owner.clone(), "H", epoch, ScopeKind::Head)
                .with_attributes(ScopeAttributes::new().with_agent_id(Some(id.into())))
        };
        let mut call = json!({
            "name": "absent",
            "stamp": head(1, "agent-first"),
            "target": {"scheme": "https", "host": "x.test", "path": "/"}
        });
        let refused = |call: &Value| {
            let UseAnswer::Reply(reply) = serve(&store, Some(&aft), call, || 1000) else {
                panic!("expected a refusal reply");
            };
            let unknown = Some(UseRefusalReason::UnknownName);
            assert_eq!(reply, with_reason(SecretError::NotFound.body(), unknown));
        };
        refused(&call);
        let count: i64 = db
            .query_row("SELECT count(*) FROM secret_head_stamps", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "forwarded mode does not record heads");
        db.execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
            .unwrap();
        let recorded = || {
            db.query_row(
                "SELECT highest_epoch, agent_id FROM secret_head_stamps
                 WHERE owner = 'reserved:prefrontal' AND scope_ref = 'H'",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap()
        };

        refused(&call);
        assert_eq!(recorded(), (1, "agent-first".into()));
        call.as_object_mut().unwrap().remove("name");
        call["stamp"] = json!(head(2, "agent-second"));
        refused(&call);
        assert_eq!(recorded(), (2, "agent-second".into()));

        let ephemeral = ScopeStamp::new(owner.clone(), "E", 2, ScopeKind::Ephemeral)
            .with_parent(Some(ScopeParent::new(owner, "H", 2)))
            .with_parent_state(Some(ParentState::Linked))
            .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-ephemeral".into())));
        assert_eq!(asking(&ephemeral).unwrap().0.scope_ref, "H");
        call["stamp"] = json!(ephemeral);
        refused(&call);
        assert_eq!(recorded(), (2, "agent-second".into()));
    }
}
