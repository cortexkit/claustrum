//! Claustrum's agent-data internal service. The session door carries ciphertext only.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use cortexkit_role_agent_data::{
    errors::{may_refuse, ErrorBody, RefusalCode},
    refs::Refs,
    request::{CutRequest, Request},
    ADMITTED_CALLER, REQUIRED_OPS, SERVICE_ID,
};
use credentials_core::store::{
    agent_moves::{self, BusyReason, OpenMove, Settlement, SourceWork},
    EncryptedStore,
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{Frame, FrameType, Principal, RouteTarget};
use tokio::sync::mpsc;

#[cfg(test)]
#[path = "agent_move_tests.rs"]
mod tests;

use crate::{
    admin_surface::AdminSurface,
    agent_move_door::{self as door, Door, Engram},
    agent_move_writes::AgentAppWrites,
    policy_token::PolicyTokens,
    read_surface::ReadSurface,
    ModuleError,
};

/// The refusal on an agent-data route while the vault is closed, with what a person has to
/// do. This role has its own set of codes, and `unavailable` is the one that asks the caller
/// to try later.
pub(super) fn locked_refusal(sentence: String) -> ErrorBody {
    ErrorBody::new(RefusalCode::Unavailable, sentence)
}

#[derive(Default)]
pub(super) struct MoveBinds(Mutex<HashMap<u16, (u32, bool)>>);

pub(super) fn is_agent_data(target: &RouteTarget) -> bool {
    matches!(target, RouteTarget::InternalService { service_id, .. } if service_id == SERVICE_ID)
}

impl MoveBinds {
    pub(super) fn bind(
        &self,
        channel: u16,
        epoch: u32,
        target: &RouteTarget,
        principal: &Principal,
        unscoped: bool,
    ) {
        if is_agent_data(target) {
            let admitted = unscoped
                && matches!(principal, Principal::Reserved { module_id }
                if ADMITTED_CALLER.strip_prefix("reserved:") == Some(module_id.as_str()));
            self.0.lock().unwrap().insert(channel, (epoch, admitted));
        }
    }

    pub(super) fn admitted(&self, channel: u16, epoch: u32) -> Option<bool> {
        self.0
            .lock()
            .unwrap()
            .get(&channel)
            .and_then(|(bound, admitted)| (*bound == epoch).then_some(*admitted))
    }

    pub(super) fn remove(&self, channel: u16) {
        self.0.lock().unwrap().remove(&channel);
    }
}

pub(super) fn provider_role() -> subc_protocol::manifest::ProviderRole {
    serde_json::from_value(json!({"role":"internal_service","service_id":SERVICE_ID,
        "transport":"bulk","agent_facing":false,"operations":REQUIRED_OPS}))
    .expect("agent-data internal service manifest")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    params: Value,
}

fn invalid_request() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::InvalidRequest,
        "Expected an agent-data method and parameters",
    )
}

fn agents(request: &Request) -> Vec<String> {
    request
        .refs()
        .expect("cut request refs")
        .as_slice()
        .iter()
        .map(|r| r.r#ref.clone())
        .collect()
}

fn blocked_refusal(blocked: Vec<(String, BusyReason)>) -> ErrorBody {
    agent_moves::busy_refusal(
        blocked
            .into_iter()
            .map(|(agent, reason)| reason.to_refusal_entry(&agent))
            .collect(),
    )
}

pub(super) async fn serve(
    frame: Frame,
    writer: mpsc::Sender<Frame>,
    surface: Arc<ReadSurface>,
    admin: Arc<AdminSurface>,
    admitted: bool,
) -> Result<(), ModuleError> {
    let header = frame.header;
    let answer = if !admitted {
        Err(ErrorBody::new(
            RefusalCode::CallerForbidden,
            "Only Entorhinal may move vault agent data",
        ))
    } else {
        let moves = &admin.github_relay().1.agent_app_writes;
        let door = Engram(admin.home().outbound());
        let answer = dispatch(
            &frame.body,
            surface.store(),
            &surface.policy_tokens,
            moves,
            &door,
        )
        .await;
        moves.announce_move();
        answer
    };
    let (kind, body) = match answer {
        Ok(reply) => (FrameType::Response, json!({"result":reply})),
        Err(error) => (FrameType::Error, json!(error)),
    };
    let frame = Frame::build_with_version(
        header.ver,
        kind,
        header.flags,
        header.channel,
        header.epoch,
        header.corr,
        serde_json::to_vec(&body).expect("agent-data reply is JSON"),
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    crate::send(&writer, frame).await
}

pub(super) async fn dispatch(
    body: &[u8],
    store: &Arc<EncryptedStore>,
    tokens: &PolicyTokens,
    moves: &AgentAppWrites,
    door: &dyn Door,
) -> Result<Value, ErrorBody> {
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid_request());
    }
    let envelope: Envelope = serde_json::from_slice(body).map_err(|_| invalid_request())?;
    let request = Request::decode(&envelope.method, &envelope.params)?;
    agent_moves::validate_request(&request)?;
    let op = request.op();
    execute(request, store, tokens, moves, door)
        .await
        .map_err(|error| {
            if may_refuse(op, &error.code) {
                error
            } else {
                door::unavailable()
            }
        })
}

async fn with_store<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    request: Request,
    call: impl FnOnce(&EncryptedStore, &Request) -> Result<T, ErrorBody> + Send + 'static,
) -> Result<T, ErrorBody> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || call(&store, &request))
        .await
        .map_err(|_| door::unavailable())?
}

async fn diverged(
    request: &CutRequest,
    store: &Arc<EncryptedStore>,
    door: &dyn Door,
) -> Result<Value, ErrorBody> {
    let cut = request.cut_id.as_str();
    let mut items = Vec::new();
    let mut comparable = Vec::new();
    let mut refs = vec![json!({"state":"unknown"}); request.refs.len()];
    for (index, entry) in request.refs.iter().enumerate() {
        // Diverged cannot name an archive's original cut. Compare only the
        // streams that the door can read or confirms are absent in this cut.
        match door::download(door, cut, cut, &entry.r#ref).await {
            Ok(item) => {
                items.extend(item);
                comparable.push((index, entry.clone()));
            }
            Err(door::ReadFailure::Retryable) => return Err(door::cut_not_ready()),
            Err(door::ReadFailure::Integrity | door::ReadFailure::Rejected(_)) => (),
        }
    }
    if !comparable.is_empty() {
        let (positions, compared_refs): (Vec<_>, Vec<_>) = comparable.into_iter().unzip();
        let mut comparison = request.clone();
        comparison.refs = Refs::new(compared_refs).map_err(|_| invalid_request())?;
        let mut reply = with_store(store, Request::Diverged(comparison), move |store, req| {
            store.agent_move_diverged(req, &items)
        })
        .await?;
        let Value::Array(compared) = std::mem::take(&mut reply["refs"]) else {
            return Err(door::unavailable());
        };
        if compared.len() != positions.len() {
            return Err(door::unavailable());
        }
        for (index, entry) in positions.into_iter().zip(compared) {
            refs[index] = entry;
        }
    }
    Ok(json!({"refs":refs}))
}

async fn execute(
    request: Request,
    store: &Arc<EncryptedStore>,
    tokens: &PolicyTokens,
    moves: &AgentAppWrites,
    door: &dyn Door,
) -> Result<Value, ErrorBody> {
    let format = agent_moves::FORMAT;
    match &request {
        Request::Describe(_) => Ok(
            json!({"ref_kinds":["agent"],"stores":[{"name":"github-app","sync_class":"agent"}],
            "formats":{"writes":{"agent":format},"reads":[format]},"archive":true,"external":false}),
        ),
        Request::Busy(r) => {
            let creating: Vec<_> = r
                .refs
                .as_slice()
                .iter()
                .map(|r| moves.busy(&r.r#ref))
                .collect();
            let states = with_store(store, request, |store, request| {
                store.agent_move_busy(request.refs().expect("busy refs"))
            })
            .await?;
            let refs: Vec<_> = states
                .into_iter()
                .zip(creating)
                .map(|(state, creating)| {
                    if creating {
                        BusyReason::Creating.reply()
                    } else {
                        state.map_or_else(|| json!({"state":"idle"}), BusyReason::reply)
                    }
                })
                .collect();
            Ok(json!({"refs":refs}))
        }
        Request::Status(_) => with_store(store, request, EncryptedStore::agent_move_status).await,
        Request::Prepare(r) => {
            let id = r.cut_id.as_str();
            let plan = match moves.begin_prepare(agents(&request), id) {
                Ok(guard) => {
                    with_store(store, request.clone(), move |store, request| {
                        let _guard = guard;
                        store.agent_move_begin_prepare(request)
                    })
                    .await?
                }
                Err(blocked) => {
                    if let Some(reply) = with_store(
                        store,
                        request.clone(),
                        EncryptedStore::agent_move_import_replay,
                    )
                    .await?
                    {
                        return Ok(reply);
                    }
                    return Err(blocked_refusal(blocked));
                }
            };
            match plan {
                SourceWork::Reply(reply) => Ok(reply),
                SourceWork::Items(items) => {
                    for item in &items {
                        door::upload(door, id, item).await?;
                    }
                    with_store(store, request, EncryptedStore::agent_move_finish_source).await
                }
            }
        }
        Request::Export(_) => {
            match with_store(
                store,
                request.clone(),
                EncryptedStore::agent_move_begin_export,
            )
            .await?
            {
                SourceWork::Reply(reply) => Ok(reply),
                SourceWork::Items(_) => {
                    with_store(store, request, EncryptedStore::agent_move_finish_source).await
                }
            }
        }
        Request::Diverged(r) => diverged(r, store, door).await,
        Request::Import(r) => {
            if let Some(reply) = with_store(
                store,
                request.clone(),
                EncryptedStore::agent_move_import_replay,
            )
            .await?
            {
                return Ok(reply);
            }
            let cut = r.cut_id.as_str();
            // Archive import names the original stream, but reads it from the restore's cut.
            let stream_cut = r.source_cut_id.as_ref().map_or(cut, |id| id.as_str());
            let mut items = Vec::new();
            for entry in r.refs.as_slice() {
                items.extend(
                    door::download(door, cut, stream_cut, &entry.r#ref)
                        .await
                        .map_err(door::ReadFailure::import_refusal)?,
                );
            }
            let hold = moves
                .begin_import(agents(&request), cut, !items.is_empty())
                .map_err(blocked_refusal)?;
            with_store(store, request, move |store, req| {
                let _hold = hold;
                store.agent_move_import(req, &items)
            })
            .await
        }
        Request::Activate(r) => {
            let hold = match moves.begin_prepare(agents(&request), r.cut_id.as_str()) {
                Ok(hold) => hold,
                Err(blocked) => {
                    if let Some(reply) =
                        with_store(store, request, EncryptedStore::agent_move_import_replay).await?
                    {
                        return Ok(reply);
                    }
                    return Err(blocked_refusal(blocked));
                }
            };
            let result = with_store(store, request, move |store, req| {
                let _hold = hold;
                store.agent_move_finish_local(req)
            })
            .await?;
            Ok(result.reply)
        }
        Request::Abort(_) | Request::Release(_) => {
            let result =
                with_store(store, request, EncryptedStore::agent_move_finish_local).await?;
            tokens.drop_credentials(&result.released);
            Ok(result.reply)
        }
    }
}

/// Finish a move that its driver no longer finishes. It takes the same lock and runs the
/// same transaction as the driver's own `activate` or `abort`. Returns `false` when the move
/// was no longer open.
pub(super) async fn settle(
    open: &OpenMove,
    settlement: Settlement,
    store: &Arc<EncryptedStore>,
    moves: &AgentAppWrites,
) -> Result<bool, ErrorBody> {
    let hold = match settlement {
        Settlement::Activate => Some(
            moves
                .begin_prepare(open.agents.clone(), &open.cut_id)
                .map_err(blocked_refusal)?,
        ),
        Settlement::Abort => None,
    };
    let store = Arc::clone(store);
    let cut_id = open.cut_id.clone();
    tokio::task::spawn_blocking(move || {
        let _hold = hold;
        store.agent_move_settle(&cut_id, settlement)
    })
    .await
    .map_err(|_| door::unavailable())?
    .map(|done| done.is_some())
}
