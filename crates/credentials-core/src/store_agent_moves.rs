//! Durable state for the vault's GitHub App move participant.

#[path = "store_agent_moves/app.rs"]
mod app;
#[path = "store_agent_moves/capsule.rs"]
mod capsule;
#[path = "store_agent_moves/checkpoint.rs"]
mod checkpoint;
#[path = "store_agent_moves/local.rs"]
mod local;
#[path = "store_agent_moves/receiver.rs"]
mod receiver;
#[path = "store_agent_moves/settle.rs"]
mod settle;
pub(super) use local::rotate_staging_tx;
pub use settle::{MoveSide, OpenMove, Settlement};
#[cfg(test)]
#[path = "store_agent_moves/tests.rs"]
mod tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "store_agent_moves/fixtures.rs"]
pub mod fixtures;

use super::{
    envelope, sha256_hex_of_bytes, EncryptedStore, MasterKey, RecordBinding, StoreOpError,
};
use app::App;
use checkpoint::Cut;
use cortexkit_role_agent_data::{
    errors::{
        BusyDetail, BusyRef, Detail, DigestMismatchDetail, ErrorBody, IncompatibleVersionDetail,
        InvalidStateDetail, ParticipantFailedDetail, RefusalCode, UnknownRefDetail,
    },
    refs::Refs,
    release::ReleaseTarget,
    request::Request,
    step::Step,
    Op,
};
use cortexkit_role_llm_runner::SessionIdentity;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub(super) const SCHEMA_VERSION: u32 = 80;
pub const FORMAT: &str = "claustrum-agent/1";

#[derive(Serialize, Deserialize)]
pub struct ItemBytes {
    pub agent: String,
    pub bytes: Vec<u8>,
}

pub enum SourceWork {
    Reply(Value),
    Items(Vec<ItemBytes>),
}

pub struct LocalCommit {
    pub reply: Value,
    pub released: Vec<String>,
}

#[derive(Clone, Copy)]
pub enum BusyReason {
    Creating,
    InstallPending,
    WebhookRotation,
    OtherMove,
}

impl BusyReason {
    fn fields(self) -> (&'static str, &'static str) {
        match self {
            Self::Creating => ("github_app_creation", "GitHub App creation is in progress."),
            Self::InstallPending => (
                "github_app_install_pending",
                "GitHub App installation is not confirmed.",
            ),
            Self::WebhookRotation => (
                "github_app_webhook_rotation",
                "GitHub App webhook rotation is pending.",
            ),
            Self::OtherMove => (
                "github_app_move_in_progress",
                "Another cut is moving this GitHub App.",
            ),
        }
    }

    pub fn to_refusal_entry(self, agent: &str) -> BusyRef {
        let (code, reason) = self.fields();
        BusyRef::new("agent", agent, reason).with_reason_code(code)
    }

    pub fn reply(self) -> Value {
        let (code, reason) = self.fields();
        json!({"state":"busy","reason_code":code,"reason":reason})
    }
}

pub fn busy_refusal(refs: Vec<BusyRef>) -> ErrorBody {
    ErrorBody::with_typed_detail(
        Detail::Busy(BusyDetail::new(refs)),
        "GitHub App data is busy",
    )
}

fn unavailable() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::Unavailable,
        "The vault could not finish the GitHub App move step",
    )
}

fn participant_failed(reason: &str, message: &str) -> ErrorBody {
    ErrorBody::with_participant_failed_detail(ParticipantFailedDetail::new(reason), message)
}

fn invalid(step: Step) -> ErrorBody {
    ErrorBody::with_typed_detail(
        Detail::InvalidState(InvalidStateDetail::new(step)),
        "GitHub App cut is at a different step",
    )
}

pub fn validate_request(request: &Request) -> Result<(), ErrorBody> {
    for r in request.refs().into_iter().flat_map(Refs::as_slice) {
        if r.ref_kind != "agent" {
            return Err(
                if matches!(
                    request.op(),
                    Op::Busy | Op::Prepare | Op::Export | Op::Release
                ) {
                    ErrorBody::with_typed_detail(
                        Detail::UnknownRef(UnknownRefDetail::new(&r.ref_kind, &r.r#ref)),
                        "The vault holds agent refs only",
                    )
                } else {
                    ErrorBody::new(
                        RefusalCode::InvalidRequest,
                        "The vault holds agent refs only",
                    )
                },
            );
        }
    }
    if matches!(request, Request::Diverged(r) | Request::Import(r) | Request::Activate(r) if r.carried.is_some())
    {
        return Err(ErrorBody::new(
            RefusalCode::InvalidRequest,
            "The vault does not accept carried streams",
        ));
    }
    Ok(())
}

/// A vault stream uses the shared session identity, scoped to the agent and
/// the source cut. Restoring an archive keeps the original stream name.
pub fn session_ref(agent: &str, source_cut: &str) -> String {
    cortexkit_role_llm_runner::session_ref(&SessionIdentity {
        runner: "claustrum",
        harness: "agent",
        session: &format!("{agent}:{source_cut}"),
    })
}

fn prepare_item(item: &ItemBytes, cut: &str) -> Value {
    json!({"ref_kind":"agent", "ref":item.agent, "sessionRef":session_ref(&item.agent, cut),
        "stream":"reserved:claustrum", "endOffset":item.bytes.len(),
        "digest":sha256_hex_of_bytes(&item.bytes), "format":FORMAT, "frozen":true})
}

fn snapshot_busy(app: &App, pending: bool) -> Option<BusyReason> {
    if pending {
        Some(BusyReason::InstallPending)
    } else if app.rotation_pending() {
        Some(BusyReason::WebhookRotation)
    } else {
        None
    }
}

fn source_cut(request: &Request) -> Option<&str> {
    match request {
        Request::Import(r) | Request::Activate(r) | Request::Abort(r) => {
            r.source_cut_id.as_ref().map(|id| id.as_str())
        }
        _ => None,
    }
}

fn cut_id(request: &Request) -> &str {
    request.cut_id().expect("cut operation").as_str()
}

fn refs(request: &Request) -> &Refs {
    request.refs().expect("agent refs")
}

pub(super) fn frozen_error(cut: &str) -> StoreOpError {
    StoreOpError::Encode(format!(
        "invalid_state: GitHub App is frozen for move {cut}"
    ))
}

pub(super) fn check_agent_mutation(conn: &Connection, agent: &str) -> Result<(), StoreOpError> {
    if super::read_schema_version(conn).map_err(super::store_sql_error)? < SCHEMA_VERSION {
        return Ok(());
    }
    if let Some(cut) = checkpoint::frozen_agent(conn, agent).map_err(super::store_sql_error)? {
        return Err(frozen_error(&cut));
    }
    let target: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT holder_box, archive FROM agent_move_refs WHERE agent_id = ?1 AND released = 1",
            [agent],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(super::store_sql_error)?;
    if let Some((holder, archive)) = target {
        let detail = match (holder, archive) {
            (_, Some(archive)) => format!("This Fonso is archived in {archive}; restore it before creating or binding its GitHub App"),
            (Some(holder), None) => format!("This Fonso now lives on another computer ({holder}); create or bind its GitHub App there"),
            (None, None) => "This Fonso now lives on another computer; create or bind its GitHub App there".into(),
        };
        return Err(StoreOpError::Encode(format!(
            "agent_held_elsewhere: {detail}"
        )));
    }
    Ok(())
}

pub(super) fn check_app_mutation(conn: &Connection, id: &str) -> Result<(), StoreOpError> {
    let companion;
    let id = if let Some(slug) = super::github_app_store::github_app_companion_slug(id) {
        companion = format!("github_app:{slug}");
        &companion
    } else if id.starts_with("github_app:") {
        id
    } else {
        return Ok(());
    };
    if super::read_schema_version(conn).map_err(super::store_sql_error)? < SCHEMA_VERSION {
        return Ok(());
    }
    match checkpoint::frozen_app_except(conn, id, None).map_err(super::store_sql_error)? {
        Some(cut) => Err(frozen_error(&cut)),
        None => Ok(()),
    }
}

pub(super) fn check_conversion(conn: &Connection, agent: &str) -> Result<(), StoreOpError> {
    check_agent_mutation(conn, agent)?;
    if super::read_schema_version(conn).map_err(super::store_sql_error)? < SCHEMA_VERSION {
        return Ok(());
    }
    if let Some(cut) = checkpoint::incoming_with_slug(conn).map_err(super::store_sql_error)? {
        return Err(frozen_error(&cut));
    }
    Ok(())
}

impl EncryptedStore {
    pub fn agent_move_status(&self, request: &Request) -> Result<Value, ErrorBody> {
        self.store
            .with_read(|conn| {
                Cut::load(conn, cut_id(request)).map(|cut| json!({"step":cut.step()}))
            })
            .map_err(|_| unavailable())
    }

    pub fn agent_move_busy(&self, agents: &Refs) -> Result<Vec<Option<BusyReason>>, ErrorBody> {
        self.store
            .with_read(|conn| {
                agents
                    .as_slice()
                    .iter()
                    .map(|r| {
                        let app = app::snapshot(self, conn, &r.r#ref)?;
                        Ok(app
                            .as_ref()
                            .and_then(|(app, pending)| snapshot_busy(app, *pending)))
                    })
                    .collect()
            })
            .map_err(|_| unavailable())
    }

    /// Persist the freeze and exact ciphertext before attempting the first door
    /// write. An offset mismatch after an interrupted prepare can then be checked
    /// byte for byte without minting a second envelope or holding the DB open.
    pub fn agent_move_begin_prepare(&self, request: &Request) -> Result<SourceWork, ErrorBody> {
        self.fenced_write_or_rollback(|tx| {
            let id = cut_id(request);
            let cut = Cut::load(tx, id)?;
            if let Some(reply) = cut.replay(request)? {
                return Ok(reply.map(SourceWork::Reply));
            }
            if let Err(error) = cut.check(request) {
                return Ok(Err(error));
            }
            if cut.preparing() {
                return Ok(Ok(SourceWork::Items(cut.exports)));
            }
            let mut snapshots = Vec::new();
            let mut busy = Vec::new();
            for r in refs(request).as_slice() {
                let agent = &r.r#ref;
                if checkpoint::frozen_agent(tx, agent)?.is_some() {
                    busy.push(BusyReason::OtherMove.to_refusal_entry(agent));
                    continue;
                }
                if let Some((app, pending)) = app::snapshot(self, tx, agent)? {
                    if let Some(reason) = snapshot_busy(&app, pending) {
                        busy.push(reason.to_refusal_entry(agent));
                    } else {
                        snapshots.push(app);
                    }
                }
            }
            if !busy.is_empty() {
                return Ok(Err(busy_refusal(busy)));
            }
            let mut items = Vec::new();
            for app in &snapshots {
                let bytes = match capsule::seal(&self.key, tx, id, app) {
                    Ok(bytes) => bytes,
                    Err(_) => return Ok(Err(unavailable())),
                };
                items.push(ItemBytes {
                    agent: app.agent.clone(),
                    bytes,
                });
            }
            checkpoint::insert(tx, request, "source", "preparing")?;
            checkpoint::save_exports(tx, id, &items)?;
            for app in &snapshots {
                checkpoint::bind_app(tx, id, app)?;
            }
            Ok(Ok(SourceWork::Items(items)))
        })
        .map_err(|_| unavailable())?
    }

    pub fn agent_move_begin_export(&self, request: &Request) -> Result<SourceWork, ErrorBody> {
        self.store
            .with_read(|conn| {
                let cut = Cut::load(conn, cut_id(request))?;
                if let Some(reply) = cut.replay(request)? {
                    return Ok(reply.map(SourceWork::Reply));
                }
                if let Err(error) = cut.check(request) {
                    return Ok(Err(error));
                }
                Ok(Ok(SourceWork::Items(cut.exports)))
            })
            .map_err(|_| unavailable())?
    }

    pub fn agent_move_finish_source(&self, request: &Request) -> Result<Value, ErrorBody> {
        self.fenced_write_or_rollback(|tx| {
            let id = cut_id(request);
            let mut cut = Cut::load(tx, id)?;
            if let Some(reply) = cut.replay(request)? {
                return Ok(reply);
            }
            let step = match cut.check(request) {
                Ok(step) => step,
                Err(error) => return Ok(Err(error)),
            };
            let reply = match request {
                Request::Prepare(_) if cut.preparing() => json!({"items":cut.exports.iter().map(|i| prepare_item(i, id)).collect::<Vec<_>>(), "external":[]}),
                Request::Export(_) => json!({"items":cut.exports.iter().map(|i| json!({"sessionRef":session_ref(&i.agent, id), "endOffset":i.bytes.len()})).collect::<Vec<_>>()}),
                _ => return Ok(Err(invalid(cut.step()))),
            };
            cut.finish(tx, request, step, &reply)?;
            Ok(Ok(reply))
        }).map_err(|_| unavailable())?
    }
}
