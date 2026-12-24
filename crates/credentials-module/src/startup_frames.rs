//! Reading the service's connection before the vault serves routes: while the vault waits
//! for its password, and while a startup step waits for an answer on the connection.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::Path,
    sync::Arc,
    time::Duration,
};

use credentials_core::resolver::{self, KeySource, PasswordStore, LOCKED_SENTENCE};
use serde_json::{json, Value};
use subc_protocol::{
    session::{
        HealthStatus, ModuleControlRequest, ModuleControlResponse, MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    EnvelopeHeader, Frame, FrameType,
};
use tokio::sync::mpsc;

use crate::{
    admin_surface::AdminSurface, agent_move, config_gate::Gate, control_flags, federation,
    federation::outbound::RegistrationClaims, handle_frame, login_daemon, read_surface,
    read_surface::ReadSurface, route_error_frame, route_result_frame, send, wrap_result, Egress,
    ModuleError, RouteEpochs,
};

/// The parts of the frame loop that already work before any route is served.
pub(crate) struct StartupFrames<'a> {
    pub ingress: &'a mut mpsc::Receiver<Result<Frame, ModuleError>>,
    pub deferred: &'a mut VecDeque<Result<Frame, ModuleError>>,
    pub control: &'a RegistrationClaims,
    pub gate: Option<&'a Gate>,
    pub egress: &'a Egress,
    pub surface: &'a Arc<ReadSurface>,
    pub admin: &'a Arc<AdminSurface>,
    pub routes: &'a Arc<RouteEpochs>,
}

impl StartupFrames<'_> {
    /// Run `step` to its end. Replies, reviews and probes are answered meanwhile; every
    /// other frame, a route bind included, waits for the frame loop. `None` means that the
    /// service closed the connection first.
    pub(crate) async fn serve_until<T>(
        &mut self,
        step: impl Future<Output = T>,
    ) -> Result<Option<T>, ModuleError> {
        tokio::pin!(step);
        loop {
            tokio::select! {
                done = &mut step => return Ok(Some(done)),
                frame = self.ingress.recv() => {
                    let Some(frame) = frame.transpose()? else { return Ok(None); };
                    if !self.serve(frame).await? { return Ok(None); }
                }
            }
        }
    }

    async fn serve(&mut self, frame: Frame) -> Result<bool, ModuleError> {
        if self.control.dispatch(&frame) {
            return Ok(true);
        }
        if let Some(gate) = self.gate {
            if gate.dispatch(&frame).await? {
                return Ok(true);
            }
        }
        if frame.header.channel == 0 && frame.header.ty == FrameType::Goodbye {
            return Ok(false);
        }
        let probe = frame.header.channel == 0
            && match frame.header.ty {
                FrameType::Ping | FrameType::Push => true,
                FrameType::Request => serde_json::from_slice::<serde_json::Value>(&frame.body)
                    .is_ok_and(|body| body["op"] == MODULE_CONTROL_OP_HEALTH_CHECK),
                _ => false,
            };
        if probe {
            handle_frame(frame, self.egress, self.surface, self.admin, self.routes).await?;
        } else {
            self.deferred.push_back(Ok(frame));
        }
        Ok(true)
    }
}

/// How often a locked vault looks for the key that `ck auth unlock` leaves behind. The key
/// is in memory that the Linux kernel keeps for this account, outside any process.
const UNLOCK_POLL: Duration = Duration::from_secs(1);

/// Whether this vault only waits for its password. It reads the key source, the sealed key
/// file and the key memory, never the store, so commands can work beside a locked vault.
/// An error is no answer: at the start the normal start reports it, and later the vault
/// keeps waiting.
fn is_locked(data_dir: &Path) -> Result<bool, resolver::MasterKeyError> {
    match resolver::read_key_source(data_dir)? {
        Some(KeySource::Password) => PasswordStore::system().is_locked(data_dir),
        _ => Ok(false),
    }
}

/// `None` if the vault isn't locked. Otherwise a wait that ends when a person has entered
/// the password, or has given the vault another key store.
pub(crate) fn locked(data_dir: &Path) -> Option<impl Future<Output = ()> + Send + 'static> {
    if !is_locked(data_dir).unwrap_or(false) {
        return None;
    }
    let data_dir = data_dir.to_owned();
    Some(async move {
        loop {
            tokio::time::sleep(UNLOCK_POLL).await;
            let data_dir = data_dir.clone();
            let check = tokio::task::spawn_blocking(move || is_locked(&data_dir));
            if matches!(check.await, Ok(Ok(false))) {
                return;
            }
        }
    })
}

/// The frame loop of a vault without its master key: it answers everything and keeps
/// nothing. There is no store, no lease and no proof of who asks, so every request gets the
/// same refusal, whoever sends it.
pub(crate) struct LockedFrames<'a> {
    pub ingress: &'a mut mpsc::Receiver<Result<Frame, ModuleError>>,
    pub control: &'a RegistrationClaims,
    pub egress: &'a Egress,
}

struct LockedRoute {
    epoch: u32,
    /// Agent-data routes answer with their role's own refusal codes.
    agent_data: bool,
}

impl LockedFrames<'_> {
    /// Answer until `unlocked` ends, then close the routes that are open, so their users
    /// connect again to a vault that has just started. `false` means that the service
    /// closed the connection first.
    pub(crate) async fn serve_until(
        &mut self,
        unlocked: impl Future<Output = ()>,
    ) -> Result<bool, ModuleError> {
        let mut routes = HashMap::<u16, LockedRoute>::new();
        tokio::pin!(unlocked);
        loop {
            tokio::select! {
                () = &mut unlocked => break,
                frame = self.ingress.recv() => {
                    let Some(frame) = frame.transpose()? else { return Ok(false) };
                    if !self.serve(frame, &mut routes).await? { return Ok(false) }
                }
            }
        }
        for (channel, route) in routes {
            // On the route lane, after any refusal still queued for this route.
            let goodbye = Frame::build(
                FrameType::Goodbye,
                control_flags(),
                channel,
                route.epoch,
                0,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(&self.egress.route, goodbye).await?;
        }
        Ok(true)
    }

    async fn serve(
        &mut self,
        frame: Frame,
        routes: &mut HashMap<u16, LockedRoute>,
    ) -> Result<bool, ModuleError> {
        let header = frame.header;
        if header.channel == 0 {
            return self.serve_control(frame, routes).await;
        }
        // A frame for a route that this vault doesn't hold is dropped, as when it serves.
        let Some(route) = routes
            .get(&header.channel)
            .filter(|route| route.epoch == header.epoch)
        else {
            return Ok(true);
        };
        match header.ty {
            FrameType::Request => {
                let answer = if route.agent_data {
                    let body = json!(agent_move::locked_refusal());
                    frame_with(header, FrameType::Error, &body)?
                } else {
                    locked_answer(header, &frame.body)?
                };
                send(&self.egress.route, answer).await?;
            }
            FrameType::Goodbye => {
                routes.remove(&header.channel);
            }
            _ => {}
        }
        Ok(true)
    }

    async fn serve_control(
        &mut self,
        frame: Frame,
        routes: &mut HashMap<u16, LockedRoute>,
    ) -> Result<bool, ModuleError> {
        if self.control.dispatch(&frame) {
            return Ok(true);
        }
        if let Some(answer) = crate::config_gate::review_answer(&frame)? {
            send(&self.egress.control, answer).await?;
            return Ok(true);
        }
        let header = frame.header;
        let answer = match header.ty {
            FrameType::Goodbye => return Ok(false),
            FrameType::Ping => Frame::build_with_version(
                header.ver,
                FrameType::Pong,
                header.flags,
                0,
                0,
                header.corr,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?,
            FrameType::Request => {
                let refuse =
                    |code, message| route_error_frame(header.ver, 0, 0, header.corr, code, message);
                match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
                    Ok(ModuleControlRequest::HealthCheck {}) => {
                        frame_with(header, FrameType::Response, &json!(locked_health()))?
                    }
                    Ok(ModuleControlRequest::RouteBind { scope, .. })
                        if scope
                            .as_ref()
                            .is_some_and(|stamp| stamp.attributes.flow_id.is_some()) =>
                    {
                        refuse(
                            "flow_scopes_unsupported",
                            "the vault does not serve routes opened under a flow scope",
                        )?
                    }
                    Ok(ModuleControlRequest::RouteBind {
                        route_channel,
                        epoch,
                        target,
                        ..
                    }) => {
                        let agent_data = agent_move::is_agent_data(&target);
                        routes.insert(route_channel, LockedRoute { epoch, agent_data });
                        let ack = json!(ModuleControlResponse::RouteBindAck {});
                        frame_with(header, FrameType::Response, &ack)?
                    }
                    Err(_) => refuse(
                        "invalid_control_body",
                        "this vault build cannot decode the control request",
                    )?,
                }
            }
            _ => return Ok(true),
        };
        send(&self.egress.control, answer).await?;
        Ok(true)
    }
}

/// Degraded, never failing: restarting the vault doesn't help, only a person does.
fn locked_health() -> ModuleControlResponse {
    ModuleControlResponse::HealthCheck {
        status: HealthStatus::Degraded,
        detail: Some(LOCKED_SENTENCE.into()),
        metrics: Some(json!({ "locked": "password_needed" })),
        summary: Some(LOCKED_SENTENCE.into()),
    }
}

/// Refuse one route request as `vault_locked`, class `transient`, in the shape that this
/// operation's refusals already have, because some readers accept no other member.
fn locked_answer(header: EnvelopeHeader, body: &[u8]) -> Result<Frame, ModuleError> {
    let code = read_surface::ReadError::VaultLocked;
    let error = json!({ "error": read_surface::ErrorBody { code, class: code.class() } });
    let request: Value = serde_json::from_slice(body).unwrap_or_default();
    let method = request["method"].as_str().unwrap_or_default();
    let reply = match method {
        crate::OP_ADMIN_CHALLENGE | crate::OP_ADMIN_OP => {
            return route_error_frame(
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "admin_refused",
                "vault_locked/transient",
            );
        }
        federation::ingress::OP_MANIFEST_WATCH => {
            return federation::manifest_watch_ingress::refusal(
                header,
                federation::HomeAnswer::Reply(error),
            )
            .map_err(ModuleError::Message);
        }
        // One refusal for each item, as when each read finds the key missing. An oversized
        // batch gets a single one, as always.
        crate::OP_GET_MANY => {
            let items = request["params"]["items"].as_array().map_or(1, Vec::len);
            let answers = if items > crate::limiter::GET_MANY_MAX {
                1
            } else {
                items
            };
            json!({ "results": vec![error; answers] })
        }
        // These families say every refusal in words, too.
        method
            if method == crate::OP_OPERATOR_OP
                || method == federation::sync_resolve::OP
                || login_daemon::Method::parse(method).is_some() =>
        {
            let mut error = error;
            error["error"]["message"] = LOCKED_SENTENCE.into();
            error
        }
        _ => error,
    };
    route_result_frame(header, wrap_result(reply))
}

fn frame_with(header: EnvelopeHeader, ty: FrameType, body: &Value) -> Result<Frame, ModuleError> {
    Frame::build_with_version(
        header.ver,
        ty,
        control_flags(),
        header.channel,
        header.epoch,
        header.corr,
        serde_json::to_vec(body).map_err(ModuleError::Json)?,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))
}

// The password store, which these tests lock and unlock, has no key folder on Windows.
#[cfg(all(test, unix))]
#[path = "locked_frames_tests.rs"]
mod locked_tests;
