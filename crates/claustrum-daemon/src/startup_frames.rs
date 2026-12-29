//! Reading the service's connection before the vault serves routes: while the vault waits
//! for its key or its password, and while a startup step waits for an answer on the
//! connection.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use credentials_core::resolver::{
    self, ClosedState, ClosedVault, KeySource, ResolverConfig, StartLook,
};
use serde_json::{json, Value};
use subc_protocol::{
    session::{
        HealthAnswer, HealthReport, HealthStatus, ModuleControlRequest, ModuleControlResponse,
        MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    EnvelopeHeader, Frame, FrameType,
};
use tokio::sync::{mpsc, watch};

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

/// How long a closed vault waits before it looks for its key again.
fn pause(vault: &ClosedVault) -> Duration {
    Duration::from_secs(match (vault.state, &vault.source) {
        // The key that `ck auth unlock` leaves behind is in memory that the Linux kernel
        // keeps for this account. Asking for it costs next to nothing.
        (ClosedState::PasswordNeeded, _) => 1,
        // Each look starts the `security` command of macOS.
        (_, KeySource::Keychain) => 30,
        _ => 5,
    })
}

/// Why the vault is closed now. A change of the reason shows up here.
pub(crate) type Closed = watch::Receiver<ClosedVault>;

pub(crate) fn guard_custody(
    data_dir: &Path,
    data_home: &Path,
    flag_path: Option<&Path>,
) -> Result<(), resolver::MasterKeyError> {
    resolver::require_unscoped_custody(
        data_dir,
        data_home,
        flag_path.is_some()
            || std::env::var_os("CK_MASTER_KEY_PATH").is_some_and(|p| !p.is_empty()),
        resolver::CustodyOperation::Normal,
    )
}

/// Select the recorded backend using the same custody and file-override rules as `ck auth`.
pub(crate) fn resolver_config_from_args(
    data_dir: PathBuf,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<ResolverConfig, ModuleError> {
    let key_path = crate::key_path_from_args(args)?;
    guard_custody(
        &data_dir,
        &crate::copied::effective_data_home(),
        key_path.as_deref(),
    )
    .map_err(|e| ModuleError::Message(format!("master key: {e}")))?;
    let source = resolver::key_source(&data_dir, key_path.as_deref())
        .map_err(|e| ModuleError::Message(format!("master key: {e}")))?;
    Ok(ResolverConfig { data_dir, source })
}

/// `None` if the normal start can go on: with its key, or to report what is wrong.
/// Otherwise why the vault is closed, and a wait that ends when the vault can get its key.
pub(crate) async fn closed(
    data_dir: &Path,
) -> Option<(Closed, impl Future<Output = ()> + Send + 'static)> {
    let key_path = crate::key_path_from_args(std::env::args_os().skip(1)).ok()?;
    let data_dir = data_dir.to_owned();
    let data_home = crate::copied::effective_data_home();
    let look = {
        let data_dir = data_dir.clone();
        move || {
            guard_custody(&data_dir, &data_home, key_path.as_deref())?;
            resolver::look_before_start(&data_dir, key_path.as_deref())
        }
    };
    let first = tokio::task::spawn_blocking(look.clone()).await;
    let Ok(Ok(StartLook::Closed(vault, error))) = first else {
        return None;
    };
    // The precise error is for the log only: it can name the key's id.
    if vault.state == ClosedState::PasswordNeeded {
        tracing::warn!(target: "claustrum", "the vault is locked and waits for its password");
    } else {
        tracing::warn!(target: "claustrum", ?error, "the vault is closed and waits for its key");
    }
    let (reason, closed) = watch::channel(vault);
    let opened = async move {
        loop {
            let pause = pause(&reason.borrow());
            tokio::time::sleep(pause).await;
            let (look, data_dir) = (look.clone(), data_dir.clone());
            // `ck auth recover` puts the key back before it has finished, and a start needs
            // the lease that it still holds then. So the lease is asked about last.
            let look = move || (look(), resolver::store_in_use(&data_dir));
            // An error is no answer: somebody may be bringing the key back right now.
            match tokio::task::spawn_blocking(look).await {
                Ok((Ok(StartLook::KeyFound), false)) => return,
                Ok((Ok(StartLook::Closed(vault, _)), _)) => {
                    reason.send_replace(vault);
                }
                _ => {}
            }
        }
    };
    Some((closed, opened))
}

/// The frame loop of a vault without its master key: it answers everything and keeps
/// nothing. There is no store, no lease and no proof of who asks, so every request gets the
/// same refusal, whoever sends it.
pub(crate) struct LockedFrames<'a> {
    pub ingress: &'a mut mpsc::Receiver<Result<Frame, ModuleError>>,
    pub control: &'a RegistrationClaims,
    pub egress: &'a Egress,
    pub closed: Closed,
}

struct LockedRoute {
    epoch: u32,
    /// Agent-data routes answer with their role's own refusal codes.
    agent_data: bool,
}

impl LockedFrames<'_> {
    fn sentence(&self) -> String {
        self.closed.borrow().sentence()
    }

    /// Answer until `opened` ends, then close the routes that are open, so their users
    /// connect again to a vault that has just started. `false` means that the service
    /// closed the connection first.
    pub(crate) async fn serve_until(
        &mut self,
        opened: impl Future<Output = ()>,
    ) -> Result<bool, ModuleError> {
        let mut routes = HashMap::<u16, LockedRoute>::new();
        tokio::pin!(opened);
        loop {
            tokio::select! {
                () = &mut opened => break,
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
                    let body = json!(agent_move::locked_refusal(self.sentence()));
                    frame_with(header, FrameType::Error, &body)?
                } else {
                    locked_answer(header, &frame.body, &self.sentence())?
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
                    Ok(ModuleControlRequest::HealthCheck {}) => frame_with(
                        header,
                        FrameType::Response,
                        &json!(locked_health(&self.closed.borrow())),
                    )?,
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
fn locked_health(vault: &ClosedVault) -> HealthAnswer {
    let (code, sentence) = vault.advice(true);
    // The service drops a summary that is too long, and then a person would read nothing.
    let summary = Some(sentence.clone())
        .filter(|sentence| crate::health_summary::fits(sentence))
        .unwrap_or_else(|| vault.sentence_without_path());
    crate::health_check::answer(
        HealthReport {
            status: HealthStatus::Degraded,
            detail: Some(sentence),
            metrics: Some(json!({ "locked": vault.metric() })),
            summary: Some(summary),
        },
        [code],
    )
}

/// Refuse one route request as `vault_locked`, class `transient`, in the shape that this
/// operation's refusals already have, because some readers accept no other member.
fn locked_answer(
    header: EnvelopeHeader,
    body: &[u8],
    sentence: &str,
) -> Result<Frame, ModuleError> {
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
            error["error"]["message"] = sentence.into();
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
