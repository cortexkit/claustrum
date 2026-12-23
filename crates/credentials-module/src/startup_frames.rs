//! Reading the service's connection while a startup step waits for an answer on it.

use std::{collections::VecDeque, future::Future, sync::Arc};

use subc_protocol::{session::MODULE_CONTROL_OP_HEALTH_CHECK, Frame, FrameType};
use tokio::sync::mpsc;

use crate::{
    admin_surface::AdminSurface, config_gate::Gate, federation::outbound::RegistrationClaims,
    handle_frame, read_surface::ReadSurface, Egress, ModuleError, RouteEpochs,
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
