//! The loop that serves the service's connection, and what the vault finishes before it
//! stops.

use std::time::Duration;

use crate::{handle_ingress_frame, startup_frames::StartupFrames, ModuleError};

/// How long the vault waits for running renewals when it stops.
///
/// A provider may already have replaced a login's token, and only the running renewal
/// holds the new one. The service ends a module 30 seconds after it said goodbye, and
/// ending the watches and sending the last replies take up to two seconds each.
const RENEWAL_WAIT_LIMIT: Duration = Duration::from_secs(20);

/// Serve until the service says goodbye or the connection ends, then let running
/// renewals save their tokens.
pub(crate) async fn serve_until_closed(mut frames: StartupFrames<'_>) -> Result<(), ModuleError> {
    let served = serve(&mut frames).await;
    let left = frames
        .surface
        .engine()
        .finish_renewals(RENEWAL_WAIT_LIMIT)
        .await;
    if left > 0 {
        tracing::warn!(
            target: "claustrum.refresh",
            left,
            "the vault stops while logins are still being renewed; they may need a new sign-in"
        );
    }
    served
}

async fn serve(frames: &mut StartupFrames<'_>) -> Result<(), ModuleError> {
    loop {
        let frame = if let Some(frame) = frames.deferred.pop_front() {
            Some(frame)
        } else {
            frames.ingress.recv().await
        }
        .transpose()?;
        let Some(frame) = frame else {
            return Ok(()); // clean EOF: the CortexKit service closed the connection.
        };
        if frames.control.dispatch(&frame) {
            continue;
        }
        if let Some(gate) = frames.gate {
            if gate.dispatch(&frame).await? {
                continue;
            }
        }
        if !handle_ingress_frame(
            frame,
            frames.egress,
            frames.surface,
            frames.admin,
            frames.routes,
            frames.ingress,
            frames.deferred,
        )
        .await?
        {
            return Ok(());
        }
    }
}

#[cfg(test)]
#[path = "frame_loop_tests.rs"]
mod tests;
