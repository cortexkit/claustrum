//! On-demand names for the computer named by a checked elsewhere-delete statement.

use std::{future::Future, time::Duration};

use serde_json::Value;
use tokio::time::{sleep_until, Instant};

use crate::{
    federation::OutboundClient, manage_phone::read_computers, secret_phone::approval_clock,
};

pub(crate) use subc_protocol::manifest::is_display_safe_char;

const COMPUTER_NAME_LOOKUP_LIMIT: Duration = Duration::from_secs(2);

pub(crate) struct Cutoff {
    wall_ms: i64,
    deadline: Instant,
}

impl Cutoff {
    pub(crate) fn new(wall_ms: i64) -> Self {
        // A wall-clock correction must not extend the approval window already measured.
        let left_ms = wall_ms.saturating_sub(approval_clock()()).max(0) as u64;
        Self {
            wall_ms,
            deadline: Instant::now() + Duration::from_millis(left_ms),
        }
    }

    pub(crate) fn is_late(&self, now_ms: i64) -> bool {
        now_ms >= self.wall_ms || Instant::now() >= self.deadline
    }

    /// Do not start the work after the cutoff, or use an answer that arrives at it.
    pub(crate) async fn while_live<T>(&self, work: impl Future<Output = T>) -> Result<T, Late> {
        let clock = approval_clock();
        if self.is_late(clock()) {
            return Err(Late);
        }
        tokio::select! {
            biased;
            () = sleep_until(self.deadline) => Err(Late),
            answer = work => if self.is_late(clock()) { Err(Late) } else { Ok(answer) },
        }
    }

    /// Only read the local roster. A failed lookup is cosmetic unless the approval itself
    /// has run out of time. Keep the raw reply so the reader can detect conflicting rows.
    pub(crate) async fn computers(
        &self,
        outbound: Option<&OutboundClient>,
    ) -> Result<Option<Value>, Late> {
        let until = (Instant::now() + COMPUTER_NAME_LOOKUP_LIMIT).min(self.deadline);
        self.while_live(async {
            tokio::select! {
                biased;
                () = sleep_until(until) => None,
                reply = read_computers(outbound, until) => reply.ok(),
            }
        })
        .await
    }
}

pub(crate) struct Late;
