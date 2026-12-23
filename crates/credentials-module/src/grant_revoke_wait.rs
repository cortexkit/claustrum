//! One readiness budget for an arriving request, including subsequent authorization checks.

use credentials_core::store::grant_revoke_barrier::GrantRevokeBarrier;
use std::future::Future;
use tokio::time::{Duration, Instant};

const GRANT_REVOKE_WAIT_LIMIT: Duration = Duration::from_secs(2);
pub(crate) const PENDING: &str = "grant_revocations_pending";

pub(crate) fn pending_body(body: &serde_json::Value) -> bool {
    body["error"]["code"] == PENDING
}

#[derive(Clone, Copy)]
pub(crate) struct Deadline(Instant);

tokio::task_local! {
    static DEADLINE: Deadline;
}

impl Deadline {
    pub(crate) fn from_arrival() -> Self {
        Self(Instant::now() + GRANT_REVOKE_WAIT_LIMIT)
    }

    pub(crate) fn current() -> Self {
        DEADLINE
            .try_with(|deadline| *deadline)
            .unwrap_or_else(|_| Self::from_arrival())
    }

    pub(crate) fn no_later_than(self, end: Instant) -> Self {
        Self(self.0.min(end))
    }

    pub(crate) async fn scope<T>(self, request: impl Future<Output = T>) -> T {
        DEADLINE.scope(self, request).await
    }

    /// Repeat only an authorization or transaction that has made no changes on pending.
    pub(crate) async fn recheck<T, F: Future<Output = T>>(
        self,
        barrier: &GrantRevokeBarrier,
        mut attempt: impl FnMut() -> F,
        pending: impl Fn(&T) -> bool,
    ) -> T {
        let mut result = attempt().await;
        if !pending(&result) || Instant::now() >= self.0 {
            return result;
        }
        let mut changes = barrier.subscribe();
        loop {
            let closed = barrier.is_closed();
            if closed
                && tokio::time::timeout_at(self.0, changes.changed())
                    .await
                    .is_err()
            {
                return result;
            }
            if Instant::now() >= self.0 {
                return result;
            }
            result = attempt().await;
            // An open barrier that still leaves the answer pending means the vault waits for
            // Connected Devices (a paused fleet), which this short wait can't outlast.
            if !pending(&result) || !closed {
                return result;
            }
        }
    }
}
