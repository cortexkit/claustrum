//! Transfer deadlines use both an elapsed timer and samples of the wall clock.
#![allow(dead_code, reason = "transfer routes are not registered yet")]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use credentials_core::recovery_transfer::{
    transfer_span, TRANSFER_SKEW_LIMIT_MS, TRANSFER_VALIDITY_LIMIT_MS,
};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(super) struct TimeSample {
    pub(super) wall_ms: u64,
    pub(super) elapsed: Instant,
}

impl TimeSample {
    pub(super) fn now() -> Option<Self> {
        Some(Self {
            wall_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_millis()
                .try_into()
                .ok()?,
            elapsed: Instant::now(),
        })
    }

    pub(super) fn within_short_limit(self, now: Self, limit: Duration) -> bool {
        now.wall_ms
            .checked_sub(self.wall_ms)
            .zip(now.elapsed.checked_duration_since(self.elapsed))
            .is_some_and(|(wall, elapsed)| Duration::from_millis(wall).max(elapsed) < limit)
    }

    pub(super) fn age(self, now: Self) -> Duration {
        Duration::from_millis(now.wall_ms.saturating_sub(self.wall_ms))
            .max(now.elapsed.saturating_duration_since(self.elapsed))
    }
}

#[cfg(test)]
pub(super) struct SampleClock {
    wall_ms: std::sync::atomic::AtomicU64,
    elapsed: Instant,
    next_id: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl SampleClock {
    pub(super) fn new(wall_ms: u64) -> Self {
        Self {
            wall_ms: wall_ms.into(),
            elapsed: Instant::now(),
            next_id: 1.into(),
        }
    }

    pub(super) fn sample(&self) -> TimeSample {
        TimeSample {
            wall_ms: self.wall_ms.load(std::sync::atomic::Ordering::Relaxed),
            elapsed: Instant::now(),
        }
    }

    pub(super) fn timing_sample(&self) -> TimeSample {
        // Start timing is visible to the client. Outbound call deadlines still
        // need the running elapsed clock to time network calls correctly.
        TimeSample {
            elapsed: self.elapsed,
            ..self.sample()
        }
    }

    pub(super) fn set_wall(&self, wall_ms: u64) {
        self.wall_ms
            .store(wall_ms, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn request_id(&self) -> String {
        format!(
            "{:032x}",
            self.next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct StatementTimes {
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

pub(super) struct RequestClock {
    observed: TimeSample,
    signed_end_ms: u64,
    statement_end_ms: u64,
    greatest_wall_ms: u64,
    elapsed_limit: Duration,
    ended: bool,
}

impl RequestClock {
    pub(super) fn at_observation(now: TimeSample, signed: StatementTimes) -> Option<Self> {
        let span_ms = transfer_span(signed.issued_at_ms, signed.expires_at_ms)?;
        let remaining_ms = signed.expires_at_ms.checked_sub(now.wall_ms)?.min(span_ms);
        if remaining_ms == 0 {
            return None;
        }
        Some(Self {
            observed: now,
            signed_end_ms: signed.expires_at_ms,
            statement_end_ms: now.wall_ms.checked_add(remaining_ms)?,
            greatest_wall_ms: now.wall_ms,
            elapsed_limit: Duration::from_millis(remaining_ms),
            ended: false,
        })
    }

    pub(super) fn at_signing(now: TimeSample) -> Option<(Self, StatementTimes)> {
        let signed = StatementTimes {
            issued_at_ms: now.wall_ms,
            expires_at_ms: now.wall_ms.checked_add(TRANSFER_VALIDITY_LIMIT_MS)?,
        };
        Some((Self::at_observation(now, signed)?, signed))
    }

    pub(super) fn statement_times(&self) -> StatementTimes {
        StatementTimes {
            issued_at_ms: self.observed.wall_ms,
            expires_at_ms: self.statement_end_ms,
        }
    }

    pub(super) fn remaining(&mut self, now: TimeSample) -> Duration {
        let remaining = self.remaining_at(now);
        self.greatest_wall_ms = self.greatest_wall_ms.max(now.wall_ms);
        self.ended = remaining.is_zero();
        remaining
    }

    pub(super) fn remaining_at(&self, now: TimeSample) -> Duration {
        let rollback = self.greatest_wall_ms.saturating_sub(now.wall_ms) > TRANSFER_SKEW_LIMIT_MS;
        if self.ended || rollback {
            Duration::ZERO
        } else if let Some(elapsed) = now.elapsed.checked_duration_since(self.observed.elapsed) {
            Duration::from_millis(
                self.signed_end_ms
                    .min(self.statement_end_ms)
                    .saturating_sub(now.wall_ms),
            )
            .min(self.elapsed_limit.saturating_sub(elapsed))
        } else {
            Duration::ZERO
        }
    }
}

impl StatementTimes {
    pub(super) fn permits(self, statement: Self) -> bool {
        statement.expires_at_ms <= self.expires_at_ms
            && transfer_span(statement.issued_at_ms, statement.expires_at_ms)
                .zip(transfer_span(self.issued_at_ms, self.expires_at_ms))
                .is_some_and(|(span, signed_span)| span <= signed_span)
    }
}
