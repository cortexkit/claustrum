use std::{
    future::Future,
    time::{Duration, SystemTime},
};
use tokio::time::{self, Instant};

use super::{FILING_LIMIT, MIN_STATUS_INTERVAL};

#[derive(Clone, Copy)]
pub(super) struct Sample {
    pub elapsed: Instant,
    wall: SystemTime,
}

impl Sample {
    pub fn now() -> Self {
        Self {
            elapsed: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    pub fn age(self, now: Self) -> Duration {
        self.wall_age(now)
            .unwrap_or_default()
            .max(now.elapsed.saturating_duration_since(self.elapsed))
    }

    fn wall_age(self, now: Self) -> Option<Duration> {
        now.wall.duration_since(self.wall).ok()
    }

    pub fn short_remaining(self, now: Self, limit: Duration) -> Option<Duration> {
        let age = self
            .wall_age(now)?
            .max(now.elapsed.checked_duration_since(self.elapsed)?);
        limit.checked_sub(age).filter(|left| !left.is_zero())
    }
}

#[derive(Clone, Copy)]
pub(super) struct FilingClock {
    reference: Sample,
    remaining_at_reference: Duration,
}

impl FilingClock {
    pub fn new(reference: Sample, handoff_age: Duration) -> Self {
        // Deducting the reported age at send time accounts for the time spent
        // waiting for this timing reply as well as time since the handoff.
        Self {
            reference,
            remaining_at_reference: FILING_LIMIT.saturating_sub(handoff_age),
        }
    }

    pub fn remaining(self, now: Sample) -> Option<Duration> {
        self.reference
            .short_remaining(now, self.remaining_at_reference)
    }

    pub async fn run<T>(self, work: impl Future<Output = T>) -> Option<T> {
        tokio::pin!(work);
        loop {
            let remaining = self.remaining(Sample::now())?;
            tokio::select! {
                result = &mut work => {
                    // Even a ready reply can have arrived after wall-clock expiry.
                    self.remaining(Sample::now())?;
                    return Some(result);
                }
                _ = time::sleep(remaining.min(MIN_STATUS_INTERVAL)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filing_budget_uses_either_clock_and_rejects_the_exact_end_or_rollback() {
        let reference = Sample::now();
        let second = Duration::from_secs(1);
        let clock = FilingClock::new(reference, FILING_LIMIT - second);
        let before = second - Duration::from_millis(1);
        let received = |elapsed, wall| Sample {
            elapsed: reference.elapsed + elapsed,
            wall: reference.wall + wall,
        };
        assert!(clock.remaining(received(before, before)).is_some());
        assert!(clock.remaining(received(second, before)).is_none());
        assert!(clock.remaining(received(before, second)).is_none());
        assert!(clock
            .remaining(Sample {
                elapsed: reference.elapsed,
                wall: reference.wall - second
            })
            .is_none());
    }
}
