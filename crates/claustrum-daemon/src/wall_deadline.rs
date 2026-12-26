//! Waiting for a time of day.
//!
//! A timer counts running time, which stands still while a Linux computer or a Mac sleeps.
//! One long timer up to a time of day would therefore fire late, by as long as the computer
//! slept. So the clock is read again at short intervals.

use std::time::Duration;

use tokio::time::{sleep_until, Instant};

/// How late a deadline can be noticed after the computer slept through it.
pub(crate) const CLOCK_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Return once `now` has reached `at_ms`, or never without a time.
///
/// It also returns when the time that was left at the start has run by, so a clock that is
/// set back doesn't delay it. A caller has to read the clock itself anyway.
pub(crate) async fn reached(at_ms: Option<u64>, now: impl Fn() -> u64) {
    let Some(at_ms) = at_ms else {
        return std::future::pending().await;
    };
    let left = Duration::from_millis(at_ms.saturating_sub(now()));
    let Some(end) = Instant::now().checked_add(left) else {
        return std::future::pending().await;
    };
    while Instant::now() < end && now() < at_ms {
        sleep_until(end.min(Instant::now() + CLOCK_CHECK_INTERVAL)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const HOUR_MS: u64 = 3_600_000;

    #[tokio::test(start_paused = true)]
    async fn a_time_that_passed_during_sleep_is_noticed_within_a_minute() {
        let clock = AtomicU64::new(0);
        let started = Instant::now();
        let waiting = reached(Some(HOUR_MS), || clock.load(Ordering::SeqCst));
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            () = &mut waiting => panic!("the hour isn't over"),
            () = tokio::time::sleep(Duration::from_secs(90)) => {}
        }
        // The computer slept for two hours: the clock went on and the timers didn't.
        clock.store(2 * HOUR_MS, Ordering::SeqCst);
        waiting.await;
        assert_eq!(started.elapsed().as_secs(), 120);
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_left_at_the_start_is_the_longest_wait() {
        let started = Instant::now();
        // A clock that was set back, or stands still, never gets there.
        reached(Some(HOUR_MS), || 0).await;
        assert_eq!(started.elapsed().as_secs(), 3_600);
    }

    #[tokio::test(start_paused = true)]
    async fn a_time_in_the_past_is_reached_at_once() {
        let started = Instant::now();
        reached(Some(5), || 6).await;
        assert_eq!(started.elapsed().as_secs(), 0);
    }
}
