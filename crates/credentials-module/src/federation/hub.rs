//! The transport for the vault's shared hub buckets.

use std::{fmt, time::Duration};

use async_trait::async_trait;
use cortexkit_bus_client::ConnectionState;
use tokio::sync::watch;

#[cfg(any(test, feature = "test-support"))]
#[path = "hub_stand_in.rs"]
pub(crate) mod stand_in;

pub(crate) const SHARED_LOGINS: &str = "vault-shared-logins";
pub(crate) const MANIFEST_ACTIVE: &str = "vault-manifest-active";
pub(crate) const RECOVERY_KEY: &str = cortexkit_bus_naming::federation::VAULT_RECOVERY_KEY_BUCKET;

#[derive(Clone)]
pub(crate) struct HubIdentity {
    pub(crate) id: String,
    pub(crate) generation: u64,
}

pub(crate) struct InstalledHubIdentity {
    changes: watch::Receiver<u64>,
    identity: Option<HubIdentity>,
}

impl InstalledHubIdentity {
    pub(crate) fn new(changes: watch::Receiver<u64>, identity: Option<HubIdentity>) -> Self {
        Self { changes, identity }
    }

    pub(crate) fn get(
        &mut self,
        sample: impl FnOnce() -> Option<HubIdentity>,
    ) -> Option<HubIdentity> {
        // Before bus-client 0.2.2, hub() could name a candidate before it was installed.
        // Bus-client 0.2.2 publishes the installed hub with connection_changes(). Latch
        // it there so same-credential reconnects and watch reopens use the same id.
        if self.changes.has_changed().unwrap_or(false) {
            self.changes.borrow_and_update();
            self.identity = sample();
        }
        self.identity.clone()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HubOperation {
    Put,
    Delete,
    Purge,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct HubEntry {
    pub(crate) key: String,
    pub(crate) value: Vec<u8>,
    pub(crate) revision: u64,
    pub(crate) operation: HubOperation,
}

impl fmt::Debug for HubEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubEntry")
            .field("key", &self.key)
            .field("revision", &self.revision)
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HubEvent {
    Entry(HubEntry),
    CaughtUp,
    /// The recreated bucket's entries and a fresh CaughtUp follow on this watch.
    BucketReset {
        bucket: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HubError {
    Unavailable,
    Conflict,
    PermissionDenied { subject: &'static str },
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("hub unavailable"),
            Self::Conflict => f.write_str("hub revision conflict"),
            Self::PermissionDenied { subject } => {
                write!(f, "hub permission denied for {subject}")
            }
        }
    }
}

impl std::error::Error for HubError {}

#[async_trait]
pub(crate) trait HubWatch: Send {
    /// `None` or an error ends the watch; a reset is a normal event on it.
    async fn next(&mut self) -> Option<Result<HubEvent, HubError>>;
}

#[async_trait]
pub(crate) trait Hub: Send + Sync {
    fn box_id(&self) -> &str;
    /// The installed connection's hub, if the bus names it.
    fn identity(&self) -> Option<HubIdentity> {
        None
    }
    fn connection_state(&self) -> Option<watch::Receiver<ConnectionState>> {
        None
    }
    fn connection_changes(&self) -> watch::Receiver<u64>;
    async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError>;
    async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError>;
    async fn create(&self, bucket: &str, key: &str, value: Vec<u8>) -> Result<u64, HubError>;
    async fn update(
        &self,
        bucket: &str,
        key: &str,
        value: Vec<u8>,
        revision: u64,
    ) -> Result<u64, HubError>;
}

#[derive(Default)]
pub(crate) struct Backoff(u64);

impl Backoff {
    /// Callers schedule the delay so newer input can interrupt an old retry.
    pub(crate) fn next_delay(&mut self) -> Duration {
        const MAX_SECONDS: u64 = 600;
        self.next_delay_capped(MAX_SECONDS)
    }

    pub(crate) fn next_delay_capped(&mut self, cap_seconds: u64) -> Duration {
        let delay = self.0.clamp(1, cap_seconds);
        self.0 = delay.saturating_mul(2).min(cap_seconds);
        Duration::from_secs(delay)
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_backoff_clamps_the_first_doubling_above_the_cap() {
        for (previous, next) in [(299, 598), (300, 600), (301, 600)] {
            let mut backoff = Backoff(previous);
            assert_eq!(backoff.next_delay(), Duration::from_secs(previous));
            assert_eq!(backoff.next_delay(), Duration::from_secs(next));
        }
    }

    #[test]
    fn hub_backoff_caps_at_ten_minutes_and_resets() {
        let mut backoff = Backoff::default();
        for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 600, 600] {
            assert_eq!(backoff.next_delay(), Duration::from_secs(seconds));
        }
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }
}
