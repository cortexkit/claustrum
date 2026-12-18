//! Project current sync conditions into the daemon health report, and keep the sync
//! writer's latest view of whether each outgoing stream has anything left to publish.

use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use credentials_core::store::EncryptedStore;

pub(crate) fn degraded_detail(store: &EncryptedStore) -> Option<&'static str> {
    store.sync_degraded().ok()?.then_some("sync_degraded")
}

pub(crate) fn setting_detail(store: &EncryptedStore) -> Option<&'static str> {
    (!store.secrets_sync().ok()?).then_some("saved keys and secrets sync is off")
}

/// What the sync writer last found for one outgoing stream: whether the contents it
/// would publish now match what its last delivery recorded (`None` when it could not
/// tell), and when it looked, in wall-clock milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutgoingObservation {
    pub(crate) matches_delivered: Option<bool>,
    pub(crate) observed_at_ms: i64,
}

/// The writer's observations per (peer fingerprint, stream key), kept in memory only.
/// A restart starts empty, so a reader sees nothing until the writer's next round.
#[derive(Debug, Default)]
pub(crate) struct OutgoingObservations(Mutex<BTreeMap<(String, String), OutgoingObservation>>);

impl OutgoingObservations {
    pub(crate) fn record(
        &self,
        fingerprint: &str,
        stream_key: &str,
        matches_delivered: Option<bool>,
    ) {
        self.record_at(fingerprint, stream_key, matches_delivered, wall_ms());
    }

    pub(crate) fn record_at(
        &self,
        fingerprint: &str,
        stream_key: &str,
        matches_delivered: Option<bool>,
        observed_at_ms: i64,
    ) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(
            (fingerprint.to_owned(), stream_key.to_owned()),
            OutgoingObservation {
                matches_delivered,
                observed_at_ms,
            },
        );
    }

    pub(crate) fn get(&self, fingerprint: &str, stream_key: &str) -> Option<OutgoingObservation> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(fingerprint.to_owned(), stream_key.to_owned()))
            .copied()
    }
}

pub(crate) fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}
