//! Project current sync conditions into the daemon health report, and keep the sync
//! writer's latest view of whether each outgoing stream has anything left to publish.

use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use credentials_core::store::{EncryptedStore, SyncOff};

#[derive(Clone, Copy)]
pub(crate) enum HealthNotice {
    Degraded(&'static str),
    WaitingForKey,
}

pub(crate) fn health_notice(store: &EncryptedStore) -> Option<HealthNotice> {
    let active = store.active_sync_conditions().ok()?;
    if active.is_empty() {
        return None;
    }
    if active.len() == 1 && active.contains("key_missing") {
        return Some(HealthNotice::WaitingForKey);
    }
    let advice = if active.contains("own_item_unreadable") {
        "A saved key on this computer can't be opened, so this computer sends no changes to your others. Run `ck auth sync status`."
    } else if active.contains("update_needed") {
        "Some saved keys were changed by a newer CortexKit on another of your computers. Update CortexKit here."
    } else if active.contains("list_too_large") {
        "This computer has too many saved keys to sync them to your others. Remove some that you no longer use."
    } else if active.contains("key_unverified") {
        "Saved keys aren't syncing with one of your computers, because its sync key can't be checked. Update CortexKit on both computers."
    } else {
        "Saved keys aren't syncing with one of your computers. `ck auth sync status` says why."
    };
    Some(HealthNotice::Degraded(advice))
}

/// A setting that keeps saved keys from syncing. It is the person's choice, so it never
/// degrades the vault's health.
pub(crate) fn setting_detail(store: &EncryptedStore) -> Option<&'static str> {
    match store.sync_off().ok()?? {
        SyncOff::SecretsSync => Some("saved keys and secrets sync is off"),
        SyncOff::LoginSharing => {
            Some("saved keys and secrets don't sync, because login sharing is off")
        }
        SyncOff::MemberMapping | SyncOff::NotStarted => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_health_detail_names_the_setting_that_stops_the_sync_of_keys() {
        let (_surface, store, _db, _root) = crate::tests::tmp_surface_with_store(63);
        assert_eq!(setting_detail(&store), None);
        store.set_login_sharing_audited(false, "fixture").unwrap();
        assert_eq!(
            setting_detail(&store),
            Some("saved keys and secrets don't sync, because login sharing is off")
        );
        // With both off, the setting for the keys themselves is the one to name.
        store.record_secrets_sync(false).unwrap();
        assert_eq!(
            setting_detail(&store),
            Some("saved keys and secrets sync is off")
        );
    }
}
