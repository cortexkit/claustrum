//! Project current sync conditions into the daemon health report.

use credentials_core::store::EncryptedStore;

pub(crate) fn degraded_detail(store: &EncryptedStore) -> Option<&'static str> {
    store.sync_degraded().ok()?.then_some("sync_degraded")
}

pub(crate) fn setting_detail(store: &EncryptedStore) -> Option<&'static str> {
    (!store.secrets_sync().ok()?).then_some("saved keys and secrets sync is off")
}
