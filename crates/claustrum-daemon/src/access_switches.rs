//! Lets the person's own phone, desktop app and paired computers use a vault on which
//! nobody has set the switches for them.

use crate::ModuleError;
use credentials_core::store::EncryptedStore;

/// Turn on every access switch that was never set. Run this before the daemon serves a
/// route or starts sharing, because both read these switches.
///
/// A failure other than SQLite damage leaves the switches off. Reading keys on this
/// computer needs none of them, so the vault can serve and try again at the next start.
pub(crate) fn turn_on_unset(store: &EncryptedStore) -> Result<(), ModuleError> {
    match store.turn_on_unset_access_switches() {
        Ok(0) => {}
        Ok(count) => {
            tracing::info!(target: "claustrum", count, "turned on access for the person's own devices");
        }
        Err(error) if error.is_damaged() => return Err(ModuleError::DamagedStore),
        Err(error) => {
            tracing::warn!(target: "claustrum", %error, "could not turn on access for the person's own devices; trying again at the next start");
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "access_switches_tests.rs"]
mod tests;
