//! The secrets switch of a vault that has no permission to lose, started by the vault itself.

use super::FleetRecordGuard;
use crate::{
    audit::SecretSwitchStart,
    store::{
        fleet_records::{AutomaticSwitchHold, AutomaticSwitchState},
        SecretSwitchLocalState, SyncStatus,
    },
    EncryptedStore, StoreOpError,
};

/// How one automatic attempt ended. Everything but `Switched` wrote nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutomaticSwitch {
    Switched {
        run_id: String,
    },
    /// Another start or the command moved the vault first.
    AlreadySwitched,
    Held(AutomaticSwitchHold),
    /// The caller's readiness checks did not pass on this transaction's state.
    NotReady,
}

impl FleetRecordGuard {
    /// Move this vault's secret permissions to `fleet` if it has nothing to lose, with the
    /// same preparation and commit as the command.
    ///
    /// The conditions, the preparation and the commit share one transaction. A permission
    /// approved or a request filed before it is seen here and stops the move; one that comes
    /// later meets a vault that has already moved. So no permission is lost in between, and
    /// two attempts, or an attempt and the command, move the vault once.
    ///
    /// `ready` decides with the readiness checks the store cannot make. It gets this vault's
    /// state as the transaction sees it, and must not access the store itself. There is no
    /// list of live agents to pass: it only serves to put permissions on a card, and here
    /// there are none.
    pub fn switch_secrets_automatically(
        &self,
        store: &EncryptedStore,
        clock: impl FnOnce() -> u64,
        ready: impl FnOnce(SecretSwitchLocalState, SyncStatus) -> bool,
    ) -> Result<AutomaticSwitch, StoreOpError> {
        store.with_fleet_record_transaction_at(clock, |tx, now| {
            let now_signed = i64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
            match tx.automatic_switch_state(now_signed)? {
                AutomaticSwitchState::Switched => return Ok(AutomaticSwitch::AlreadySwitched),
                AutomaticSwitchState::Held(hold) => return Ok(AutomaticSwitch::Held(hold)),
                AutomaticSwitchState::Clear => {}
            }
            let (local, sync) = tx.switch_readiness_state()?;
            if !ready(local, sync) {
                return Ok(AutomaticSwitch::NotReady);
            }
            // The state read above rules out every refusal of the two steps. An error rolls
            // back what the preparation has written, should they ever disagree.
            let Ok(prepared) = self.prepare_secret_switch_in(tx, now, &[])? else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            self.commit_secret_switch_in(tx, &prepared.run_id, now, SecretSwitchStart::Automatic)?
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            Ok(AutomaticSwitch::Switched {
                run_id: prepared.run_id,
            })
        })
    }
}
