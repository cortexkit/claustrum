//! Moves a vault without old secret permissions to `fleet` by itself.
//!
//! Every vault begins in `forwarded`, where a secret permission holds on one computer only.
//! `ck auth secret switch start` moves it to `fleet`, where a device signs the permission and
//! it holds on all of the person's computers. Somebody who never learns that command would
//! stay in the old mode for ever. The command asks first because it takes the old
//! permissions away until the person answers a card. A vault without any has nothing to ask
//! about, so this task moves it with the command's own checks and commit.
//!
//! The task ends when the vault has moved. Until then it looks again after a store write
//! (the group of computers gets its name, its records arrive, a request is answered), when
//! the last open request or temporary permission ends, and at [`CHECK_INTERVAL`] for what
//! other modules report. It writes no log line for an attempt that finds something missing.

use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

use credentials_core::{
    fleet_record_guard::AutomaticSwitch,
    store::fleet_records::{AutomaticSwitchHold, AutomaticSwitchState},
    StoreOpError,
};
use tokio::time::{sleep, sleep_until, Instant};

use crate::{
    admin_surface::AdminSurface,
    federation::{sync_status::wall_ms, ADMIN_OP_BUDGET},
    secret_switch_preflight::{self as preflight, Observed, Preflight, Readiness, READERS},
    ReadSurface,
};

/// How often to ask the other modules again while the vault itself is ready. Their state
/// changes without a write in this store, so nothing else wakes the task.
pub(crate) const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// A pause after a store write, so that a burst of writes is read once.
pub(crate) const SETTLE: Duration = Duration::from_secs(1);

/// Clear what a crashed run of the command left behind, then return the task. `None` when
/// this computer has no machine id yet: a permission record could not name it.
///
/// Await this before the first route is served. The command prepares and commits in one
/// operation, so a run that is open now has nobody left to finish it. Later an open run
/// belongs to somebody, and the task leaves it alone.
pub(crate) async fn start(
    surface: &Arc<ReadSurface>,
    admin: &Arc<AdminSurface>,
) -> Option<impl Future<Output = ()> + Send + 'static> {
    surface.fleet_record_guard()?;
    let left_behind = on_store(surface, |surface| {
        let now = wall_ms();
        if surface.store().automatic_switch_state(now)? == AutomaticSwitchState::Switched {
            return Ok(());
        }
        let Some(guard) = surface.fleet_record_guard() else {
            return Ok(());
        };
        guard
            .discard_open_secret_switch_runs(surface.store(), now.unsigned_abs())
            .map(|_| ())
    })
    .await;
    if let Err(error) = left_behind {
        tracing::warn!(target: "claustrum", %error, "could not clear an unfinished secrets switch; trying again at the next start");
    }
    Some(run(Arc::clone(surface), Arc::clone(admin)))
}

async fn run(surface: Arc<ReadSurface>, admin: Arc<AdminSurface>) {
    let mut writes = surface.subscribe_writes();
    let mut ask_others_at = Instant::now();
    loop {
        // Before the read, so a write during it or during the attempt is not missed.
        writes.borrow_and_update();
        let state = on_store(&surface, |surface| {
            surface.store().automatic_switch_state(wall_ms())
        })
        .await;
        let now = Instant::now();
        let look_again_at = match state {
            Ok(AutomaticSwitchState::Switched) => return,
            Ok(AutomaticSwitchState::Clear) => {
                if now >= ask_others_at {
                    if attempt(&surface, &admin).await {
                        return;
                    }
                    ask_others_at = Instant::now() + CHECK_INTERVAL;
                }
                ask_others_at
            }
            Ok(AutomaticSwitchState::Held(hold)) => {
                // The other modules are asked at once when the vault itself becomes ready.
                ask_others_at = now;
                now + time_left(hold).min(CHECK_INTERVAL)
            }
            Err(_) => now + CHECK_INTERVAL,
        };
        tokio::select! {
            _ = sleep_until(look_again_at) => {}
            changed = writes.changed() => {
                if changed.is_err() {
                    return;
                }
                sleep(SETTLE).await;
            }
        }
    }
}

/// Until the last open request or temporary permission has ended.
fn time_left(hold: AutomaticSwitchHold) -> Duration {
    match hold {
        AutomaticSwitchHold::RequestOpen { ends_at_ms }
        | AutomaticSwitchHold::PermissionsEnding { ends_at_ms } => {
            Duration::from_millis(ends_at_ms.saturating_sub(wall_ms()).max(0).unsigned_abs())
                .max(SETTLE)
        }
        _ => CHECK_INTERVAL,
    }
}

/// Make the readiness checks and move the vault if they all pass. Returns whether the vault
/// has moved, by this attempt or another way.
pub(crate) async fn attempt(surface: &Arc<ReadSurface>, admin: &AdminSurface) -> bool {
    let outgoing = admin.sync_outgoing();
    let Readiness {
        approvals_capabilities,
        devices,
        confirmed_readers,
        ..
    } = match gather(surface, admin, &outgoing).await {
        Ok(readiness) => readiness,
        Err(switched) => return switched,
    };
    let checked = Arc::clone(&outgoing);
    let moved = on_store(surface, move |surface| {
        let Some(guard) = surface.fleet_record_guard() else {
            return Ok(AutomaticSwitch::NotReady);
        };
        guard.switch_secrets_automatically(
            surface.store(),
            || wall_ms().max(0).unsigned_abs(),
            // The same checks once more, on the vault's state inside the transaction.
            |local, sync| {
                let now_ms = wall_ms();
                let readiness = Readiness {
                    now_ms,
                    local: Some(local),
                    approvals_capabilities,
                    devices,
                    sync: Some(Observed {
                        value: sync,
                        observed_at_ms: now_ms,
                    }),
                    outgoing: &checked,
                    confirmed_readers,
                };
                matches!(preflight::check(&readiness), Preflight::Ready { .. })
            },
        )
    })
    .await;
    match moved {
        Ok(AutomaticSwitch::Switched { run_id }) => {
            tracing::info!(
                target: "claustrum",
                run_id,
                "secret permissions now hold on all of the person's computers"
            );
            true
        }
        Ok(AutomaticSwitch::AlreadySwitched) => true,
        Ok(AutomaticSwitch::Held(_) | AutomaticSwitch::NotReady) | Err(_) => false,
    }
}

/// Read what the readiness checks need. `Err` when the vault is not ready, with whether it
/// has moved already.
async fn gather<'a>(
    surface: &ReadSurface,
    admin: &'a AdminSurface,
    outgoing: &'a crate::federation::sync_status::OutgoingObservations,
) -> Result<Readiness<'a>, bool> {
    let readiness = preflight::gather(preflight::Inputs {
        store: Arc::clone(surface.store()),
        outbound: admin.home().outbound(),
        outgoing,
        confirmed_readers: every_reader(),
        budget: ADMIN_OP_BUDGET,
    })
    .await;
    match preflight::check(&readiness) {
        Preflight::Ready { .. } => Ok(readiness),
        Preflight::Complete { .. } => Err(true),
        Preflight::Refused { .. } => Err(false),
    }
}

/// Every app version that a customer can install reads the new permission forms, so there
/// is nothing for a person to confirm. The command still asks, because an operator may run
/// older builds.
fn every_reader() -> BTreeSet<String> {
    READERS.iter().map(|(id, _)| (*id).to_owned()).collect()
}

async fn on_store<T: Send + 'static>(
    surface: &Arc<ReadSurface>,
    work: impl FnOnce(&ReadSurface) -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    let surface = Arc::clone(surface);
    tokio::task::spawn_blocking(move || work(&surface))
        .await
        .unwrap_or_else(|_| Err(StoreOpError::Store("store task failed".into())))
}

#[cfg(test)]
#[path = "automatic_secret_switch_tests.rs"]
mod tests;
