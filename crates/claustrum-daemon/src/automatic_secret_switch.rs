//! Moves a vault without old secret permissions to `fleet` by itself.
//!
//! Every vault begins in `forwarded`, where only its own computer knows its secret permissions.
//! `ck auth secret switch start` moves it to `fleet`, where any of the person's devices can
//! approve one with its signature, and every computer can show and remove it. The permission
//! still counts on one computer, the one that asked. Somebody who never learns that command would
//! stay in the old mode for ever. The command asks first because it takes the old
//! permissions away until the person answers a card. A vault without any has nothing to ask
//! about, so this task moves it with the command's own checks and commit.
//!
//! The task ends when the vault has moved. Until then it looks again after a store write
//! (the group of computers gets its name, its records arrive, a request is answered), when
//! the last open request or temporary permission ends, and at [`CHECK_INTERVAL`] for what
//! other modules report. It logs what is missing once, and again only when that changes. It
//! asks the other modules also while the vault itself waits for something that ends without
//! help, so that the person can repair what they lack in the meantime.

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
    secret_switch_preflight::{
        self as preflight, Apps, Observed, Preflight, Readiness, Refusal, READERS,
    },
    ReadSurface,
};

/// How often to ask the other modules again while the vault itself is ready. Their state
/// changes without a write in this store, so nothing else wakes the task.
pub(crate) const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// A pause after a store write, so that a burst of writes is read once.
pub(crate) const SETTLE: Duration = Duration::from_secs(1);

/// What came of one attempt.
pub(crate) enum Attempt {
    /// The vault has moved, by this attempt or another way.
    Moved,
    /// Something is missing: what the readiness checks named, or `None` when the vault's own
    /// state changed while the other modules were asked.
    Waits(Option<Refusal>),
}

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
    let mut ask_while_held_at = ask_others_at;
    let mut logged = None;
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
                    match attempt(&surface, &admin).await {
                        Attempt::Moved => return,
                        Attempt::Waits(refusal) => {
                            log_when_changed(&mut logged, refusal);
                        }
                    }
                    ask_others_at = Instant::now() + CHECK_INTERVAL;
                }
                ask_others_at
            }
            Ok(AutomaticSwitchState::Held(hold)) => {
                // The other modules are asked at once when the vault itself becomes ready.
                ask_others_at = now;
                if hold.ends_by_itself() && now >= ask_while_held_at {
                    log_when_changed(&mut logged, missing_while(hold, &surface, &admin).await);
                    ask_while_held_at = Instant::now() + CHECK_INTERVAL;
                }
                Instant::now() + time_left(hold).min(CHECK_INTERVAL)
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

/// Log what the vault waits for, unless that is what the last line said.
fn log_when_changed(logged: &mut Option<String>, refusal: Option<Refusal>) {
    let Some(reason) = refusal.map(|refusal| refusal.to_string()) else {
        return;
    };
    if logged.as_ref() != Some(&reason) {
        tracing::info!(
            target: "claustrum",
            %reason,
            "other computers can't see or remove this vault's secret permissions yet; the vault changes that when nothing is missing"
        );
        *logged = Some(reason);
    }
}

/// Until the last open request or temporary permission has ended.
fn time_left(hold: AutomaticSwitchHold) -> Duration {
    match hold {
        AutomaticSwitchHold::RequestOpen { ends_at_ms }
        | AutomaticSwitchHold::PermissionsEnding { ends_at_ms, .. } => {
            Duration::from_millis(ends_at_ms.saturating_sub(wall_ms()).max(0).unsigned_abs())
                .max(SETTLE)
        }
        _ => CHECK_INTERVAL,
    }
}

/// Make the readiness checks and move the vault if they all pass.
pub(crate) async fn attempt(surface: &Arc<ReadSurface>, admin: &AdminSurface) -> Attempt {
    let outgoing = admin.sync_outgoing();
    let Readiness {
        approvals_capabilities,
        unready_sender,
        apps,
        devices,
        confirmed_readers,
        ..
    } = match gather(surface, admin, &outgoing).await {
        Ok(readiness) => readiness,
        Err(attempt) => return attempt,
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
                    unready_sender,
                    apps,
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
                "other computers can see, approve and remove this vault's secret permissions now"
            );
            Attempt::Moved
        }
        Ok(AutomaticSwitch::AlreadySwitched) => Attempt::Moved,
        Ok(AutomaticSwitch::Held(_) | AutomaticSwitch::NotReady) | Err(_) => Attempt::Waits(None),
    }
}

/// What will still be missing when `hold` has ended, as far as it can be known now.
async fn missing_while(
    hold: AutomaticSwitchHold,
    surface: &ReadSurface,
    admin: &AdminSurface,
) -> Option<Refusal> {
    let outgoing = admin.sync_outgoing();
    match gather(surface, admin, &outgoing).await {
        // Until the group of computers has its name and its records, this refusal says the
        // same as the hold.
        Err(Attempt::Waits(Some(Refusal::FleetDeliveryNotReady { computer: Some(_) })))
            if matches!(
                hold,
                AutomaticSwitchHold::FleetUnnamed | AutomaticSwitchHold::NothingDelivered
            ) =>
        {
            None
        }
        Err(Attempt::Waits(refusal)) => refusal,
        Err(Attempt::Moved) | Ok(_) => None,
    }
}

/// Read what the readiness checks need. `Err` when the attempt ends here.
async fn gather<'a>(
    surface: &ReadSurface,
    admin: &'a AdminSurface,
    outgoing: &'a crate::federation::sync_status::OutgoingObservations,
) -> Result<Readiness<'a>, Attempt> {
    let mut readiness = preflight::gather(preflight::Inputs {
        store: Arc::clone(surface.store()),
        outbound: admin.home().outbound(),
        outgoing,
        confirmed_readers: every_reader(),
        budget: ADMIN_OP_BUDGET,
        // Nobody waits for this attempt, so each source gets its full time.
        deadline: None,
    })
    .await;
    // This move puts no card before anybody, so it needs no app that has been here already.
    // It must not wait for one: a Fonso on a new server can ask before the person first opens
    // an app, and the permission they then give would keep the vault in the old mode.
    if let Some(apps) = &mut readiness.apps {
        if apps.value == Apps::NotSeen {
            apps.value = Apps::Ready;
        }
    }
    match preflight::check(&readiness) {
        Preflight::Ready { .. } => Ok(readiness),
        Preflight::Complete { .. } => Err(Attempt::Moved),
        Preflight::Refused { refusal, .. } => Err(Attempt::Waits(Some(refusal))),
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
