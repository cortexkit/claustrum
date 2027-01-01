//! Task ownership and pairing feeds for hub federation.

use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

use cortexkit_bus_client::ConnectionState;
use credentials_core::store::{EncryptedStore, StoreOpError};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

use crate::federation::{
    hub::{Backoff, Hub},
    hub_binding, hub_home_writer, hub_member_watcher, hub_recovery_key, sharing, sync_status,
    sync_writer, OutboundClient,
};
use crate::manage_phone::ComputerNames;

/// How often the names of a person's computers are read again. Connected Devices doesn't say
/// when a person renames one.
const NAMES_REFRESH: Duration = Duration::from_secs(60 * 60);
/// The same after a read that gave no name.
const NAMES_RETRY: Duration = Duration::from_secs(60);

/// Owns a task for the lifetime of the daemon's registration loop.
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn observe_hub_identity(
    store: &Arc<EncryptedStore>,
    hub: &dyn Hub,
) -> Result<(), StoreOpError> {
    if let Some(identity) = hub.identity() {
        let store = Arc::clone(store);
        let queued = tokio::task::spawn_blocking(move || store.observe_hub_id(&identity.id))
            .await
            .map_err(|_| StoreOpError::Store("hub identity store job stopped".into()))??;
        if queued {
            let generation = identity.generation;
            tracing::info!(target: "federation", generation, "new hub id recorded; queued vault re-seed");
        }
    }
    Ok(())
}

pub(super) async fn track_hub_identity(store: &Arc<EncryptedStore>, hub: &dyn Hub) {
    let mut replacements = hub.connection_changes();
    let mut state = hub.connection_state();
    let mut backoff = Backoff::default();
    loop {
        let retry = if observe_hub_identity(store, hub).await.is_ok() {
            backoff.reset();
            None
        } else {
            Some(backoff.next_delay())
        };
        tokio::select! {
            change = replacements.changed() => if change.is_err() { return },
            // A reconnect using the same credential is not a replacement.
            connected = async {
                let state = state.as_mut().expect("connection state is monitored");
                while state.changed().await.is_ok() {
                    if matches!(*state.borrow_and_update(), ConnectionState::Connected) {
                        return true;
                    }
                }
                false
            }, if state.is_some() => {
                if !connected { state = None; }
            },
            _ = async { tokio::time::sleep(retry.expect("retry is scheduled")).await }, if retry.is_some() => {},
        }
    }
}

/// Keep the names of the person's computers in the store while logins copied here live on
/// them. The texts about such a login name its computer, also when the vault is stopped, and
/// once a computer is removed nobody can tell its name any more. `read` asks Connected
/// Devices.
pub(crate) async fn keep_computer_names<R>(store: Arc<EncryptedStore>, mut read: impl FnMut() -> R)
where
    R: Future<Output = ComputerNames>,
{
    let mut writes = store.subscribe_writes();
    let mut asked_for = BTreeSet::new();
    let mut due = Instant::now();
    loop {
        let from = Arc::clone(&store);
        let homes = tokio::task::spawn_blocking(move || from.shared_copy_homes())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let has_copies = !homes.is_empty();
        if has_copies && (Instant::now() >= due || !homes.is_subset(&asked_for)) {
            let names = read().await;
            asked_for = homes;
            due = Instant::now()
                + if names.is_empty() {
                    NAMES_RETRY
                } else {
                    NAMES_REFRESH
                };
            if !names.is_empty() {
                let into = Arc::clone(&store);
                // A failed write is made up for by the next read.
                let _ = tokio::task::spawn_blocking(move || {
                    into.record_computer_names(names.by_member())
                })
                .await;
            }
        }
        tokio::select! {
            change = writes.changed() => if change.is_err() { return },
            _ = tokio::time::sleep_until(due), if has_copies => {},
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn start(
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    hub: impl Future<Output = Option<Arc<dyn Hub>>> + Send + 'static,
    fleet_recovery: Arc<hub_recovery_key::FleetRecovery>,
    sync_outgoing: Arc<sync_status::OutgoingObservations>,
) -> [AbortOnDrop; 2] {
    start_observing(store, outbound, hub, fleet_recovery, sync_outgoing, None).0
}

pub(crate) fn start_observing(
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    hub: impl Future<Output = Option<Arc<dyn Hub>>> + Send + 'static,
    fleet_recovery: Arc<hub_recovery_key::FleetRecovery>,
    sync_outgoing: Arc<sync_status::OutgoingObservations>,
    transfer: Option<Arc<crate::recovery_transfer::PeerEvidence>>,
) -> (
    [AbortOnDrop; 2],
    watch::Receiver<Option<Arc<sharing::VaultSharingSnapshot>>>,
) {
    // Pairing reconciliation serves paths that don't use the hub, so start it immediately.
    let (pairings_tx, pairings_rx) = watch::channel(None);
    let relay_pairings = pairings_rx.clone();
    fleet_recovery.observe_lock_pairings(pairings_rx.clone());
    let sharing = tokio::spawn(sharing::run_observing(
        Arc::clone(&store),
        outbound.clone(),
        Some(pairings_tx),
        transfer.clone(),
    ));
    let tasks = tokio::spawn(async move {
        // A confirmed unpair removes automatic copies whether or not the hub ever
        // connects. The remover stops before the member watcher takes over.
        let mut removals =
            hub_member_watcher::PairingLossRemover::new(Arc::clone(&store), pairings_rx.clone());
        let Some(hub) = removals.until(hub).await else {
            removals.until(std::future::pending::<()>()).await;
            return;
        };
        drop(removals);
        let (joined_tx, joined_rx) = watch::channel(None);
        let (recovery_resets, recovery_reset_rx) = watch::channel(());
        // The same Hub stays with all workers as its NATS connection changes.
        // In particular the home writer retains pending work across replacement.
        tokio::join!(
            track_hub_identity(&store, hub.as_ref()),
            hub_binding::run_binding_feed_observing(
                hub.box_id(),
                outbound,
                pairings_rx.clone(),
                joined_tx,
                transfer.as_deref()
            ),
            hub_home_writer::run(Arc::clone(&store), Arc::clone(&hub), joined_rx.clone()),
            sync_writer::run(
                Arc::clone(&store),
                Arc::clone(&hub),
                joined_rx.clone(),
                pairings_rx.clone(),
                sync_outgoing,
            ),
            hub_member_watcher::run(
                Arc::clone(&store),
                Arc::clone(&hub),
                joined_rx.clone(),
                pairings_rx.clone(),
            ),
            hub_recovery_key::publish(Arc::clone(&store), Arc::clone(&hub), recovery_reset_rx),
            hub_recovery_key::collect_features(
                Arc::clone(&hub),
                joined_rx.clone(),
                Arc::clone(&fleet_recovery),
            ),
            hub_recovery_key::collect_observing(
                Arc::clone(&hub),
                joined_rx.clone(),
                fleet_recovery,
                recovery_resets,
                transfer.as_deref(),
            ),
        );
    });
    ([AbortOnDrop(sharing), AbortOnDrop(tasks)], relay_pairings)
}

#[cfg(test)]
#[path = "hub_tasks_tests.rs"]
mod tests;
