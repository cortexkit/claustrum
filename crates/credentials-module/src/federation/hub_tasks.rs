//! Task ownership and pairing feeds for hub federation.

use std::{future::Future, sync::Arc};

use cortexkit_bus_client::ConnectionState;
use credentials_core::store::{EncryptedStore, StoreOpError};
use tokio::{sync::watch, task::JoinHandle};

use crate::federation::{
    hub::{Backoff, Hub},
    hub_binding, hub_home_writer, hub_manifest_collector, hub_manifest_reporter,
    hub_member_watcher, hub_recovery_key,
    manifest_watch_ingress::ManifestWatchHub,
    sharing, sync_status, sync_writer, OutboundClient,
};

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

pub(crate) fn start(
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    hub: impl Future<Output = Option<Arc<dyn Hub>>> + Send + 'static,
    manifest_watches: Option<Arc<ManifestWatchHub>>,
    fleet_recovery: Arc<hub_recovery_key::FleetRecovery>,
    sync_outgoing: Arc<sync_status::OutgoingObservations>,
) -> [AbortOnDrop; 2] {
    // Callosum pairing reconciliation and local manifest watches also serve paths
    // that don't use the hub. Start them even while the hub connection is pending.
    let (pairings_tx, pairings_rx) = watch::channel(None);
    let sharing = tokio::spawn(sharing::run_with_pairing_snapshots(
        Arc::clone(&store),
        outbound.clone(),
        manifest_watches,
        Some(pairings_tx),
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
            hub_binding::run_binding_feed(hub.box_id(), outbound, pairings_rx.clone(), joined_tx),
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
            hub_manifest_reporter::run(Arc::clone(&store), Arc::clone(&hub)),
            hub_recovery_key::publish(Arc::clone(&store), Arc::clone(&hub), recovery_reset_rx),
            hub_recovery_key::collect(
                Arc::clone(&hub),
                joined_rx.clone(),
                fleet_recovery,
                recovery_resets,
            ),
            hub_manifest_collector::run(
                Arc::clone(&store),
                Arc::clone(&hub),
                joined_rx,
                pairings_rx
            ),
        );
    });
    [AbortOnDrop(sharing), AbortOnDrop(tasks)]
}
