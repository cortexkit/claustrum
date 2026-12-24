//! Compare the hub's current, authenticated restore observations before publishing.

use std::sync::Arc;

use credentials_core::{
    signing::public_key_ed25519,
    store::{
        EncryptedStore, StoreOpError, SyncAbandonOutcome, SyncAbandonPeer, SyncRestoreOutcome,
    },
};
use tokio::sync::watch;

use super::{
    hub::{Hub, HubOperation},
    hub_manifest_reporter::{pem, store_work, SigningKey},
    ingress::decode_public_key_hex,
    sync_reader::{outgoing_generation, VerifiedPeer},
    sync_writer::{Identity, RoundPeer, RunAgain, SyncError, Views, SYNC_BUCKET},
};

pub(super) enum Check {
    /// The decision must wait for another round; the reason names what moved or
    /// why the store declined.
    Retry(RunAgain),
    Current,
    Abandoned,
    Blocked,
}

pub(super) fn own_fleet_key(signer: &SigningKey) -> Result<[u8; 32], StoreOpError> {
    public_key_ed25519(pem(&signer.record)?)
        .ok()
        .and_then(|key| decode_public_key_hex(&key.public_key_hex))
        .ok_or_else(|| StoreOpError::Encode("sync fleet signing key".into()))
}

/// Notice a store that was copied or recovered from another computer before any of
/// its lists or counters are used. Returns whether it started over as a new one.
pub(super) async fn settle_identity(
    store: &Arc<EncryptedStore>,
    own_box: &str,
    views: &Views,
) -> Result<bool, SyncError> {
    let Some(own) = views.pairing_view() else {
        return Ok(false);
    };
    let (store, views, own_box) = (Arc::clone(store), views.clone(), own_box.to_owned());
    store_work(move || {
        let mut hold = views.hold();
        store.settle_sync_identity(&own_box, &own.own_fingerprint, || hold.check())
    })
    .await
    .map_err(|_| SyncError::Other)
}

pub(super) async fn check(
    store: &Arc<EncryptedStore>,
    hub: &dyn Hub,
    views: &Views,
    connections: &watch::Receiver<u64>,
    identity: &Identity,
    recovery: Option<String>,
    peers: &[RoundPeer],
) -> Result<Check, SyncError> {
    let active = peers.iter().filter(|round| round.active);
    let own_box = hub.box_id().to_owned();
    for round in active.clone() {
        let peer = &round.peer;
        let key = hub
            .entry(SYNC_BUCKET, &format!("{}.key", peer.box_id))
            .await
            .map_err(SyncError::from)?;
        if key
            .as_ref()
            .and_then(|entry| VerifiedPeer::verify(&round.binding, entry))
            .as_ref()
            != Some(peer)
        {
            return Ok(Check::Retry(RunAgain::RestorePeerKeyMoved));
        }
        if hub
            .entry(SYNC_BUCKET, &format!("{}.{own_box}", peer.box_id))
            .await
            .map_err(SyncError::from)?
            != round.incoming
        {
            return Ok(Check::Retry(RunAgain::RestoreIncomingMoved));
        }
        if hub
            .entry(SYNC_BUCKET, &format!("{own_box}.{}", peer.box_id))
            .await
            .map_err(SyncError::from)?
            != round.outgoing
        {
            return Ok(Check::Retry(RunAgain::RestoreOutgoingMoved));
        }
    }

    let rounds = active.cloned().collect::<Vec<_>>();
    let (store, views, connections) = (Arc::clone(store), views.clone(), connections.clone());
    let (hybrid_id, fleet_key) = (identity.hybrid_id.clone(), identity.fleet_key);
    let result = store_work(move || {
        if !views.current() || !matches!(connections.has_changed(), Ok(false)) {
            return Ok((SyncRestoreOutcome::Retry, true));
        }
        let feedback = rounds
            .iter()
            .map(|round| {
                round
                    .incoming
                    .as_ref()
                    .and_then(|entry| round.peer.open(&store, &own_box, &hybrid_id, entry))
                    .map(|incoming| incoming.restore_feedback(&store))
                    .transpose()
                    .map(Option::flatten)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let observations = rounds
            .iter()
            .zip(&feedback)
            .map(|(round, facts)| {
                let peer = &round.peer;
                let observed = round.outgoing.as_ref().and_then(|entry| {
                    outgoing_generation(&own_box, (&peer.box_id, &peer.public), &fleet_key, entry)
                });
                SyncAbandonPeer {
                    fingerprint: &peer.fingerprint,
                    stream_key: &peer.stream_key,
                    writer_box: &peer.box_id,
                    observed_own_generation: observed.map(|g| g.get() as u64),
                    earlier_own_entry: observed.is_none()
                        && round
                            .outgoing
                            .as_ref()
                            .is_some_and(|entry| entry.operation == HubOperation::Put),
                    feedback: facts.as_ref(),
                }
            })
            .collect::<Vec<_>>();
        // Like both sync views, the connection view is read only once the store
        // writer is held, and kept until the decision commits.
        let mut hold = views.hold();
        let mut _connection = None;
        // Whether the store found a view or the connection moved, to tell that retry
        // apart from the store's own reasons in the pacing log.
        let mut moved = false;
        let outcome =
            store.check_sync_restore(&own_box, recovery.as_deref(), &observations, || {
                let current = hold.check();
                _connection = Some(connections.borrow());
                let still = current && matches!(connections.has_changed(), Ok(false));
                moved = !still;
                still
            })?;
        Ok((outcome, moved))
    })
    .await
    .map_err(|_| SyncError::Other)?;
    Ok(match result {
        (SyncRestoreOutcome::Current, _) => Check::Current,
        (SyncRestoreOutcome::Retry, true) => Check::Retry(RunAgain::RestoreViewsOrConnectionMoved),
        (SyncRestoreOutcome::Retry, false) => Check::Retry(RunAgain::RestoreStoreRetry),
        (SyncRestoreOutcome::Restore(SyncAbandonOutcome::SupersededRecovery), _) => {
            Check::Retry(RunAgain::RestoreSuperseded)
        }
        (SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. }), _) => Check::Abandoned,
        (
            SyncRestoreOutcome::Paused
            | SyncRestoreOutcome::Restore(SyncAbandonOutcome::BlockedUnreadable),
            _,
        ) => Check::Blocked,
    })
}
