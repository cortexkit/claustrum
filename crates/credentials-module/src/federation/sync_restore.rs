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
    hub::Hub,
    hub_manifest_reporter::{pem, store_work, SigningKey},
    ingress::decode_public_key_hex,
    sync_reader::{outgoing_generation, VerifiedPeer},
    sync_writer::{Identity, RoundPeer, Views, SYNC_BUCKET},
};

pub(super) enum Check {
    Retry,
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

pub(super) async fn check(
    store: &Arc<EncryptedStore>,
    hub: &dyn Hub,
    views: &Views,
    connections: &watch::Receiver<u64>,
    identity: &Identity,
    recovery: Option<String>,
    peers: &[RoundPeer],
) -> Result<Check, ()> {
    let active = peers.iter().filter(|round| round.active);
    let own_box = hub.box_id().to_owned();
    for round in active.clone() {
        let peer = &round.peer;
        let key = hub
            .entry(SYNC_BUCKET, &format!("{}.key", peer.box_id))
            .await
            .map_err(|_| ())?;
        if key
            .as_ref()
            .and_then(|entry| VerifiedPeer::verify(&round.binding, entry))
            .as_ref()
            != Some(peer)
            || hub
                .entry(SYNC_BUCKET, &format!("{}.{own_box}", peer.box_id))
                .await
                .map_err(|_| ())?
                != round.incoming
            || hub
                .entry(SYNC_BUCKET, &format!("{own_box}.{}", peer.box_id))
                .await
                .map_err(|_| ())?
                != round.outgoing
        {
            return Ok(Check::Retry);
        }
    }

    let rounds = active.cloned().collect::<Vec<_>>();
    let (store, views, connections) = (Arc::clone(store), views.clone(), connections.clone());
    let (hybrid_id, fleet_key) = (identity.hybrid_id.clone(), identity.fleet_key);
    let result = store_work(move || {
        views
            .with_current(|| {
                if !matches!(connections.has_changed(), Ok(false)) {
                    return Ok(SyncRestoreOutcome::Retry);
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
                            outgoing_generation(
                                (&own_box, &hybrid_id),
                                (&peer.box_id, &peer.public),
                                &fleet_key,
                                entry,
                            )
                        });
                        SyncAbandonPeer {
                            fingerprint: &peer.fingerprint,
                            stream_key: &peer.stream_key,
                            writer_box: &peer.box_id,
                            observed_own_generation: observed.map(|g| g.get() as u64),
                            feedback: facts.as_ref(),
                        }
                    })
                    .collect::<Vec<_>>();
                let _connection = connections.borrow();
                if !matches!(connections.has_changed(), Ok(false)) {
                    return Ok(SyncRestoreOutcome::Retry);
                }
                store.check_sync_restore(&own_box, recovery.as_deref(), &observations)
            })
            .unwrap_or(Ok(SyncRestoreOutcome::Retry))
    })
    .await
    .map_err(|_| ())?;
    Ok(match result {
        SyncRestoreOutcome::Current => Check::Current,
        SyncRestoreOutcome::Retry
        | SyncRestoreOutcome::Restore(SyncAbandonOutcome::SupersededRecovery) => Check::Retry,
        SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. }) => Check::Abandoned,
        SyncRestoreOutcome::Paused
        | SyncRestoreOutcome::Restore(
            SyncAbandonOutcome::PresyncRestore | SyncAbandonOutcome::BlockedUnreadable,
        ) => Check::Blocked,
    })
}
