//! Confirm former peer addresses before handing over retained items or ending a stream.

use std::{collections::BTreeMap, sync::Arc};

use credentials_core::store::{EncryptedStore, SyncRemovalTarget, SyncTransportCondition};

use super::{
    hub::Hub,
    hub_binding::{HubBindings, HubMember},
    hub_manifest_reporter::{pem, store_work},
    sync_reader::{outgoing_generation, seal_to},
    sync_writer::{write_entry, Identity, SyncError, Views, SYNC_BUCKET},
};

fn absent(bindings: &HubBindings, target: &SyncRemovalTarget) -> bool {
    matches!(
        bindings.member(&format!("fed-computer:{}", target.fingerprint)),
        HubMember::Absent
    )
}

pub(super) async fn finish_removals(
    store: &Arc<EncryptedStore>,
    hub: &dyn Hub,
    views: &Views,
    identity: &Identity,
) -> Result<bool, SyncError> {
    let (Some(bindings), Some(pairings)) = (views.binding_view(), views.pairing_view()) else {
        return Ok(false);
    };
    let targets = {
        let store = Arc::clone(store);
        store_work(move || store.sync_removal_targets())
            .await
            .map_err(|_| SyncError::Other)?
    };
    let mut former_boxes = BTreeMap::<_, usize>::new();
    for target in &targets {
        *former_boxes.entry(target.box_id.clone()).or_default() += 1;
    }
    let mut again = false;
    for target in targets {
        if !views.current() {
            return Ok(true);
        }
        // The paired view may learn of a re-pair before the joined binding
        // watch catches up. Absence in the older join is not confirmation.
        if !absent(&bindings, &target)
            || pairings
                .devices
                .iter()
                .any(|(fp, _)| fp == &target.fingerprint)
        {
            continue;
        }
        if bindings.box_is_claimed(&target.box_id)
            || former_boxes[&target.box_id] != 1
            || target.box_id == hub.box_id()
        {
            let (store, views) = (Arc::clone(store), views.clone());
            store_work(move || {
                let mut hold = views.hold();
                store.record_sync_transport_condition(
                    &target.fingerprint,
                    &target.stream_key,
                    SyncTransportCondition::RemovalTargetUnavailable,
                    || hold.check(),
                )
            })
            .await
            .map_err(|_| SyncError::Other)?;
            continue;
        }
        again |= finish_one(store, hub, views, identity, Arc::new(target)).await?;
    }
    Ok(again)
}

async fn finish_one(
    store: &Arc<EncryptedStore>,
    hub: &dyn Hub,
    views: &Views,
    identity: &Identity,
    target: Arc<SyncRemovalTarget>,
) -> Result<bool, SyncError> {
    let own_box = hub.box_id();
    {
        let (store, target, views, own_box) = (
            Arc::clone(store),
            Arc::clone(&target),
            views.clone(),
            own_box.to_owned(),
        );
        let confirmed = store_work(move || {
            let mut hold = views.hold();
            store.confirm_sync_removal(&own_box, &target, || hold.check())
        })
        .await
        .map_err(|_| SyncError::Other)?;
        if !confirmed {
            return Ok(false);
        }
    }
    let Some(public) = target.public.as_ref() else {
        let store = Arc::clone(store);
        store_work(move || store.finish_sync_removal_end(&target, None))
            .await
            .map_err(|_| SyncError::Other)?;
        return Ok(true);
    };
    let name = format!("{own_box}.{}", target.box_id);
    let prior = hub.entry(SYNC_BUCKET, &name).await.map_err(SyncError::from)?;
    let observed = prior.as_ref().and_then(|entry| {
        outgoing_generation(
            own_box,
            (&target.box_id, public),
            &identity.fleet_key,
            entry,
        )
    });
    let generation = {
        let (store, target, views, own_box) = (
            Arc::clone(store),
            Arc::clone(&target),
            views.clone(),
            own_box.to_owned(),
        );
        store_work(move || {
            let mut hold = views.hold();
            store.reserve_sync_removal_end(&own_box, &target, observed, || hold.check())
        })
        .await
        .map_err(|_| SyncError::Other)?
    };
    let Some(generation) = generation else {
        return Ok(false);
    };
    let bytes = seal_to(
        (own_box, &identity.hybrid_id),
        (&target.box_id, public),
        generation,
        br#"{"kind":"ended"}"#,
        pem(&identity.signer.record).map_err(|_| SyncError::Other)?,
    )
    .map_err(|_| SyncError::Other)?;
    if !views.current() {
        return Ok(true);
    }
    write_entry(hub, &name, prior.as_ref(), bytes)
        .await
        .map_err(SyncError::from)?;
    let store = Arc::clone(store);
    store_work(move || store.finish_sync_removal_end(&target, Some(generation)))
        .await
        .map_err(|_| SyncError::Other)?;
    Ok(true)
}
