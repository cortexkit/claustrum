use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{DeviceKey, KeyBook};

use super::FleetRecordGuard;
use crate::store::fleet_records::{
    DesktopKeyChange, DeviceSnapshot, FleetRecordTransaction, PeerKey,
};
use crate::{fleet::RECORD_KEY_ID, signing, CredentialKind, EncryptedStore, StoreOpError};

pub struct FleetKeyBook {
    devices: BTreeMap<String, DeviceKey>,
    computers: BTreeMap<String, Vec<[u8; 32]>>,
}

impl KeyBook for FleetKeyBook {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.devices.get(fingerprint).cloned()
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.computers.get(box_id).cloned().unwrap_or_default()
    }
}

/// Both Connected Devices replies must validate before either changes the store.
pub struct KeyBookSnapshot {
    pub devices: DeviceSnapshot,
    pub paired_boxes: BTreeSet<String>,
    pub peer_versions: Vec<PeerKey>,
    pub observed_at_ms: u64,
}

impl KeyBookSnapshot {
    pub fn reconcile(
        &self,
        store: &EncryptedStore,
        guard: &FleetRecordGuard,
    ) -> Result<FleetKeyBook, StoreOpError> {
        self.commit(store, Some(guard), |_| Ok(()))
            .map(|(_, keys)| keys)
    }

    /// Proof, registration, counted-key history and audit use the same snapshot
    /// and transaction. A proof mismatch still reconciles the successful read.
    pub fn change_desktop_key(
        &self,
        store: &EncryptedStore,
        guard: Option<&FleetRecordGuard>,
        change: DesktopKeyChange<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<(bool, FleetKeyBook), StoreOpError> {
        self.commit(store, guard, |tx| {
            tx.change_desktop_key(change, &self.devices, clock)
        })
    }

    fn commit<T>(
        &self,
        store: &EncryptedStore,
        guard: Option<&FleetRecordGuard>,
        change: impl FnOnce(&FleetRecordTransaction<'_, '_>) -> rusqlite::Result<T>,
    ) -> Result<(T, FleetKeyBook), StoreOpError> {
        let own = guard
            .map(|guard| own_public_key(store).map(|key| (guard, key)))
            .transpose()?;
        store.with_fleet_record_transaction(|tx| {
            let changed = change(tx)?;
            let devices = tx.reconcile_devices(&self.devices, self.observed_at_ms)?;
            tx.reconcile_peer_keys(&self.peer_versions)?;
            let mut computers = BTreeMap::<_, Vec<_>>::new();
            for key in tx.peer_key_history()? {
                if guard.is_none_or(|guard| key.box_id != guard.machine)
                    && self.paired_boxes.contains(&key.box_id)
                {
                    computers
                        .entry(key.box_id)
                        .or_default()
                        .push(key.public_key);
                }
            }
            if let Some((guard, current)) = own {
                let mut history = tx.own_key_history(&guard.machine)?;
                if let Some(current) = current.filter(|key| !history.contains(key)) {
                    history.push(current);
                }
                computers.insert(guard.machine.clone(), history);
            }
            Ok((changed, FleetKeyBook { devices, computers }))
        })
    }
}

fn own_public_key(store: &EncryptedStore) -> Result<Option<[u8; 32]>, StoreOpError> {
    let meta = match store.meta(RECORD_KEY_ID) {
        Ok(meta) => meta,
        Err(StoreOpError::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let bad_key = || StoreOpError::Store("unusable local fleet record key".into());
    let record = store
        .get_snapshot(RECORD_KEY_ID, &meta.incarnation.ok_or_else(bad_key)?)?
        .record;
    if record.kind != CredentialKind::SigningKey {
        return Err(bad_key());
    }
    let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| bad_key())?;
    signing::ed25519_public_bytes(pem)
        .map(Some)
        .map_err(|_| bad_key())
}
