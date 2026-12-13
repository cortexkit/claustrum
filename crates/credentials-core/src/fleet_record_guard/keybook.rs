use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{DeviceKey, KeyBook};

use super::FleetRecordGuard;
use crate::store::fleet_records::{DeviceSnapshot, PeerKey};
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

impl FleetRecordGuard {
    /// Call only after both snapshots have validated. Reconcile them together so
    /// an unusable peer snapshot never makes device keys appear to be removed.
    pub fn reconcile_keybook(
        &self,
        store: &EncryptedStore,
        devices: &DeviceSnapshot,
        paired_boxes: &BTreeSet<String>,
        peer_versions: &[PeerKey],
        observed_at_ms: u64,
    ) -> Result<FleetKeyBook, StoreOpError> {
        let own = own_public_key(store)?;
        store.with_fleet_record_transaction(|tx| {
            let devices = tx.reconcile_devices(devices, observed_at_ms)?;
            tx.reconcile_peer_keys(peer_versions)?;
            let mut computers = BTreeMap::<_, Vec<_>>::new();
            for key in tx.peer_key_history()? {
                if key.box_id != self.machine && paired_boxes.contains(&key.box_id) {
                    computers
                        .entry(key.box_id)
                        .or_default()
                        .push(key.public_key);
                }
            }
            if let Some(own) = own {
                computers.insert(self.machine.clone(), vec![own]);
            }
            Ok(FleetKeyBook { devices, computers })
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
