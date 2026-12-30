use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{self as records, DeviceKey, KeyBook, Refusal, Signer};
use serde_json::Value;

use super::FleetRecordGuard;
use crate::store::fleet_records::{
    DesktopKeyChange, DeviceSnapshot, FleetRecordTransaction, LeftOut, PeerKey,
};
use crate::{
    agent_secret::validate_approval_key,
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    fleet::RECORD_KEY_ID,
    signing,
    store::sha256_hex_of_bytes,
    CredentialKind, EncryptedStore, StoreOpError,
};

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

/// Key rows of one readable watch snapshot. Invalid rows cannot borrow keys from another
/// row with the same identity, or from the vault's bookkeeping reads.
pub struct WatchedKeyRows {
    devices: BTreeMap<String, Vec<DeviceKey>>,
    computers: BTreeMap<String, Vec<[u8; 32]>>,
    named_computers: BTreeSet<String>,
    left_out: LeftOut,
}

impl WatchedKeyRows {
    pub fn decode(book: &Value, machine: &str) -> Option<Self> {
        let mut devices = BTreeMap::<String, Vec<DeviceKey>>::new();
        let mut computers = BTreeMap::<String, Vec<[u8; 32]>>::new();
        let mut named_computers = BTreeSet::new();
        let mut left_out = LeftOut::default();
        for row in book.get("devices")?.as_array()? {
            let id = row
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|id| is_lower_hex_sha256(id));
            if let Some((id, key)) = id.and_then(|id| decode_device(row, id).map(|key| (id, key))) {
                devices.entry(id.into()).or_default().push(key);
            } else {
                left_out.approval_keys.insert(id.map(Into::into));
            }
        }
        for row in book.get("computers")?.as_array()? {
            let id = row
                .get("box_id")
                .and_then(Value::as_str)
                .filter(|id| is_lower_hex_16_bytes(id));
            if let Some(id) = id {
                named_computers.insert(id.into());
            }
            if let Some((id, keys)) =
                id.and_then(|id| decode_computer(row, id == machine).map(|keys| (id, keys)))
            {
                computers.entry(id.into()).or_default().extend(keys);
            } else {
                left_out.computers.insert(id.map(Into::into));
            }
        }
        devices.retain(|id, _| !left_out.approval_keys.contains(&Some(id.clone())));
        computers.retain(|id, _| !left_out.computers.contains(&Some(id.clone())));
        for keys in computers.values_mut() {
            keys.sort_unstable();
            keys.dedup();
        }
        Some(Self {
            devices,
            computers,
            named_computers,
            left_out,
        })
    }

    pub fn record_left_out(&self, store: &EncryptedStore) -> Result<(), StoreOpError> {
        store.with_fleet_record_transaction(|tx| tx.set_left_out(&self.left_out))
    }

    pub fn verification_keys(&self, store: &EncryptedStore) -> Result<FleetKeyBook, StoreOpError> {
        store.with_fleet_record_read(|tx| self.keys_in(tx))
    }

    pub(super) fn keys_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
    ) -> rusqlite::Result<FleetKeyBook> {
        Ok(FleetKeyBook {
            devices: tx.narrow_watched_device_keys(&self.devices)?,
            computers: self.computers.clone(),
        })
    }

    /// A historical key can show why a signature is waiting for a key absent from the book.
    /// Only a key that the current book lists can verify a record.
    pub(super) fn verify(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        signer: Option<&Signer>,
        bytes: &[u8],
        context: records::Context<'_>,
    ) -> rusqlite::Result<Result<records::Verified, Refusal>> {
        let result = records::verify(bytes, &context);
        let (Err(Refusal::SignatureInvalid), Some(Signer::Computer { box_id })) = (&result, signer)
        else {
            return Ok(result);
        };
        if self.computers.get(box_id).is_none_or(Vec::is_empty) {
            return Ok(result);
        }
        let stored = tx.stored_computer_keys(box_id)?;
        if stored.is_empty() {
            return Ok(result);
        }
        let history = FleetKeyBook {
            devices: BTreeMap::new(),
            computers: BTreeMap::from([(box_id.clone(), stored)]),
        };
        let signed_with_stored_key = records::verify(
            bytes,
            &records::Context {
                keys: &history,
                ..context
            },
        )
        .is_ok();
        Ok(if signed_with_stored_key {
            Err(Refusal::SignerUnknown)
        } else {
            result
        })
    }

    pub(super) fn names(&self, signer: &Signer) -> bool {
        self.left_out.may_have_signed(signer)
            || match signer {
                Signer::Device { fingerprint } => self.devices.contains_key(fingerprint),
                Signer::Computer { box_id } => self.named_computers.contains(box_id),
                _ => false,
            }
    }
}

fn decode_device(row: &Value, id: &str) -> Option<DeviceKey> {
    let public_key = URL_SAFE_NO_PAD
        .decode(row.get("public_key_b64url")?.as_str()?)
        .ok()?;
    if validate_approval_key(&public_key).is_err() || sha256_hex_of_bytes(&public_key) != id {
        return None;
    }
    let registered_at_ms = row.get("registered_at_ms")?.as_u64()?;
    let removed_after = match row.get("removed_after") {
        None => None,
        Some(value) => Some(value.as_u64()?),
    };
    Some(DeviceKey {
        public_key,
        registered_at_ms,
        removed_after,
    })
}

fn decode_computer(row: &Value, own: bool) -> Option<Vec<[u8; 32]>> {
    let paired = match row.get("paired") {
        None => false,
        Some(value) => value.as_bool()?,
    };
    let mut keys = Vec::new();
    for key in row.get("public_keys_b64url")?.as_array()? {
        let key = URL_SAFE_NO_PAD
            .decode(key.as_str()?)
            .ok()?
            .try_into()
            .ok()?;
        if paired || own {
            keys.push(key);
        }
    }
    Some(keys)
}

/// Both Connected Devices replies must validate before either changes the store.
pub struct KeyBookSnapshot {
    pub devices: DeviceSnapshot,
    pub paired_boxes: BTreeSet<String>,
    pub peer_versions: Vec<PeerKey>,
    pub observed_at_ms: u64,
}

impl KeyBookSnapshot {
    /// Reconcile roster observations without supplying a record-verification book.
    pub fn reconcile_bookkeeping(&self, store: &EncryptedStore) -> Result<(), StoreOpError> {
        store.with_fleet_record_transaction(|tx| {
            tx.reconcile_devices(&self.devices, self.observed_at_ms)?;
            tx.reconcile_peer_keys(&self.peer_versions)
        })
    }

    pub fn change_desktop_key_bookkeeping(
        &self,
        store: &EncryptedStore,
        change: DesktopKeyChange<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<bool, StoreOpError> {
        store.with_fleet_record_transaction(|tx| {
            let proved = tx.change_desktop_key(change, &self.devices, clock)?;
            tx.reconcile_devices(&self.devices, self.observed_at_ms)?;
            tx.reconcile_peer_keys(&self.peer_versions)?;
            Ok(proved)
        })
    }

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
            tx.set_left_out(&self.devices.left_out)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn watched_key_rows_merge_duplicates_and_exclude_every_row_of_a_bad_identity() {
        let own = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let peer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let unpaired = "cccccccccccccccccccccccccccccccc";
        let bad = "dddddddddddddddddddddddddddddddd";
        let encoded = |byte: u8| URL_SAFE_NO_PAD.encode([byte; 32]);
        let device = |seed: u8, since: u64, until: u64| {
            let key = p256::ecdsa::SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
            let public = key.verifying_key().to_encoded_point(false);
            let bytes = public.as_bytes();
            json!({"fingerprint": sha256_hex_of_bytes(bytes), "public_key_b64url": URL_SAFE_NO_PAD.encode(bytes),
                "registered_at_ms": since, "removed_after": until})
        };
        let valid = device(3, 10, 20);
        let contradicted = device(4, 10, 20);
        let mut bad_key = contradicted.clone();
        bad_key["public_key_b64url"] = valid["public_key_b64url"].clone();
        let tap = device(5, 10, 20);
        let book = json!({"devices": [valid, device(3, 6, 22), contradicted, bad_key, null],
            "tap_devices": [tap], "computers": [
            {"box_id": own, "public_keys_b64url": [encoded(1)]},
            {"box_id": peer, "paired": true, "public_keys_b64url": [encoded(2)]},
            {"box_id": peer, "paired": true, "public_keys_b64url": [encoded(3)]},
            {"box_id": unpaired, "paired": false, "public_keys_b64url": [encoded(4)]},
            {"box_id": bad, "paired": true, "public_keys_b64url": [encoded(5)]},
            {"box_id": bad, "paired": "yes", "public_keys_b64url": [encoded(6)]}
        ]});
        let rows = WatchedKeyRows::decode(&book, own).unwrap();
        let (_dir, _, store) = super::super::tests::rig();
        let keys = rows.verification_keys(&store).unwrap();
        assert_eq!(keys.computer(own), [[1; 32]]);
        assert_eq!(keys.computer(peer), [[2; 32], [3; 32]]);
        assert!(keys.computer(unpaired).is_empty());
        assert!(keys.computer(bad).is_empty());
        assert_eq!(rows.left_out.computers, BTreeSet::from([Some(bad.into())]));
        let id = |index: usize| book["devices"][index]["fingerprint"].as_str().unwrap();
        let merged = keys.device(id(0)).unwrap();
        assert_eq!(
            (merged.registered_at_ms, merged.removed_after),
            (6, Some(22))
        );
        assert!(keys.device(id(2)).is_none());
        assert!(keys
            .device(book["tap_devices"][0]["fingerprint"].as_str().unwrap())
            .is_none());
        assert_eq!(
            rows.left_out.approval_keys,
            BTreeSet::from([None, Some(id(2).into())])
        );
    }

    #[test]
    fn own_apps_watch_period_before_removal_does_not_mask_repaired_device() {
        let (_dir, _, store) = super::super::tests::rig();
        let signer = p256::ecdsa::SigningKey::from_bytes((&[3; 32]).into()).unwrap();
        let public = signer.verifying_key().to_encoded_point(false);
        let fingerprint = sha256_hex_of_bytes(public.as_bytes());
        let machine = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let device = |start| {
            json!({"fingerprint": fingerprint,
            "public_key_b64url": URL_SAFE_NO_PAD.encode(public.as_bytes()),
            "registered_at_ms": start})
        };
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "INSERT INTO fleet_approver_key_removals VALUES (?1, ?2, 120, 150)",
                    rusqlite::params![fingerprint, public.as_bytes()],
                )
            })
            .unwrap();
        let mut own_app = device(120);
        own_app["box_id"] = json!(machine);
        let book = json!({"devices": [own_app, device(300)], "computers": []});
        let keys = WatchedKeyRows::decode(&book, machine)
            .unwrap()
            .verification_keys(&store)
            .unwrap();
        let key = keys.device(&fingerprint).unwrap();
        assert_eq!((key.registered_at_ms, key.removed_after), (300, Some(150)));
    }

    #[test]
    fn own_app_recording_keeps_one_period_while_the_paired_app_goes_and_returns() {
        let recorded: Value = serde_json::from_str(include_str!(
            "../../../credentials-module/tests/fixtures/callosum/own-app-key-v1/key-book.json"
        ))
        .unwrap();
        let (_dir, _, store) = super::super::tests::rig();
        let books = recorded["same_key_continuity"].as_array().unwrap();
        assert_eq!(books.len(), 2);
        for case in books {
            let book = &case["guard"];
            let id = book["devices"][0]["fingerprint"].as_str().unwrap();
            let keys = WatchedKeyRows::decode(book, book["box_id"].as_str().unwrap())
                .unwrap()
                .verification_keys(&store)
                .unwrap();
            let key = keys.device(id).unwrap();
            assert_eq!(
                (key.registered_at_ms, key.removed_after),
                (120, None),
                "{}",
                case["name"]
            );
        }
    }
}
