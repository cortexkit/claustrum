use std::collections::BTreeSet;

use super::lifecycle::Callosum;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    agent_secret::{validate_approval_key, P256_APPROVAL_PUBLIC_KEY_BYTES},
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    fleet_record_guard::{FleetKeyBook, FleetRecordGuard, KeyBookSnapshot},
    store::fleet_records::{DeviceObservation, DeviceSnapshot, LocalDeviceObservation, PeerKey},
    EncryptedStore,
};
use serde::Deserialize;
use serde_json::Value;

pub(super) const DEVICES: &str = "callosum.paired_devices_read";
pub(super) const PEERS: &str = "callosum.peer_keys_read";

pub(super) async fn read(
    callosum: &Callosum,
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
) -> Option<FleetKeyBook> {
    read_snapshot(callosum)
        .await?
        .reconcile(store, guard)
        .inspect_err(|_| tracing::warn!("fleet KeyBook reconciliation failed"))
        .ok()
}

pub(super) async fn read_snapshot(callosum: &Callosum) -> Option<KeyBookSnapshot> {
    let (devices, peers) = tokio::join!(
        callosum.call(DEVICES, serde_json::json!({})),
        callosum.call(PEERS, serde_json::json!({})),
    );
    decode_snapshot(&devices?, &peers?, super::now_ms())
}

#[cfg(test)]
pub(super) fn reconcile(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    devices: &Value,
    peers: &Value,
    observed_at: u64,
) -> Option<FleetKeyBook> {
    decode_snapshot(devices, peers, observed_at)?
        .reconcile(store, guard)
        .ok()
}

fn decode_snapshot(devices: &Value, peers: &Value, observed_at_ms: u64) -> Option<KeyBookSnapshot> {
    let devices = decode_devices(devices)?;
    let (paired_boxes, peer_versions) = decode_peers(peers, observed_at_ms)?;
    Some(KeyBookSnapshot {
        devices,
        paired_boxes,
        peer_versions,
        observed_at_ms,
    })
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Source {
    #[serde(rename = "self")]
    SelfRegistered,
    Vouched,
}

#[derive(Deserialize)]
struct Approval {
    approval_key_fingerprint: String,
    approval_key_source: Source,
    vouched_by: Option<String>,
    fleet_records: bool,
    fleet_since_ms: Option<u64>,
}

impl Approval {
    fn valid(&self) -> bool {
        is_lower_hex_sha256(&self.approval_key_fingerprint)
            && self.vouched_by.as_ref().is_none_or(|by| !by.is_empty())
            && (self.source_is_vouched() || self.vouched_by.is_none())
            && match self.fleet_since_ms {
                Some(time) => self.fleet_records && i64::try_from(time).is_ok(),
                None => !self.fleet_records,
            }
    }

    fn source_is_vouched(&self) -> bool {
        self.approval_key_source == Source::Vouched
    }
}

fn refuse_or_list<'a>(body: &'a Value, list: &str) -> Option<&'a Vec<Value>> {
    if body.get("code").is_some() || body.get("error").is_some() {
        return None;
    }
    body.get(list)?.as_array()
}

fn decode_phone_key(encoded: &Value) -> Option<Vec<u8>> {
    let mut key = [0; P256_APPROVAL_PUBLIC_KEY_BYTES];
    let len = URL_SAFE_NO_PAD
        .decode_slice(encoded.as_str()?, &mut key)
        .ok()?;
    if len != key.len() {
        return None;
    }
    validate_approval_key(&key).ok()?;
    Some(key.to_vec())
}

pub(super) fn decode_devices(body: &Value) -> Option<DeviceSnapshot> {
    let rows = refuse_or_list(body, "devices")?;
    let mut identities = BTreeSet::new();
    let mut devices = Vec::new();
    for row in rows {
        let fingerprint = row.get("fingerprint")?.as_str()?;
        let pairing = row.get("pairing_id")?.as_str()?;
        let class = row.get("class")?.as_str()?;
        if !is_lower_hex_16_bytes(fingerprint)
            || !identities.insert(fingerprint)
            || pairing.is_empty()
            || !matches!(class, "computer" | "phone" | "app" | "sim" | "unknown")
        {
            return None;
        }
        if [
            "approval_key_fingerprint",
            "approval_key_source",
            "vouched_by",
            "fleet_records",
            "fleet_since_ms",
            "approval_public_key_b64url",
        ]
        .iter()
        .all(|member| row.get(member).is_none())
        {
            continue;
        }
        let approval = Approval::deserialize(row).ok()?;
        if !approval.valid()
            || !matches!(
                (class, approval.approval_key_source),
                ("phone", Source::SelfRegistered) | ("app", Source::Vouched)
            )
        {
            return None;
        }
        let approval_public_key = match row.get("approval_public_key_b64url") {
            Some(encoded) if class == "phone" => Some(decode_phone_key(encoded)?),
            Some(_) => return None,
            None => None,
        };
        if let Some(fleet_since_ms) = approval.fleet_since_ms {
            devices.push(DeviceObservation {
                device_fingerprint: fingerprint.into(),
                pairing_id: pairing.into(),
                approval_key_fingerprint: approval.approval_key_fingerprint,
                approval_public_key,
                fleet_records: approval.fleet_records,
                fleet_since_ms,
            });
        }
    }
    let self_app = if let Some(row) = body.get("self_app") {
        if row.get("approval_public_key_b64url").is_some() {
            return None;
        }
        let approval = Approval::deserialize(row).ok()?;
        if !approval.valid() || approval.approval_key_source != Source::SelfRegistered {
            return None;
        }
        Some(LocalDeviceObservation {
            approval_key_fingerprint: approval.approval_key_fingerprint,
            fleet_since_ms: approval.fleet_since_ms?,
        })
    } else {
        None
    };
    Some(DeviceSnapshot { devices, self_app })
}

#[derive(Deserialize)]
struct FleetRecordKey {
    #[serde(rename = "pub")]
    public_key: String,
    version: String,
}

fn decode_peers(body: &Value, observed_at: u64) -> Option<(BTreeSet<String>, Vec<PeerKey>)> {
    let mut fingerprints = BTreeSet::new();
    let mut boxes = BTreeSet::new();
    let mut versions = Vec::new();
    for row in refuse_or_list(body, "peers")? {
        let fingerprint = row.get("fingerprint")?.as_str()?;
        if !is_lower_hex_16_bytes(fingerprint) || !fingerprints.insert(fingerprint) {
            return None;
        }
        let class = row
            .get("class")
            .map(Value::as_str)
            .unwrap_or(Some("unknown"))?;
        if !matches!(class, "computer" | "phone" | "app" | "sim" | "unknown") {
            return None;
        }
        let Some(box_id) = row.get("machine_id") else {
            continue;
        };
        let box_id = box_id.as_str().filter(|id| is_lower_hex_16_bytes(id))?;
        if class != "computer" {
            continue;
        }
        if !boxes.insert(box_id.to_owned()) {
            return None;
        }
        if let Some(record) = row.get("key_record") {
            let kinds = record.get("keys")?.as_object()?;
            if let Some(key) = kinds.get("fleet_record_ed25519") {
                let key = FleetRecordKey::deserialize(key).ok()?;
                if key
                    .version
                    .parse::<u64>()
                    .ok()
                    .filter(|n| n.to_string() == key.version)
                    .is_none()
                    || !is_lower_hex_sha256(&key.public_key)
                {
                    return None;
                }
                let mut public_key = [0; 32];
                for (i, byte) in public_key.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&key.public_key[i * 2..i * 2 + 2], 16).ok()?;
                }
                versions.push(PeerKey {
                    box_id: box_id.into(),
                    public_key,
                    first_seen_at_ms: observed_at,
                });
            }
        }
    }
    Some((boxes, versions))
}
