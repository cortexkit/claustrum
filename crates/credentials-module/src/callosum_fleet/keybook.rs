use std::collections::BTreeSet;

use super::lifecycle::Callosum;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    agent_secret::{
        validate_approval_key, P256_APPROVAL_PUBLIC_KEY_BYTES, RSA_APPROVAL_PUBLIC_KEY_BYTES,
    },
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    fleet_record_guard::{FleetKeyBook, FleetRecordGuard, KeyBookSnapshot},
    store::fleet_records::{DeviceObservation, DeviceSnapshot, LocalDeviceObservation, PeerKey},
    EncryptedStore,
};
use ring::digest::{digest, SHA256};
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
    let devices = decode_devices(devices)?.fleet_snapshot;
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ApprovalKeyForm {
    P256Sec1,
    Rsa2048Spki,
}

impl ApprovalKeyForm {
    fn key_len(self) -> usize {
        match self {
            Self::P256Sec1 => P256_APPROVAL_PUBLIC_KEY_BYTES,
            Self::Rsa2048Spki => RSA_APPROVAL_PUBLIC_KEY_BYTES,
        }
    }
}

// Paired desktop keys are retained for permission verification in a later build.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct PairedDesktopApproval {
    pub(super) device_fingerprint: String,
    pub(super) pairing_id: String,
    pub(super) approval_key_fingerprint: String,
    pub(super) form: ApprovalKeyForm,
    pub(super) public_key: Vec<u8>,
    pub(super) fleet_records: bool,
    pub(super) fleet_since_ms: Option<u64>,
}

pub(super) struct DecodedDevices {
    pub(super) fleet_snapshot: DeviceSnapshot,
    // Keep desktop keys out of the phone consent key path, even when the row also feeds a
    // DeviceObservation (it has `fleet_since_ms`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) desktop_approvals: Vec<PairedDesktopApproval>,
}

const APPROVAL_KEY_FORM: &str = "approval_key_form";
const APPROVAL_PUBLIC_KEY: &str = "approval_public_key_b64url";

fn decode_desktop_key(
    row: &Value,
    approval_key_fingerprint: &str,
) -> Option<Option<(ApprovalKeyForm, Vec<u8>)>> {
    let (form, encoded) = match (row.get(APPROVAL_KEY_FORM), row.get(APPROVAL_PUBLIC_KEY)) {
        (None, None) => return Some(None),
        (Some(form), Some(encoded)) => (ApprovalKeyForm::deserialize(form).ok()?, encoded),
        _ => return None,
    };
    let mut buffer = [0; RSA_APPROVAL_PUBLIC_KEY_BYTES];
    let len = URL_SAFE_NO_PAD
        .decode_slice(encoded.as_str()?, &mut buffer)
        .ok()?;
    let key = &buffer[..len];
    if len != form.key_len() {
        return None;
    }
    validate_approval_key(key).ok()?;
    let fingerprint: String = digest(&SHA256, key)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if approval_key_fingerprint != fingerprint {
        return None;
    }
    Some(Some((form, key.to_vec())))
}

pub(super) fn decode_devices(body: &Value) -> Option<DecodedDevices> {
    let rows = refuse_or_list(body, "devices")?;
    let mut identities = BTreeSet::new();
    let mut devices = Vec::new();
    let mut desktop_approvals = Vec::new();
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
            APPROVAL_PUBLIC_KEY,
            APPROVAL_KEY_FORM,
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
        // Desktop rows advertise both form and strict key bytes, or neither in older replies.
        // Phones still use the same P-256 consent key, with or without a form tag.
        let approval_public_key = if class == "phone" {
            let encoded = row.get(APPROVAL_PUBLIC_KEY);
            if let Some(form) = row.get(APPROVAL_KEY_FORM) {
                if form.as_str() != Some("p256_sec1") || encoded.is_none() {
                    return None;
                }
            }
            match encoded {
                Some(encoded) => Some(decode_phone_key(encoded)?),
                None => None,
            }
        } else {
            if let Some((form, public_key)) =
                decode_desktop_key(row, &approval.approval_key_fingerprint)?
            {
                desktop_approvals.push(PairedDesktopApproval {
                    device_fingerprint: fingerprint.into(),
                    pairing_id: pairing.into(),
                    approval_key_fingerprint: approval.approval_key_fingerprint.clone(),
                    form,
                    public_key,
                    fleet_records: approval.fleet_records,
                    fleet_since_ms: approval.fleet_since_ms,
                });
            }
            None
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
        let approval = Approval::deserialize(row).ok()?;
        if !approval.valid() || approval.approval_key_source != Source::SelfRegistered {
            return None;
        }
        // Validate the self_app entry without replacing the vault's own registered key.
        let _ = decode_desktop_key(row, &approval.approval_key_fingerprint)?;
        Some(LocalDeviceObservation {
            approval_key_fingerprint: approval.approval_key_fingerprint,
            fleet_since_ms: approval.fleet_since_ms?,
        })
    } else {
        None
    };
    Some(DecodedDevices {
        fleet_snapshot: DeviceSnapshot { devices, self_app },
        desktop_approvals,
    })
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
