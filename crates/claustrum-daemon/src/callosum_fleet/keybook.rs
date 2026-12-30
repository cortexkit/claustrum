use std::collections::{BTreeMap, BTreeSet};

use super::lifecycle::Callosum;
use crate::federation::decode_removed_from_account;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
#[cfg(test)]
use credentials_core::fleet_record_guard::{FleetKeyBook, FleetRecordGuard};
use credentials_core::{
    agent_secret::{
        validate_approval_key, P256_APPROVAL_PUBLIC_KEY_BYTES, RSA_APPROVAL_PUBLIC_KEY_BYTES,
    },
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    fleet_record_guard::KeyBookSnapshot,
    store::fleet_records::{
        DeviceObservation, DeviceSnapshot, LeftOut, LocalDeviceObservation, OwnAppObservation,
        PeerKey,
    },
    EncryptedStore,
};
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::Value;

pub(super) const DEVICES: &str = "callosum.paired_devices_read";
pub(super) const PEERS: &str = "callosum.peer_keys_read";
pub(super) const WATCH: &str = "callosum.fleet_keybook_watch";

pub(super) async fn reconcile_bookkeeping(callosum: &Callosum, store: &EncryptedStore) {
    if let Some(snapshot) = read_snapshot(callosum).await {
        let _ = snapshot.reconcile_bookkeeping(store)
            .inspect_err(|_| tracing::warn!(target: "ck_claustrum::callosum_fleet::keybook", "fleet KeyBook reconciliation failed"));
    }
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
    let mut devices = decode_devices(devices)?;
    let (paired_boxes, peer_versions) = decode_peers(peers, observed_at_ms, &mut devices.left_out)?;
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

/// Whether this version knows what a device of this class may sign. Connected Devices can list a
/// class that is newer than this vault. Only that device is left out then: its signatures don't
/// count, and the other rows do. `LeftOut` says what else follows.
fn known_class(class: &str) -> bool {
    matches!(class, "computer" | "phone" | "app" | "sim" | "unknown")
}

const APPROVAL_KEY_FINGERPRINT: &str = "approval_key_fingerprint";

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

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalKeyForm {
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

const APPROVAL_KEY_FORM: &str = "approval_key_form";
const APPROVAL_PUBLIC_KEY: &str = "approval_public_key_b64url";

fn matches_approval_fingerprint(key: &[u8], fingerprint: &str) -> bool {
    let actual: String = digest(&SHA256, key)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    actual == fingerprint
}

fn decode_desktop_key(row: &Value, approval_key_fingerprint: &str) -> Option<Option<Vec<u8>>> {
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
    if !matches_approval_fingerprint(key, approval_key_fingerprint) {
        return None;
    }
    // The fleet-record verifier selects the algorithm by the validated key length.
    Some(Some(key.to_vec()))
}

#[derive(Deserialize)]
struct OwnApp<'a> {
    computer: &'a str,
    pairing_id: &'a str,
    approval_key_fingerprint: &'a str,
    approval_public_key_b64url: &'a str,
    approval_key_form: &'a str,
    fleet_records: bool,
    fleet_since_ms: u64,
}

fn decode_own_apps(
    body: &Value,
    computers: &BTreeSet<(&str, &str)>,
    left_out: &mut LeftOut,
) -> Option<Vec<OwnAppObservation>> {
    let Some(rows) = body.get("own_apps") else {
        return Some(Vec::new());
    };
    let mut apps = Vec::new();
    for row in rows.as_array()? {
        let app = OwnApp::deserialize(row).ok()?;
        if !is_lower_hex_16_bytes(app.computer)
            || app.pairing_id.is_empty()
            || !app.fleet_records
            || i64::try_from(app.fleet_since_ms).is_err()
            || app.approval_key_form.is_empty()
        {
            return None;
        }
        let key = URL_SAFE_NO_PAD
            .decode(app.approval_public_key_b64url)
            .ok()?;
        if key.is_empty() || !matches_approval_fingerprint(&key, app.approval_key_fingerprint) {
            return None;
        }
        let form = ApprovalKeyForm::deserialize(row.get(APPROVAL_KEY_FORM)?).ok();
        if let Some(form) = form {
            if key.len() != form.key_len() || validate_approval_key(&key).is_err() {
                return None;
            }
        }
        if !computers.contains(&(app.computer, app.pairing_id)) {
            continue;
        }
        if form.is_none() {
            left_out
                .approval_keys
                .insert(Some(app.approval_key_fingerprint.into()));
            continue;
        }
        apps.push(OwnAppObservation {
            approval_key_fingerprint: app.approval_key_fingerprint.into(),
            approval_public_key: key,
            fleet_since_ms: app.fleet_since_ms,
        });
    }
    Some(apps)
}

pub(super) fn decode_devices(body: &Value) -> Option<DeviceSnapshot> {
    let rows = refuse_or_list(body, "devices")?;
    let removed_from_account = decode_removed_from_account(body)?;
    let mut identities = BTreeSet::new();
    let mut computers = BTreeSet::new();
    let mut devices = Vec::new();
    let mut left_out = LeftOut::default();
    for row in rows {
        let fingerprint = row.get("fingerprint")?.as_str()?;
        let pairing = row.get("pairing_id")?.as_str()?;
        let class = row.get("class")?.as_str()?;
        if !is_lower_hex_16_bytes(fingerprint)
            || !identities.insert(fingerprint)
            || pairing.is_empty()
        {
            return None;
        }
        if class == "computer" {
            computers.insert((fingerprint, pairing));
        }
        if [
            APPROVAL_KEY_FINGERPRINT,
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
        if !known_class(class) {
            let key = row.get(APPROVAL_KEY_FINGERPRINT).and_then(Value::as_str);
            left_out
                .approval_keys
                .insert(key.filter(|key| is_lower_hex_sha256(key)).map(Into::into));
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
            decode_desktop_key(row, &approval.approval_key_fingerprint)?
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
    Some(DeviceSnapshot {
        devices,
        own_apps: decode_own_apps(body, &computers, &mut left_out)?,
        self_app,
        removed_from_account,
        left_out,
    })
}

#[derive(Deserialize)]
struct FleetRecordKey {
    #[serde(rename = "pub")]
    public_key: String,
    version: String,
}

impl FleetRecordKey {
    fn decode(value: &Value) -> Option<(u64, [u8; 32])> {
        let key = Self::deserialize(value).ok()?;
        let version = key
            .version
            .parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == key.version)?;
        if !is_lower_hex_sha256(&key.public_key) {
            return None;
        }
        let mut public = [0; 32];
        for (i, byte) in public.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key.public_key[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some((version, public))
    }
}

/// Current key announcements only. The caller must still join them to the live pairing.
pub(crate) fn bound_record_keys(body: &Value) -> Option<BTreeMap<&str, (u64, [u8; 32])>> {
    let mut keys = BTreeMap::new();
    for row in refuse_or_list(body, "peers")? {
        if row.get("class").and_then(Value::as_str) != Some("computer") {
            continue;
        }
        if let Some(key) = row.pointer("/key_record/keys/fleet_record_ed25519") {
            let fp = row
                .get("fingerprint")?
                .as_str()
                .filter(|fp| is_lower_hex_16_bytes(fp))?;
            if keys.insert(fp, FleetRecordKey::decode(key)?).is_some() {
                return None;
            }
        }
    }
    Some(keys)
}

fn decode_peers(
    body: &Value,
    observed_at: u64,
    left_out: &mut LeftOut,
) -> Option<(BTreeSet<String>, Vec<PeerKey>)> {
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
        let Some(box_id) = row.get("machine_id") else {
            continue;
        };
        let box_id = box_id.as_str().filter(|id| is_lower_hex_16_bytes(id));
        if !known_class(class) {
            left_out.computers.insert(box_id.map(Into::into));
            continue;
        }
        let box_id = box_id?;
        if class != "computer" {
            continue;
        }
        if !boxes.insert(box_id.to_owned()) {
            return None;
        }
        if let Some(record) = row.get("key_record") {
            let kinds = record.get("keys")?.as_object()?;
            if let Some(key) = kinds.get("fleet_record_ed25519") {
                let (_, public_key) = FleetRecordKey::decode(key)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FIRST: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
    const SECOND: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
    const THIRD: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";

    fn device(fingerprint: &str, class: &str, key: &str) -> Value {
        json!({"fingerprint": fingerprint, "pairing_id": "pairing", "class": class,
            "approval_key_fingerprint": key, "approval_key_source": "self",
            "fleet_records": true, "fleet_since_ms": 5})
    }

    fn peer(fingerprint: &str, class: &str, machine: Value) -> Value {
        json!({"fingerprint": fingerprint, "class": class, "machine_id": machine,
            "key_record": {"keys": {"fleet_record_ed25519":
                {"pub": "0d".repeat(32), "version": "1"}}}})
    }

    /// Connected Devices lists a class that is newer than this vault. The rest of the key book
    /// stays usable, and the vault knows who is missing from it.
    #[test]
    fn a_device_of_an_unknown_class_is_left_out_alone() {
        let key = "0e".repeat(32);
        let devices = json!({"devices": [
            device(FIRST, "phone", &"0f".repeat(32)),
            device(SECOND, "tablet", &key),
            // It has members that this version can't read.
            {"fingerprint": THIRD, "pairing_id": "pairing", "class": "watch",
             "approval_key_fingerprint": {"new": "form"}, "vouched_by": 7},
        ]});
        let peers = json!({"peers": [
            peer(FIRST, "computer", json!(FIRST)),
            peer(SECOND, "server", json!(SECOND)),
            peer(THIRD, "server", json!({"new": "form"})),
        ]});
        let book = decode_snapshot(&devices, &peers, 9).unwrap();
        assert_eq!(book.devices.devices.len(), 1);
        assert_eq!(book.devices.devices[0].device_fingerprint, FIRST);
        assert_eq!(book.paired_boxes, BTreeSet::from([FIRST.to_owned()]));
        assert_eq!(book.peer_versions.len(), 1);
        assert_eq!(book.peer_versions[0].box_id, FIRST);
        assert_eq!(
            book.devices.left_out,
            LeftOut {
                computers: BTreeSet::from([None, Some(SECOND.to_owned())]),
                approval_keys: BTreeSet::from([None, Some(key)]),
            }
        );
    }

    /// Without a key and without a machine id it can't have signed anything.
    #[test]
    fn an_unknown_class_without_a_key_isnt_noted() {
        let devices = json!({"devices": [
            {"fingerprint": FIRST, "pairing_id": "pairing", "class": "tablet"}]});
        let peers = json!({"peers": [{"fingerprint": FIRST, "class": "tablet"}]});
        let book = decode_snapshot(&devices, &peers, 9).unwrap();
        assert_eq!(book.devices.left_out, LeftOut::default());
    }

    /// Only a class is allowed to be new. What a row of a known class says must be right, and
    /// every row must name its device and pairing.
    #[test]
    fn a_wrong_row_still_refuses_the_whole_reply() {
        let key = "0e".repeat(32);
        let good = device(FIRST, "phone", &key);
        let none = json!({"peers": []});
        for bad in [
            device(FIRST, "tablet", &key),
            device("short", "tablet", &key),
            device(SECOND, "computer", &key),
            json!({"fingerprint": SECOND, "class": "tablet"}),
            json!({"fingerprint": SECOND, "pairing_id": "pairing", "class": 3}),
        ] {
            let devices = json!({"devices": [good, bad]});
            assert!(decode_snapshot(&devices, &none, 9).is_none(), "{bad}");
        }
        let devices = json!({"devices": [good]});
        for bad in [
            peer(FIRST, "server", json!(SECOND)),
            peer(SECOND, "computer", json!("short")),
        ] {
            let peers = json!({"peers": [peer(FIRST, "computer", json!(FIRST)), bad]});
            assert!(decode_snapshot(&devices, &peers, 9).is_none(), "{bad}");
        }
    }

    #[test]
    fn own_apps_require_a_matching_computer_and_pairing_but_never_become_devices() {
        let key = p256::ecdsa::SigningKey::from_bytes((&[7; 32]).into()).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        let bytes = public.as_bytes();
        let fingerprint = digest(&SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let computer = json!({"fingerprint": FIRST, "class": "computer", "pairing_id": "pairing"});
        let app = json!({"computer": FIRST, "pairing_id": "pairing", "approval_key_fingerprint": fingerprint,
            "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(bytes), "approval_key_form": "p256_sec1",
            "fleet_records": true, "fleet_since_ms": 120});
        for body in [
            json!({"devices": [computer]}),
            json!({"devices": [computer], "own_apps": []}),
        ] {
            assert!(decode_devices(&body).unwrap().own_apps.is_empty());
        }
        let mut body = json!({"devices": [computer], "own_apps": [app, app]});
        let parsed = decode_devices(&body).unwrap();
        assert!(parsed.devices.is_empty());
        assert_eq!(parsed.own_apps.len(), 2);
        assert_eq!(parsed.own_apps[0].approval_public_key, bytes);

        body["own_apps"][0]["approval_key_form"] = json!("future_key");
        let parsed = decode_devices(&body).unwrap();
        assert_eq!(parsed.own_apps.len(), 1);
        assert!(parsed.left_out.approval_keys.contains(&Some(fingerprint)));
        body["devices"][0]["pairing_id"] = json!("other");
        let parsed = decode_devices(&body).unwrap();
        assert!(parsed.own_apps.is_empty());
        assert_eq!(parsed.left_out, LeftOut::default());

        for (field, invalid) in [
            ("approval_public_key_b64url", json!("bad=")),
            ("approval_key_fingerprint", json!("00".repeat(32))),
            ("approval_key_form", Value::Null),
            ("fleet_records", json!(false)),
            ("fleet_since_ms", json!(-1)),
        ] {
            let mut bad = app.clone();
            bad[field] = invalid;
            assert!(
                decode_devices(&json!({"devices": [computer], "own_apps": [app, bad]})).is_none(),
                "{field}"
            );
        }
        let mut bad = app.clone();
        bad.as_object_mut()
            .unwrap()
            .remove("approval_public_key_b64url");
        assert!(decode_devices(&json!({"devices": [computer], "own_apps": [bad]})).is_none());
        assert!(decode_devices(&json!({"devices": [computer], "own_apps": null})).is_none());
    }
}
