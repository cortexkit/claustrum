//! Requester-side Approvals records. The library reads the signed statement and envelope.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::{
    agent_secret::{validate_approval_key, P256_APPROVAL_PUBLIC_KEY_BYTES},
    federation::is_lower_hex_16_bytes,
    recovery_transfer::{
        decode_card_statement, offer_display_ids, transfer_card, verify_approval, AnswerAt,
        ApprovalSigner, Endpoint, RefusalCode, Statement, MAX_TRANSFER_CARD_ID_BYTES,
    },
    store::{approver_key::HeldApproverKey, RecoveryTransferWithdrawal},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::giving::RequestKey;
use crate::operator_admission::valid_remove_summary;

pub(super) fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) const KIND: &str = "vault_recovery_transfer";
pub(super) const FEATURES: [&str; 2] = ["vault-recovery-transfer", "served-time"];
pub(super) const CARD_CAPABILITIES: [&str; 2] = ["vault-recovery-transfer/v1", "served-time/v1"];
pub(super) const GET_BY_KEY_CAPABILITY: &str = "consent-get-by-key/v1";

pub(super) fn giving_question(sender: &Endpoint, receiver: &Endpoint) -> Option<String> {
    let (own, other) = offer_display_ids(&sender.computer, &receiver.computer)?;
    giving_question_text(own, other, &receiver.name)
}

pub(super) fn giving_question_text(own: &str, other: &str, receiver_name: &str) -> Option<String> {
    let name: String = receiver_name
        .chars()
        .filter(|ch| {
            let mut bytes = [0; 4];
            valid_remove_summary(ch.encode_utf8(&mut bytes))
        })
        .collect();
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let question = |name: &str| {
        if own.len() > 8 {
            format!("Give the recovery key to {name} ({other}) from {own}?")
        } else {
            format!("Give the recovery key to {name} ({other})?")
        }
    };
    let full = question(name);
    if valid_remove_summary(&full) {
        return Some(full);
    }
    name.char_indices()
        .rev()
        .take_while(|(end, _)| *end != 0)
        .find_map(|(end, _)| {
            let trimmed = question(&format!("{}…", name[..end].trim_end()));
            valid_remove_summary(&trimmed).then_some(trimmed)
        })
}

// THRESHOLD: Approvals accepts at most this many phone route fingerprints in a feature query.
const MAX_TRANSFER_PHONE_DEVICES: usize = 32;

#[derive(Clone, Eq, PartialEq)]
struct Phone {
    pairing: String,
    attestation: String,
    key: [u8; P256_APPROVAL_PUBLIC_KEY_BYTES],
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Signers {
    phones: BTreeMap<String, Phone>,
    desktop: Option<HeldApproverKey>,
}

fn decode_phone(row: &Value) -> Option<Phone> {
    if row["class"] != "phone"
        || row["approval_key_source"] != "self"
        || row["direct_pairing"].as_bool() != Some(true)
        || row
            .get("approval_key_form")
            .is_some_and(|form| form != "p256_sec1")
    {
        return None;
    }
    let attestation = row["attested_by"].as_str()?;
    if !matches!(attestation, "app_attest" | "android_key") {
        return None;
    }
    let pairing = row["pairing_id"].as_str()?.to_owned();
    if pairing.is_empty() {
        return None;
    }
    let mut key = [0; P256_APPROVAL_PUBLIC_KEY_BYTES];
    let encoded = row["approval_public_key_b64url"].as_str()?;
    if URL_SAFE_NO_PAD.decode_slice(encoded, &mut key).ok()? != key.len()
        || URL_SAFE_NO_PAD.encode(key) != encoded
        || validate_approval_key(&key).is_err()
        || row["approval_key_fingerprint"].as_str()? != sha256(&key)
    {
        return None;
    }
    Some(Phone {
        pairing,
        attestation: attestation.to_owned(),
        key,
    })
}

impl Signers {
    pub(super) fn desktop_fingerprint(&self) -> Option<&str> {
        self.desktop.as_ref().map(|key| key.fingerprint.as_str())
    }

    /// Do not combine proof across rows, even if those rows name the same device.
    pub(super) fn from_roster(body: &Value, desktop: Option<HeldApproverKey>) -> Option<Self> {
        if body.get("error").is_some() || body.get("code").is_some() {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut phones = BTreeMap::new();
        for row in body.get("devices")?.as_array()? {
            let id = row.get("fingerprint")?.as_str()?;
            if !is_lower_hex_16_bytes(id) || !seen.insert(id) {
                return None;
            }
            if let Some(phone) = decode_phone(row) {
                phones.insert(id.to_owned(), phone);
            }
        }
        Some(Self {
            phones,
            desktop: desktop.filter(|key| {
                key.registered
                    && key.public_key.len() == P256_APPROVAL_PUBLIC_KEY_BYTES
                    && validate_approval_key(&key.public_key).is_ok()
                    && key.fingerprint == sha256(&key.public_key)
            }),
        })
    }

    pub(super) fn intersect(&self, current: &Self) -> Self {
        Self {
            phones: self
                .phones
                .iter()
                .filter(|(id, phone)| current.phones.get(*id) == Some(*phone))
                .map(|(id, phone)| (id.clone(), phone.clone()))
                .collect(),
            desktop: self
                .desktop
                .clone()
                .filter(|key| current.desktop.as_ref() == Some(key)),
        }
    }

    pub(super) fn feature_question(&self) -> Result<Value, RefusalCode> {
        if (self.phones.is_empty() && self.desktop.is_none())
            || self.phones.len() > MAX_TRANSFER_PHONE_DEVICES
        {
            return Err(RefusalCode::TransferNoReader);
        }
        let mut params = json!({"features": FEATURES, "local_desktop": self.desktop.is_some()});
        if !self.phones.is_empty() {
            params["devices"] = json!(self.phones.keys().collect::<Vec<_>>());
        }
        Ok(params)
    }

    pub(super) fn answer_at(&self, body: &Value) -> Result<AnswerAt, RefusalCode> {
        let apps = body
            .get("apps")
            .and_then(Value::as_array)
            .ok_or(RefusalCode::TransferApprovalsUnavailable)?;
        let mut at = AnswerAt {
            phone: false,
            local_desktop: false,
        };
        for app in apps {
            let lacks = app
                .get("lacks")
                .and_then(Value::as_array)
                .ok_or(RefusalCode::TransferApprovalsUnavailable)?;
            if lacks.iter().any(|entry| !entry.is_string()) {
                return Err(RefusalCode::TransferApprovalsUnavailable);
            }
            if lacks.is_empty() {
                match app.get("kind").and_then(Value::as_str) {
                    Some("phone") if !self.phones.is_empty() => at.phone = true,
                    Some("desktop") if self.desktop.is_some() => at.local_desktop = true,
                    _ => {}
                }
            }
        }
        if !(at.phone || at.local_desktop) {
            return Err(RefusalCode::TransferNoReader);
        }
        Ok(at)
    }

    pub(super) fn filing(&self, statement: &Statement) -> Payload {
        Payload {
            statement_b64url: URL_SAFE_NO_PAD.encode(statement.bytes()),
            eligible_devices: self.phones.keys().cloned().collect(),
            local_desktop: self.desktop.is_some(),
        }
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Payload {
    pub(super) statement_b64url: String,
    eligible_devices: Vec<String>,
    local_desktop: bool,
}

impl Payload {
    pub(super) fn request(&self, key: &RequestKey) -> Value {
        json!({"kind": KIND, "dedup_key": key.id, "vault_recovery_transfer": self})
    }
}

pub(super) fn card_id(value: &Value) -> Option<&str> {
    value
        .get("elicitation_id")?
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= MAX_TRANSFER_CARD_ID_BYTES)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum State {
    Pending,
    Answered,
    Withdrawn,
    Expired,
}

pub(super) struct Record<'a> {
    pub(super) id: &'a str,
    pub(super) state: State,
    value: &'a Value,
}

impl<'a> Record<'a> {
    fn read(value: &'a Value, request_id: &str, expected_id: Option<&str>) -> Option<Self> {
        if value.get("error").is_some()
            || value.get("code").is_some()
            || value["kind"] != KIND
            || value["dedup_key"] != request_id
        {
            return None;
        }
        let id = card_id(value)?;
        if expected_id.is_some_and(|expected| id != expected) {
            return None;
        }
        let state = match value["state"].as_str()? {
            "pending" => State::Pending,
            "answered" => State::Answered,
            "withdrawn" => State::Withdrawn,
            "expired" => State::Expired,
            _ => return None,
        };
        Some(Self { id, state, value })
    }

    pub(super) fn live(
        value: &'a Value,
        key: &RequestKey,
        expected_id: Option<&str>,
        statement: &Statement,
        payload: &Payload,
    ) -> Option<Self> {
        let record = Self::read(value, &key.id, expected_id)?;
        let card = transfer_card(statement)?;
        let created = value["created_at_ms"].as_u64()?;
        let end = value["expires_at_ms"].as_u64()?;
        if card.request_id != key.id
            || card.request_sha256 != key.digest
            || created < card.issued_at_ms
            || created >= end
            || end != card.expires_at_ms
            || &Payload::deserialize(value.get(KIND)?).ok()? != payload
        {
            return None;
        }
        if record.state == State::Pending
            && [
                "answered_at_ms",
                "answered_choice_id",
                "answered_route",
                "envelope_b64url",
                "signature_b64url",
            ]
            .iter()
            .any(|field| value.get(field).is_some())
        {
            return None;
        }
        if record.state == State::Answered {
            let at = value["answered_at_ms"].as_u64()?;
            if !(created..end).contains(&at) {
                return None;
            }
        }
        Some(record)
    }

    pub(super) fn orphan(
        value: &'a Value,
        obligation: &RecoveryTransferWithdrawal,
        expected_id: Option<&str>,
    ) -> Option<Self> {
        let record = Self::read(value, &obligation.request_id, expected_id)?;
        let statement = decode_card_statement(value[KIND]["statement_b64url"].as_str()?).ok()?;
        let card = transfer_card(&statement)?;
        (card.request_id == obligation.request_id
            && card.request_sha256 == obligation.request_sha256)
            .then_some(record)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AnsweredRoute {
    Phone { device: String, build: PhoneBuild },
    LocalDesktop {},
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum PhoneBuild {
    Production,
}

#[derive(Clone)]
pub(super) struct DesktopProof {
    pub(super) envelope_b64url: String,
    pub(super) fingerprint: String,
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct VerifiedAllow {
    pub(super) envelope_b64url: String,
    pub(super) signature_b64url: String,
    pub(super) route: AnsweredRoute,
    pub(super) fingerprint: String,
}

pub(super) enum Decision {
    Allow(VerifiedAllow),
    Decline,
    Withdrawn,
    Expired,
}

impl Record<'_> {
    pub(super) fn verify(
        &self,
        statement: &Statement,
        filed: &Payload,
        live: &Signers,
        proof: Option<&DesktopProof>,
        now_ms: u64,
    ) -> Result<Option<Decision>, RefusalCode> {
        let invalid = RefusalCode::TransferApprovalInvalid;
        match self.state {
            State::Pending => return Ok(None),
            State::Withdrawn => return Ok(Some(Decision::Withdrawn)),
            State::Expired => return Ok(Some(Decision::Expired)),
            State::Answered => {}
        }
        let route =
            AnsweredRoute::deserialize(&self.value["answered_route"]).map_err(|_| invalid)?;
        let signer = match &route {
            AnsweredRoute::Phone { device, .. } if filed.eligible_devices.contains(device) => {
                ApprovalSigner::Phone {
                    route_fingerprint: device,
                    public_key: &live.phones.get(device).ok_or(invalid)?.key,
                }
            }
            AnsweredRoute::LocalDesktop {} if filed.local_desktop => ApprovalSigner::LocalDesktop {
                public_key: &live.desktop.as_ref().ok_or(invalid)?.public_key,
            },
            _ => return Err(invalid),
        };
        match self.value["answered_choice_id"].as_str() {
            Some("decline")
                if self.value.get("envelope_b64url").is_none()
                    && self.value.get("signature_b64url").is_none() =>
            {
                Ok(Some(Decision::Decline))
            }
            Some("allow") => {
                let envelope = self.value["envelope_b64url"].as_str().ok_or(invalid)?;
                let signature = self.value["signature_b64url"].as_str().ok_or(invalid)?;
                let fingerprint = verify_approval(statement, envelope, signature, signer, now_ms)
                    .map_err(|_| invalid)?;
                if matches!(route, AnsweredRoute::LocalDesktop {})
                    && !proof.is_some_and(|proof| {
                        proof.envelope_b64url == envelope && proof.fingerprint == fingerprint
                    })
                {
                    return Err(invalid);
                }
                Ok(Some(Decision::Allow(VerifiedAllow {
                    envelope_b64url: envelope.to_owned(),
                    signature_b64url: signature.to_owned(),
                    route,
                    fingerprint,
                })))
            }
            _ => Err(invalid),
        }
    }
}
