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
    store::RecoveryTransferWithdrawal,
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
const LOCAL_FEATURE: &str = "vault-recovery-transfer-local";
pub(super) const CARD_CAPABILITIES: [&str; 2] = ["vault-recovery-transfer/v1", "served-time/v1"];
pub(super) const GET_BY_KEY_CAPABILITY: &str = "consent-get-by-key/v1";

pub(super) fn giving_question(sender: &Endpoint, receiver: &Endpoint) -> Option<String> {
    let (own, other) = offer_display_ids(&sender.computer, &receiver.computer)?;
    giving_question_text(own, other, &receiver.name)
}

pub(super) fn giving_question_text(own: &str, other: &str, receiver_name: &str) -> Option<String> {
    fit_question(receiver_name, |name| {
        if own.len() > 8 {
            format!("Give the recovery key to {name} ({other}) from {own}?")
        } else {
            format!("Give the recovery key to {name} ({other})?")
        }
    })
}

pub(super) fn fit_question(name: &str, question: impl Fn(&str) -> String) -> Option<String> {
    let name: String = name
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
    phones: PhoneProofs,
    desktop: Option<DesktopSigner>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct DesktopSigner {
    pub(super) public_key: Vec<u8>,
    pub(super) fingerprint: String,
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

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct PhoneProofs(BTreeMap<String, Phone>);

impl PhoneProofs {
    /// Do not combine proof across rows, even if those rows name the same device.
    pub(super) fn read(body: &Value) -> Option<Self> {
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
        Some(Self(phones))
    }

    pub(super) fn still_matches(&self, route: &AnsweredRoute, fresh: &Signers) -> bool {
        match route {
            AnsweredRoute::Phone { device, .. } => self
                .0
                .get(device)
                .is_some_and(|phone| fresh.phones.0.get(device) == Some(phone)),
            AnsweredRoute::LocalDesktop {} => true,
        }
    }
}

impl Signers {
    pub(super) fn is_desktop_signer(&self, fingerprint: &str) -> bool {
        self.desktop
            .as_ref()
            .is_some_and(|key| key.fingerprint == fingerprint)
    }

    pub(super) fn from_roster(body: &Value, desktop: Option<DesktopSigner>) -> Option<Self> {
        Some(Self {
            phones: PhoneProofs::read(body)?,
            desktop,
        })
    }

    pub(super) fn intersect(&self, current: &Self) -> Self {
        Self {
            phones: PhoneProofs(
                self.phones
                    .0
                    .iter()
                    .filter(|(id, phone)| current.phones.0.get(*id) == Some(*phone))
                    .map(|(id, phone)| (id.clone(), phone.clone()))
                    .collect(),
            ),
            desktop: self
                .desktop
                .clone()
                .filter(|key| current.desktop.as_ref() == Some(key)),
        }
    }

    pub(super) fn phone_feature_question(&self) -> Result<Value, RefusalCode> {
        if self.phones.0.is_empty() || self.phones.0.len() > MAX_TRANSFER_PHONE_DEVICES {
            return Err(RefusalCode::TransferNoReader);
        }
        Ok(json!({"features": FEATURES, "local_desktop": false,
            "devices": self.phones.0.keys().collect::<Vec<_>>() }))
    }

    pub(super) fn desktop_feature_question(&self) -> Option<Value> {
        self.desktop.as_ref().map(|_| {
            json!({
                "features": [FEATURES[0], FEATURES[1], LOCAL_FEATURE],
                "local_desktop": true,
            })
        })
    }

    pub(super) fn for_filing(mut self, at: &AnswerAt) -> Self {
        // An eligible phone can open the card later. But Approvals cannot file
        // a phone list over its limit, even when the desktop can answer.
        if self.phones.0.len() > MAX_TRANSFER_PHONE_DEVICES {
            self.phones = PhoneProofs::default();
        }
        if !at.local_desktop {
            self.desktop = None;
        }
        self
    }

    pub(super) fn filing(&self, statement: &Statement) -> Payload {
        Payload {
            statement_b64url: URL_SAFE_NO_PAD.encode(statement.bytes()),
            eligible_devices: self.phones.0.keys().cloned().collect(),
            local_desktop: self.desktop.is_some(),
        }
    }

    fn approval_signer<'a>(
        &'a self,
        filed: &Payload,
        route: &'a AnsweredRoute,
    ) -> Result<ApprovalSigner<'a>, RefusalCode> {
        let invalid = RefusalCode::TransferApprovalInvalid;
        match route {
            AnsweredRoute::Phone { device, .. } if filed.eligible_devices.contains(device) => {
                Ok(ApprovalSigner::Phone {
                    route_fingerprint: device,
                    public_key: &self.phones.0.get(device).ok_or(invalid)?.key,
                })
            }
            AnsweredRoute::LocalDesktop {} if filed.local_desktop => {
                Ok(ApprovalSigner::LocalDesktop {
                    public_key: &self.desktop.as_ref().ok_or(invalid)?.public_key,
                })
            }
            _ => Err(invalid),
        }
    }
}

pub(super) fn has_reader(body: &Value, kind: &str) -> Option<bool> {
    if body.get("error").is_some() || body.get("code").is_some() {
        return None;
    }
    let mut found = false;
    for app in body.get("apps")?.as_array()? {
        let lacks = app.get("lacks")?.as_array()?;
        if lacks.iter().any(|entry| !entry.is_string()) {
            return None;
        }
        found |= app.get("kind")?.as_str()? == kind && lacks.is_empty();
    }
    Some(found)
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

impl VerifiedAllow {
    pub(super) fn recheck(
        &self,
        statement: &Statement,
        filed: &Payload,
        current: &Signers,
        proof: Option<&DesktopProof>,
        now_ms: u64,
    ) -> Result<(), RefusalCode> {
        let invalid = RefusalCode::TransferApprovalInvalid;
        let signer = current.approval_signer(filed, &self.route)?;
        let fingerprint = verify_approval(
            statement,
            &self.envelope_b64url,
            &self.signature_b64url,
            signer,
            now_ms,
        )
        .map_err(|_| invalid)?;
        if fingerprint != self.fingerprint || !self.matches_desktop_proof(proof) {
            return Err(invalid);
        }
        Ok(())
    }

    fn matches_desktop_proof(&self, proof: Option<&DesktopProof>) -> bool {
        !matches!(self.route, AnsweredRoute::LocalDesktop {})
            || proof.is_some_and(|proof| {
                proof.envelope_b64url == self.envelope_b64url
                    && proof.fingerprint == self.fingerprint
            })
    }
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
        let signer = live.approval_signer(filed, &route)?;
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
                let allow = VerifiedAllow {
                    envelope_b64url: envelope.to_owned(),
                    signature_b64url: signature.to_owned(),
                    route,
                    fingerprint,
                };
                if !allow.matches_desktop_proof(proof) {
                    return Err(invalid);
                }
                Ok(Some(Decision::Allow(allow)))
            }
            _ => Err(invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::test_support::approver_texts::{jcs, recovery_transfer, NOW};
    use p256::ecdsa::{signature::Signer, DerSignature, SigningKey};

    fn signed_allow(
        signer: &SigningKey,
        route: AnsweredRoute,
        device: &str,
    ) -> (Statement, VerifiedAllow) {
        let fingerprint = sha256(signer.verifying_key().to_encoded_point(false).as_bytes());
        let vector = recovery_transfer(&fingerprint, "Vault receiver");
        let statement =
            decode_card_statement(&URL_SAFE_NO_PAD.encode(&vector.statements[0])).unwrap();
        let card = transfer_card(&statement).unwrap();
        let envelope = jcs(&json!({
            "v":"ck-vault-recovery-transfer-envelope/v1", "decision":"allow",
            "device_fingerprint":device, "issued_at_ms":NOW,
            "request_id":card.request_id, "statement_sha256":statement.sha256(),
        }));
        let signature: DerSignature = signer.sign(&envelope);
        let allow = VerifiedAllow {
            envelope_b64url: URL_SAFE_NO_PAD.encode(envelope),
            signature_b64url: URL_SAFE_NO_PAD.encode(signature.as_bytes()),
            route,
            fingerprint,
        };
        (statement, allow)
    }

    fn phone_approval() -> (Value, Statement, VerifiedAllow) {
        const DEVICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let signer = SigningKey::from_slice(&[11; 32]).unwrap();
        let point = signer.verifying_key().to_encoded_point(false);
        let (statement, allow) = signed_allow(
            &signer,
            AnsweredRoute::Phone {
                device: DEVICE.to_owned(),
                build: PhoneBuild::Production,
            },
            DEVICE,
        );
        // Connected Devices must supply every proof on the same row.
        let row = json!({
            "class":"phone", "fingerprint":DEVICE, "pairing_id":"direct:1",
            "approval_key_source":"self", "attested_by":"android_key", "direct_pairing":true,
            "approval_public_key_b64url":URL_SAFE_NO_PAD.encode(point.as_bytes()),
            "approval_key_fingerprint":allow.fingerprint,
        });
        (row, statement, allow)
    }

    #[test]
    fn a_phone_needs_all_proofs_on_one_current_row_at_admission_and_release() {
        let (row, statement, allow) = phone_approval();
        let frozen = Signers::from_roster(&json!({"devices":[row.clone()]}), None).unwrap();
        assert!(frozen.phone_feature_question().is_ok());
        let filed = frozen.filing(&statement);
        assert!(allow
            .recheck(&statement, &filed, &frozen, None, NOW as u64)
            .is_ok());

        let mut refusals = Vec::new();
        let compressed = SigningKey::from_slice(&[11; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(true);
        for (field, value) in [
            (
                "approval_public_key_b64url",
                Some(json!(URL_SAFE_NO_PAD.encode(compressed.as_bytes()))),
            ),
            (
                "approval_public_key_b64url",
                Some(json!(format!(
                    "{}=",
                    row["approval_public_key_b64url"].as_str().unwrap()
                ))),
            ),
            ("approval_public_key_b64url", None),
            ("approval_key_fingerprint", Some(json!("00".repeat(32)))),
            ("approval_key_source", Some(json!("vault"))),
            ("approval_key_source", Some(json!("tap"))),
            ("attested_by", None),
            ("attested_by", Some(json!("none"))),
            ("attested_by", Some(json!("unrecognized"))),
            ("direct_pairing", None),
            ("direct_pairing", Some(json!(false))),
            ("direct_pairing", Some(json!("true"))),
            ("class", Some(json!("sim"))),
            ("class", Some(json!("computer"))),
        ] {
            let mut changed = row.clone();
            if let Some(value) = value {
                changed[field] = value;
            } else {
                changed.as_object_mut().unwrap().remove(field);
            }
            refusals.push((field, json!({"devices":[changed]})));
        }
        refusals.push((
            "reduced projection",
            json!({"devices":[{
                "class":"phone", "fingerprint":row["fingerprint"], "pairing_id":"direct:1"
            }]}),
        ));
        let mut attested_only = row.clone();
        attested_only
            .as_object_mut()
            .unwrap()
            .remove("direct_pairing");
        let mut direct_only = row.clone();
        direct_only.as_object_mut().unwrap().remove("attested_by");
        direct_only["pairing_id"] = json!("direct:2");
        refusals.push((
            "split generations",
            json!({"devices":[attested_only.clone(), direct_only.clone()]}),
        ));
        direct_only["fingerprint"] = json!("bb".repeat(16));
        refusals.push((
            "split rows",
            json!({"devices":[attested_only, direct_only]}),
        ));
        for (label, roster) in refusals {
            let current = Signers::from_roster(&roster, None).unwrap_or_default();
            assert_eq!(
                current.phone_feature_question(),
                Err(RefusalCode::TransferNoReader),
                "{label}"
            );
            assert_eq!(
                allow.recheck(
                    &statement,
                    &filed,
                    &frozen.intersect(&current),
                    None,
                    NOW as u64
                ),
                Err(RefusalCode::TransferApprovalInvalid),
                "{label}"
            );
        }
        // A newly eligible signer was not among those frozen at admission.
        assert!(Signers::default()
            .intersect(&frozen)
            .phone_feature_question()
            .is_err());
    }

    #[test]
    fn recheck_refuses_a_current_phone_not_named_by_the_filed_card() {
        let (row, statement, allow) = phone_approval();
        let current = Signers::from_roster(&json!({"devices":[row]}), None).unwrap();
        let mut filed = current.filing(&statement);
        assert_eq!(
            allow.recheck(&statement, &filed, &current, None, NOW as u64),
            Ok(())
        );
        filed.eligible_devices = vec!["bb".repeat(16)];
        assert_eq!(
            allow.recheck(&statement, &filed, &current, None, NOW as u64),
            Err(RefusalCode::TransferApprovalInvalid)
        );
    }

    #[test]
    fn recovery_transfer_reader_reply_with_an_error_is_unreadable() {
        let mut reply = json!({"apps":[{"kind":"phone","lacks":[]}]});
        assert_eq!(has_reader(&reply, "phone"), Some(true));
        assert_eq!(has_reader(&reply, "desktop"), Some(false));
        reply["error"] = json!({"code":"consent_unavailable","class":"transient"});
        assert_eq!(has_reader(&reply, "phone"), None);
    }

    #[test]
    fn recovery_transfer_desktop_filing_keeps_eligible_phones_unless_over_the_limit() {
        let (row, statement, _) = phone_approval();
        let desktop = super::super::desktop_sign::TransferKey::fixed(&[21; 32]);
        let at = AnswerAt {
            phone: false,
            local_desktop: true,
        };
        for count in [32, 33] {
            let devices: Vec<_> = (0..count)
                .map(|id| {
                    let mut row = row.clone();
                    row["fingerprint"] = json!(format!("{id:032x}"));
                    row
                })
                .collect();
            let signers =
                Signers::from_roster(&json!({"devices": devices}), Some(desktop.signer.clone()))
                    .unwrap();
            let payload = signers.for_filing(&at).filing(&statement);
            assert!(payload.local_desktop);
            assert_eq!(
                payload.eligible_devices.len(),
                if count == 32 { 32 } else { 0 }
            );
        }
    }

    #[test]
    fn recheck_requires_the_vaults_exact_desktop_signing_proof() {
        let signer = SigningKey::from_slice(&[11; 32]).unwrap();
        let point = signer.verifying_key().to_encoded_point(false);
        let fingerprint = sha256(point.as_bytes());
        let (statement, allow) =
            signed_allow(&signer, AnsweredRoute::LocalDesktop {}, &fingerprint);
        let current = Signers::from_roster(
            &json!({"devices":[]}),
            Some(DesktopSigner {
                public_key: point.as_bytes().to_vec(),
                fingerprint: fingerprint.clone(),
            }),
        )
        .unwrap();
        let filed = current.filing(&statement);
        let proof = DesktopProof {
            envelope_b64url: allow.envelope_b64url.clone(),
            fingerprint,
        };
        let recheck = |proof| allow.recheck(&statement, &filed, &current, proof, NOW as u64);
        assert_eq!(recheck(Some(&proof)), Ok(()));
        assert_eq!(recheck(None), Err(RefusalCode::TransferApprovalInvalid));
        let mut other_envelope = proof.clone();
        other_envelope.envelope_b64url.push('A');
        assert_eq!(
            recheck(Some(&other_envelope)),
            Err(RefusalCode::TransferApprovalInvalid)
        );
    }

    #[test]
    fn recovery_transfer_answer_from_an_old_process_is_invalid_even_with_its_proof() {
        let old = super::super::desktop_sign::TransferKey::fixed(&[11; 32]);
        let restarted = super::super::desktop_sign::TransferKey::fixed(&[12; 32]);
        let signer = SigningKey::from_slice(&[11; 32]).unwrap();
        let (statement, allow) = signed_allow(
            &signer,
            AnsweredRoute::LocalDesktop {},
            &old.signer.fingerprint,
        );
        let frozen =
            Signers::from_roster(&json!({"devices":[]}), Some(old.signer.clone())).unwrap();
        let current = Signers::from_roster(&json!({"devices":[]}), Some(restarted.signer)).unwrap();
        let filed = frozen.filing(&statement);
        let proof = DesktopProof {
            envelope_b64url: allow.envelope_b64url.clone(),
            fingerprint: allow.fingerprint.clone(),
        };
        assert_eq!(
            allow.recheck(&statement, &filed, &frozen, Some(&proof), NOW as u64),
            Ok(())
        );
        assert_eq!(
            allow.recheck(
                &statement,
                &filed,
                &frozen.intersect(&current),
                Some(&proof),
                NOW as u64
            ),
            Err(RefusalCode::TransferApprovalInvalid)
        );
    }
}
