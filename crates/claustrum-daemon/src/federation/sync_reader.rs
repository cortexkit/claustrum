//! Authenticate sync entries against the current peer binding before opening them.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::{
    hub_counters::HubGeneration,
    signing::{key_id_for_public, sign_ed25519},
    store::{EncryptedStore, StoreOpError, SyncApplyOutcome, SyncReadContext, SyncRestoreFeedback},
    sync_seal::{self, FeaturesEntry, KeyEntry, Plaintext, PublicKey, SecretsMode},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    hub::{HubEntry, HubOperation},
    hub_binding::HubBinding,
    sync_writer::fits_hub_value,
};

/// The signature covers `body` alone, so a member that this build doesn't know proves
/// nothing and is ignored.
#[derive(Serialize, Deserialize)]
struct Signed {
    v: u8,
    body: String,
    signature_b64: String,
    key_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    aad: String,
    enc_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Aad {
    writer_box: String,
    recipient_box: String,
    writer_machine_id: String,
    recipient_machine_id: String,
    generation: HubGeneration,
    writer_key_id: String,
    recipient_key_id: String,
}

type SigningInput = fn(&str) -> Vec<u8>;

fn encode_error() -> StoreOpError {
    StoreOpError::Encode("sync hub envelope".into())
}

fn sign(body: &impl Serialize, input: SigningInput, pem: &str) -> Result<Vec<u8>, StoreOpError> {
    let body = serde_json::to_string(body).map_err(|_| encode_error())?;
    let signed = sign_ed25519(pem, &input(&body)).map_err(|_| encode_error())?;
    serde_json::to_vec(&Signed {
        v: 1,
        body,
        signature_b64: signed.signature_b64,
        key_id: signed.key_id,
    })
    .map_err(|_| encode_error())
}

fn verify<T: DeserializeOwned>(
    entry: &HubEntry,
    input: SigningInput,
    fleet_key: &[u8; 32],
) -> Option<T> {
    if entry.operation != HubOperation::Put || !fits_hub_value(entry.value.len()) {
        return None;
    }
    let signed: Signed = serde_json::from_slice(&entry.value).ok()?;
    if signed.v != 1 || signed.key_id != key_id_for_public(fleet_key) {
        return None;
    }
    let signature = STANDARD.decode(signed.signature_b64).ok()?;
    UnparsedPublicKey::new(&ED25519, fleet_key)
        .verify(&input(&signed.body), &signature)
        .ok()?;
    serde_json::from_str(&signed.body).ok()
}

/// Sign this vault's key entry, stating its secrets mode.
pub(super) fn sign_key(
    box_id: &str,
    public: &PublicKey,
    mode: SecretsMode,
    pem: &str,
) -> Result<Vec<u8>, StoreOpError> {
    sign(
        &KeyEntry::new(box_id.into(), box_id.into(), public).stating(mode),
        sync_seal::key_entry_signing_input,
        pem,
    )
}

pub(super) fn features_key(box_id: &str) -> String {
    format!("{box_id}.features")
}

pub(super) fn sign_features(body: &FeaturesEntry, pem: &str) -> Result<Vec<u8>, StoreOpError> {
    sign(body, sync_seal::features_entry_signing_input, pem)
}

pub(super) fn verified_features(binding: &HubBinding, entry: &HubEntry) -> Option<FeaturesEntry> {
    read_features(&binding.box_id, binding.fleet_record_ed25519.as_ref()?, entry)
}

fn read_features(box_id: &str, fleet_key: &[u8; 32], entry: &HubEntry) -> Option<FeaturesEntry> {
    if entry.key != features_key(box_id) {
        return None;
    }
    let body: FeaturesEntry = verify(entry, sync_seal::features_entry_signing_input, fleet_key)?;
    (body.box_id == box_id && body.machine_id == box_id).then_some(body)
}

/// Sign an arbitrary features body, for a test that plays a vault this build is not.
#[cfg(test)]
pub(super) fn sign_features_body(body: &serde_json::Value, pem: &str) -> Vec<u8> {
    sign(body, sync_seal::features_entry_signing_input, pem).unwrap()
}

/// Sign an arbitrary key entry body, so a test can present an entry that this
/// build never writes, such as one that states no secrets mode or an unknown one.
#[cfg(test)]
pub(super) fn sign_key_body(body: &serde_json::Value, pem: &str) -> Vec<u8> {
    sign(body, sync_seal::key_entry_signing_input, pem).unwrap()
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct VerifiedPeer {
    pub fingerprint: String,
    pub stream_key: String,
    pub box_id: String,
    pub public: PublicKey,
    /// The mode the peer's signed key entry states, or `None` when it states
    /// none. Reported in sync status only; nothing may gate on it.
    pub secrets_mode: Option<SecretsMode>,
    fleet_key: [u8; 32],
}

impl VerifiedPeer {
    pub(super) fn verify(binding: &HubBinding, entry: &HubEntry) -> Option<Self> {
        let fleet_key = binding.fleet_record_ed25519?;
        if entry.key != format!("{}.key", binding.box_id) {
            return None;
        }
        let key: KeyEntry = verify(entry, sync_seal::key_entry_signing_input, &fleet_key)?;
        if key.box_id != binding.box_id || key.machine_id != binding.box_id {
            return None;
        }
        Some(Self {
            fingerprint: binding.member_id.strip_prefix("fed-computer:")?.to_owned(),
            stream_key: fleet_stream_key(&fleet_key),
            box_id: binding.box_id.clone(),
            public: key.public_key().ok()?,
            secrets_mode: key.secrets_mode,
            fleet_key,
        })
    }

    /// What the peer's features entry declares, or nothing if the entry is missing, doesn't
    /// verify under the peer's own key or names another computer.
    pub(super) fn capabilities(&self, entry: Option<&HubEntry>) -> Vec<String> {
        entry
            .and_then(|entry| read_features(&self.box_id, &self.fleet_key, entry))
            .and_then(|entry| entry.capabilities_of(&self.box_id))
            .unwrap_or_default()
    }

    pub(super) fn seal_for(
        &self,
        own_box: &str,
        own_key_id: &str,
        generation: HubGeneration,
        plaintext: &[u8],
        pem: &str,
    ) -> Result<Vec<u8>, StoreOpError> {
        seal_to(
            (own_box, own_key_id),
            (&self.box_id, &self.public),
            generation,
            plaintext,
            pem,
        )
    }

    pub(super) fn open<'a>(
        &'a self,
        store: &EncryptedStore,
        own_box: &'a str,
        own_key_id: &str,
        entry: &HubEntry,
    ) -> Option<Incoming<'a>> {
        if entry.key != format!("{}.{own_box}", self.box_id) {
            return None;
        }
        let body: Sealed = verify(entry, sync_seal::list_signing_input, &self.fleet_key)?;
        let aad: Aad = serde_json::from_str(&body.aad).ok()?;
        if aad.writer_box != self.box_id
            || aad.writer_machine_id != self.box_id
            || aad.writer_key_id != self.public.key_id()
            || aad.recipient_box != own_box
            || aad.recipient_machine_id != own_box
            || aad.recipient_key_id != own_key_id
        {
            return None;
        }
        let plaintext = store
            .open_sync_entry(
                &STANDARD.decode(&body.enc_b64).ok()?,
                &STANDARD.decode(&body.ciphertext_b64).ok()?,
                body.aad.as_bytes(),
            )
            .ok()?;
        Some(Incoming {
            ctx: SyncReadContext {
                fingerprint: &self.fingerprint,
                stream_key: &self.stream_key,
                writer_box: &self.box_id,
                own_box,
                generation: aad.generation.get() as u64,
            },
            plaintext,
        })
    }
}

pub(super) fn seal_to(
    (own_box, own_key_id): (&str, &str),
    (recipient, key): (&str, &PublicKey),
    generation: HubGeneration,
    plaintext: &[u8],
    pem: &str,
) -> Result<Vec<u8>, StoreOpError> {
    let aad = Aad {
        writer_box: own_box.into(),
        recipient_box: recipient.into(),
        writer_machine_id: own_box.into(),
        recipient_machine_id: recipient.into(),
        generation,
        writer_key_id: own_key_id.into(),
        recipient_key_id: key.key_id(),
    };
    let aad = serde_json::to_string(&aad).map_err(|_| encode_error())?;
    let sealed = sync_seal::seal(key, plaintext, aad.as_bytes()).map_err(|_| encode_error())?;
    sign(
        &Sealed {
            aad,
            enc_b64: STANDARD.encode(sealed.encapsulation),
            ciphertext_b64: STANDARD.encode(sealed.ciphertext),
        },
        sync_seal::list_signing_input,
        pem,
    )
}

/// An outgoing entry is sealed to the recipient. Its fleet signature proves
/// the generation even after the writer replaces its hybrid key.
pub(super) fn outgoing_generation(
    own_box: &str,
    (recipient, key): (&str, &PublicKey),
    own_fleet_key: &[u8; 32],
    entry: &HubEntry,
) -> Option<HubGeneration> {
    if entry.key != format!("{own_box}.{recipient}") {
        return None;
    }
    let body: Sealed = verify(entry, sync_seal::list_signing_input, own_fleet_key)?;
    let aad: Aad = serde_json::from_str(&body.aad).ok()?;
    (aad.writer_box == own_box
        && aad.writer_machine_id == own_box
        && aad.recipient_box == recipient
        && aad.recipient_machine_id == recipient
        && aad.recipient_key_id == key.key_id())
    .then_some(aad.generation)
}

pub(super) fn fleet_stream_key(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) struct Incoming<'a> {
    ctx: SyncReadContext<'a>,
    plaintext: Plaintext,
}

impl Incoming<'_> {
    #[cfg(test)]
    pub(super) fn plaintext(&self) -> serde_json::Value {
        serde_json::from_slice(self.plaintext.as_ref()).unwrap()
    }

    pub(super) fn apply(
        &self,
        store: &EncryptedStore,
        still_current: impl FnOnce() -> bool,
    ) -> Result<Option<SyncApplyOutcome>, StoreOpError> {
        store.apply_current_sync_list(&self.ctx, self.plaintext.as_ref(), still_current)
    }

    pub(super) fn restore_feedback(
        &self,
        store: &EncryptedStore,
    ) -> Result<Option<SyncRestoreFeedback>, StoreOpError> {
        store.sync_restore_feedback_from_verified_list(&self.ctx, self.plaintext.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use credentials_core::{signing::public_key_ed25519, sync_seal::PrivateKey};
    use serde_json::{json, Value};

    use super::*;

    const BOX: &str = "22222222222222222222222222222222";
    const FP: &str = "33333333333333333333333333333333";

    fn signing_pem(seed: u8) -> String {
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&[seed; 32]);
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    struct Peer {
        pem: String,
        binding: HubBinding,
        public: PublicKey,
    }

    fn peer() -> Peer {
        let pem = signing_pem(7);
        let fleet = crate::federation::ingress::decode_public_key_hex(
            &public_key_ed25519(&pem).unwrap().public_key_hex,
        )
        .unwrap();
        let public = PrivateKey::from_seed(&[0x11; 32], &[0x22; 64])
            .unwrap()
            .public_key()
            .unwrap();
        Peer {
            pem,
            binding: HubBinding {
                member_id: format!("fed-computer:{FP}"),
                box_id: BOX.into(),
                pairing_id: "pair".into(),
                vault_transfer_x25519: None,
                fleet_record_ed25519: Some(fleet),
            },
            public,
        }
    }

    fn entry(value: Vec<u8>) -> HubEntry {
        HubEntry {
            key: format!("{BOX}.key"),
            value,
            revision: 1,
            operation: HubOperation::Put,
        }
    }

    /// The body this build writes, with `secrets_mode` set when given.
    fn body(peer: &Peer, mode: Option<Value>) -> Value {
        let mut body =
            serde_json::to_value(KeyEntry::new(BOX.into(), BOX.into(), &peer.public)).unwrap();
        if let Some(mode) = mode {
            body["secrets_mode"] = mode;
        }
        body
    }

    fn verify_body(peer: &Peer, mode: Option<Value>) -> Option<VerifiedPeer> {
        let signed = sign_key_body(&body(peer, mode), &peer.pem);
        VerifiedPeer::verify(&peer.binding, &entry(signed))
    }

    #[test]
    fn key_entry_secrets_mode_verifies_when_known_and_reads_unknown_when_absent() {
        let peer = peer();
        let forwarded = verify_body(&peer, Some("forwarded".into())).unwrap();
        assert_eq!(forwarded.secrets_mode, Some(SecretsMode::Forwarded));
        let fleet = verify_body(&peer, Some("fleet".into())).unwrap();
        assert_eq!(fleet.secrets_mode, Some(SecretsMode::Fleet));
        assert_eq!(fleet.public, peer.public);

        let absent = verify_body(&peer, None).unwrap();
        assert_eq!(absent.secrets_mode, None);
        // The entry this build publishes states its own mode, and verifies as that mode.
        for mode in [SecretsMode::Forwarded, SecretsMode::Fleet] {
            let own = sign_key(BOX, &peer.public, mode, &peer.pem).unwrap();
            let own = VerifiedPeer::verify(&peer.binding, &entry(own)).unwrap();
            assert_eq!(own.secrets_mode, Some(mode));
            assert_eq!(own.public, absent.public);
        }
    }

    #[test]
    fn key_entry_with_an_unknown_secrets_mode_does_not_verify() {
        let peer = peer();
        for refused in [json!("local"), json!("FLEET"), Value::Null, json!(true)] {
            assert!(
                verify_body(&peer, Some(refused.clone())).is_none(),
                "secrets_mode {refused} verified"
            );
        }
    }

    #[test]
    fn key_entry_with_members_of_a_later_version_verifies() {
        let peer = peer();
        let mut body = body(&peer, Some("fleet".into()));
        body["later"] = json!({"any":"thing"});
        let mut wrapper: Value =
            serde_json::from_slice(&sign_key_body(&body, &peer.pem)).unwrap();
        wrapper["later"] = json!(1);
        let value = serde_json::to_vec(&wrapper).unwrap();
        let read = VerifiedPeer::verify(&peer.binding, &entry(value)).unwrap();
        assert_eq!(read.public, peer.public);
        assert_eq!(read.secrets_mode, Some(SecretsMode::Fleet));

        // What the signature covers is still what counts.
        body["box"] = json!(FP);
        let other = sign_key_body(&body, &peer.pem);
        assert!(VerifiedPeer::verify(&peer.binding, &entry(other)).is_none());
    }

    #[test]
    fn key_entry_signature_without_secrets_mode_does_not_cover_one_added_later() {
        let peer = peer();
        let signed = sign_key_body(&body(&peer, None), &peer.pem);
        assert!(VerifiedPeer::verify(&peer.binding, &entry(signed.clone())).is_some());
        for mode in ["forwarded", "fleet"] {
            let mut wrapper: Value = serde_json::from_slice(&signed).unwrap();
            let added = serde_json::to_string(&body(&peer, Some(mode.into()))).unwrap();
            wrapper["body"] = added.into();
            let tampered = serde_json::to_vec(&wrapper).unwrap();
            assert!(
                VerifiedPeer::verify(&peer.binding, &entry(tampered)).is_none(),
                "an added {mode} member verified under the old signature"
            );
        }
        // Changing a signed mode is refused the same way.
        let fleet = sign_key_body(&body(&peer, Some("fleet".into())), &peer.pem);
        let mut wrapper: Value = serde_json::from_slice(&fleet).unwrap();
        let changed = wrapper["body"]
            .as_str()
            .unwrap()
            .replace("\"fleet\"", "\"forwarded\"");
        wrapper["body"] = changed.into();
        let tampered = serde_json::to_vec(&wrapper).unwrap();
        assert!(VerifiedPeer::verify(&peer.binding, &entry(tampered)).is_none());
    }
}
