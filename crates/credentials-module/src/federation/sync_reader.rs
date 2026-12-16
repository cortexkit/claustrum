//! Authenticate sync entries against the current peer binding before opening them.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::{
    hub_counters::HubGeneration,
    signing::{key_id_for_public, sign_ed25519},
    store::{EncryptedStore, StoreOpError, SyncApplyOutcome, SyncReadContext, SyncRestoreFeedback},
    sync_seal::{self, KeyEntry, Plaintext, PublicKey},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    hub::{HubEntry, HubOperation},
    hub_binding::HubBinding,
    sync_writer::fits_hub_value,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

pub(super) fn sign_key(
    box_id: &str,
    public: &PublicKey,
    pem: &str,
) -> Result<Vec<u8>, StoreOpError> {
    sign(
        &KeyEntry::new(box_id.into(), box_id.into(), public),
        sync_seal::key_entry_signing_input,
        pem,
    )
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct VerifiedPeer {
    pub fingerprint: String,
    pub stream_key: String,
    pub box_id: String,
    pub public: PublicKey,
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
            fleet_key,
        })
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

/// Outgoing lists cannot be decrypted locally. Their signed metadata proves the
/// generation, but only for the current address and hybrid keys.
pub(super) fn outgoing_generation(
    (own_box, own_key_id): (&str, &str),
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
        && aad.writer_key_id == own_key_id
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
    ) -> Result<Option<SyncApplyOutcome>, StoreOpError> {
        store.apply_current_sync_list(&self.ctx, self.plaintext.as_ref())
    }

    pub(super) fn restore_feedback(
        &self,
        store: &EncryptedStore,
    ) -> Result<Option<SyncRestoreFeedback>, StoreOpError> {
        store.sync_restore_feedback_from_verified_list(&self.ctx, self.plaintext.as_ref())
    }
}
