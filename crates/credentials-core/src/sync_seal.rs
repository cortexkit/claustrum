//! Hybrid ML-KEM-768 and X25519 sealing for vault item sync. Callers verify the
//! recipient key and supply the exact associated data bytes from the envelope.

use aws_lc_rs::{agreement, hkdf, kem};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ml_kem::{kem::Decapsulate, EncodedSizeUser, KemCore, MlKem768};
use p256::elliptic_curve::rand_core::{CryptoRng, Error as RngError, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use zeroize::{Zeroize, Zeroizing};

const KEY_ID_DOMAIN: &[u8] = b"cortexkit/claustrum/sync-key-id/v1";
const SEAL_INFO: &[u8] = b"cortexkit/claustrum/sync-seal/v1";
const KEY_ENTRY_DOMAIN: &[u8] = b"ck-vault-hub/sync-key/v1\0";
const FEATURES_ENTRY_DOMAIN: &[u8] = b"ck-vault-hub/sync-features/v1\0";
const LIST_DOMAIN: &[u8] = b"ck-vault-hub/sync-list/v1\0";

pub const ML_KEM_PUBLIC_LEN: usize = 1184;
pub const X25519_LEN: usize = 32;
pub const ML_KEM_SEED_LEN: usize = 64;
const ML_KEM_CIPHERTEXT_LEN: usize = 1088;
pub const ENCAPSULATION_LEN: usize = ML_KEM_CIPHERTEXT_LEN + X25519_LEN;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSeal;

impl std::fmt::Display for InvalidSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("vault sync seal failed")
    }
}

impl std::error::Error for InvalidSeal {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub ml_kem_768: [u8; ML_KEM_PUBLIC_LEN],
    pub x25519: [u8; X25519_LEN],
}

impl PublicKey {
    pub fn key_id(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(KEY_ID_DOMAIN);
        hash.update(self.ml_kem_768);
        hash.update(self.x25519);
        let prefix: [u8; 16] = hash.finalize()[..16].try_into().expect("SHA-256 prefix");
        format!("{:032x}", u128::from_be_bytes(prefix))
    }

    fn encapsulation_key(&self) -> Result<kem::EncapsulationKey, InvalidSeal> {
        kem::EncapsulationKey::new(&kem::ML_KEM_768, &self.ml_kem_768).map_err(|_| InvalidSeal)
    }
}

/// How a vault's secret permissions are decided, as it tells its sync peers in
/// its signed key entry. A peer records it in sync status; nothing reads it there
/// except the secrets switch's readiness check, and it grants nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretsMode {
    Forwarded,
    Fleet,
}

impl SecretsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::Fleet => "fleet",
        }
    }
}

/// Body of a key entry, before it is signed with the fleet record key. A reader ignores
/// members it doesn't know, so that later versions can add some.
#[derive(Debug, Deserialize, Serialize)]
pub struct KeyEntry {
    #[serde(rename = "box")]
    pub box_id: String,
    pub machine_id: String,
    pub key_id: String,
    pub ml_kem_768_public_b64: String,
    pub x25519_public_b64: String,
    /// Optional. Absent means the writer did not say. A present member must be
    /// one of the known modes: an unknown string or a JSON `null` fails to
    /// decode, so the entry does not verify. This build writes its own stored
    /// mode (`forwarded` until its secrets switch commits, `fleet` after), so its
    /// key entry changes once, when the switch commits; [`KeyEntry::new`] leaves
    /// it out, as builds that predate the member did.
    #[serde(
        default,
        deserialize_with = "present_secrets_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub secrets_mode: Option<SecretsMode>,
}

/// Decode a present `secrets_mode` member. Wrapping the plain mode, instead of
/// using the default `Option` decoder, refuses an explicit `null`.
fn present_secrets_mode<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SecretsMode>, D::Error> {
    SecretsMode::deserialize(deserializer).map(Some)
}

impl KeyEntry {
    pub fn new(box_id: String, machine_id: String, public: &PublicKey) -> Self {
        Self {
            box_id,
            machine_id,
            key_id: public.key_id(),
            ml_kem_768_public_b64: STANDARD.encode(public.ml_kem_768),
            x25519_public_b64: STANDARD.encode(public.x25519),
            secrets_mode: None,
        }
    }

    /// The same entry, stating `mode`.
    pub fn stating(mut self, mode: SecretsMode) -> Self {
        self.secrets_mode = Some(mode);
        self
    }

    /// Decode the public halves and check their id. The caller must separately
    /// check the box, machine and signature against the current peer binding.
    pub fn public_key(&self) -> Result<PublicKey, InvalidSeal> {
        let decode = |encoded: &str| STANDARD.decode(encoded).map_err(|_| InvalidSeal);
        let public = PublicKey {
            ml_kem_768: decode(&self.ml_kem_768_public_b64)?
                .try_into()
                .map_err(|_| InvalidSeal)?,
            x25519: decode(&self.x25519_public_b64)?
                .try_into()
                .map_err(|_| InvalidSeal)?,
        };
        if self.key_id != public.key_id() {
            return Err(InvalidSeal);
        }
        public.encapsulation_key()?;
        Ok(public)
    }
}

// THRESHOLD: capabilities one vault may declare to the others.
pub const MAX_SYNC_CAPABILITIES: usize = 32;
// THRESHOLD: bytes in one declared capability.
pub const MAX_SYNC_CAPABILITY_BYTES: usize = 64;

/// The vault reads the `account_id` member of a synced API key.
pub const ACCOUNT_ID_CAPABILITY: &str = "sync-account-id/v1";

/// The vault reads the `lineage` member of a synced credential.
pub const CREDENTIAL_LINEAGE_CAPABILITY: &str = "sync-credential-lineage/v1";

/// The vault supports editing saved secrets and reads their continuity metadata.
pub const SECRET_EDIT_CAPABILITY: &str = "secret-edit/v1";

/// Declared by a vault that keeps a single item it can't read and applies the rest of the
/// list. Nothing reads it yet: a later version can tell from it which vaults refuse a whole
/// list for one item.
pub const SYNC_ITEM_HOLD_CAPABILITY: &str = "sync-item-hold/v1";

/// The vault reads a synced secret for a local program, whose name carries the computer that
/// it belongs to, and lets only that computer use it.
pub const LOCAL_PROGRAM_CAPABILITY: &str = "sync-local-program/v1";

/// A vault that can read and write program-only keys and program input forms.
pub const PROGRAM_INPUT_CAPABILITY: &str = "program-input/v1";

/// A claim about the public halves derived from this vault's current recovery key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecoveryLockFeature {
    pub recovery_key_id: String,
    pub halves_sha256: String,
}

fn recovery_lock_feature<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RecoveryLockFeature>, D::Error> {
    // Ignore a malformed recovery claim without losing the saved-key capabilities.
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value::<RecoveryLockFeature>(value)
        .ok()
        .filter(|claim| {
            crate::federation::is_lower_hex_16_bytes(&claim.recovery_key_id)
                && crate::federation::is_lower_hex_sha256(&claim.halves_sha256)
        }))
}

/// Body of a features entry: saved-key capabilities and an optional recovery claim.
///
/// It is an entry of its own because vaults from before it refuse unknown members in a key
/// entry and in a list, but never look at another entry. For the same reason a reader
/// ignores members and capabilities it doesn't know, so that this entry can grow.
#[derive(Debug, Deserialize, Serialize)]
pub struct FeaturesEntry {
    #[serde(rename = "box")]
    pub box_id: String,
    pub machine_id: String,
    /// Sorted, each once.
    pub capabilities: Vec<String>,
    #[serde(
        default,
        deserialize_with = "recovery_lock_feature",
        skip_serializing_if = "Option::is_none"
    )]
    pub recovery_lock: Option<RecoveryLockFeature>,
}

impl FeaturesEntry {
    /// What this build declares.
    pub fn own(box_id: &str) -> Self {
        Self {
            box_id: box_id.into(),
            machine_id: box_id.into(),
            capabilities: vec![
                PROGRAM_INPUT_CAPABILITY.into(),
                SECRET_EDIT_CAPABILITY.into(),
                crate::agent_secret::PORT_RULE_CAPABILITY.into(),
                ACCOUNT_ID_CAPABILITY.into(),
                CREDENTIAL_LINEAGE_CAPABILITY.into(),
                SYNC_ITEM_HOLD_CAPABILITY.into(),
                LOCAL_PROGRAM_CAPABILITY.into(),
            ],
            recovery_lock: None,
        }
    }

    /// The declared capabilities, if the entry belongs to `box_id` and keeps the limits.
    pub fn capabilities_of(self, box_id: &str) -> Option<Vec<String>> {
        (self.box_id == box_id
            && self.machine_id == box_id
            && self.capabilities.len() <= MAX_SYNC_CAPABILITIES
            && self
                .capabilities
                .iter()
                .all(|name| name.len() <= MAX_SYNC_CAPABILITY_BYTES))
        .then_some(self.capabilities)
    }
}

pub fn features_entry_signing_input(body: &str) -> Vec<u8> {
    [FEATURES_ENTRY_DOMAIN, body.as_bytes()].concat()
}

pub fn key_entry_signing_input(body: &str) -> Vec<u8> {
    [KEY_ENTRY_DOMAIN, body.as_bytes()].concat()
}

pub fn list_signing_input(body: &str) -> Vec<u8> {
    [LIST_DOMAIN, body.as_bytes()].concat()
}

/// A recipient key reconstructed from the raw X25519 scalar and the FIPS 203
/// seed. Keep the seed rather than the expanded decapsulation key in memory.
pub struct PrivateKey {
    x25519: agreement::PrivateKey,
    seed: Zeroizing<[u8; ML_KEM_SEED_LEN]>,
}

impl PrivateKey {
    pub fn from_seed(
        x25519: &[u8; X25519_LEN],
        seed: &[u8; ML_KEM_SEED_LEN],
    ) -> Result<Self, InvalidSeal> {
        Ok(Self {
            x25519: agreement::PrivateKey::from_private_key(&agreement::X25519, x25519)
                .map_err(|_| InvalidSeal)?,
            seed: Zeroizing::new(*seed),
        })
    }

    pub fn public_key(&self) -> Result<PublicKey, InvalidSeal> {
        let (_, public) = derive_ml_kem_key(&self.seed);
        Ok(PublicKey {
            ml_kem_768: public
                .as_bytes()
                .as_slice()
                .try_into()
                .map_err(|_| InvalidSeal)?,
            x25519: x25519_public(&self.x25519)?,
        })
    }
}

/// Feed the stored `d || z` seed to the pinned ML-KEM provider's key generator.
/// Version 0.2.3 reads exactly two 32-byte blocks, in order; its direct seed API
/// would require enabling the deterministic encapsulation feature in production.
struct KeygenSeed<'a>(&'a [u8]);

impl CryptoRng for KeygenSeed<'_> {}

impl RngCore for KeygenSeed<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read_exact(dest).expect("ML-KEM seed length");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }

    fn next_u32(&mut self) -> u32 {
        let mut bytes = Zeroizing::new([0; 4]);
        self.fill_bytes(bytes.as_mut_slice());
        u32::from_le_bytes(*bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = Zeroizing::new([0; 8]);
        self.fill_bytes(bytes.as_mut_slice());
        u64::from_le_bytes(*bytes)
    }
}

fn derive_ml_kem_key(
    seed: &[u8; ML_KEM_SEED_LEN],
) -> (
    <MlKem768 as KemCore>::DecapsulationKey,
    <MlKem768 as KemCore>::EncapsulationKey,
) {
    let mut rng = KeygenSeed(seed);
    let keys = MlKem768::generate(&mut rng);
    assert!(
        rng.0.is_empty(),
        "ML-KEM key generation must consume the full seed"
    );
    keys
}

fn x25519_public(key: &agreement::PrivateKey) -> Result<[u8; X25519_LEN], InvalidSeal> {
    key.compute_public_key()
        .map_err(|_| InvalidSeal)?
        .as_ref()
        .try_into()
        .map_err(|_| InvalidSeal)
}

fn derive_aead_key(
    private: &agreement::PrivateKey,
    peer: &[u8; X25519_LEN],
    ml_kem_shared: &[u8],
    ephemeral_public: &[u8; X25519_LEN],
    recipient_public: &[u8; X25519_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, InvalidSeal> {
    agreement::agree(
        private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        InvalidSeal,
        |x25519_shared| {
            let mut ikm = Zeroizing::new([0u8; 128]);
            ikm[..32].copy_from_slice(ml_kem_shared);
            ikm[32..64].copy_from_slice(x25519_shared);
            ikm[64..96].copy_from_slice(ephemeral_public);
            ikm[96..].copy_from_slice(recipient_public);
            let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &Sha256::digest(aad));
            let mut key = Zeroizing::new([0u8; 32]);
            salt.extract(ikm.as_slice())
                .expand(&[SEAL_INFO], hkdf::HKDF_SHA256)
                .map_err(|_| InvalidSeal)?
                .fill(key.as_mut_slice())
                .map_err(|_| InvalidSeal)?;
            Ok(key)
        },
    )
}

pub struct Sealed {
    /// ML-KEM ciphertext followed by the ephemeral X25519 public key.
    pub encapsulation: [u8; ENCAPSULATION_LEN],
    /// Nonce, ciphertext and tag, in that order.
    pub ciphertext: Vec<u8>,
}

/// Seal with fresh randomness. The transport caps the entire encoded entry,
/// including signatures and base64; this primitive does not enforce that cap.
pub fn seal(public: &PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, InvalidSeal> {
    let (kem_ciphertext, kem_shared) = public
        .encapsulation_key()?
        .encapsulate()
        .map_err(|_| InvalidSeal)?;
    let ephemeral = agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| InvalidSeal)?;
    let mut nonce = [0; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| InvalidSeal)?;
    seal_inner(
        public,
        plaintext,
        aad,
        kem_ciphertext.as_ref(),
        kem_shared.as_ref(),
        &ephemeral,
        &nonce,
    )
}

fn seal_inner(
    public: &PublicKey,
    plaintext: &[u8],
    aad: &[u8],
    kem_ciphertext: &[u8],
    kem_shared: &[u8],
    ephemeral: &agreement::PrivateKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<Sealed, InvalidSeal> {
    let ephemeral_public = x25519_public(ephemeral)?;
    let key = derive_aead_key(
        ephemeral,
        &public.x25519,
        kem_shared,
        &ephemeral_public,
        &public.x25519,
        aad,
    )?;
    let mut encapsulation = [0; ENCAPSULATION_LEN];
    encapsulation[..ML_KEM_CIPHERTEXT_LEN].copy_from_slice(kem_ciphertext);
    encapsulation[ML_KEM_CIPHERTEXT_LEN..].copy_from_slice(&ephemeral_public);
    let mut ciphertext = Zeroizing::new(Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN));
    ciphertext.extend_from_slice(nonce);
    ciphertext.extend_from_slice(plaintext);
    let tag = XChaCha20Poly1305::new((&*key).into())
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, &mut ciphertext[NONCE_LEN..])
        .map_err(|_| InvalidSeal)?;
    ciphertext.extend_from_slice(&tag);
    Ok(Sealed {
        encapsulation,
        ciphertext: std::mem::take(&mut *ciphertext),
    })
}

/// Opened bytes are wiped on drop and intentionally have no `Debug` implementation.
pub struct Plaintext(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Plaintext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub fn open(
    private: &PrivateKey,
    encapsulation: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Plaintext, InvalidSeal> {
    if encapsulation.len() != ENCAPSULATION_LEN || ciphertext.len() < NONCE_LEN + TAG_LEN {
        return Err(InvalidSeal);
    }
    let (kem_ciphertext, ephemeral_public) = encapsulation.split_at(ML_KEM_CIPHERTEXT_LEN);
    let ephemeral_public = ephemeral_public.try_into().map_err(|_| InvalidSeal)?;
    let kem_ciphertext =
        ml_kem::Ciphertext::<MlKem768>::try_from(kem_ciphertext).map_err(|_| InvalidSeal)?;
    let (kem_private, _) = derive_ml_kem_key(&private.seed);
    let recipient_public = x25519_public(&private.x25519)?;
    let mut kem_shared = kem_private
        .decapsulate(&kem_ciphertext)
        .map_err(|_| InvalidSeal)?;
    let key = derive_aead_key(
        &private.x25519,
        ephemeral_public,
        kem_shared.as_slice(),
        ephemeral_public,
        &recipient_public,
        aad,
    );
    kem_shared.as_mut_slice().zeroize();
    let key = key?;
    let (nonce, sealed) = ciphertext.split_at(NONCE_LEN);
    let (encrypted, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let mut plaintext = Zeroizing::new(encrypted.to_vec());
    XChaCha20Poly1305::new((&*key).into())
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            aad,
            plaintext.as_mut_slice(),
            Tag::from_slice(tag),
        )
        .map_err(|_| InvalidSeal)?;
    Ok(Plaintext(plaintext))
}

#[cfg(test)]
fn seal_deterministic(
    public: &PublicKey,
    plaintext: &[u8],
    aad: &[u8],
    kem_randomness: [u8; 32],
    ephemeral: [u8; X25519_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Sealed, InvalidSeal> {
    use ml_kem::{EncapsulateDeterministic, Encoded};
    type EncapsulationKey = <MlKem768 as KemCore>::EncapsulationKey;
    let key = EncapsulationKey::from_bytes(&Encoded::<EncapsulationKey>::from(public.ml_kem_768));
    let ephemeral = agreement::PrivateKey::from_private_key(&agreement::X25519, &ephemeral)
        .map_err(|_| InvalidSeal)?;
    let (ct, mut shared) = key
        .encapsulate_deterministic(&kem_randomness.into())
        .map_err(|_| InvalidSeal)?;
    let result = seal_inner(
        public,
        plaintext,
        aad,
        ct.as_slice(),
        shared.as_slice(),
        &ephemeral,
        &nonce,
    );
    shared.as_mut_slice().zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_private() -> PrivateKey {
        let mut scalar = Zeroizing::new([0; X25519_LEN]);
        let mut seed = Zeroizing::new([0; ML_KEM_SEED_LEN]);
        getrandom::getrandom(scalar.as_mut_slice()).unwrap();
        getrandom::getrandom(seed.as_mut_slice()).unwrap();
        PrivateKey::from_seed(&scalar, &seed).unwrap()
    }

    #[test]
    fn sync_seal_production_roundtrips() {
        let private = random_private();
        let public = private.public_key().unwrap();
        let aad = b"signed address";
        for size in [0, 33, 262_144] {
            let plaintext: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            let sealed = seal(&public, &plaintext, aad).unwrap();
            assert_eq!(sealed.encapsulation.len(), 1120);
            assert_eq!(sealed.ciphertext.len(), size + 24 + 16);
            let opened = open(&private, &sealed.encapsulation, &sealed.ciphertext, aad).unwrap();
            assert!(opened.as_ref() == plaintext);
        }
    }

    #[test]
    fn sync_seal_rejects_tampering_wrong_key_and_truncation() {
        let private = random_private();
        let public = private.public_key().unwrap();
        let aad = b"signed address";
        let sealed = seal(&public, b"sample", aad).unwrap();
        assert!(open(
            &private,
            &sealed.encapsulation,
            &sealed.ciphertext,
            b"other address"
        )
        .is_err());
        assert!(open(
            &random_private(),
            &sealed.encapsulation,
            &sealed.ciphertext,
            aad
        )
        .is_err());
        assert!(open(
            &private,
            &sealed.encapsulation[..1119],
            &sealed.ciphertext,
            aad
        )
        .is_err());
        assert!(open(
            &private,
            &sealed.encapsulation,
            &sealed.ciphertext[..39],
            aad
        )
        .is_err());
        for index in [0, 1088] {
            let mut enc = sealed.encapsulation;
            enc[index] ^= 1;
            assert!(open(&private, &enc, &sealed.ciphertext, aad).is_err());
        }
        for index in [0, 24, sealed.ciphertext.len() - 1] {
            let mut ct = sealed.ciphertext.clone();
            ct[index] ^= 1;
            assert!(open(&private, &sealed.encapsulation, &ct, aad).is_err());
        }
        let low_order = PublicKey {
            x25519: [0; 32],
            ..public
        };
        assert!(seal(&low_order, b"sample", aad).is_err());
    }

    #[test]
    fn sync_seal_known_answers() {
        let mut seed = [0x42; ML_KEM_SEED_LEN];
        seed[32..].fill(0x84);
        let private = PrivateKey::from_seed(&[0x11; 32], &seed).unwrap();
        let public = private.public_key().unwrap();
        let (_, expected_ml_kem) =
            MlKem768::generate_deterministic(&[0x42; 32].into(), &[0x84; 32].into());
        assert_eq!(
            public.ml_kem_768.as_slice(),
            expected_ml_kem.as_bytes().as_slice()
        );

        let box_id = "22222222222222222222222222222222";
        let mut entry = KeyEntry::new(box_id.into(), box_id.into(), &public);
        // An entry that states no mode, as builds that predate `secrets_mode` write it.
        // The pinned digest below covers these bytes.
        let key_entry_body = serde_json::to_string(&entry).unwrap();
        assert!(!key_entry_body.contains("secrets_mode"));
        assert_eq!(entry.public_key().unwrap(), public);
        entry.key_id.replace_range(..1, "g");
        assert!(entry.public_key().is_err());

        let aad = format!(
            concat!(
                r#"{{"writer_box":"11111111111111111111111111111111","recipient_box":"{0}","#,
                r#""writer_machine_id":"11111111111111111111111111111111","recipient_machine_id":"{0}","#,
                r#""generation":"42","writer_key_id":"33333333333333333333333333333333","recipient_key_id":"{1}"}}"#,
            ),
            box_id,
            public.key_id()
        );
        let plaintext = br#"{"kind":"ended"}"#;
        let sealed = seal_deterministic(
            &public,
            plaintext,
            aad.as_bytes(),
            [0x76; 32],
            [0x24; 32],
            [0x13; 24],
        )
        .unwrap();
        let opened = open(
            &private,
            &sealed.encapsulation,
            &sealed.ciphertext,
            aad.as_bytes(),
        )
        .unwrap();
        assert!(opened.as_ref() == plaintext);

        #[derive(Serialize)]
        struct ListBody<'a> {
            aad: &'a str,
            enc_b64: String,
            ciphertext_b64: String,
        }
        let list_body = serde_json::to_string(&ListBody {
            aad: &aad,
            enc_b64: STANDARD.encode(sealed.encapsulation),
            ciphertext_b64: STANDARD.encode(&sealed.ciphertext),
        })
        .unwrap();
        let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).unwrap();
        let key_sig = signer.sign(&key_entry_signing_input(&key_entry_body));
        let list_sig = signer.sign(&list_signing_input(&list_body));
        assert_eq!(public.key_id(), "61fbe525363f26085431dbc7c7d08623");
        // Pin a digest of each large field and exact bytes for the shorter outputs.
        assert_eq!(
            format!("{:x}", Sha256::digest(key_entry_body.as_bytes())),
            "ba88151ed8988aa3843aa5f64810b464446dbb196da280f4d1a6448baa7d8b7e"
        );
        assert_eq!(STANDARD.encode(key_sig.as_ref()), "ApNdPwJ1SEOF7gLhIRozmahCFe7JJ8lWr55oQAjDAMvwUAfaLsc2NJfIfyVntuWYHWXiRl0aLgGm5g2iS0tMBg==");
        assert_eq!(
            format!("{:x}", Sha256::digest(sealed.encapsulation)),
            "a2a130426feb3355fd13e085c8e6c69b80bc7abfaa1cd74de5a8f0aad0511ba4"
        );
        assert_eq!(
            STANDARD.encode(&sealed.ciphertext),
            "ExMTExMTExMTExMTExMTExMTExMTExMT7nr5UgmsH2A5vCniKFfVtt920slk4T9JUPdpYr82g84="
        );
        assert_eq!(STANDARD.encode(list_sig.as_ref()), "1Lp47V/6C4u+yPOh3R8SFDqdmJqejZhSjZkHkbuuZv2zyI0WXJjxvIddMM/fwtvfUNK41/zRrPUhElOiXAUDDA==");
    }

    #[test]
    fn key_entry_bytes_for_each_stated_mode_are_pinned() {
        let mut seed = [0x42; ML_KEM_SEED_LEN];
        seed[32..].fill(0x84);
        let public = PrivateKey::from_seed(&[0x11; 32], &seed)
            .unwrap()
            .public_key()
            .unwrap();
        let box_id = "22222222222222222222222222222222";
        let plain =
            serde_json::to_string(&KeyEntry::new(box_id.into(), box_id.into(), &public)).unwrap();
        for (mode, digest) in [
            (
                SecretsMode::Forwarded,
                "541bb8b60e3861c9034ba086b65d32c2f2214d48fd4133ed6dcb785d364e6626",
            ),
            (
                SecretsMode::Fleet,
                "8c35f6f0554e6d005db9954ac493a2b4e344d71a94ab3479535ad572feeb4c3b",
            ),
        ] {
            let body = serde_json::to_string(
                &KeyEntry::new(box_id.into(), box_id.into(), &public).stating(mode),
            )
            .unwrap();
            // The mode is the last member, after the bytes an entry without one has.
            assert_eq!(
                body,
                format!(
                    "{},\"secrets_mode\":\"{}\"}}",
                    plain.strip_suffix('}').unwrap(),
                    mode.as_str()
                )
            );
            assert_eq!(
                format!("{:x}", Sha256::digest(body.as_bytes())),
                digest,
                "{mode:?}"
            );
            let decoded: KeyEntry = serde_json::from_str(&body).unwrap();
            assert_eq!(decoded.secrets_mode, Some(mode));
        }
    }

    #[test]
    fn key_entry_reads_only_the_known_secrets_modes() {
        let public = random_private().public_key().unwrap();
        let box_id = "22222222222222222222222222222222";
        let body =
            serde_json::to_value(KeyEntry::new(box_id.into(), box_id.into(), &public)).unwrap();
        let decode = |mode: Option<serde_json::Value>| {
            let mut body = body.clone();
            if let Some(mode) = mode {
                body["secrets_mode"] = mode;
            }
            serde_json::from_value::<KeyEntry>(body).map(|entry| entry.secrets_mode)
        };
        assert_eq!(decode(None).unwrap(), None);
        assert_eq!(
            decode(Some("forwarded".into())).unwrap(),
            Some(SecretsMode::Forwarded)
        );
        assert_eq!(
            decode(Some("fleet".into())).unwrap(),
            Some(SecretsMode::Fleet)
        );
        for refused in [
            serde_json::json!("local"),
            serde_json::json!("Fleet"),
            serde_json::json!(""),
            serde_json::Value::Null,
            serde_json::json!(1),
        ] {
            assert!(decode(Some(refused.clone())).is_err(), "{refused} decoded");
        }
        // A member that this build doesn't know changes nothing.
        let mut unknown = body.clone();
        unknown["secrets"] = "fleet".into();
        let read: KeyEntry = serde_json::from_value(unknown).unwrap();
        assert_eq!(read.public_key().unwrap(), public);
        assert_eq!(read.secrets_mode, None);
    }
}
