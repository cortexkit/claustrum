//! Canonical signed entries that carry the public halves of a recovery key.

use super::{derive, recovery_key_id, RecoveryKey};
use crate::{secret::Secret, signing, sync_seal};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const VERSION: &str = "ck-recovery-lock/v1";
const OWN_DOMAIN: &[u8] = b"claustrum/recovery-lock/v1\0";
const PREVIOUS_DOMAIN: &[u8] = b"claustrum/recovery-lock-next/v1\0";
const HALVES_DOMAIN: &[u8] = b"claustrum/recovery-lock-halves/v1\0";
// THRESHOLD: limit the compact carried JSON, including base64 and both signatures.
const MAX_LOCK_ENTRY_BYTES: usize = 8_192;

/// A malformed body, invalid signature, or unusable key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidLockEntry;

impl std::fmt::Display for InvalidLockEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid recovery lock entry")
    }
}

impl std::error::Error for InvalidLockEntry {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockPublicHalves {
    pub lock: sync_seal::PublicKey,
    pub sign_ed25519: [u8; 32],
}

impl LockPublicHalves {
    pub fn derive(key: &RecoveryKey) -> Result<Self, InvalidLockEntry> {
        Ok(Self {
            lock: derive::lock_private_key(key)
                .and_then(|private| private.public_key())
                .map_err(|_| InvalidLockEntry)?,
            sign_ed25519: sign_public(&derive::derive_lock_sign(key))?,
        })
    }

    pub fn halves_sha256(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(HALVES_DOMAIN);
        hash.update(self.lock.ml_kem_768);
        hash.update(self.lock.x25519);
        hash.update(self.sign_ed25519);
        encode_hex(&hash.finalize())
    }

    /// Exercise the normal seal path so unusable recipient keys can't be accepted.
    fn check_recipient(&self) -> Result<(), InvalidLockEntry> {
        sync_seal::seal(&self.lock, &[], &[])
            .map(|_| ())
            .map_err(|_| InvalidLockEntry)
    }
}

/// The transport envelope. Decoding validates only the three members and their
/// base64url spelling; history validation decides whether their contents count.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "Map<String, Value>")]
pub struct LockEntry {
    body_b64url: String,
    signature_b64url: String,
    previous_signature_b64url: Option<String>,
}

impl TryFrom<Map<String, Value>> for LockEntry {
    type Error = InvalidLockEntry;

    fn try_from(map: Map<String, Value>) -> Result<Self, Self::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            body_b64url: String,
            signature_b64url: String,
            #[serde(deserialize_with = "Deserialize::deserialize")]
            previous_signature_b64url: Option<String>,
        }

        let envelope: Envelope =
            serde_json::from_value(Value::Object(map)).map_err(|_| InvalidLockEntry)?;
        for field in [
            Some(&envelope.body_b64url),
            Some(&envelope.signature_b64url),
            envelope.previous_signature_b64url.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            URL_SAFE_NO_PAD
                .decode(field)
                .map_err(|_| InvalidLockEntry)?;
        }
        Ok(Self {
            body_b64url: envelope.body_b64url,
            signature_b64url: envelope.signature_b64url,
            previous_signature_b64url: envelope.previous_signature_b64url,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    account_id: String,
    lock_ml_kem_768: String,
    lock_x25519: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    previous_sha256: Option<String>,
    recovery_key_id: String,
    sign_ed25519: String,
    v: String,
}

/// A checked body digest and the digest it names, if signed by an earlier key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockEntryLink {
    pub previous_sha256: Option<[u8; 32]>,
    pub body_sha256: [u8; 32],
}

impl LockEntryLink {
    fn parse(previous: Option<&str>, body: &[u8]) -> Result<Self, InvalidLockEntry> {
        let previous_sha256 = previous.map(decode_hex).transpose()?;
        Ok(Self {
            previous_sha256,
            body_sha256: Sha256::digest(body).into(),
        })
    }

    pub fn body_sha256_hex(&self) -> String {
        encode_hex(&self.body_sha256)
    }
}

/// A canonical entry with a checked account, own signature and usable recipient.
/// It does not by itself prove what the account should accept.
#[derive(Clone, Debug)]
pub struct VerifiedLockEntry {
    entry: LockEntry,
    account_id: String,
    recovery_key_id: String,
    halves: LockPublicHalves,
    link: LockEntryLink,
    body: Vec<u8>,
    previous_signature: Option<[u8; 64]>,
}

impl VerifiedLockEntry {
    pub fn entry(&self) -> &LockEntry {
        &self.entry
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn recovery_key_id(&self) -> &str {
        &self.recovery_key_id
    }

    pub fn halves(&self) -> &LockPublicHalves {
        &self.halves
    }

    pub fn link(&self) -> &LockEntryLink {
        &self.link
    }

    pub fn verify_previous(&self, previous: &Self) -> bool {
        self.account_id == previous.account_id
            && self.link.previous_sha256 == Some(previous.link.body_sha256)
            && self.previous_signature.as_ref().is_some_and(|signature| {
                UnparsedPublicKey::new(&ED25519, previous.halves.sign_ed25519)
                    .verify(&previous_signing_input(&self.body), signature)
                    .is_ok()
            })
    }

    /// Matching the recovery key id alone doesn't show that this key can sign for the entry.
    pub fn held_by(&self, key: &RecoveryKey) -> bool {
        sign_public(&derive::derive_lock_sign(key))
            .is_ok_and(|public| public == self.halves.sign_ed25519)
    }
}

impl LockEntry {
    pub(super) fn fits_carried_size(&self) -> bool {
        serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= MAX_LOCK_ENTRY_BYTES)
    }

    /// Validate one entry without reference to where it appears in the account's history.
    pub fn validate(&self, account_id: &str) -> Result<VerifiedLockEntry, InvalidLockEntry> {
        if !self.fits_carried_size() {
            return Err(InvalidLockEntry);
        }
        let body = self.body_bytes();
        let parsed: Body = serde_json::from_slice(&body).map_err(|_| InvalidLockEntry)?;
        if parsed.v != VERSION
            || parsed.account_id != account_id
            || !crate::valid_ulid(account_id)
            || decode_hex::<16>(&parsed.recovery_key_id).is_err()
            || parsed.previous_sha256.is_some() != self.previous_signature_b64url.is_some()
            || canonical_body(&parsed)? != body
        {
            return Err(InvalidLockEntry);
        }
        let link = LockEntryLink::parse(parsed.previous_sha256.as_deref(), &body)?;
        let halves = LockPublicHalves {
            lock: sync_seal::PublicKey {
                ml_kem_768: decode_half(&parsed.lock_ml_kem_768)?,
                x25519: decode_half(&parsed.lock_x25519)?,
            },
            sign_ed25519: decode_half(&parsed.sign_ed25519)?,
        };
        UnparsedPublicKey::new(&ED25519, halves.sign_ed25519)
            .verify(
                &own_signing_input(&body),
                &decode_half::<64>(&self.signature_b64url)?,
            )
            .map_err(|_| InvalidLockEntry)?;
        let previous_signature = self
            .previous_signature_b64url
            .as_deref()
            .map(decode_half)
            .transpose()?;
        halves.check_recipient()?;
        Ok(VerifiedLockEntry {
            entry: self.clone(),
            account_id: parsed.account_id,
            recovery_key_id: parsed.recovery_key_id,
            halves,
            link,
            body,
            previous_signature,
        })
    }

    /// Sign a first entry or extend a verified predecessor. If the previous key
    /// isn't held, the entry has no previous signature and cannot prove a link to it.
    pub fn build(
        account_id: &str,
        key: &RecoveryKey,
        previous: Option<&VerifiedLockEntry>,
        previous_key: Option<&RecoveryKey>,
    ) -> Result<Self, InvalidLockEntry> {
        if !crate::valid_ulid(account_id) || previous.is_some_and(|p| p.account_id != account_id) {
            return Err(InvalidLockEntry);
        }
        let signed_previous = previous.zip(previous_key).filter(|(p, key)| p.held_by(key));
        let halves = LockPublicHalves::derive(key)?;
        let body = canonical_body(&Body {
            account_id: account_id.to_owned(),
            lock_ml_kem_768: URL_SAFE_NO_PAD.encode(halves.lock.ml_kem_768),
            lock_x25519: URL_SAFE_NO_PAD.encode(halves.lock.x25519),
            previous_sha256: signed_previous.map(|(p, _)| p.link.body_sha256_hex()),
            recovery_key_id: recovery_key_id(key),
            sign_ed25519: URL_SAFE_NO_PAD.encode(halves.sign_ed25519),
            v: VERSION.to_owned(),
        })?;
        let signature_b64url = sign(key, &own_signing_input(&body))?;
        let previous_signature_b64url = signed_previous
            .map(|(_, key)| sign(key, &previous_signing_input(&body)))
            .transpose()?;
        Ok(Self {
            body_b64url: URL_SAFE_NO_PAD.encode(body),
            signature_b64url,
            previous_signature_b64url,
        })
    }

    pub fn body_bytes(&self) -> Vec<u8> {
        URL_SAFE_NO_PAD
            .decode(&self.body_b64url)
            .expect("transport base64 was checked")
    }
}

fn canonical_body(body: &Body) -> Result<Vec<u8>, InvalidLockEntry> {
    serde_jcs::to_vec(body).map_err(|_| InvalidLockEntry)
}

pub(super) fn own_signing_input(body: &[u8]) -> Vec<u8> {
    [OWN_DOMAIN, body].concat()
}

pub(super) fn previous_signing_input(body: &[u8]) -> Vec<u8> {
    [PREVIOUS_DOMAIN, body].concat()
}

fn sign_public(seed: &Secret<[u8; 32]>) -> Result<[u8; 32], InvalidLockEntry> {
    signing::prepare_ed25519_from_seed(seed, &[])
        .map_err(|_| InvalidLockEntry)?
        .public_key()
        .try_into()
        .map_err(|_| InvalidLockEntry)
}

fn sign(key: &RecoveryKey, input: &[u8]) -> Result<String, InvalidLockEntry> {
    Ok(
        signing::prepare_ed25519_from_seed(&derive::derive_lock_sign(key), input)
            .map_err(|_| InvalidLockEntry)?
            .sign_b64url(),
    )
}

fn decode_half<const N: usize>(encoded: &str) -> Result<[u8; N], InvalidLockEntry> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| InvalidLockEntry)?
        .try_into()
        .map_err(|_| InvalidLockEntry)
}

pub(super) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N], InvalidLockEntry> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != N || !remainder.is_empty() {
        return Err(InvalidLockEntry);
    }
    let nibble = |b| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(InvalidLockEntry),
    };
    let mut bytes = [0; N];
    for (out, &[high, low]) in bytes.iter_mut().zip(pairs) {
        *out = nibble(high)? << 4 | nibble(low)?;
    }
    Ok(bytes)
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("writing to String can't fail");
    }
    text
}
