//! This computer's sender keys for phone alerts, `kem:mac-push:<n>`, and the secret each
//! paired phone shares with this computer.
//!
//! Such a key is made together with 32 random bytes, its root, sealed in the same vault
//! record. A phone's secret is derived from the root and the phone's fingerprint, so
//! nothing has to be stored per phone. The secret goes into the encryption of an alert
//! beside the X25519 keys. Somebody who records alerts and later breaks X25519 with a
//! quantum computer still can't read them.
use crate::kem;
use crate::record::{CredentialKind, VaultRecord};
use crate::secret::{Secret, SecretBytes};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Every id under this prefix that ends in a plain number is a sender key.
pub const SENDER_KEY_PREFIX: &str = "kem:mac-push:";
/// The root of a sender key is exactly this many bytes.
pub const ROOT_LEN: usize = 32;
/// The raw fingerprint of a paired phone.
pub const FINGERPRINT_LEN: usize = 16;

/// The `info` of an alert that is sealed with a phone's secret. No other seal may use it.
pub const AUTH_PSK_INFO: &[u8] = b"cortexkit-push-seal/v3/auth-psk";
/// The first byte of the envelope of such an alert.
pub const AUTH_PSK_VERSION: u8 = 3;
/// The longest text of such an alert.
pub const MAX_ALERT_TEXT: usize = 2048;

const PSK_INFO: &[u8] = b"ck-push-psk-v1";
const PSK_ID_LABEL: &[u8] = b"ck-push-psk-id-v1";

/// The number `n` of `kem:mac-push:<n>`. An id with leading zeros, a sign, or anything
/// other than a positive number is an ordinary KEM key: it never gets a root and is in no
/// list of sender keys.
pub fn sender_number(credential_id: &str) -> Option<u64> {
    let digits = credential_id.strip_prefix(SENDER_KEY_PREFIX)?;
    let number: u64 = digits.parse().ok()?;
    (number > 0 && number.to_string() == digits).then_some(number)
}

/// Make a KEM key's record. A sender key for phone alerts gets its root here, in the
/// same record, and no other key gets one.
pub fn new_kem_record(credential_id: &str, source: &str) -> Result<VaultRecord, String> {
    let pem = kem::generate_key()?;
    let mut record =
        VaultRecord::new_static(CredentialKind::KemKey, source, pem.into_bytes(), None);
    if sender_number(credential_id).is_some() {
        record.push_root = Some(generate_root()?);
    }
    Ok(record)
}

fn generate_root() -> Result<SecretBytes, String> {
    // Take ownership first, so the bytes are scrubbed on the error path too.
    let mut root = Zeroizing::new(vec![0; ROOT_LEN]);
    getrandom::getrandom(&mut root).map_err(|_| "root randomness unavailable".to_string())?;
    Ok(Secret::new(std::mem::take(&mut *root)))
}

/// Seal one alert for a phone with its secret: HPKE mode AuthPSK with the stored key as the
/// sender's static key. Returns `(enc, ciphertext)`. The associated data is
/// [`alert_aad`] of the key, and `info` is [`AUTH_PSK_INFO`].
///
/// This is the only place that seals with a phone's secret. It refuses every request until
/// the shared crate `cortexkit-push-seal` offers this kind of seal.
pub fn seal_for_phone(
    _sender_pem: &str,
    _recipient_public_key: &[u8],
    _secret: &PhoneSecret,
    _plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), kem::SealError> {
    Err(kem::SealError::Failed)
}

/// Whether a record may be sealed under this id: only a sender key can carry a root, and
/// a root has its exact length.
pub(crate) fn root_fits(credential_id: &str, record: &VaultRecord) -> bool {
    record.push_root.as_ref().is_none_or(|root| {
        record.kind == CredentialKind::KemKey
            && sender_number(credential_id).is_some()
            && root.expose().len() == ROOT_LEN
    })
}

/// A root belongs to its key for the key's whole life. If a write stores the key that is
/// already there, keep what was made with it: a key without a root doesn't get one, and a
/// root is neither lost nor exchanged. A new key brings its own.
pub(crate) fn keep_root_of_same_key(incoming: &mut VaultRecord, stored: &VaultRecord) {
    let key_id = |record: &VaultRecord| {
        let pem = std::str::from_utf8(record.payload.expose()).ok()?;
        kem::public_half(pem).ok().map(|(_, key_id)| key_id)
    };
    if incoming.kind != CredentialKind::KemKey || stored.kind != CredentialKind::KemKey {
        return;
    }
    if key_id(incoming).is_some_and(|id| key_id(stored) == Some(id)) {
        incoming.push_root = stored.push_root.clone();
    }
}

/// The associated data of an alert sealed with a phone's secret: the version byte and the
/// 8 bytes of the sender's key id, as they start the envelope.
pub fn alert_aad(key_id: &str) -> Option<[u8; 9]> {
    let mut aad = [AUTH_PSK_VERSION; 9];
    aad[1..].copy_from_slice(&lower_hex::<8>(key_id)?);
    Some(aad)
}

/// Decode exactly `N` bytes of lowercase hex.
pub fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    if text.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = (digit(*high)? << 4) | digit(*low)?;
    }
    Some(bytes)
}

/// The secret one phone shares with this computer for one sender key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneSecret {
    pub psk: Secret<[u8; 32]>,
    /// Names the secret without revealing it. Not itself secret.
    pub psk_id: [u8; 8],
}

/// Derive a phone's secret from a sender key's root:
///
/// ```text
/// psk    = HKDF-SHA256(salt = empty, ikm = root, info = "ck-push-psk-v1" || fingerprint, 32)
/// psk_id = first 8 bytes of SHA-256("ck-push-psk-id-v1" || psk)
/// ```
pub fn derive_phone_secret(root: &SecretBytes, fingerprint: &[u8; FINGERPRINT_LEN]) -> PhoneSecret {
    let mut psk = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, root.expose())
        .expand_multi_info(&[PSK_INFO, fingerprint], psk.as_mut_slice())
        .expect("32 bytes are within HKDF's limit");
    let digest = Sha256::new()
        .chain_update(PSK_ID_LABEL)
        .chain_update(psk.as_slice())
        .finalize();
    let mut psk_id = [0; 8];
    psk_id.copy_from_slice(&digest[..8]);
    PhoneSecret {
        psk: Secret::new(*psk),
        psk_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_positive_numbers_name_a_push_sender_key() {
        for (id, number) in [
            ("kem:mac-push:1", Some(1)),
            ("kem:mac-push:18446744073709551615", Some(u64::MAX)),
            ("kem:mac-push:18446744073709551616", None),
            ("kem:mac-push:0", None),
            ("kem:mac-push:01", None),
            ("kem:mac-push:+1", None),
            ("kem:mac-push:", None),
            ("kem:mac-push:1:2", None),
            ("kem:mac-push:old", None),
            ("kem:push:1", None),
            ("signing:mac-push:1", None),
        ] {
            assert_eq!(sender_number(id), number, "{id}");
        }
    }

    #[test]
    fn lower_hex_takes_exact_lengths_and_no_other_spelling() {
        assert_eq!(lower_hex::<2>("0fa9"), Some([0x0f, 0xa9]));
        for text in [
            "0FA9", "0fa", "0fa90", "0fa900", "", "0f g", "+fa9", "0x0f", "é1a",
        ] {
            assert_eq!(lower_hex::<2>(text), None, "{text:?}");
        }
        let expected = Some([3, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        assert_eq!(alert_aad("0011223344556677"), expected);
    }

    #[test]
    fn a_push_root_is_made_with_a_sender_key_and_with_no_other_kem_key() {
        let first = new_kem_record("kem:mac-push:1", "t").unwrap();
        let second = new_kem_record("kem:mac-push:1", "t").unwrap();
        let root = first.push_root.as_ref().unwrap();
        assert_eq!(root.expose().len(), ROOT_LEN);
        assert_ne!(Some(root), second.push_root.as_ref(), "each root is random");
        assert_ne!(first.payload, second.payload);
        for id in ["kem:mac-push:old", "kem:recipient:1", "kem:bus-seal:1"] {
            assert!(new_kem_record(id, "t").unwrap().push_root.is_none(), "{id}");
        }
    }

    /// The expected values were computed with Python's `hmac` and `hashlib`, not with
    /// this code.
    #[test]
    fn a_phone_secret_matches_independently_computed_values() {
        let root = SecretBytes::new((0u8..32).collect());
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (fingerprint, psk, psk_id) in [
            (
                [0x11; 16],
                "586f2b1e3f726bb1ed218f35ca54b58000fd3cc412cc8f05a9e48f0089434c70",
                "4251f4bdc0ab24ae",
            ),
            (
                [0x22; 16],
                "c3bf4bd389d30bf61e3c99a0913f249dd9917e27f4191b5cd7e3878248f82d7b",
                "57b95a597bbe14ce",
            ),
        ] {
            let secret = derive_phone_secret(&root, &fingerprint);
            assert_eq!(hex(secret.psk.expose()), psk);
            assert_eq!(hex(&secret.psk_id), psk_id);
            assert!(!format!("{secret:?}").contains(psk));
            assert!(format!("{secret:?}").contains("<redacted>"));
        }
    }
}
