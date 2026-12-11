use super::{SecretError, ValidationError};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};

pub const P256_APPROVAL_PUBLIC_KEY_BYTES: usize = 65;
pub const RSA_APPROVAL_PUBLIC_KEY_BYTES: usize = 294;
pub const RSA_APPROVAL_SIGNATURE_BYTES: usize = 256;
const RSA_MODULUS_BYTES: usize = 256;

// For this profile every DER byte outside the modulus is fixed. Matching the
// exact encoding of the headers and exponent is equivalent to re-encoding the
// parsed key and comparing bytes. The leading 00 keeps the modulus positive.
const RSA_SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x01, 0x22, // SubjectPublicKeyInfo SEQUENCE
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    // rsaEncryption OID and NULL parameters
    0x03, 0x82, 0x01, 0x0f, 0x00, // BIT STRING (zero unused bits)
    0x30, 0x82, 0x01, 0x0a, // RSAPublicKey SEQUENCE
    0x02, 0x82, 0x01, 0x01, 0x00, // INTEGER (2048-bit modulus with sign byte)
];
const RSA_EXPONENT: &[u8] = &[0x01, 0x00, 0x01];
const RSA_SPKI_SUFFIX: &[u8] = &[0x02, 0x03, 0x01, 0x00, 0x01];

enum ApprovalKey<'a> {
    P256(VerifyingKey),
    Rsa2048(&'a [u8]),
}

fn p256_key(bytes: &[u8]) -> Option<VerifyingKey> {
    if bytes.len() != P256_APPROVAL_PUBLIC_KEY_BYTES || bytes.first() != Some(&4) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(bytes).ok()
}

fn rsa_modulus(bytes: &[u8]) -> Option<&[u8]> {
    let modulus = bytes
        .strip_prefix(RSA_SPKI_PREFIX)?
        .strip_suffix(RSA_SPKI_SUFFIX)?;
    // A lower top byte would be a smaller key and make the sign byte redundant.
    (modulus.len() == RSA_MODULUS_BYTES && modulus[0] & 0x80 != 0).then_some(modulus)
}

impl<'a> ApprovalKey<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        // The blob stores raw bytes, with disjoint lengths for the two forms.
        match bytes.len() {
            P256_APPROVAL_PUBLIC_KEY_BYTES => p256_key(bytes).map(Self::P256),
            RSA_APPROVAL_PUBLIC_KEY_BYTES => rsa_modulus(bytes).map(Self::Rsa2048),
            _ => None,
        }
    }
}

pub fn validate_approval_key(bytes: &[u8]) -> Result<(), ValidationError> {
    ApprovalKey::parse(bytes)
        .map(|_| ())
        .ok_or(ValidationError::InvalidParams)
}

#[derive(Debug, PartialEq, Eq)]
enum SignatureError {
    InvalidKey,
    InvalidSignature,
}

fn check_signature(
    bytes: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), SignatureError> {
    match ApprovalKey::parse(public_key).ok_or(SignatureError::InvalidKey)? {
        ApprovalKey::P256(key) => {
            let signature =
                Signature::from_der(signature).map_err(|_| SignatureError::InvalidSignature)?;
            key.verify(bytes, &signature)
                .map_err(|_| SignatureError::InvalidSignature)
        }
        ApprovalKey::Rsa2048(modulus) => {
            if signature.len() != RSA_APPROVAL_SIGNATURE_BYTES {
                return Err(SignatureError::InvalidSignature);
            }
            RsaPublicKeyComponents {
                n: modulus,
                e: RSA_EXPONENT,
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, bytes, signature)
            .map_err(|_| SignatureError::InvalidSignature)
        }
    }
}

pub fn verify_approval_signature(
    bytes: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), SecretError> {
    check_signature(bytes, signature, public_key).map_err(|_| SecretError::ApprovalInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    fn rsa_spki() -> Vec<u8> {
        [RSA_SPKI_PREFIX, &[0x81; 256], RSA_SPKI_SUFFIX].concat()
    }

    #[test]
    fn rsa_modulus_must_be_exactly_2048_bits_with_canonical_der() {
        let valid = rsa_spki();
        assert_eq!(valid.len(), 294);
        for top_byte in [0x80, 0xff] {
            let mut key = valid.clone();
            key[RSA_SPKI_PREFIX.len()] = top_byte;
            assert_eq!(validate_approval_key(&key), Ok(()));
        }
        let mut too_small = valid.clone();
        too_small[RSA_SPKI_PREFIX.len()] = 0x7f;
        assert!(validate_approval_key(&too_small).is_err());
        // The same smaller modulus in canonical DER has no sign-padding byte.
        too_small.remove(RSA_SPKI_PREFIX.len() - 1);
        for offset in [3, 22, 27, 31] {
            too_small[offset] -= 1;
        }
        assert!(validate_approval_key(&too_small).is_err());
        let mut too_large = valid.clone();
        too_large[RSA_SPKI_PREFIX.len() - 1] = 1;
        assert!(validate_approval_key(&too_large).is_err());

        let mut omitted_null = valid.clone();
        omitted_null.drain(17..19);
        omitted_null[3] -= 2;
        omitted_null[5] -= 2;
        assert!(validate_approval_key(&omitted_null).is_err());
        let mut wrong_oid = valid.clone();
        wrong_oid[16] = 2;
        assert!(validate_approval_key(&wrong_oid).is_err());
        let mut trailing = valid;
        trailing.push(0);
        assert!(validate_approval_key(&trailing).is_err());
    }

    #[test]
    fn rsa_approval_rejects_exponent_three() {
        let mut key = rsa_spki();
        assert_eq!(validate_approval_key(&key), Ok(()));
        key.truncate(key.len() - 5);
        key.extend_from_slice(&[0x02, 0x01, 0x03]);
        for offset in [3, 22, 27] {
            key[offset] -= 2;
        }
        assert!(validate_approval_key(&key).is_err());
    }

    #[test]
    fn approval_signature_algorithm_follows_the_stored_key_not_signature_width() {
        let bytes = b"test approval bytes";
        let rsa = rsa_spki();
        let p256 = SigningKey::from_slice(&[7; 32]).unwrap();
        let signature: Signature = p256.sign(bytes);
        let public = p256.verifying_key().to_encoded_point(false);
        assert_eq!(
            check_signature(bytes, signature.to_der().as_bytes(), public.as_bytes()),
            Ok(())
        );

        // Both keys parse independently of the answer. In each mismatch the
        // signature, not the key, must be the source of the refusal.
        for (key, wrong_signature) in [
            (rsa.as_slice(), signature.to_der().as_bytes()),
            (public.as_bytes(), &[0u8; 256][..]),
        ] {
            assert_eq!(
                check_signature(bytes, wrong_signature, key),
                Err(SignatureError::InvalidSignature)
            );
            assert_eq!(
                verify_approval_signature(bytes, wrong_signature, key),
                Err(SecretError::ApprovalInvalid)
            );
        }
    }
}
