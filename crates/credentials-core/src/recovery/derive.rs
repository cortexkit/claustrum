use std::fmt::Write;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::secret::Secret;

use super::RecoveryKey;

const RECOVERY_KEY_ID_INFO: &[u8] = b"claustrum/recovery-key-id/v1";
const MASTER_KEY_WRAP_INFO: &[u8] = b"claustrum/master-key-wrap/v1";
const ENGRAM_RECOVERY_COPY_INFO: &[u8] = b"engram/recovery-copy/v1";

/// Return the non-secret recovery key id as 32 lowercase hex characters.
pub fn recovery_key_id(key: &RecoveryKey) -> String {
    recovery_key_id_hex(&recovery_key_id_bytes(key))
}

pub(crate) fn recovery_key_id_bytes(key: &RecoveryKey) -> [u8; 16] {
    let mut id = [0; 16];
    expand(key, RECOVERY_KEY_ID_INFO, &mut id);
    id
}

pub(super) fn recovery_key_id_hex(id: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(id.len() * 2);
    for byte in id {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Derive the key used to wrap the vault's master key.
pub fn derive_wrap_key(key: &RecoveryKey) -> Secret<[u8; 32]> {
    derive_key(key, MASTER_KEY_WRAP_INFO)
}

/// Derive the key used to seal Engram's recovery copy.
pub fn derive_engram_key(key: &RecoveryKey) -> Secret<[u8; 32]> {
    derive_key(key, ENGRAM_RECOVERY_COPY_INFO)
}

fn derive_key(key: &RecoveryKey, info: &[u8]) -> Secret<[u8; 32]> {
    let mut output = Zeroizing::new([0; 32]);
    expand(key, info, output.as_mut_slice());
    Secret::new(*output)
}

fn expand(key: &RecoveryKey, info: &[u8], output: &mut [u8]) {
    Hkdf::<Sha256>::new(None, key.expose())
        .expand(info, output)
        .expect("fixed recovery output lengths are within HKDF's limit");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn recovery_id_is_lower_hex_hkdf_not_a_bare_digest() {
        let key = RecoveryKey::new([0x42; 32]);
        let id = recovery_key_id(&key);
        assert_eq!(id, "ec6a224f51624fcb0da9f4f8cb2fd9dd");
        let digest = format!("{:x}", Sha256::digest(key.expose()));
        assert_ne!(id, digest[..32], "do not use truncated bare SHA-256");
    }

    #[test]
    fn recovery_derivations_use_distinct_labels_and_stay_redacted() {
        let key = RecoveryKey::new([0x42; 32]);
        let wrap = derive_wrap_key(&key);
        let engram = derive_engram_key(&key);
        // RFC 5869 extract (zero salt) and expand (one block), computed independently.
        assert_eq!(
            wrap,
            Secret::new([
                0x83, 0xb9, 0x39, 0x32, 0x5c, 0x3c, 0xb9, 0xd3, 0xca, 0x78, 0x80, 0xcd, 0x70, 0x1a,
                0xe3, 0x37, 0x73, 0x6e, 0xc3, 0xf5, 0x1f, 0x7a, 0xb1, 0x23, 0x57, 0x2a, 0xeb, 0x1d,
                0x4a, 0x56, 0xf5, 0x9a,
            ]),
            "wrap key test vector"
        );
        assert_eq!(
            engram,
            Secret::new([
                0x95, 0x9b, 0x48, 0x7f, 0x8a, 0x18, 0x3d, 0x77, 0xbe, 0xfa, 0x4f, 0x55, 0x60, 0xb2,
                0x4f, 0xba, 0x1a, 0x8c, 0x49, 0x8a, 0x12, 0xdf, 0xad, 0xed, 0xcc, 0xea, 0xc1, 0x41,
                0x23, 0xc9, 0x46, 0x11,
            ]),
            "Engram key test vector"
        );
        assert_eq!(
            format!("{key:?} {wrap:?} {engram:?}"),
            "<redacted> <redacted> <redacted>"
        );
    }
}
