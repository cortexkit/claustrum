use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::secret::Secret;
use crate::sync_seal::{self, InvalidSeal, ML_KEM_SEED_LEN, X25519_LEN};

use super::RecoveryKey;

const MASTER_KEY_WRAP_INFO: &[u8] = b"claustrum/master-key-wrap/v1";
const ENGRAM_RECOVERY_COPY_INFO: &[u8] = b"engram/recovery-copy/v1";
const LOCK_X25519_INFO: &[u8] = b"claustrum/recovery-lock-x25519/v1";
const LOCK_ML_KEM_INFO: &[u8] = b"claustrum/recovery-lock-ml-kem-768/v1";
const LOCK_SIGN_INFO: &[u8] = b"claustrum/recovery-lock-sign/v1";

/// Derive the key used to wrap the vault's master key.
pub fn derive_wrap_key(key: &RecoveryKey) -> Secret<[u8; 32]> {
    derive_key(key, MASTER_KEY_WRAP_INFO)
}

/// Derive the key used to seal Engram's recovery copy.
pub fn derive_engram_key(key: &RecoveryKey) -> Secret<[u8; 32]> {
    derive_key(key, ENGRAM_RECOVERY_COPY_INFO)
}

pub(super) fn derive_lock_x25519(key: &RecoveryKey) -> Secret<[u8; X25519_LEN]> {
    derive_key(key, LOCK_X25519_INFO)
}

pub(super) fn derive_lock_ml_kem(key: &RecoveryKey) -> Secret<[u8; ML_KEM_SEED_LEN]> {
    derive_key(key, LOCK_ML_KEM_INFO)
}

pub(super) fn derive_lock_sign(key: &RecoveryKey) -> Secret<[u8; 32]> {
    derive_key(key, LOCK_SIGN_INFO)
}

pub(super) fn lock_private_key(key: &RecoveryKey) -> Result<sync_seal::PrivateKey, InvalidSeal> {
    sync_seal::PrivateKey::from_seed(
        derive_lock_x25519(key).expose(),
        derive_lock_ml_kem(key).expose(),
    )
}

fn derive_key<const N: usize>(key: &RecoveryKey, info: &[u8]) -> Secret<[u8; N]> {
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::new(None, key.expose())
        .expand(info, output.as_mut_slice())
        .expect("fixed recovery output lengths are within HKDF's limit");
    Secret::new(*output)
}

#[cfg(test)]
mod tests {
    use super::*;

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
