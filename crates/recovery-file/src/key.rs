//! The recovery key, its id, and the other secrets this crate hands out.

use std::fmt;

use aws_lc_rs::constant_time;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{encoding::hex, SECRET_BYTES};

const RECOVERY_KEY_ID_INFO: &[u8] = b"claustrum/recovery-key-id/v1";

/// Two types with the same 32 secret bytes. They stay separate types so that a passkey's
/// output can't be passed where a recovery key belongs, or the other way round.
macro_rules! secret_32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Zeroizing<[u8; SECRET_BYTES]>);

        impl $name {
            /// Take ownership of the bytes. They are wiped when this value is dropped, but
            /// a copy that the caller keeps is not.
            pub fn new(bytes: [u8; SECRET_BYTES]) -> Self {
                Self(Zeroizing::new(bytes))
            }

            /// Borrow the secret bytes. Use the borrow where it is needed and drop it: a
            /// copy made from it is not wiped.
            pub fn expose(&self) -> &[u8; SECRET_BYTES] {
                &self.0
            }
        }

        /// Prints `<redacted>`, never the bytes.
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("<redacted>")
            }
        }

        /// Compares in constant time.
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                constant_time::verify_slices_are_equal(self.expose(), other.expose()).is_ok()
            }
        }

        impl Eq for $name {}
    };
}

secret_32! {
    /// The 32-byte recovery key of a vault. Whoever holds it can open the vault's backup.
    ///
    /// These are the 256 bits that the 24 words stand for. No seed is derived from the words,
    /// as a wallet with the same word list would do. The bytes are wiped on drop, and `Debug`
    /// prints `<redacted>`.
    RecoveryKey
}

secret_32! {
    /// What a passkey returned for a PRF input (`results.first` in WebAuthn).
    ///
    /// Together with the recovery file, these 32 bytes give the recovery key. They are
    /// wiped on drop, and `Debug` prints `<redacted>`.
    PrfOutput
}

impl PrfOutput {
    /// Whether any bit is set. Some authenticators return 32 zero bytes when they don't
    /// support the PRF extension. A file sealed under those would open for everybody.
    pub fn is_usable(&self) -> bool {
        // Look at every byte before deciding, so the time taken says nothing about the output.
        self.expose().iter().fold(0, |seen, byte| seen | byte) != 0
    }
}

/// The recovery key written as 24 words. Wiped on drop, and `Debug` prints `<redacted>`.
pub struct RecoveryWords(pub(crate) Zeroizing<String>);

impl RecoveryWords {
    /// Borrow the words, lowercase and separated by single spaces.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RecoveryWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Return the non-secret recovery key id as 32 lowercase hex characters.
pub fn recovery_key_id(key: &RecoveryKey) -> String {
    hex(&recovery_key_id_bytes(key))
}

pub(crate) fn recovery_key_id_bytes(key: &RecoveryKey) -> [u8; 16] {
    let mut id = [0; 16];
    Hkdf::<Sha256>::new(None, key.expose())
        .expand(RECOVERY_KEY_ID_INFO, &mut id)
        .expect("the recovery key id length is within HKDF's limit");
    id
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
    fn secrets_are_redacted_and_compare_by_value() {
        let (key, prf) = (RecoveryKey::new([0x42; 32]), PrfOutput::new([0x42; 32]));
        let words = crate::encode_words(&key);
        assert_eq!(
            format!("{key:?} {prf:?} {words:?}"),
            "<redacted> <redacted> <redacted>"
        );
        assert_eq!(key, key.clone());
        assert_ne!(key, RecoveryKey::new([0x43; 32]));
        assert_ne!(prf, PrfOutput::new([0x43; 32]));
    }
}
