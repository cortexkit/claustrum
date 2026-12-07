//! Recovery key generation, transcription, and domain-separated derivations.

mod bip39_english;
mod derive;
mod words;

use crate::secret::Secret;
use zeroize::Zeroizing;

pub use derive::{derive_engram_key, derive_wrap_key, recovery_key_id};
pub use words::{encode_words, read_words, RecoveryInputInvalid};

const ENTROPY_BYTES: usize = 32;

/// The 256 bits of entropy represented by the recovery words, not a BIP39 seed.
pub type RecoveryKey = Secret<[u8; ENTROPY_BYTES]>;

/// Generate a fresh recovery key using the OS random source.
pub fn generate_recovery_key() -> Result<RecoveryKey, getrandom::Error> {
    let mut bytes = Zeroizing::new([0; ENTROPY_BYTES]);
    getrandom::getrandom(bytes.as_mut_slice())?;
    Ok(Secret::new(*bytes))
}
