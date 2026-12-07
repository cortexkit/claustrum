//! Recovery keys, their sealed vault rows, and portable recovery files.
#![cfg_attr(
    not(feature = "test-support"),
    doc = "\nFault injection is not available without `test-support`:\n\n\
           ```compile_fail\nuse credentials_core::recovery::inject_wrap_file_fault;\n```"
)]

mod bip39_english;
mod derive;
mod export_file;
mod heal;
mod rotate;
mod rows;
#[cfg(test)]
mod vectors_test;
mod words;
mod wrap_file;

use crate::secret::Secret;
use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305};
use zeroize::Zeroizing;

pub use derive::{derive_engram_key, derive_wrap_key, recovery_key_id};
pub use export_file::{
    read_export_file, seal_export_file, ExportFile, ExportSealError, RecoveryFileInvalid,
};
pub use heal::{heal_recovery, RecoveryHealError};
pub(crate) use rotate::{prepare_rotation, reseal_recovery_key_tx, rotate_prepared};
pub use rotate::{RecoveryRotationError, RecoveryRotationReport};
pub use rows::{
    has_pending_recovery_key, has_recovery_key, read_pending_recovery_key, read_recovery_key,
    PendingRecoveryKey, RecoveryAudit, RecoveryChange, RecoveryChangeActor, RecoveryRowError,
    RecoveryTransaction,
};
pub use words::{encode_words, read_words, RecoveryInputInvalid};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use wrap_file::{inject_wrap_file_fault, WrapFileFault, WrapFileFaultGuard};
pub use wrap_file::{
    read_wrap_file, seal_wrap_file, wrap_file_key_id, write_wrap_file, WrapFile, WrapOpenError,
    WrapRead,
};

const ENTROPY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const SEALED_BYTES: usize = ENTROPY_BYTES + 16;

/// The 256 bits of entropy represented by the recovery words, not a BIP39 seed.
pub type RecoveryKey = Secret<[u8; ENTROPY_BYTES]>;

/// Generate a fresh recovery key using the OS random source.
pub fn generate_recovery_key() -> Result<RecoveryKey, getrandom::Error> {
    let mut bytes = Zeroizing::new([0; ENTROPY_BYTES]);
    getrandom::getrandom(bytes.as_mut_slice())?;
    Ok(Secret::new(*bytes))
}

fn seal_secret(
    key: &Secret<[u8; ENTROPY_BYTES]>,
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    secret: &[u8; ENTROPY_BYTES],
) -> [u8; SEALED_BYTES] {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let mut buffer = Zeroizing::new(*secret);
    let tag = cipher
        .encrypt_in_place_detached(nonce.into(), aad, buffer.as_mut_slice())
        .expect("fixed recovery plaintext and associated data fit in one message");
    let mut sealed = [0; SEALED_BYTES];
    sealed[..ENTROPY_BYTES].copy_from_slice(buffer.as_slice());
    sealed[ENTROPY_BYTES..].copy_from_slice(&tag);
    sealed
}

fn open_secret(
    key: &Secret<[u8; ENTROPY_BYTES]>,
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    sealed: &[u8; SEALED_BYTES],
) -> Result<Zeroizing<[u8; ENTROPY_BYTES]>, RecoveryInputInvalid> {
    let (ciphertext, tag) = sealed.split_at(ENTROPY_BYTES);
    let mut plaintext = Zeroizing::new([0; ENTROPY_BYTES]);
    plaintext.copy_from_slice(ciphertext);
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt_in_place_detached(
            nonce.into(),
            aad,
            plaintext.as_mut_slice(),
            Tag::from_slice(tag),
        )
        .map_err(|_| RecoveryInputInvalid)?;
    Ok(plaintext)
}
