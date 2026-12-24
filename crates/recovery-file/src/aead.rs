//! Sealing and opening one 32-byte secret with XChaCha20-Poly1305.

use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305};
use zeroize::Zeroizing;

use crate::{words::RecoveryInputInvalid, NONCE_BYTES, SEALED_BYTES, SECRET_BYTES};

/// Seal a 32-byte secret and authenticate `aad` with it. The result is the ciphertext
/// followed by its tag. A key must never seal two secrets with the same nonce.
pub fn seal_secret(
    key: &[u8; SECRET_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    secret: &[u8; SECRET_BYTES],
) -> [u8; SEALED_BYTES] {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buffer = Zeroizing::new(*secret);
    let tag = cipher
        .encrypt_in_place_detached(nonce.into(), aad, buffer.as_mut_slice())
        .expect("fixed recovery plaintext and associated data fit in one message");
    let mut sealed = [0; SEALED_BYTES];
    sealed[..SECRET_BYTES].copy_from_slice(buffer.as_slice());
    sealed[SECRET_BYTES..].copy_from_slice(&tag);
    sealed
}

/// Open what [`seal_secret`] sealed. A wrong key and changed bytes are the same refusal.
pub fn open_secret(
    key: &[u8; SECRET_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    sealed: &[u8; SEALED_BYTES],
) -> Result<Zeroizing<[u8; SECRET_BYTES]>, RecoveryInputInvalid> {
    let (ciphertext, tag) = sealed.split_at(SECRET_BYTES);
    let mut plaintext = Zeroizing::new([0; SECRET_BYTES]);
    plaintext.copy_from_slice(ciphertext);
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(
            nonce.into(),
            aad,
            plaintext.as_mut_slice(),
            Tag::from_slice(tag),
        )
        .map_err(|_| RecoveryInputInvalid)?;
    Ok(plaintext)
}
