//! The recovery key of a CortexKit vault, and the recovery file that a passkey opens.
//!
//! The vault and the apps use the same code from this crate, so a file that one of them
//! makes is a file that the other can open. Everything here takes bytes and returns bytes.
//! Nothing reads a file, uses the network or looks at a clock. The only outside input is
//! the operating system's random source, and the functions that use it say so.
//!
//! An app that answers a vault's card uses, in this order:
//!
//! 1. [`Statement::decode`] on the card's `statement_b64url`,
//! 2. [`Statement::evaluated_prf_input`] as the passkey's PRF input,
//! 3. [`seal_answer`] on the passkey's PRF output,
//! 4. [`envelope_bytes`], which the app signs with its own approval key,
//! 5. [`PasskeyFile::from_bytes`] and [`PasskeyFile::open`] on the file that comes back.
//!
//! The README has the whole sequence with an example. Error values never carry any of the
//! input that caused them, so they are safe to log.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Compiles the README's examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

mod aead;
mod answer;
mod bip39_english;
mod encoding;
mod envelope;
mod key;
mod passkey_file;
mod statement;
#[doc(hidden)]
pub mod vault_internal;
#[cfg(test)]
mod vectors_test;
mod words;

pub use answer::{
    seal_answer, Answer, DecapsulationKey, SealAnswerError, TransportInvalid, KEM_CIPHERTEXT_BYTES,
    SEALED_PRF_BYTES,
};
pub use envelope::{envelope_bytes, Envelope, EnvelopeInvalid};
pub use key::{recovery_key_id, PrfOutput, RecoveryKey, RecoveryWords};
pub use passkey_file::{
    seal_passkey_file, validate_passkey_credential_id, PasskeyFile, PasskeySealError,
    RecoveryFileInvalid, PASSKEY_CREDENTIAL_ID_MAX_BYTES, PASSKEY_FILE_MAX_BYTES, PASSKEY_FILE_TAG,
    PASSKEY_RP_ID,
};
pub use statement::{
    evaluated_prf_input, statement_sha256, Statement, StatementInvalid, KEM_PUBLIC_BYTES,
    REQUEST_LIFETIME_MS, STATEMENT_MAX_BYTES,
};
pub use words::{encode_words, parse_words, read_words, RecoveryInputInvalid};

/// Bytes in a recovery key, a PRF input and a PRF output.
pub(crate) const SECRET_BYTES: usize = 32;
/// Bytes in an XChaCha20-Poly1305 nonce.
pub(crate) const NONCE_BYTES: usize = 24;
/// Bytes of a sealed 32-byte secret: the ciphertext and its 16-byte tag.
pub(crate) const SEALED_BYTES: usize = SECRET_BYTES + 16;
