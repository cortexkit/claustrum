//! Portable recovery keys sealed under a passkey's WebAuthn PRF output.

use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    aead::{open_secret, seal_secret},
    encoding::hex,
    key::recovery_key_id_bytes,
    words::RecoveryInputInvalid,
    PrfOutput, RecoveryKey, NONCE_BYTES, SEALED_BYTES, SECRET_BYTES,
};

/// The relying party of the recovery passkey. The file does not record it.
pub const PASSKEY_RP_ID: &str = "recovery.cortexkit.io";
/// The bytes every v1 passkey file starts with.
pub const PASSKEY_FILE_TAG: &[u8; 23] = b"ck-recovery-passkey/v1\n";
/// The longest credential id a file can hold, in bytes.
pub const PASSKEY_CREDENTIAL_ID_MAX_BYTES: usize = 1023;
/// The size of the largest valid file, in bytes. Refuse a longer one before reading it.
pub const PASSKEY_FILE_MAX_BYTES: usize = FIXED_FILE_BYTES + PASSKEY_CREDENTIAL_ID_MAX_BYTES;

const WRAP_KEY_INFO: &[u8] = b"claustrum/passkey-recovery/v1";
const RECOVERY_ID_BYTES: usize = 16;
const CREDENTIAL_ID_START: usize = PASSKEY_FILE_TAG.len() + 2;
const FIXED_FILE_BYTES: usize =
    CREDENTIAL_ID_START + SECRET_BYTES + RECOVERY_ID_BYTES + NONCE_BYTES + SEALED_BYTES;

/// The bytes are not a recovery file. No secret has been used at this point, and the error
/// keeps none of the contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryFileInvalid;

impl fmt::Display for RecoveryFileInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("recovery_file_invalid")
    }
}

impl std::error::Error for RecoveryFileInvalid {}

/// Check the credential-id length in bytes, for both sealing and file preflight.
pub fn validate_passkey_credential_id(len: usize) -> Result<(), RecoveryFileInvalid> {
    if !(1..=PASSKEY_CREDENTIAL_ID_MAX_BYTES).contains(&len) {
        return Err(RecoveryFileInvalid);
    }
    Ok(())
}

/// Why a passkey file could not be sealed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasskeySealError {
    /// The credential id is empty or longer than [`PASSKEY_CREDENTIAL_ID_MAX_BYTES`].
    InvalidCredentialId,
    /// All bytes of the PRF output are zero ([`PrfOutput::is_usable`]).
    InvalidPrfOutput,
    /// The operating system's random source failed.
    Randomness,
}

impl fmt::Display for PasskeySealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentialId => f.write_str("invalid passkey credential id length"),
            Self::InvalidPrfOutput => f.write_str("the passkey returned no usable PRF output"),
            Self::Randomness => f.write_str("passkey file nonce randomness unavailable"),
        }
    }
}

impl std::error::Error for PasskeySealError {}

/// Seal a recovery key into the bytes of a passkey file, with a fresh random nonce.
///
/// `prf_input` is the input that produced `prf_output`. It goes into the file's header,
/// so that an app knows later what to ask the passkey for.
pub fn seal_passkey_file(
    recovery_key: &RecoveryKey,
    credential_id: &[u8],
    prf_input: &[u8; SECRET_BYTES],
    prf_output: &PrfOutput,
) -> Result<Vec<u8>, PasskeySealError> {
    validate_passkey_credential_id(credential_id.len())
        .map_err(|_| PasskeySealError::InvalidCredentialId)?;
    if !prf_output.is_usable() {
        return Err(PasskeySealError::InvalidPrfOutput);
    }
    let mut nonce = [0; NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|_| PasskeySealError::Randomness)?;
    Ok(seal_passkey_file_with_nonce(
        recovery_key,
        credential_id,
        prf_input,
        prf_output,
        &nonce,
    ))
}

pub(crate) fn seal_passkey_file_with_nonce(
    recovery_key: &RecoveryKey,
    credential_id: &[u8],
    prf_input: &[u8; SECRET_BYTES],
    prf_output: &PrfOutput,
    nonce: &[u8; NONCE_BYTES],
) -> Vec<u8> {
    let len = u16::try_from(credential_id.len()).expect("validated credential id length fits u16");
    let mut bytes = Vec::with_capacity(FIXED_FILE_BYTES + credential_id.len());
    bytes.extend_from_slice(PASSKEY_FILE_TAG);
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(credential_id);
    bytes.extend_from_slice(prf_input);
    bytes.extend_from_slice(&recovery_key_id_bytes(recovery_key));
    let sealed = seal_secret(
        &derive_passkey_wrap_key(prf_output),
        nonce,
        &bytes,
        recovery_key.expose(),
    );
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&sealed);
    bytes
}

pub(crate) fn derive_passkey_wrap_key(prf_output: &PrfOutput) -> Zeroizing<[u8; SECRET_BYTES]> {
    let mut key = Zeroizing::new([0; SECRET_BYTES]);
    Hkdf::<Sha256>::new(None, prf_output.expose())
        .expand(WRAP_KEY_INFO, key.as_mut_slice())
        .expect("fixed passkey wrap key length is within HKDF's limit");
    key
}

/// A v1 file whose layout is valid. Its fields are unauthenticated until
/// [`PasskeyFile::open`] succeeds.
pub struct PasskeyFile {
    bytes: Vec<u8>,
    prf_input_start: usize,
}

impl PasskeyFile {
    /// Check the layout of a whole file. This needs no secret.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, RecoveryFileInvalid> {
        let len = bytes
            .strip_prefix(PASSKEY_FILE_TAG)
            .and_then(|body| body.first_chunk())
            .ok_or(RecoveryFileInvalid)?;
        let len = usize::from(u16::from_be_bytes(*len));
        validate_passkey_credential_id(len)?;
        if bytes.len() != FIXED_FILE_BYTES + len {
            return Err(RecoveryFileInvalid);
        }
        Ok(Self {
            bytes,
            prf_input_start: CREDENTIAL_ID_START + len,
        })
    }

    /// The credential id from the header: the passkey that opens this file.
    pub fn credential_id(&self) -> &[u8] {
        &self.bytes[CREDENTIAL_ID_START..self.prf_input_start]
    }

    /// The input for the WebAuthn PRF extension's `eval.first`. Pass these bytes unchanged,
    /// also for a file that an app's answer made: its header already holds the evaluated
    /// input.
    pub fn prf_input(&self) -> &[u8; SECRET_BYTES] {
        self.bytes[self.prf_input_start..self.id_start()]
            .try_into()
            .expect("validated PRF input length")
    }

    /// The unauthenticated recovery key id, rendered as 32 lowercase hex characters.
    pub fn header_id(&self) -> String {
        hex(self.header_id_bytes())
    }

    /// Open using `results.first` and check that the recovered key matches the header id.
    ///
    /// The refusal is the same for a wrong PRF output and for a file that was changed.
    pub fn open(&self, prf_output: &PrfOutput) -> Result<RecoveryKey, RecoveryInputInvalid> {
        let nonce_start = self.nonce_start();
        let nonce = self.bytes[nonce_start..nonce_start + NONCE_BYTES]
            .try_into()
            .expect("validated nonce length");
        let sealed = self
            .bytes
            .last_chunk()
            .expect("validated ciphertext length");
        let plaintext = open_secret(
            &derive_passkey_wrap_key(prf_output),
            nonce,
            &self.bytes[..nonce_start],
            sealed,
        )?;
        let key = RecoveryKey::new(*plaintext);
        if &recovery_key_id_bytes(&key) != self.header_id_bytes() {
            return Err(RecoveryInputInvalid);
        }
        Ok(key)
    }

    fn id_start(&self) -> usize {
        self.prf_input_start + SECRET_BYTES
    }

    fn nonce_start(&self) -> usize {
        self.id_start() + RECOVERY_ID_BYTES
    }

    fn header_id_bytes(&self) -> &[u8; RECOVERY_ID_BYTES] {
        self.bytes[self.id_start()..self.nonce_start()]
            .try_into()
            .expect("validated recovery key id length")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_bytes(bytes: &[u8]) -> Result<PasskeyFile, RecoveryFileInvalid> {
        PasskeyFile::from_bytes(bytes.to_vec())
    }

    #[test]
    fn passkey_credential_id_accepts_1023_and_refuses_1024() {
        assert_eq!(validate_passkey_credential_id(1023), Ok(()));
        assert_eq!(
            validate_passkey_credential_id(1024),
            Err(RecoveryFileInvalid)
        );
        assert_eq!(validate_passkey_credential_id(0), Err(RecoveryFileInvalid));

        let key = RecoveryKey::new([1; 32]);
        let prf_output = PrfOutput::new([2; 32]);
        let mut bytes = seal_passkey_file(&key, &[3; 1023], &[4; 32], &prf_output).unwrap();
        assert_eq!(from_bytes(&bytes).unwrap().credential_id(), &[3; 1023]);
        assert_eq!(
            seal_passkey_file(&key, &[3; 1024], &[4; 32], &prf_output),
            Err(PasskeySealError::InvalidCredentialId)
        );

        bytes[23..25].copy_from_slice(&1024_u16.to_be_bytes());
        bytes.insert(25, 3);
        assert_eq!(from_bytes(&bytes).err(), Some(RecoveryFileInvalid));
    }

    #[test]
    fn passkey_file_accepts_1168_bytes_and_refuses_1169() {
        let key = RecoveryKey::new([1; 32]);
        let prf_output = PrfOutput::new([2; 32]);
        let mut bytes = seal_passkey_file(&key, &[3; 1023], &[4; 32], &prf_output).unwrap();
        assert_eq!((bytes.len(), PASSKEY_FILE_MAX_BYTES), (1168, 1168));
        let file = from_bytes(&bytes).unwrap();
        assert_eq!(file.open(&prf_output), Ok(key));
        bytes.push(0);
        assert_eq!(from_bytes(&bytes).err(), Some(RecoveryFileInvalid));
    }

    #[test]
    fn passkey_seal_refuses_an_all_zero_prf_output() {
        let key = RecoveryKey::new([1; 32]);
        let seal = |prf| seal_passkey_file(&key, &[3], &[4; 32], &PrfOutput::new(prf));
        assert_eq!(seal([0; 32]), Err(PasskeySealError::InvalidPrfOutput));
        let mut last_bit = [0; 32];
        last_bit[31] = 1;
        assert!(seal(last_bit).is_ok());
    }

    #[test]
    fn passkey_seal_uses_fresh_nonces() {
        let key = RecoveryKey::new([1; 32]);
        let prf_output = PrfOutput::new([2; 32]);
        let first = seal_passkey_file(&key, &[3], &[4; 32], &prf_output).unwrap();
        let second = seal_passkey_file(&key, &[3], &[4; 32], &prf_output).unwrap();
        assert_ne!(&first[74..98], &second[74..98]);
        assert_eq!(from_bytes(&second).unwrap().open(&prf_output), Ok(key));
    }

    #[test]
    fn passkey_v1_relying_party_is_pinned() {
        assert_eq!(PASSKEY_RP_ID, "recovery.cortexkit.io");
    }
}
