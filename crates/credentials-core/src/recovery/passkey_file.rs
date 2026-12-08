//! Portable recovery keys sealed under a passkey's WebAuthn PRF output.

use super::{
    derive::{recovery_key_id_bytes, recovery_key_id_hex},
    open_secret, seal_secret, RecoveryFileInvalid, RecoveryInputInvalid, RecoveryKey,
    ENTROPY_BYTES, NONCE_BYTES, SEALED_BYTES,
};
use crate::secret::Secret;
use hkdf::Hkdf;
use sha2::Sha256;
use std::{fmt, fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

/// Relying party for the v1 recovery credential. The file does not encode it.
pub const PASSKEY_RP_ID: &str = "recovery.cortexkit.io";
pub const PASSKEY_FILE_TAG: &[u8; 23] = b"ck-recovery-passkey/v1\n";
pub const PASSKEY_CREDENTIAL_ID_MAX_BYTES: usize = 1023;
pub const PASSKEY_FILE_READ_CAP_BYTES: usize =
    FIXED_FILE_BYTES + PASSKEY_CREDENTIAL_ID_MAX_BYTES + 1;

const WRAP_KEY_INFO: &[u8] = b"claustrum/passkey-recovery/v1";
const PRF_BYTES: usize = 32;
const RECOVERY_ID_BYTES: usize = 16;
const CREDENTIAL_ID_START: usize = PASSKEY_FILE_TAG.len() + 2;
const FIXED_FILE_BYTES: usize =
    CREDENTIAL_ID_START + PRF_BYTES + RECOVERY_ID_BYTES + NONCE_BYTES + SEALED_BYTES;

/// Check the credential-id length in bytes, for both sealing and file preflight.
pub fn validate_passkey_credential_id(len: usize) -> Result<(), RecoveryFileInvalid> {
    if !(1..=PASSKEY_CREDENTIAL_ID_MAX_BYTES).contains(&len) {
        return Err(RecoveryFileInvalid);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasskeySealError {
    InvalidCredentialId,
    Randomness,
}

impl fmt::Display for PasskeySealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentialId => f.write_str("invalid passkey credential id length"),
            Self::Randomness => f.write_str("passkey file nonce randomness unavailable"),
        }
    }
}

impl std::error::Error for PasskeySealError {}

/// Seal a recovery key in memory using a fresh OS-random nonce.
pub fn seal_passkey_file(
    recovery_key: &RecoveryKey,
    credential_id: &[u8],
    prf_input: &[u8; PRF_BYTES],
    prf_output: &Secret<[u8; PRF_BYTES]>,
) -> Result<Vec<u8>, PasskeySealError> {
    validate_passkey_credential_id(credential_id.len())
        .map_err(|_| PasskeySealError::InvalidCredentialId)?;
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

pub(super) fn seal_passkey_file_with_nonce(
    recovery_key: &RecoveryKey,
    credential_id: &[u8],
    prf_input: &[u8; PRF_BYTES],
    prf_output: &Secret<[u8; PRF_BYTES]>,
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

pub(super) fn derive_passkey_wrap_key(
    prf_output: &Secret<[u8; PRF_BYTES]>,
) -> Secret<[u8; ENTROPY_BYTES]> {
    let mut key = Zeroizing::new([0; ENTROPY_BYTES]);
    Hkdf::<Sha256>::new(None, prf_output.expose())
        .expand(WRAP_KEY_INFO, key.as_mut_slice())
        .expect("fixed passkey wrap key length is within HKDF's limit");
    Secret::new(*key)
}

/// A v1 file that passed structural preflight. Its fields are unauthenticated
/// until `open` succeeds.
pub struct PasskeyFile {
    bytes: Vec<u8>,
    prf_input_start: usize,
}

/// Read and preflight a passkey file without using the passkey secret.
pub fn read_passkey_file(path: &Path) -> Result<PasskeyFile, RecoveryFileInvalid> {
    if !path.metadata().map_err(|_| RecoveryFileInvalid)?.is_file() {
        return Err(RecoveryFileInvalid);
    }
    read_passkey(File::open(path).map_err(|_| RecoveryFileInvalid)?)
}

fn read_passkey(reader: impl Read) -> Result<PasskeyFile, RecoveryFileInvalid> {
    // One extra byte detects trailing data even on the largest valid file.
    let mut bytes = Vec::with_capacity(PASSKEY_FILE_READ_CAP_BYTES);
    reader
        .take(PASSKEY_FILE_READ_CAP_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RecoveryFileInvalid)?;
    PasskeyFile::from_bytes(bytes)
}

impl PasskeyFile {
    /// Validate already-read bytes, for callers that dispatch by the file tag.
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

    /// The opaque credential id from the header.
    pub fn credential_id(&self) -> &[u8] {
        &self.bytes[CREDENTIAL_ID_START..self.prf_input_start]
    }

    /// The input for the WebAuthn PRF extension's `eval.first`.
    pub fn prf_input(&self) -> &[u8; PRF_BYTES] {
        self.bytes[self.prf_input_start..self.id_start()]
            .try_into()
            .expect("validated PRF input length")
    }

    /// The unauthenticated recovery key id, rendered as 32 lowercase hex characters.
    pub fn header_id(&self) -> String {
        recovery_key_id_hex(self.header_id_bytes())
    }

    /// Open using `results.first` and verify that the recovered key matches the header id.
    pub fn open(
        &self,
        prf_output: &Secret<[u8; PRF_BYTES]>,
    ) -> Result<RecoveryKey, RecoveryInputInvalid> {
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
        self.prf_input_start + PRF_BYTES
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
    use std::io::Cursor;

    #[test]
    fn passkey_credential_id_accepts_1023_and_refuses_1024() {
        assert_eq!(validate_passkey_credential_id(1023), Ok(()));
        assert_eq!(
            validate_passkey_credential_id(1024),
            Err(RecoveryFileInvalid)
        );
        assert_eq!(validate_passkey_credential_id(0), Err(RecoveryFileInvalid));

        let key = RecoveryKey::new([1; 32]);
        let prf_output = Secret::new([2; 32]);
        let bytes = seal_passkey_file(&key, &[3; 1023], &[4; 32], &prf_output).unwrap();
        let file = read_passkey(bytes.as_slice()).unwrap();
        assert_eq!(file.credential_id(), &[3; 1023]);
        assert_eq!(
            seal_passkey_file(&key, &[3; 1024], &[4; 32], &prf_output),
            Err(PasskeySealError::InvalidCredentialId)
        );

        let mut bytes = bytes;
        bytes[23..25].copy_from_slice(&1024_u16.to_be_bytes());
        bytes.insert(25, 3);
        assert!(matches!(
            read_passkey(bytes.as_slice()),
            Err(RecoveryFileInvalid)
        ));
    }

    #[test]
    fn passkey_file_read_accepts_1168_and_refuses_1169() {
        let key = RecoveryKey::new([1; 32]);
        let prf_output = Secret::new([2; 32]);
        let mut bytes = seal_passkey_file(&key, &[3; 1023], &[4; 32], &prf_output).unwrap();
        assert_eq!(bytes.len(), 1168);
        let mut cursor = Cursor::new(bytes.as_slice());
        let file = read_passkey(&mut cursor).unwrap();
        assert_eq!(cursor.position(), 1168);
        assert!(file.open(&prf_output).unwrap().expose() == key.expose());

        bytes.push(0);
        assert!(matches!(
            read_passkey(bytes.as_slice()),
            Err(RecoveryFileInvalid)
        ));
        bytes.resize(4096, 0);
        let mut cursor = Cursor::new(bytes);
        assert!(matches!(
            read_passkey(&mut cursor),
            Err(RecoveryFileInvalid)
        ));
        assert_eq!(cursor.position(), 1169);
    }

    #[test]
    fn passkey_seal_uses_fresh_nonces() {
        let key = RecoveryKey::new([1; 32]);
        let prf_output = Secret::new([2; 32]);
        let first = seal_passkey_file(&key, &[3], &[4; 32], &prf_output).unwrap();
        let second = seal_passkey_file(&key, &[3], &[4; 32], &prf_output).unwrap();
        assert_ne!(&first[74..98], &second[74..98]);
        let file = read_passkey(second.as_slice()).unwrap();
        assert!(file.open(&prf_output).unwrap().expose() == key.expose());
    }

    #[test]
    fn passkey_v1_relying_party_is_pinned() {
        assert_eq!(PASSKEY_RP_ID, "recovery.cortexkit.io");
    }
}
