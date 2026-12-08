//! Password-protected portable recovery keys. Publication belongs to the caller
//! so it can commit the audit row before releasing the file.

use super::{
    open_secret, seal_secret, RecoveryInputInvalid, RecoveryKey, ENTROPY_BYTES, NONCE_BYTES,
    SEALED_BYTES,
};
use crate::secret::Secret;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use std::{fmt, fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

const TAG: &[u8; 22] = b"ck-recovery-export/v1\n";
const MEMORY_KIB: u32 = 65_536;
const PASSES: u32 = 3;
const LANES: u32 = 1;
const ARGON_VERSION: Version = Version::V0x13;
const PARAMETERS: [u8; 13] = {
    let [m0, m1, m2, m3] = MEMORY_KIB.to_be_bytes();
    let [t0, t1, t2, t3] = PASSES.to_be_bytes();
    let [p0, p1, p2, p3] = LANES.to_be_bytes();
    [
        m0,
        m1,
        m2,
        m3,
        t0,
        t1,
        t2,
        t3,
        p0,
        p1,
        p2,
        p3,
        ARGON_VERSION as u8,
    ]
};
const SALT_BYTES: usize = 16;
const SALT_START: usize = TAG.len() + PARAMETERS.len();
const NONCE_START: usize = SALT_START + SALT_BYTES;
const SEALED_START: usize = NONCE_START + NONCE_BYTES;
const FILE_BYTES: usize = SEALED_START + SEALED_BYTES;

/// A preflight refusal. Neither the file contents nor the underlying I/O error
/// are retained, and no password derivation has run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryFileInvalid;

impl fmt::Display for RecoveryFileInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("recovery_file_invalid")
    }
}

impl std::error::Error for RecoveryFileInvalid {}

/// Failure to seal an export in memory. This error contains no password or key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportSealError {
    Randomness,
    KeyDerivation,
}

impl fmt::Display for ExportSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Randomness => f.write_str("export salt or nonce randomness unavailable"),
            Self::KeyDerivation => f.write_str("export password key derivation failed"),
        }
    }
}

impl std::error::Error for ExportSealError {}

/// Seal a recovery key in memory using a fresh OS-random salt and nonce.
/// The caller checks any password policy and supplies the exact password bytes as UTF-8.
pub fn seal_export_file(
    recovery_key: &RecoveryKey,
    password: &Secret<String>,
) -> Result<[u8; FILE_BYTES], ExportSealError> {
    let mut salt = [0; SALT_BYTES];
    let mut nonce = [0; NONCE_BYTES];
    getrandom::getrandom(&mut salt).map_err(|_| ExportSealError::Randomness)?;
    getrandom::getrandom(&mut nonce).map_err(|_| ExportSealError::Randomness)?;
    seal_export_file_with_entropy(recovery_key, password, &salt, &nonce)
}

pub(super) fn seal_export_file_with_entropy(
    recovery_key: &RecoveryKey,
    password: &Secret<String>,
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
) -> Result<[u8; FILE_BYTES], ExportSealError> {
    let key = password_key(password, salt).map_err(|_| ExportSealError::KeyDerivation)?;
    let mut bytes = [0; FILE_BYTES];
    bytes[..TAG.len()].copy_from_slice(TAG);
    bytes[TAG.len()..SALT_START].copy_from_slice(&PARAMETERS);
    bytes[SALT_START..NONCE_START].copy_from_slice(salt);
    bytes[NONCE_START..SEALED_START].copy_from_slice(nonce);
    let sealed = seal_secret(&key, nonce, &bytes[..NONCE_START], recovery_key.expose());
    bytes[SEALED_START..].copy_from_slice(&sealed);
    Ok(bytes)
}

/// An export that passed the password-free length, tag and parameter checks.
/// Only this checked type can derive the encryption key from the password.
pub struct ExportFile([u8; FILE_BYTES]);

/// Read and preflight a portable export before asking for a password.
pub fn read_export_file(path: &Path) -> Result<ExportFile, RecoveryFileInvalid> {
    if !path.metadata().map_err(|_| RecoveryFileInvalid)?.is_file() {
        return Err(RecoveryFileInvalid);
    }
    read_export(File::open(path).map_err(|_| RecoveryFileInvalid)?)
}

fn read_export(reader: impl Read) -> Result<ExportFile, RecoveryFileInvalid> {
    // One extra byte detects a long file without reading its unbounded tail.
    let mut bytes = Vec::with_capacity(FILE_BYTES + 1);
    reader
        .take((FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RecoveryFileInvalid)?;
    ExportFile::from_bytes(bytes)
}

impl ExportFile {
    /// The tag at the start of a password-protected recovery file.
    pub const EXPORT_FILE_TAG: &'static [u8; 22] = TAG;

    /// Validate already-read bytes without a password.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, RecoveryFileInvalid> {
        let bytes: [u8; FILE_BYTES] = bytes.try_into().map_err(|_| RecoveryFileInvalid)?;
        if &bytes[..TAG.len()] != TAG || bytes[TAG.len()..SALT_START] != PARAMETERS {
            return Err(RecoveryFileInvalid);
        }
        Ok(Self(bytes))
    }

    /// Open a structurally valid export. Authentication failures do not distinguish
    /// an incorrect password from a changed salt, nonce or sealed key.
    pub fn open(&self, password: &Secret<String>) -> Result<RecoveryKey, RecoveryInputInvalid> {
        self.open_with_kdf(password, password_key)
    }

    fn open_with_kdf(
        &self,
        password: &Secret<String>,
        kdf: impl FnOnce(
            &Secret<String>,
            &[u8; SALT_BYTES],
        ) -> Result<Secret<[u8; ENTROPY_BYTES]>, argon2::Error>,
    ) -> Result<RecoveryKey, RecoveryInputInvalid> {
        let salt = self.0[SALT_START..NONCE_START]
            .try_into()
            .expect("fixed salt length");
        let nonce = self.0[NONCE_START..SEALED_START]
            .try_into()
            .expect("fixed nonce length");
        let sealed = self.0.last_chunk().expect("fixed sealed key length");
        let key = kdf(password, salt).map_err(|_| RecoveryInputInvalid)?;
        let opened = open_secret(&key, nonce, &self.0[..NONCE_START], sealed)?;
        Ok(RecoveryKey::new(*opened))
    }
}

fn password_key(
    password: &Secret<String>,
    salt: &[u8; SALT_BYTES],
) -> Result<Secret<[u8; ENTROPY_BYTES]>, argon2::Error> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(ENTROPY_BYTES))?;
    // Argon2's internally allocated workspace is not scrubbed on drop.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut output = Zeroizing::new([0; ENTROPY_BYTES]);
    Argon2::new(Algorithm::Argon2id, ARGON_VERSION, params).hash_password_into_with_memory(
        password.expose().as_bytes(),
        salt,
        output.as_mut_slice(),
        memory.as_mut_slice(),
    )?;
    Ok(Secret::new(*output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;
    use std::{cell::Cell, fs, io};

    /// Valid with a stub password-derived key; the published vector uses Argon2id.
    fn export_for_stub_kdf() -> [u8; FILE_BYTES] {
        let mut bytes = [0; FILE_BYTES];
        bytes[..35].copy_from_slice(
            b"ck-recovery-export/v1\n\x00\x01\x00\x00\x00\x00\x00\x03\x00\x00\x00\x01\x13",
        );
        bytes[35..51].fill(5);
        bytes[51..75].fill(6);
        let sealed = seal_secret(&Secret::new([7; 32]), &[6; 24], &bytes[..51], &[8; 32]);
        bytes[75..].copy_from_slice(&sealed);
        bytes
    }

    #[test]
    fn export_preflight_checks_length_tag_and_every_parameter_before_kdf() {
        let dir = TestTempDir::new(format!("recovery-export-preflight-{}", std::process::id()));
        let path = dir.join("export");
        let calls = Cell::new(0);
        let password = Secret::new("public fixture password".to_owned());
        let attempt = |path: &Path| {
            read_export_file(path).map(|file| {
                file.open_with_kdf(&password, |_, _| {
                    calls.set(calls.get() + 1);
                    Ok(Secret::new([7; 32]))
                })
            })
        };

        assert!(
            matches!(attempt(&path), Err(RecoveryFileInvalid)),
            "missing file"
        );
        assert!(
            matches!(attempt(dir.path()), Err(RecoveryFileInvalid)),
            "unreadable as a file"
        );

        let bytes = export_for_stub_kdf();
        fs::write(&path, &bytes[..122]).unwrap();
        assert!(
            matches!(attempt(&path), Err(RecoveryFileInvalid)),
            "truncated file"
        );
        let mut long = bytes.to_vec();
        long.push(0);
        fs::write(&path, long).unwrap();
        assert!(
            matches!(attempt(&path), Err(RecoveryFileInvalid)),
            "file with trailing data"
        );
        for offset in 0..35 {
            let mut changed = bytes;
            changed[offset] ^= 1;
            fs::write(&path, changed).unwrap();
            assert!(
                matches!(attempt(&path), Err(RecoveryFileInvalid)),
                "header byte {offset}"
            );
        }
        assert_eq!(calls.get(), 0);

        fs::write(&path, bytes).unwrap();
        assert!(matches!(attempt(&path), Ok(Ok(_))));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn export_rejects_salt_nonce_ciphertext_and_password_at_authentication() {
        let password = Secret::new("public fixture password".to_owned());
        let bytes = export_for_stub_kdf();
        for offset in [35, 51, 75, 122] {
            let mut changed = bytes;
            changed[offset] ^= 1;
            let file = read_export(&changed[..]).expect("tampering passes preflight");
            let calls = Cell::new(0);
            let error = file.open_with_kdf(&password, |_, salt| {
                assert_eq!(salt, &changed[35..51]);
                calls.set(calls.get() + 1);
                // Keep the derived key fixed even for a changed salt: the salt must
                // also be authenticated as associated data.
                Ok(Secret::new([7; 32]))
            });
            assert!(
                matches!(error, Err(RecoveryInputInvalid)),
                "body byte {offset}"
            );
            assert_eq!(calls.get(), 1);
        }

        let file = read_export(&bytes[..]).unwrap();
        let wrong_password = Secret::new("wrong fixture password".to_owned());
        let result = file.open_with_kdf(&wrong_password, |supplied, _| {
            assert_eq!(supplied.expose(), "wrong fixture password");
            Ok(Secret::new([9; 32]))
        });
        assert!(matches!(result, Err(RecoveryInputInvalid)));
    }

    #[test]
    fn export_reads_no_more_than_the_format_and_one_extra_byte() {
        let mut bytes = export_for_stub_kdf().to_vec();
        bytes.resize(4096, 0);
        let mut cursor = io::Cursor::new(bytes);
        assert!(matches!(read_export(&mut cursor), Err(RecoveryFileInvalid)));
        assert_eq!(cursor.position(), 124);
    }

    #[test]
    fn public_export_seal_uses_fresh_salts_and_nonces() {
        let recovery_key = RecoveryKey::new([8; 32]);
        let password = Secret::new("public fixture password".to_owned());
        let first = seal_export_file(&recovery_key, &password).unwrap();
        let second = seal_export_file(&recovery_key, &password).unwrap();
        assert_ne!(first[35..51], second[35..51], "export salts must be fresh");
        assert_ne!(first[51..75], second[51..75], "export nonces must be fresh");
        let file = read_export(&second[..]).unwrap();
        assert!(file.open(&password).unwrap().expose() == recovery_key.expose());
    }
}
