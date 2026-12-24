//! Reading a passkey recovery file from disk. Its format is in `cortexkit_recovery_file`.

use super::{PasskeyFile, RecoveryFileInvalid, PASSKEY_FILE_MAX_BYTES};
use std::{fs::File, io::Read, path::Path};

/// One extra byte detects trailing data even on the largest valid file.
pub const PASSKEY_FILE_READ_CAP_BYTES: usize = PASSKEY_FILE_MAX_BYTES + 1;

/// Read and preflight a passkey file without using the passkey secret.
pub fn read_passkey_file(path: &Path) -> Result<PasskeyFile, RecoveryFileInvalid> {
    if !path.metadata().map_err(|_| RecoveryFileInvalid)?.is_file() {
        return Err(RecoveryFileInvalid);
    }
    read_passkey(File::open(path).map_err(|_| RecoveryFileInvalid)?)
}

fn read_passkey(reader: impl Read) -> Result<PasskeyFile, RecoveryFileInvalid> {
    let mut bytes = Vec::with_capacity(PASSKEY_FILE_READ_CAP_BYTES);
    reader
        .take(PASSKEY_FILE_READ_CAP_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RecoveryFileInvalid)?;
    PasskeyFile::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{seal_passkey_file, PrfOutput, RecoveryKey};
    use std::io::Cursor;

    #[test]
    fn passkey_file_read_accepts_1168_and_refuses_1169() {
        let key = RecoveryKey::new([1; 32]);
        let prf_output = PrfOutput::new([2; 32]);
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
}
