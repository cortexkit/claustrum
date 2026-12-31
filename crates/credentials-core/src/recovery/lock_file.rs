//! Fixed-length recovery lock files, sealed for an entry's public recipient.

use super::{
    derive::lock_private_key,
    lock_entry::{decode_hex, encode_hex, VerifiedLockEntry},
    recovery_key_id,
    wrap_file::{publish_file, DIRECTORY},
    RecoveryKey, WrapOpenError, NONCE_BYTES, SEALED_BYTES,
};
use crate::sync_seal::{self, ENCAPSULATION_LEN};
use claustrum_model::key::{KeyId, MasterKey, KEY_ID_LEN, MASTER_KEY_LEN};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    path::Path,
};

const TAG: &[u8] = b"ck-recovery-lock-file/v1\n";
const RECOVERY_ID_LEN: usize = 16;
const RECOVERY_ID_START: usize = TAG.len() + KEY_ID_LEN;
const HEADER_LEN: usize = RECOVERY_ID_START + RECOVERY_ID_LEN;
const ENCAPSULATION_END: usize = HEADER_LEN + ENCAPSULATION_LEN;
pub const LOCK_FILE_BYTES: usize = ENCAPSULATION_END + NONCE_BYTES + SEALED_BYTES;

fn file_name(key_id: KeyId) -> String {
    format!("master-key.{}.locked", key_id.to_hex())
}

/// Recognize a canonical lock file name, not a path or a temporary file name.
pub fn lock_file_key_id(name: &OsStr) -> Option<KeyId> {
    let hex = name
        .to_str()?
        .strip_prefix("master-key.")?
        .strip_suffix(".locked")?;
    decode_hex(hex).ok().map(KeyId::from_bytes)
}

/// Recognize the sibling temporary name left by an interrupted lock file write.
pub fn temporary_lock_file_key_id(name: &OsStr) -> Option<KeyId> {
    lock_file_key_id(OsStr::new(
        name.to_str()?.strip_prefix('.')?.strip_suffix(".tmp")?,
    ))
}

/// Seal a master key with fresh randomness. The complete header is associated data.
pub fn seal_lock_file(
    entry: &VerifiedLockEntry,
    master_key: &MasterKey,
) -> io::Result<[u8; LOCK_FILE_BYTES]> {
    let id = decode_hex::<RECOVERY_ID_LEN>(entry.recovery_key_id())
        .expect("verified entry has a canonical recovery key id");
    seal_for_recipient(entry, master_key, id)
}

/// Build a fixture whose header authenticates but names a different recovery key.
#[cfg(feature = "test-support")]
pub fn seal_lock_file_with_id_for_test(
    entry: &VerifiedLockEntry,
    master_key: &MasterKey,
    id: [u8; RECOVERY_ID_LEN],
) -> io::Result<[u8; LOCK_FILE_BYTES]> {
    seal_for_recipient(entry, master_key, id)
}

fn seal_for_recipient(
    entry: &VerifiedLockEntry,
    master_key: &MasterKey,
    id: [u8; RECOVERY_ID_LEN],
) -> io::Result<[u8; LOCK_FILE_BYTES]> {
    let mut bytes = [0; LOCK_FILE_BYTES];
    bytes[..TAG.len()].copy_from_slice(TAG);
    bytes[TAG.len()..RECOVERY_ID_START].copy_from_slice(master_key.key_id().as_bytes());
    bytes[RECOVERY_ID_START..HEADER_LEN].copy_from_slice(&id);
    let sealed = sync_seal::seal(
        &entry.halves().lock,
        master_key.as_bytes(),
        &bytes[..HEADER_LEN],
    )
    .map_err(io::Error::other)?;
    bytes[HEADER_LEN..ENCAPSULATION_END].copy_from_slice(&sealed.encapsulation);
    bytes[ENCAPSULATION_END..].copy_from_slice(&sealed.ciphertext);
    Ok(bytes)
}

/// Durably publish a lock for this master key and return the SHA-256 of the file.
/// The caller must hold the writer lease. An error may mean the new file is already visible.
pub fn write_lock_file(
    data_dir: &Path,
    entry: &VerifiedLockEntry,
    master_key: &MasterKey,
) -> io::Result<[u8; 32]> {
    let bytes = seal_lock_file(entry, master_key)?;
    publish_file(
        data_dir,
        &file_name(master_key.key_id()),
        &bytes,
        cortexkit_lease::durable_replace,
    )?;
    Ok(Sha256::digest(bytes).into())
}

pub enum LockRead {
    Absent,
    Invalid,
    Present(LockFile),
}

/// A structurally valid file. Its headers haven't been authenticated yet.
pub struct LockFile {
    bytes: Box<[u8; LOCK_FILE_BYTES]>,
    file_name_id: KeyId,
}

/// Read only the lock file named for `key_id`. An I/O error is inconclusive.
pub fn read_lock_file(data_dir: &Path, key_id: KeyId) -> io::Result<LockRead> {
    let path = data_dir.join(DIRECTORY).join(file_name(key_id));
    let file = (|| {
        if !path.symlink_metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lock path is not a regular file",
            ));
        }
        File::open(path)
    })();
    let file = match file {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LockRead::Absent),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::with_capacity(LOCK_FILE_BYTES + 1);
    file.take((LOCK_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let Ok(bytes) = <Box<[u8; LOCK_FILE_BYTES]>>::try_from(bytes.into_boxed_slice()) else {
        return Ok(LockRead::Invalid);
    };
    if !bytes.starts_with(TAG) {
        return Ok(LockRead::Invalid);
    }
    Ok(LockRead::Present(LockFile {
        bytes,
        file_name_id: key_id,
    }))
}

impl LockFile {
    pub fn header_id(&self) -> KeyId {
        KeyId::from_bytes(
            self.bytes[TAG.len()..RECOVERY_ID_START]
                .try_into()
                .expect("fixed master key id length"),
        )
    }

    pub fn recovery_key_id(&self) -> String {
        encode_hex(&self.bytes[RECOVERY_ID_START..HEADER_LEN])
    }

    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.bytes.as_slice()).into()
    }

    /// Authenticate first, then check the recovered key, entered key, header and name.
    pub fn open(&self, recovery_key: &RecoveryKey) -> Result<MasterKey, WrapOpenError> {
        let private = lock_private_key(recovery_key).map_err(|_| WrapOpenError::Authentication)?;
        let plaintext = sync_seal::open(
            &private,
            &self.bytes[HEADER_LEN..ENCAPSULATION_END],
            &self.bytes[ENCAPSULATION_END..],
            &self.bytes[..HEADER_LEN],
        )
        .map_err(|_| WrapOpenError::Authentication)?;
        let key = <&[u8; MASTER_KEY_LEN]>::try_from(plaintext.as_ref())
            .map_err(|_| WrapOpenError::Authentication)?;
        let master_key = MasterKey::from_bytes(*key);
        let header_id = self.header_id();
        if header_id != self.file_name_id
            || header_id != master_key.key_id()
            || self.recovery_key_id() != recovery_key_id(recovery_key)
        {
            return Err(WrapOpenError::Stale);
        }
        Ok(master_key)
    }
}
