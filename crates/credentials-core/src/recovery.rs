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
pub mod recover;
mod rotate;
mod rows;
#[cfg(test)]
mod vectors_test;
mod words;
mod wrap_file;

use crate::{audit::AuditOp, secret::Secret, store::EncryptedStore, usable, MasterKey};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305};
use claustrum_model::key::KeyId;
use std::{fs, io, path::Path};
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

pub(crate) fn confirmed_recovery_key_matches(
    conn: &rusqlite::Connection,
    master_key: &MasterKey,
    key: &RecoveryKey,
) -> Result<bool, RecoveryRowError> {
    use subtle::ConstantTimeEq;

    Ok(read_recovery_key(conn, master_key)?
        .is_some_and(|kept| bool::from(kept.expose().ct_eq(key.expose()))))
}

/// Generate a fresh recovery key using the OS random source.
pub fn generate_recovery_key() -> Result<RecoveryKey, getrandom::Error> {
    let mut bytes = Zeroizing::new([0; ENTROPY_BYTES]);
    getrandom::getrandom(bytes.as_mut_slice())?;
    Ok(Secret::new(*bytes))
}

pub(crate) fn repair_pending_change(
    data_dir: &Path,
    store: &EncryptedStore,
    master_key: &MasterKey,
) -> io::Result<()> {
    let conn = usable::open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    match read_recovery_key(&conn, master_key) {
        Ok(Some(confirmed)) => write_wrap_file(data_dir, &confirmed, master_key)?,
        Ok(None) | Err(RecoveryRowError::Unreadable) => (),
        Err(error) => return Err(io::Error::other(error)),
    }
    // If repair is interrupted before this commit, the confirmed words must already open the wrap.
    store
        .discard_pending_recovery_key()
        .map_err(io::Error::other)
}

/// Remove obsolete named wraps after a replacement commits. Leave unrelated files alone.
pub fn prune_other_wraps(data_dir: &Path, keep: KeyId) -> io::Result<()> {
    let mut result = Ok(());
    for entry in fs::read_dir(data_dir.join("recovery"))? {
        let removed = entry.and_then(|entry| {
            if wrap_file_key_id(&entry.file_name()).is_some_and(|id| id != keep) {
                fs::remove_file(entry.path())?;
            }
            Ok(())
        });
        result = result.and(removed);
    }
    result
}

/// Render the recovery portion of status from plaintext only, without key access or a lease.
pub fn status_lines(data_dir: &Path) -> io::Result<Vec<String>> {
    let conn = usable::open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    let read = conn.unchecked_transaction().map_err(io::Error::other)?;
    let confirmed = has_recovery_key(&read).map_err(io::Error::other)?;
    let pending = has_pending_recovery_key(&read).map_err(io::Error::other)?;
    let mut lines = Vec::new();
    if confirmed {
        let id: String = read
            .query_row(
                "SELECT payload_hash FROM audit_log WHERE op IN (?1, ?2, ?3) \
                 ORDER BY seq DESC LIMIT 1",
                [
                    AuditOp::RecoveryKeyCreated.as_str(),
                    AuditOp::RecoveryKeyReplaced.as_str(),
                    AuditOp::RecoveryKeyImported.as_str(),
                ],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recovery key id",
            ));
        }
        lines.push(format!("recovery key id {id}"));
    } else {
        lines.push("no recovery key kept: run ck auth recovery-key create".into());
    }
    if pending {
        lines.push("recovery key change unfinished: it completes or is discarded when the vault next opens; \
                    if this persists, stop the vault module and run ck auth recovery-key create --replace --discard-pending".into());
    }
    if confirmed {
        let key_id = usable::read_db_key_id_read_only(&read);
        match key_id.map(|id| read_wrap_file(data_dir, id)) {
            Some(Ok(WrapRead::Present(file))) if Some(file.header_id()) == key_id => (),
            Some(Err(_)) => lines.push(
                "recovery wrap unreadable for the current master key: check permissions on recovery/".into(),
            ),
            _ => lines.push("recovery wrap missing for the current master key".into()),
        }
    }
    Ok(lines)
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
