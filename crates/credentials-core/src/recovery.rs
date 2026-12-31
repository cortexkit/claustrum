//! Recovery keys, their sealed vault rows, and portable recovery files.
#![cfg_attr(
    not(feature = "test-support"),
    doc = "\nFault injection is not available without `test-support`:\n\n\
           ```compile_fail\nuse credentials_core::recovery::inject_wrap_file_fault;\n```"
)]

mod derive;
pub(crate) mod earlier_key;
mod export_file;
mod heal;
pub mod lock_acceptance;
pub(crate) mod lock_coverage;
pub mod lock_entry;
pub mod lock_file;
pub mod lock_row;
#[cfg(test)]
mod lock_vectors_test;
mod passkey_file;
pub mod passkey_phone;
pub mod recover;
pub mod restore_context;
pub(crate) mod restore_receipt;
pub mod restore_summary;
mod rotate;
mod rows;
mod status;
#[cfg(test)]
mod vectors_test;
mod wrap_file;

use crate::MasterKey;
use claustrum_model::key::KeyId;
use cortexkit_recovery_file::vault_internal::{open_secret, seal_secret};
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

/// The recovery key, its words and the passkey file, as apps outside the vault also use them.
pub use cortexkit_recovery_file::{
    encode_words, read_words, recovery_key_id, seal_passkey_file, validate_passkey_credential_id,
    PasskeyFile, PasskeySealError, PrfOutput, RecoveryFileInvalid, RecoveryInputInvalid,
    RecoveryKey, RecoveryWords, PASSKEY_CREDENTIAL_ID_MAX_BYTES, PASSKEY_FILE_MAX_BYTES,
    PASSKEY_FILE_TAG, PASSKEY_RP_ID,
};
pub use derive::{derive_engram_key, derive_wrap_key};
pub use earlier_key::earlier_key_health_detail;
pub use export_file::{read_export_file, seal_export_file, ExportFile, ExportSealError};

/// Seal a fixture using its published, synthetic salt and nonce.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[doc(hidden)]
pub fn seal_export_file_with_entropy_for_test(
    recovery_key: &RecoveryKey,
    password: &crate::secret::Secret<String>,
    salt: &[u8; 16],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, ExportSealError> {
    export_file::seal_export_file_with_entropy(recovery_key, password, salt, nonce)
        .map(|bytes| bytes.to_vec())
}

pub(crate) use heal::heal_recovery_with_files;
pub use heal::{heal_recovery, RecoveryHealError};
pub use passkey_file::{read_passkey_file, PASSKEY_FILE_READ_CAP_BYTES};
pub(crate) use rotate::{
    prepare_rotation, reseal_recovery_key_tx, rotate_lock_tx, rotate_prepared,
};
pub use rotate::{RecoveryRotationError, RecoveryRotationReport};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use rows::overwrite_confirmed_recovery_envelope_for_test;
pub(crate) use rows::{confirmed_recovery_key_state, WATCHED_KEY_ROWS};
pub use rows::{
    has_pending_recovery_key, has_recovery_key, read_pending_recovery_key, read_recovery_key,
    ConfirmedRecoveryKeyState, PendingRecoveryKey, RecoveryAudit, RecoveryChange,
    RecoveryChangeActor, RecoveryFileKind, RecoveryRowError, RecoveryTransaction, RestoreKeyAudit,
    RestoreKeyUse,
};
pub use status::{
    listed_key_id, lock_wrong_entry, read_status, read_status_with_context, read_status_with_fleet,
    status_lines, use_fleet_key, RecoveryCoverageStatus, RecoveryLockStatus, RecoveryLockWaiting,
    RecoveryStatus, RecoveryWrapStatus, LOCK_ENTRY_MISMATCH,
};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use wrap_file::{
    inject_wrap_file_fault, inject_wrap_file_fault_after, WrapFileFault, WrapFileFaultGuard,
};
pub use wrap_file::{
    read_own_wrap_file, read_wrap_file, seal_wrap_file, wrap_file_key_id, write_wrap_file,
    RecoveryFiles, WrapFile, WrapOpenError, WrapRead,
};

const ENTROPY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const SEALED_BYTES: usize = ENTROPY_BYTES + 16;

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
    Ok(RecoveryKey::new(*bytes))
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
