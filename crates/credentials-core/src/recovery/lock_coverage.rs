use super::{
    lock_entry::LockPublicHalves,
    lock_file::{read_lock_file, LockRead},
    lock_row::RecoveryLockRow,
    read_own_wrap_file, recovery_key_id, RecoveryKey, WrapRead,
};
use claustrum_model::key::KeyId;
use std::path::Path;

pub(crate) struct OpenRecoveryFiles {
    pub own: Option<String>,
    pub lock: Option<String>,
}

impl OpenRecoveryFiles {
    pub fn opens_with(self) -> Vec<String> {
        let Self { own, lock } = self;
        let mut ids: Vec<_> = own.into_iter().collect();
        if let Some(lock) = lock.filter(|id| ids.first() != Some(id)) {
            ids.push(lock);
        }
        ids
    }
}

/// Without the master key only the public file headers can be checked. `own`
/// names the confirmed key only if the caller found a structurally valid wrap.
pub(crate) fn structural_recovery_files(
    data_dir: &Path,
    master_id: Option<KeyId>,
    own: Option<String>,
) -> OpenRecoveryFiles {
    let lock = master_id.and_then(|id| match read_lock_file(data_dir, id) {
        Ok(LockRead::Present(file)) if file.header_id() == id => Some(file.recovery_key_id()),
        _ => None,
    });
    OpenRecoveryFiles { own, lock }
}

/// List only files known to open the live master key. The row, if present, must
/// have been authenticated by that key. An unreadable file does not count.
pub(crate) fn open_recovery_files(
    data_dir: &Path,
    master_id: KeyId,
    own_key: Option<&RecoveryKey>,
    change_pending: bool,
    row: Option<&RecoveryLockRow>,
) -> OpenRecoveryFiles {
    let own_id = own_key.map(recovery_key_id);
    let own = own_key
        .filter(|key| {
            !change_pending
                && matches!(read_own_wrap_file(data_dir, master_id), Ok(WrapRead::Present(file))
            if file.open(key).is_ok_and(|opened| opened.key_id() == master_id))
        })
        .and(own_id.clone());
    let lock = row.and_then(|row| {
        let accepted = row.accepted.as_ref()?;
        let verified = accepted.verified(&row.account_id).ok()?;
        let agrees = if let Some(key) =
            own_key.filter(|_| own_id.as_deref() == Some(accepted.recovery_key_id.as_str()))
        {
            LockPublicHalves::derive(key).is_ok_and(|halves| halves == *verified.halves())
        } else {
            !row.peer_contradicts_accepted
        };
        (agrees
            && matches!(read_lock_file(data_dir, master_id), Ok(LockRead::Present(file))
             if file.header_id() == master_id && file.sha256() == accepted.file_sha256))
        .then(|| accepted.recovery_key_id.clone())
    });
    OpenRecoveryFiles { own, lock }
}
