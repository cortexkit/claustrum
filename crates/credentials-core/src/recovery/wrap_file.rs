//! One authenticated recovery wrap per master-key id.

use super::{
    derive_wrap_key,
    lock_file::{lock_file_key_id, read_lock_file, LockFile, LockRead},
    open_secret, seal_secret, RecoveryKey, NONCE_BYTES, SEALED_BYTES,
};
use claustrum_model::key::{KeyId, MasterKey, KEY_ID_LEN};
use std::{
    ffi::OsStr,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

const TAG: &[u8; 20] = b"ck-recovery-wrap/v1\n";
const NONCE_START: usize = TAG.len() + KEY_ID_LEN;
const SEALED_START: usize = NONCE_START + NONCE_BYTES;
const FILE_BYTES: usize = SEALED_START + SEALED_BYTES;
pub(super) const DIRECTORY: &str = "recovery";
const FILE_PREFIX: &str = "master-key.";
const FILE_SUFFIX: &str = ".wrapped";

fn file_name(key_id: KeyId) -> String {
    format!("{FILE_PREFIX}{}{FILE_SUFFIX}", key_id.to_hex())
}

/// Recognize either canonical recovery file name, not a path or a temporary file name.
pub fn wrap_file_key_id(name: &OsStr) -> Option<KeyId> {
    own_wrap_file_key_id(name).or_else(|| lock_file_key_id(name))
}

fn own_wrap_file_key_id(name: &OsStr) -> Option<KeyId> {
    let hex = name
        .to_str()?
        .strip_prefix(FILE_PREFIX)?
        .strip_suffix(FILE_SUFFIX)?;
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    KeyId::from_hex(hex)
}

/// Seal a master key in memory with a fresh OS-random nonce.
pub fn seal_wrap_file(
    recovery_key: &RecoveryKey,
    master_key: &MasterKey,
) -> io::Result<[u8; FILE_BYTES]> {
    let mut nonce = [0; NONCE_BYTES];
    getrandom::getrandom(&mut nonce)
        .map_err(|_| io::Error::other("wrap nonce randomness unavailable"))?;
    Ok(seal_wrap_file_with_nonce(recovery_key, master_key, &nonce))
}

pub(super) fn seal_wrap_file_with_nonce(
    recovery_key: &RecoveryKey,
    master_key: &MasterKey,
    nonce: &[u8; NONCE_BYTES],
) -> [u8; FILE_BYTES] {
    let mut bytes = [0; FILE_BYTES];
    bytes[..TAG.len()].copy_from_slice(TAG);
    bytes[TAG.len()..NONCE_START].copy_from_slice(master_key.key_id().as_bytes());
    bytes[NONCE_START..SEALED_START].copy_from_slice(nonce);
    let sealed = seal_secret(
        derive_wrap_key(recovery_key).expose(),
        nonce,
        &bytes[..NONCE_START],
        master_key.as_bytes(),
    );
    bytes[SEALED_START..].copy_from_slice(&sealed);
    bytes
}

/// Structural outcomes of looking up recovery files, without authenticating them.
pub enum WrapRead<T = RecoveryFiles> {
    Absent,
    Invalid,
    Present(T),
}

/// The structurally valid files found for one master key id.
pub struct RecoveryFiles {
    own: Option<WrapFile>,
    lock: Option<LockFile>,
}

/// Which file opened the backup. Only a lock-only opening needs a new own wrap.
pub(super) enum OpenedWith {
    OwnWrap,
    LockFile,
}

/// Look for both files. A usable candidate is more informative than a failure to
/// read the other one, but an I/O error by itself is not evidence of absence.
pub fn read_wrap_file(data_dir: &Path, key_id: KeyId) -> io::Result<WrapRead> {
    let (own, lock) = match (
        read_own_wrap_file(data_dir, key_id),
        read_lock_file(data_dir, key_id),
    ) {
        (Ok(WrapRead::Present(own)), Ok(LockRead::Present(lock))) => (Some(own), Some(lock)),
        (Ok(WrapRead::Present(own)), _) => (Some(own), None),
        (_, Ok(LockRead::Present(lock))) => (None, Some(lock)),
        (Err(error), _) | (_, Err(error)) => return Err(error),
        (Ok(WrapRead::Invalid), _) | (_, Ok(LockRead::Invalid)) => return Ok(WrapRead::Invalid),
        (Ok(WrapRead::Absent), Ok(LockRead::Absent)) => return Ok(WrapRead::Absent),
    };
    Ok(WrapRead::Present(RecoveryFiles { own, lock }))
}

impl RecoveryFiles {
    /// Check whether either public header identifies this key, without authenticating it.
    pub fn has_header_id(&self, key_id: KeyId) -> bool {
        self.own
            .as_ref()
            .is_some_and(|file| file.header_id() == key_id)
            || self
                .lock
                .as_ref()
                .is_some_and(|file| file.header_id() == key_id)
    }

    pub fn open(&self, key: &RecoveryKey) -> Result<MasterKey, WrapOpenError> {
        self.open_with_source(key).map(|(master_key, _)| master_key)
    }

    pub(super) fn open_with_source(
        &self,
        key: &RecoveryKey,
    ) -> Result<(MasterKey, OpenedWith), WrapOpenError> {
        use WrapOpenError::{Authentication, Stale};

        // Prefer the own wrap when both open, so recovering never rewrites an already good wrap.
        let own_error = match self.own.as_ref().map(|file| file.open(key)) {
            Some(Ok(master_key)) => return Ok((master_key, OpenedWith::OwnWrap)),
            Some(Err(error)) => error,
            None => Authentication,
        };
        match self.lock.as_ref().map(|file| file.open(key)) {
            Some(Ok(master_key)) => Ok((master_key, OpenedWith::LockFile)),
            Some(Err(Stale)) => Err(Stale),
            Some(Err(Authentication)) | None => Err(own_error),
        }
    }
}

/// A structurally valid wrap, bound to the key id in the file name used to read it.
/// Neither the ciphertext nor the key id has been authenticated yet.
pub struct WrapFile {
    bytes: [u8; FILE_BYTES],
    file_name_id: KeyId,
}

/// Read only `recovery/master-key.<key_id>.wrapped`. An I/O error is inconclusive,
/// not evidence that the wrap is absent or invalid.
pub fn read_own_wrap_file(data_dir: &Path, key_id: KeyId) -> io::Result<WrapRead<WrapFile>> {
    #[cfg(feature = "test-support")]
    faults::check(data_dir, WrapFileFault::Read)?;
    let path = data_dir.join(DIRECTORY).join(file_name(key_id));
    let file = (|| {
        if !path.symlink_metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wrap path is not a regular file",
            ));
        }
        File::open(path)
    })();
    let file = match file {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(WrapRead::Absent),
        Err(e) => return Err(e),
    };
    read_wrap(key_id, file)
}

fn read_wrap(key_id: KeyId, file: impl Read) -> io::Result<WrapRead<WrapFile>> {
    let mut bytes = Vec::with_capacity(FILE_BYTES + 1);
    file.take((FILE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    let Ok(bytes) = <[u8; FILE_BYTES]>::try_from(bytes) else {
        return Ok(WrapRead::Invalid);
    };
    if &bytes[..TAG.len()] != TAG {
        return Ok(WrapRead::Invalid);
    }
    Ok(WrapRead::Present(WrapFile {
        bytes,
        file_name_id: key_id,
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WrapOpenError {
    /// The recovery key did not authenticate the wrap.
    Authentication,
    /// The authenticated key, the header and the name do not all identify the same key.
    Stale,
}

impl fmt::Display for WrapOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authentication => f.write_str("recovery_input_invalid"),
            Self::Stale => f.write_str("recovery_wrap_stale"),
        }
    }
}

impl std::error::Error for WrapOpenError {}

impl WrapFile {
    /// The unauthenticated header id, for status checks that have no recovery key.
    pub fn header_id(&self) -> KeyId {
        KeyId::from_bytes(
            self.bytes[TAG.len()..NONCE_START]
                .try_into()
                .expect("fixed key id length"),
        )
    }

    /// Authenticate first, then compare the name, header and recomputed key id.
    pub fn open(&self, recovery_key: &RecoveryKey) -> Result<MasterKey, WrapOpenError> {
        let nonce = self.bytes[NONCE_START..SEALED_START]
            .try_into()
            .expect("fixed nonce length");
        let sealed = self.bytes.last_chunk().expect("fixed sealed key length");
        let plaintext = open_secret(
            derive_wrap_key(recovery_key).expose(),
            nonce,
            &self.bytes[..NONCE_START],
            sealed,
        )
        .map_err(|_| WrapOpenError::Authentication)?;
        let master_key = MasterKey::from_bytes(*plaintext);
        let header_id = self.header_id();
        if header_id != self.file_name_id || header_id != master_key.key_id() {
            return Err(WrapOpenError::Stale);
        }
        Ok(master_key)
    }
}

/// Durably publish a new wrap for this master key. The caller must hold the
/// data directory's writer lease so only one writer uses the sibling temp name.
/// An error can occur after publication: the destination may already be new.
pub fn write_wrap_file(
    data_dir: &Path,
    recovery_key: &RecoveryKey,
    master_key: &MasterKey,
) -> io::Result<()> {
    let bytes = seal_wrap_file(recovery_key, master_key)?;
    publish_wrap(
        data_dir,
        master_key.key_id(),
        &bytes,
        |temporary, destination| {
            cortexkit_lease::durable_replace(temporary, destination)?;
            #[cfg(feature = "test-support")]
            faults::check(data_dir, WrapFileFault::ParentSyncAfterRename)?;
            Ok(())
        },
    )
}

#[cfg(feature = "test-support")]
pub use faults::{
    inject_wrap_file_fault, inject_wrap_file_fault_after, WrapFileFault, WrapFileFaultGuard,
};

#[cfg(feature = "test-support")]
mod faults {
    use std::{
        collections::HashMap,
        io,
        path::{Path, PathBuf},
        sync::{LazyLock, Mutex},
    };

    #[derive(Clone, Copy, Eq, Hash, PartialEq)]
    pub enum WrapFileFault {
        Read,
        /// Simulate an error syncing the parent directory after the replacement is visible.
        ParentSyncAfterRename,
    }

    type Faults = HashMap<(PathBuf, WrapFileFault), usize>;
    static ACTIVE: LazyLock<Mutex<Faults>> = LazyLock::new(|| Mutex::new(HashMap::new()));

    #[must_use = "dropping the guard removes the fault"]
    pub struct WrapFileFaultGuard((PathBuf, WrapFileFault));

    impl Drop for WrapFileFaultGuard {
        fn drop(&mut self) {
            ACTIVE.lock().unwrap().remove(&self.0);
        }
    }

    /// Inject an I/O failure for calls with the same data-directory path until the guard drops.
    pub fn inject_wrap_file_fault(data_dir: &Path, fault: WrapFileFault) -> WrapFileFaultGuard {
        inject_wrap_file_fault_after(data_dir, fault, 0)
    }

    /// Let the first `skip` matching calls proceed, then fail until the guard drops.
    pub fn inject_wrap_file_fault_after(
        data_dir: &Path,
        fault: WrapFileFault,
        skip: usize,
    ) -> WrapFileFaultGuard {
        let entry = (data_dir.to_path_buf(), fault);
        let mut active = ACTIVE.lock().unwrap();
        assert!(
            !active.contains_key(&entry),
            "fault is already active for this data directory"
        );
        active.insert(entry.clone(), skip);
        WrapFileFaultGuard(entry)
    }

    pub(super) fn check(data_dir: &Path, fault: WrapFileFault) -> io::Result<()> {
        let mut active = ACTIVE.lock().unwrap();
        let Some(skip) = active.get_mut(&(data_dir.to_path_buf(), fault)) else {
            return Ok(());
        };
        if *skip > 0 {
            *skip -= 1;
            return Ok(());
        }
        Err(io::Error::other(match fault {
            WrapFileFault::Read => "injected recovery wrap read error",
            WrapFileFault::ParentSyncAfterRename => "injected parent sync error after rename",
        }))
    }
}

fn publish_wrap(
    data_dir: &Path,
    key_id: KeyId,
    bytes: &[u8; FILE_BYTES],
    replace: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    publish_file(data_dir, &file_name(key_id), bytes, replace)
}

/// Write a whole private file into `recovery/`, or leave the one that is there.
pub(super) fn publish_file(
    data_dir: &Path,
    name: &str,
    bytes: &[u8],
    replace: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let folder = data_dir.join(DIRECTORY);
    prepare_directory(data_dir, &folder)?;
    let temporary = folder.join(format!(".{name}.tmp"));
    let destination = folder.join(name);
    // A previous write may have stopped before publishing. Never reuse its inode.
    match fs::remove_file(&temporary) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = create_temporary(&temporary)?;
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        drop(file);
        #[cfg(windows)]
        subc_os::windows_acl::verify_private_dir(&folder)?;
        // durable_replace flushes the temporary file and makes the replacement
        // durable. Its error can mean the rename happened but the sync failed.
        replace(&temporary, &destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[cfg(unix)]
fn prepare_directory(data_dir: &Path, folder: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let created = match fs::DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    if created {
        // Sync the new recovery/ entry before publishing any file inside it.
        let result = fs::set_permissions(folder, fs::Permissions::from_mode(0o700))
            .and_then(|_| File::open(data_dir)?.sync_all());
        if result.is_err() {
            let _ = fs::remove_dir(folder);
        }
        result?;
    }
    let metadata = folder.symlink_metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o700 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recovery directory must be a folder that this account owns and can write to",
        ));
    }
    if metadata.mode() & 0o7777 != 0o700 {
        // A folder that came back from a backup is often open to others. The vault's folder
        // around it is private, so nobody else could have put anything in.
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
fn prepare_directory(_data_dir: &Path, folder: &Path) -> io::Result<()> {
    use subc_os::windows_acl::{create_private_dir, verify_private_dir};

    match folder.symlink_metadata() {
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_private_dir(folder)?,
        Err(e) => return Err(e),
    }
    // Windows has no directory fsync. durable_replace uses a write-through move.
    verify_private_dir(folder)
}

#[cfg(not(any(unix, windows)))]
fn prepare_directory(_data_dir: &Path, _folder: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private recovery directory unsupported",
    ))
}

fn create_temporary(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        subc_os::windows_acl::create_private_file(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recovery::{lock_entry::LockEntry, lock_file::seal_lock_file},
        test_support::TestTempDir,
    };

    fn temp_dir(label: &str) -> TestTempDir {
        TestTempDir::new(format!("recovery-wrap-{label}-{}", std::process::id()))
    }

    fn key_pair() -> (RecoveryKey, MasterKey) {
        (RecoveryKey::new([1; 32]), MasterKey::from_bytes([2; 32]))
    }

    fn present(dir: &Path, id: KeyId) -> WrapFile {
        let WrapRead::Present(file) = read_own_wrap_file(dir, id).unwrap() else {
            panic!("expected a structurally valid wrap");
        };
        file
    }

    fn lock_bytes(key: &RecoveryKey, master: &MasterKey) -> Vec<u8> {
        let account = "01K00000000000000000000080";
        let entry = LockEntry::build(account, key, None, None)
            .unwrap()
            .validate(account)
            .unwrap();
        seal_lock_file(&entry, master).unwrap().to_vec()
    }

    #[test]
    fn prune_removes_both_obsolete_names_but_keeps_current_and_unrelated_files() {
        let dir = temp_dir("prune-two");
        let folder = dir.join(DIRECTORY);
        fs::create_dir(&folder).unwrap();
        let keep = KeyId::from_bytes([1; KEY_ID_LEN]);
        let obsolete = KeyId::from_bytes([2; KEY_ID_LEN]);
        for id in [keep, obsolete] {
            fs::write(folder.join(file_name(id)), []).unwrap();
            let lock = format!("master-key.{}.locked", id.to_hex());
            assert_eq!(wrap_file_key_id(OsStr::new(&lock)), Some(id));
            fs::write(folder.join(&lock), []).unwrap();
            fs::write(folder.join(format!(".{lock}.tmp")), []).unwrap();
        }

        crate::recovery::prune_other_wraps(dir.path(), keep).unwrap();
        for id in [keep, obsolete] {
            assert_eq!(folder.join(file_name(id)).is_file(), id == keep);
            let lock = format!("master-key.{}.locked", id.to_hex());
            assert_eq!(folder.join(&lock).is_file(), id == keep);
            assert!(folder.join(format!(".{lock}.tmp")).is_file());
        }
    }

    #[test]
    fn two_recovery_file_reads_prefers_present_then_error_then_invalid() {
        let (words, master) = key_pair();
        let id = master.key_id();
        let own_bytes = seal_wrap_file(&words, &master).unwrap();
        let lock_bytes = lock_bytes(&words, &master);
        let lock_name = format!("master-key.{}.locked", id.to_hex());

        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        enum Outcome {
            Absent,
            Invalid,
            Unreadable,
            Present,
        }
        use Outcome::*;
        let make = |path: &Path, bytes: &[u8], outcome| match outcome {
            Absent => {}
            Invalid => fs::write(path, b"truncated").unwrap(),
            Unreadable => fs::create_dir(path).unwrap(),
            Present => fs::write(path, bytes).unwrap(),
        };
        for own in [Absent, Invalid, Unreadable, Present] {
            for lock in [Absent, Invalid, Unreadable, Present] {
                let dir = temp_dir("read-two");
                let folder = dir.join(DIRECTORY);
                fs::create_dir(&folder).unwrap();
                make(&folder.join(file_name(id)), &own_bytes, own);
                make(&folder.join(&lock_name), &lock_bytes, lock);

                let actual = match read_wrap_file(dir.path(), id) {
                    Ok(WrapRead::Absent) => Absent,
                    Ok(WrapRead::Invalid) => Invalid,
                    Err(error) => {
                        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                        Unreadable
                    }
                    Ok(WrapRead::Present(files)) => {
                        assert_eq!(files.open(&words).unwrap().key_id(), id);
                        Present
                    }
                };
                assert_eq!(actual, own.max(lock), "own: {own:?}, lock: {lock:?}");
            }
        }
    }

    #[test]
    fn two_recovery_file_opens_prefers_success_then_authenticated_stale() {
        let (words, master) = key_pair();
        let wrong_words = RecoveryKey::new([9; 32]);
        let wrong_master = MasterKey::from_bytes([8; 32]);
        let dir = temp_dir("open-two");
        let folder = dir.join(DIRECTORY);
        fs::create_dir(&folder).unwrap();
        let id = master.key_id();
        let own_path = folder.join(file_name(id));
        let lock_path = folder.join(format!("master-key.{}.locked", id.to_hex()));
        let open = || {
            let WrapRead::Present(files) = read_wrap_file(dir.path(), id).unwrap() else {
                panic!("expected both files to be structurally valid");
            };
            files.open(&words).map(|key| key.key_id())
        };

        let own_for_other_words = seal_wrap_file(&wrong_words, &master).unwrap();
        let lock_for_other_words = lock_bytes(&wrong_words, &master);
        fs::write(&own_path, own_for_other_words).unwrap();
        fs::write(&lock_path, &lock_for_other_words).unwrap();
        assert_eq!(open(), Err(WrapOpenError::Authentication));

        fs::write(&own_path, seal_wrap_file(&words, &wrong_master).unwrap()).unwrap();
        assert_eq!(open(), Err(WrapOpenError::Stale));
        fs::write(&lock_path, lock_bytes(&words, &master)).unwrap();
        assert_eq!(open(), Ok(id));

        fs::write(&lock_path, lock_bytes(&words, &wrong_master)).unwrap();
        fs::write(&own_path, own_for_other_words).unwrap();
        assert_eq!(open(), Err(WrapOpenError::Stale));
        fs::write(&own_path, seal_wrap_file(&words, &master).unwrap()).unwrap();
        assert_eq!(open(), Ok(id));
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn delayed_wrap_read_fault_stays_armed_until_guard_drops() {
        let dir = temp_dir("delayed-read-fault");
        let (key, master) = key_pair();
        write_wrap_file(dir.path(), &key, &master).unwrap();
        let guard = inject_wrap_file_fault_after(dir.path(), WrapFileFault::Read, 1);
        let read = || read_wrap_file(dir.path(), master.key_id());
        assert!(matches!(read(), Ok(WrapRead::Present(_))));
        assert!(read().is_err());
        assert!(read().is_err());
        drop(guard);
        assert!(matches!(read(), Ok(WrapRead::Present(_))));
    }

    struct Unreadable;

    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }

    #[test]
    fn wrap_lookup_distinguishes_absent_invalid_and_inconclusive() {
        let dir = temp_dir("read");
        let (recovery_key, master_key) = key_pair();
        let id = master_key.key_id();
        let folder = dir.join(DIRECTORY);
        let name = file_name(id);
        let path = folder.join(&name);
        let bytes = seal_wrap_file_with_nonce(&recovery_key, &master_key, &[3; NONCE_BYTES]);

        fs::create_dir(&folder).unwrap();
        assert_eq!(wrap_file_key_id(OsStr::new(&name)), Some(id));
        for near_miss in [
            format!(".{name}.tmp"),
            format!("{name}.bak"),
            "master-key.wrapped".to_owned(),
            "master-key.0123456789abcde.wrapped".to_owned(),
            "master-key.0123456789abcdeg.wrapped".to_owned(),
        ] {
            assert_eq!(wrap_file_key_id(OsStr::new(&near_miss)), None);
            fs::write(folder.join(near_miss), bytes).unwrap();
        }
        assert_eq!(
            wrap_file_key_id(OsStr::new("master-key.0123456789ABCDEF.wrapped")),
            None
        );
        assert!(matches!(
            read_wrap_file(dir.path(), id),
            Ok(WrapRead::Absent)
        ));

        let mut bad_tag = bytes;
        bad_tag[0] ^= 1;
        let mut too_long = bytes.to_vec();
        too_long.push(0);
        for invalid in [&bytes[..99], &bad_tag[..], &too_long[..]] {
            fs::write(&path, invalid).unwrap();
            assert!(matches!(
                read_wrap_file(dir.path(), id),
                Ok(WrapRead::Invalid)
            ));
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(
            matches!(read_wrap_file(dir.path(), id), Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );
        assert!(
            matches!(read_wrap(id, Unreadable), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn wrap_authenticates_before_checking_all_three_ids() {
        let dir = temp_dir("identity");
        let (recovery_key, master_key) = key_pair();
        let id = master_key.key_id();
        let forged_id = KeyId::from_bytes([4; KEY_ID_LEN]);
        let folder = dir.join(DIRECTORY);
        fs::create_dir(&folder).unwrap();

        let nonce = [3; NONCE_BYTES];
        let mut bytes = seal_wrap_file_with_nonce(&recovery_key, &master_key, &nonce);
        fs::write(folder.join(file_name(id)), bytes).unwrap();
        let file = present(dir.path(), id);
        assert_eq!(file.header_id(), id);
        assert_eq!(file.open(&recovery_key).unwrap().key_id(), id);

        // Even a wrap authenticated for a different file name is not usable there.
        let wrong_name = folder.join(file_name(forged_id));
        fs::write(&wrong_name, bytes).unwrap();
        let file = present(dir.path(), forged_id);
        assert_eq!(file.header_id(), id);
        assert_eq!(
            file.open(&RecoveryKey::new([0; 32])).unwrap_err(),
            WrapOpenError::Authentication
        );
        assert_eq!(file.open(&recovery_key).unwrap_err(), WrapOpenError::Stale);

        // The header is associated data, not a way to make an old ciphertext match.
        bytes[TAG.len()..NONCE_START].copy_from_slice(forged_id.as_bytes());
        fs::write(&wrong_name, bytes).unwrap();
        assert_eq!(
            present(dir.path(), forged_id)
                .open(&recovery_key)
                .unwrap_err(),
            WrapOpenError::Authentication
        );

        // Even a matching, authenticated name and header must name the actual key.
        let sealed = seal_secret(
            derive_wrap_key(&recovery_key).expose(),
            &nonce,
            &bytes[..NONCE_START],
            master_key.as_bytes(),
        );
        bytes[SEALED_START..].copy_from_slice(&sealed);
        fs::write(&wrong_name, bytes).unwrap();
        assert_eq!(
            present(dir.path(), forged_id)
                .open(&recovery_key)
                .unwrap_err(),
            WrapOpenError::Stale
        );
    }

    #[test]
    fn wrap_publish_sets_private_permissions_and_replaces_leftover_temporary() {
        let dir = temp_dir("publish");
        let (recovery_key, master_key) = key_pair();
        let id = master_key.key_id();
        write_wrap_file(dir.path(), &recovery_key, &master_key).unwrap();
        let folder = dir.join(DIRECTORY);
        let name = file_name(id);
        let path = folder.join(&name);
        let temp = folder.join(format!(".{name}.tmp"));

        assert!(!temp.exists());
        let initial = fs::read(&path).unwrap();
        fs::write(&temp, b"leftover from an interrupted write").unwrap();
        write_wrap_file(dir.path(), &recovery_key, &master_key).unwrap();
        assert!(!temp.exists());
        let current = fs::read(&path).unwrap();
        assert_eq!(current.len(), 100);
        assert_ne!(
            initial[28..52],
            current[28..52],
            "writes must use fresh nonces"
        );
        assert_eq!(
            present(dir.path(), id)
                .open(&recovery_key)
                .unwrap()
                .key_id(),
            id
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                folder.metadata().unwrap().permissions().mode() & 0o7777,
                0o700
            );
            assert_eq!(
                path.metadata().unwrap().permissions().mode() & 0o7777,
                0o600
            );
        }
        #[cfg(windows)]
        {
            subc_os::windows_acl::verify_private_dir(&folder).unwrap();
            subc_os::windows_acl::verify_owner_only(&File::open(&path).unwrap()).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn wrap_publish_narrows_a_restored_folder_and_refuses_a_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = temp_dir("restored");
        let (recovery_key, master_key) = key_pair();
        let folder = dir.join(DIRECTORY);
        fs::create_dir(&folder).unwrap();
        for mode in [0o755, 0o750, 0o701, 0o700] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
            write_wrap_file(dir.path(), &recovery_key, &master_key).unwrap();
            let now = folder.metadata().unwrap().permissions().mode() & 0o7777;
            assert_eq!(now, 0o700, "{mode:o}");
        }

        // Somebody closed it on purpose, so it isn't opened.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(write_wrap_file(dir.path(), &recovery_key, &master_key).is_err());
        let closed = folder.metadata().unwrap().permissions().mode() & 0o7777;
        assert_eq!(closed, 0o555);

        // macOS 15 requires write permission on the directory being renamed.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        let elsewhere = dir.join("elsewhere");
        fs::rename(&folder, &elsewhere).unwrap();
        symlink(&elsewhere, &folder).unwrap();
        assert!(write_wrap_file(dir.path(), &recovery_key, &master_key).is_err());
        let untouched = elsewhere.metadata().unwrap().permissions().mode() & 0o7777;
        assert_eq!(untouched, 0o755);
    }

    #[test]
    fn wrap_publish_reports_error_after_replace_without_removing_new_file() {
        let dir = temp_dir("sync");
        let (old_key, master_key) = key_pair();
        let id = master_key.key_id();
        let new_key = RecoveryKey::new([9; 32]);
        let new_bytes = seal_wrap_file_with_nonce(&new_key, &master_key, &[3; NONCE_BYTES]);
        write_wrap_file(dir.path(), &old_key, &master_key).unwrap();
        let err = publish_wrap(dir.path(), id, &new_bytes, |temp, destination| {
            assert_eq!(
                temp.file_name().unwrap(),
                OsStr::new(&format!(".{}.tmp", file_name(id)))
            );
            cortexkit_lease::durable_replace(temp, destination)?;
            Err(io::Error::other("injected sync error after rename"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "injected sync error after rename");
        let folder = dir.join(DIRECTORY);
        assert!(!folder.join(format!(".{}.tmp", file_name(id))).exists());
        assert_eq!(
            present(dir.path(), id).open(&old_key).unwrap_err(),
            WrapOpenError::Authentication
        );
        assert_eq!(present(dir.path(), id).open(&new_key).unwrap().key_id(), id);
    }
}
