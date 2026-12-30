//! Publish `key-source` and `vault-key-name` into a separate data root before it goes live.

use super::{
    encode_key_source_v2, open_regular, owner_only, read_prefix, read_source, KeyNameRecord,
    KeyScope, KeySource, MachineId, MasterKeyError, SourceRecord, KEY_NAME, KEY_NAME_LEN,
    KEY_SOURCE,
};
use crate::contract::MODULE_ID;
use rustix::fs::{fstat, linkat, open, openat, statat, unlinkat, AtFlags, Dir, Mode, OFlags};
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata},
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

const LIVE_ROOT: &str = "cortexkit";
const KEY_FOLDER: &str = "claustrum-key";

/// Create both records without opening a store or a key. The returned flag is
/// advice that the original's `key-source` names an operator file.
pub fn prepare_separate_vault(
    data_home: &Path,
    folder: &Path,
    record: &Path,
    machine_id: MachineId,
) -> Result<bool, MasterKeyError> {
    let prepared = Prepared::open(data_home, folder, record).map_err(MasterKeyError::Io)?;
    prepared.check_unpublished().map_err(MasterKeyError::Io)?;
    let live_root = prepared.home_path.join(LIVE_ROOT);
    let (source_scope, operator_key) = match read_source(&live_root.join(MODULE_ID), false, None).1
    {
        SourceRecord::Absent => (None, false),
        SourceRecord::V1(source) => (None, matches!(source, KeySource::OperatorPath { .. })),
        SourceRecord::V2(scope, _) => (Some(scope), false),
        SourceRecord::Invalid { reason, .. } => {
            return Err(MasterKeyError::KeySourceInvalid(reason))
        }
    };
    let name_scope = original_key_name(&live_root)
        .map_err(MasterKeyError::Io)?
        .map(|record| record.scope);
    let scope = KeyScope::from_bytes(random_bytes()?);
    if [source_scope, name_scope].contains(&Some(scope)) {
        return Err(MasterKeyError::Io(refused()));
    }
    let source_bytes = encode_key_source_v2(scope, None)?;
    let name_bytes = KeyNameRecord { machine_id, scope }.encode();
    prepared.publish(&source_bytes, &name_bytes, || Ok(()))?;
    Ok(operator_key)
}

fn refused() -> io::Error {
    io::Error::other("the separate vault cannot be prepared")
}

fn random_bytes() -> Result<[u8; 16], MasterKeyError> {
    #[cfg(test)]
    if let Some(bytes) = tests::NEXT_RANDOM_BYTES.with(std::cell::Cell::take) {
        return Ok(bytes);
    }
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| MasterKeyError::Csprng)?;
    Ok(bytes)
}

fn original_key_name(root: &Path) -> io::Result<Option<KeyNameRecord>> {
    let path = root.join(KEY_NAME);
    let Some(before) = if_present(fs::symlink_metadata(&path))? else {
        return Ok(None);
    };
    let file = open_regular(&path, false, &before)?;
    if !owner_only(&file)? {
        return Err(refused());
    }
    let bytes = read_prefix(file, KEY_NAME_LEN)?;
    // The old record's scope is excluded even if it belongs to another machine ID.
    KeyNameRecord::decode(&bytes).map(Some).ok_or_else(refused)
}

fn if_present<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

struct Prepared<'a> {
    spellings: [&'a Path; 3],
    home_path: PathBuf,
    root_name: &'a OsStr,
    home: File,
    root: File,
    vault: File,
}

impl<'a> Prepared<'a> {
    fn open(data_home: &'a Path, folder: &'a Path, record: &'a Path) -> io::Result<Self> {
        if !data_home.is_absolute()
            || !plain_absolute(folder)
            || !plain_absolute(record)
            || folder.file_name() != Some(OsStr::new(MODULE_ID))
            || record.file_name() != Some(OsStr::new(KEY_NAME))
        {
            return Err(refused());
        }
        let root_path = folder.parent().ok_or_else(refused)?;
        let record_root = record.parent().ok_or_else(refused)?;
        let root_name = root_path
            .file_name()
            .filter(|name| prepared_name(name))
            .ok_or_else(refused)?;
        if record_root.file_name() != Some(root_name) {
            return Err(refused());
        }
        let spellings = [
            data_home,
            root_path.parent().ok_or_else(refused)?,
            record_root.parent().ok_or_else(refused)?,
        ];
        let home_path = data_home.canonicalize()?;
        check_spellings(&spellings, &home_path)?;
        let home: File = open(&home_path, DIRECTORY_FLAGS, Mode::empty())
            .map_err(io::Error::from)?
            .into();
        let root = private_dir(&home, root_name)?;
        let vault = private_dir(&root, OsStr::new(MODULE_ID))?;
        Ok(Self {
            spellings,
            home_path,
            root_name,
            home,
            root,
            vault,
        })
    }

    fn check_unpublished(&self) -> io::Result<()> {
        self.check(false)?;
        require_absent(&self.root, KEY_NAME)
    }

    fn check(&self, source_exists: bool) -> io::Result<()> {
        check_spellings(&self.spellings, &self.home_path)?;
        let home = self.home.metadata()?;
        if !same_file(&home, &fs::metadata(&self.home_path)?) {
            return Err(refused());
        }
        // Reopen the private directories by name, without links, to verify that the
        // handles still refer to the prepared sibling the service will bring live.
        let root = private_dir(&self.home, self.root_name)?;
        let vault = private_dir(&root, OsStr::new(MODULE_ID))?;
        let root = root.metadata()?;
        let vault = vault.metadata()?;
        if !same_file(&root, &self.root.metadata()?)
            || !same_file(&vault, &self.vault.metadata()?)
            || same_file(&root, &vault)
            || [&root, &vault].into_iter().any(|dir| same_file(dir, &home))
        {
            return Err(refused());
        }
        let live_root = self.home_path.join(LIVE_ROOT);
        let prepared_root = self.home_path.join(self.root_name);
        for (path, is_root) in [(&live_root, true), (&live_root.join(MODULE_ID), false)] {
            let Some(live) = if_present(path.canonicalize())? else {
                continue;
            };
            // A linked live directory must not put prepared files inside the live
            // tree, or leave part of the live tree inside the root about to be swapped.
            if (is_root && live.parent() != Some(self.home_path.as_path()))
                || live.starts_with(&prepared_root)
                || prepared_root.starts_with(&live)
            {
                return Err(refused());
            }
            let live = fs::metadata(live)?;
            if same_file(&live, &root) || same_file(&live, &vault) {
                return Err(refused());
            }
        }
        require_absent(&self.root, KEY_FOLDER)?;
        for entry in Dir::read_from(&self.vault).map_err(io::Error::from)? {
            match entry.map_err(io::Error::from)?.file_name().to_bytes() {
                b"." | b".." => (),
                name if source_exists && name == KEY_SOURCE.as_bytes() => (),
                _ => return Err(refused()),
            }
        }
        Ok(())
    }

    fn publish(
        &self,
        source_bytes: &[u8],
        name_bytes: &[u8],
        between_records: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), MasterKeyError> {
        self.check_unpublished().map_err(MasterKeyError::Io)?;
        let source = publish_record(&self.vault, KEY_SOURCE, source_bytes)?;
        between_records().map_err(MasterKeyError::Io)?;
        self.check(true).map_err(MasterKeyError::Io)?;
        read_back(&self.vault, KEY_SOURCE, &source, source_bytes).map_err(MasterKeyError::Io)?;
        let name = publish_record(&self.root, KEY_NAME, name_bytes)?;
        self.check(true).map_err(MasterKeyError::Io)?;
        read_back(&self.vault, KEY_SOURCE, &source, source_bytes).map_err(MasterKeyError::Io)?;
        read_back(&self.root, KEY_NAME, &name, name_bytes).map_err(MasterKeyError::Io)
    }
}

fn plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().as_bytes().ends_with(b"/")
        && !path
            .as_os_str()
            .as_bytes()
            .split(|&b| b == b'/')
            .any(|part| matches!(part, b"." | b".."))
}

fn prepared_name(name: &OsStr) -> bool {
    let Some(stamp) = name.as_bytes().strip_prefix(b"cortexkit.before-") else {
        return false;
    };
    stamp.len() == 15
        && stamp[8] == b'-'
        && stamp[..8].iter().chain(&stamp[9..]).all(u8::is_ascii_digit)
}

fn check_spellings(spellings: &[&Path], canonical: &Path) -> io::Result<()> {
    for path in spellings {
        if path.canonicalize()? != canonical {
            return Err(refused());
        }
    }
    Ok(())
}

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn private_dir(parent: &File, name: &OsStr) -> io::Result<File> {
    let dir: File = openat(parent, name, DIRECTORY_FLAGS, Mode::empty())
        .map_err(io::Error::from)?
        .into();
    let metadata = dir.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o7777 != 0o700 {
        return Err(refused());
    }
    Ok(dir)
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn require_absent(parent: &File, name: &str) -> io::Result<()> {
    if if_present(statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from))?
        .is_some()
    {
        return Err(refused());
    }
    Ok(())
}

fn publish_record(parent: &File, name: &str, bytes: &[u8]) -> Result<File, MasterKeyError> {
    let temp = format!(".{name}.{:032x}.tmp", u128::from_be_bytes(random_bytes()?));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file: File = openat(parent, temp.as_str(), flags, Mode::RUSR | Mode::WUSR)
        .map_err(io::Error::from)
        .map_err(MasterKeyError::Io)?
        .into();
    let published = super::super::write_and_sync_key_file(file, bytes).and_then(|file| {
        linkat(parent, temp.as_str(), parent, name, AtFlags::empty())
            .map_err(io::Error::from)
            .map_err(MasterKeyError::Io)?;
        Ok(file)
    });
    let removed = unlinkat(parent, temp.as_str(), AtFlags::empty()).map_err(io::Error::from);
    let file = published?;
    removed.map_err(MasterKeyError::Io)?;
    // Success requires a real directory flush, not only a durable temporary file.
    parent.sync_all().map_err(MasterKeyError::Io)?;
    Ok(file)
}

fn read_back(parent: &File, name: &str, created: &File, bytes: &[u8]) -> io::Result<()> {
    let entry = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let expected = fstat(created)?;
    if entry.st_dev != expected.st_dev || entry.st_ino != expected.st_ino {
        return Err(refused());
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let opened: File = openat(parent, name, flags, Mode::empty())?.into();
    let metadata = opened.metadata()?;
    if !metadata.is_file()
        || !same_file(&metadata, &created.metadata()?)
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o600
        || read_prefix(opened, bytes.len())? != bytes
    {
        return Err(refused());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;
    use std::{os::unix::fs::PermissionsExt, sync::Barrier};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    thread_local! {
        pub(super) static NEXT_RANDOM_BYTES: std::cell::Cell<Option<[u8; 16]>> =
            const { std::cell::Cell::new(None) };
    }

    fn prepared_paths(home: &Path) -> (PathBuf, PathBuf) {
        let root = home.join("cortexkit.before-12345678-123456");
        let vault = root.join(MODULE_ID);
        for dir in [&root, &vault] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        (vault, root.join(KEY_NAME))
    }

    #[test]
    fn a_separate_vault_cannot_reuse_either_scope_recorded_for_the_original() {
        let home = TestTempDir::new("prepare-original-scope");
        let (vault, name) = prepared_paths(home.path());
        let original_root = home.join(LIVE_ROOT);
        let original_vault = original_root.join(MODULE_ID);
        fs::create_dir_all(&original_vault).unwrap();
        let source_scope = [1; 16];
        let name_scope = [2; 16];
        let machine_id = ID.parse().unwrap();
        let source = encode_key_source_v2(KeyScope::from_bytes(source_scope), None).unwrap();
        let original_name = KeyNameRecord {
            machine_id: "fedcba9876543210fedcba9876543210".parse().unwrap(),
            scope: KeyScope::from_bytes(name_scope),
        };
        for (file, bytes) in [
            (original_vault.join(KEY_SOURCE), source),
            (original_root.join(KEY_NAME), original_name.encode()),
        ] {
            fs::write(&file, bytes).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        for scope in [source_scope, name_scope] {
            NEXT_RANDOM_BYTES.with(|next| next.set(Some(scope)));
            assert!(matches!(
                prepare_separate_vault(home.path(), &vault, &name, machine_id),
                Err(MasterKeyError::Io(err)) if err.kind() == io::ErrorKind::Other
            ));
            assert!(!vault.join(KEY_SOURCE).exists());
            assert!(!name.exists());
        }

        let unused = [3; 16];
        NEXT_RANDOM_BYTES.with(|next| next.set(Some(unused)));
        assert!(!prepare_separate_vault(home.path(), &vault, &name, machine_id).unwrap());
        let prepared = KeyNameRecord::decode(&fs::read(name).unwrap()).unwrap();
        assert_eq!(prepared.scope, KeyScope::from_bytes(unused));
    }

    #[test]
    fn preparation_stopped_between_records_leaves_no_success_and_cannot_retry() {
        let home = TestTempDir::new("prepare-interrupted");
        let (vault, name) = prepared_paths(home.path());
        let prepared = Prepared::open(home.path(), &vault, &name).unwrap();
        let id = ID.parse().unwrap();
        let scope = KeyScope::from_bytes([0x42; 16]);
        let source_bytes = encode_key_source_v2(scope, None).unwrap();
        let name_bytes = KeyNameRecord {
            machine_id: id,
            scope,
        }
        .encode();
        let outcome = prepared.publish(&source_bytes, &name_bytes, || {
            assert_eq!(fs::read(vault.join(KEY_SOURCE)).unwrap(), source_bytes);
            assert!(fs::symlink_metadata(&name).is_err());
            Err(io::Error::other(
                "publication stopped before vault-key-name",
            ))
        });
        assert!(outcome.is_err());
        assert!(prepare_separate_vault(home.path(), &vault, &name, id).is_err());
        assert_eq!(fs::read(vault.join(KEY_SOURCE)).unwrap(), source_bytes);
        assert_eq!(fs::read_dir(&vault).unwrap().count(), 1);
        assert_eq!(fs::read_dir(name.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn preparation_rechecks_the_named_folder_before_the_second_record() {
        let home = TestTempDir::new("prepare-replaced-directory");
        let (vault, name) = prepared_paths(home.path());
        let prepared = Prepared::open(home.path(), &vault, &name).unwrap();
        let old = vault.with_file_name("detached");
        let outcome = prepared.publish(b"first", b"second", || {
            fs::rename(&vault, &old)?;
            fs::create_dir(&vault)?;
            fs::set_permissions(&vault, fs::Permissions::from_mode(0o700))
        });
        assert!(outcome.is_err());
        assert_eq!(fs::read(old.join(KEY_SOURCE)).unwrap(), b"first");
        assert_eq!(fs::read_dir(&vault).unwrap().count(), 0);
        assert!(fs::symlink_metadata(&name).is_err());
    }

    #[test]
    fn preparation_does_not_replace_a_record_that_appears_between_publications() {
        let home = TestTempDir::new("prepare-late-record");
        let (vault, name) = prepared_paths(home.path());
        let prepared = Prepared::open(home.path(), &vault, &name).unwrap();
        let outcome = prepared.publish(b"first", b"second", || fs::write(&name, b"existing"));
        assert!(
            matches!(outcome, Err(MasterKeyError::Io(err)) if err.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(fs::read(vault.join(KEY_SOURCE)).unwrap(), b"first");
        assert_eq!(fs::read(&name).unwrap(), b"existing");
        assert_eq!(fs::read_dir(name.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn preparation_link_is_create_only_even_after_both_callers_see_absence() {
        let home = TestTempDir::new("prepare-competing-publications");
        let (vault, _) = prepared_paths(home.path());
        let parent = File::open(&vault).unwrap();
        let start = Barrier::new(2);
        let candidates = [b"first".as_slice(), b"second".as_slice()];
        let results = std::thread::scope(|scope| {
            candidates
                .map(|bytes| {
                    let (parent, start) = (&parent, &start);
                    scope.spawn(move || {
                        require_absent(parent, KEY_SOURCE).unwrap();
                        start.wait();
                        publish_record(parent, KEY_SOURCE, bytes)
                    })
                })
                .map(|worker| worker.join().unwrap())
        });
        let mut published = candidates
            .into_iter()
            .zip(results)
            .filter_map(|(bytes, result)| result.ok().map(|file| (bytes, file)));
        let (bytes, file) = published.next().expect("one publication must succeed");
        assert!(published.next().is_none());
        read_back(&parent, KEY_SOURCE, &file, bytes).unwrap();
        assert_eq!(fs::read_dir(&vault).unwrap().count(), 1);
    }
}
