use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

use cortexkit_restore::folder::{FolderEntry, Handoff, DOCUMENT_NAME};
use credentials_core::contract::MODULE_ID;
use ring::rand::{SecureRandom, SystemRandom};
#[cfg(unix)]
use subc_os::open_directory_nofollow_at;
use subc_os::{
    create_private_directory_exclusive, open_directory_nofollow_all,
    open_single_link_file_nofollow_at, retained_file_identity, OpenRegularError, OpenRetainedError,
    RetainedFileIdentity,
};

use super::{
    handoff::{check_child_name, VerifiedHandoff},
    refusal::Refusal,
};

const DATABASE: &str = "database";
const RECOVERY: &str = "recovery";

pub(super) struct VerifiedCopy {
    root: PathBuf,
    database: PathBuf,
    copied_bytes: u64,
}

impl VerifiedCopy {
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn database(&self) -> &Path {
        &self.database
    }

    pub(super) fn copied_bytes(&self) -> u64 {
        self.copied_bytes
    }
}

/// Visits a verified copy synchronously. The caller must keep the trusted scratch parent in
/// place, and the visitor must close any database handles before returning. The second return
/// value, `cleanup_failed`, is true only if removing the newly created folder failed, and does
/// not change either a success or a refusal.
pub(super) fn with_verified_copy<T>(
    parent: Option<&Path>,
    handoff: &VerifiedHandoff,
    visit: impl FnOnce(&VerifiedCopy) -> Result<T, Refusal>,
) -> (Result<T, Refusal>, bool) {
    let root = match create_root(parent, handoff) {
        Ok(root) => root,
        Err(refusal) => return (Err(refusal), false),
    };
    let result = prepare_copy(&root, handoff).and_then(|copy| visit(&copy));
    let cleanup_failed = remove_root(&root).is_err();
    (result, cleanup_failed)
}

fn create_root(parent: Option<&Path>, handoff: &VerifiedHandoff) -> Result<PathBuf, Refusal> {
    let unsuitable = Refusal::unsuitable_scratch_parent;
    let parent = parent
        .filter(|path| path.is_absolute() && !path.components().any(|c| c == Component::ParentDir))
        .ok_or_else(unsuitable)?;
    let leaf = parent.file_name().ok_or_else(unsuitable)?;
    // As with the prepared root, resolve trusted ancestors but not the directory itself.
    let ancestors =
        fs::canonicalize(parent.parent().ok_or_else(unsuitable)?).map_err(|_| unsuitable())?;
    let parent = ancestors.join(leaf);
    let directory = open_directory_nofollow_all(&parent).map_err(|_| unsuitable())?;
    verify_private_parent(&parent, &directory).map_err(|_| unsuitable())?;
    let id = retained_file_identity(&directory).map_err(|_| unsuitable())?;
    handoff.check_scratch_parent(&parent, id)?;

    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| scratch_io(io::ErrorKind::Other.into()))?;
    let root = parent.join(format!(
        "managed-restore-{:032x}",
        u128::from_be_bytes(random)
    ));
    create_private_directory_exclusive(&root).map_err(scratch_io)?;
    Ok(root)
}

#[cfg(unix)]
fn verify_private_parent(_: &Path, directory: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = directory.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
fn verify_private_parent(path: &Path, _: &File) -> io::Result<()> {
    subc_os::windows_acl::verify_private_dir(path)
}

fn remove_root(root: &Path) -> io::Result<()> {
    #[cfg(test)]
    if super::test_support::scratch_removal_fails() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::remove_dir_all(root)
}

fn prepare_copy(root: &Path, handoff: &VerifiedHandoff) -> Result<VerifiedCopy, Refusal> {
    let (store_entry, store) = handoff.store();
    let (recovery_entry, recovery) = handoff.recovery();
    let store_name = store.file_name().ok_or_else(Refusal::invalid_handoff)?;
    let store_folder = store.parent().ok_or_else(Refusal::invalid_handoff)?;
    let database = root.join(DATABASE);
    let mut copy = CopyEntries::default();
    copy.copy_entry(handoff, store_folder, &database, Some(store_name))?;
    copy.copy_entry(handoff, recovery, &root.join(RECOVERY), None)?;

    // This local document supplies only the expected entry digests to the library. It is not
    // authorization, and none of its metadata is used for the live vault or its receipt.
    let document = Handoff::new(
        MODULE_ID,
        vec![
            verification_entry(store_entry, DATABASE),
            verification_entry(recovery_entry, RECOVERY),
        ],
    );
    let bytes =
        serde_json::to_vec(&document).map_err(|_| scratch_io(io::ErrorKind::Other.into()))?;
    create_private_file(&root.join(DOCUMENT_NAME))
        .and_then(|mut file| file.write_all(&bytes))
        .map_err(scratch_io)?;
    Handoff::open(root, MODULE_ID)
        .and_then(|local| local.verify())
        .map_err(|_| Refusal::invalid_handoff())?;
    #[cfg(test)]
    super::test_support::record_restore_event(super::test_support::RestoreEvent::CopyVerified);

    Ok(VerifiedCopy {
        root: root.into(),
        database: database.join(store_name),
        copied_bytes: copy.bytes,
    })
}

fn verification_entry(entry: &FolderEntry, path: &str) -> FolderEntry {
    FolderEntry {
        digest: entry.digest.clone(),
        ..FolderEntry::new(&entry.id, path)
    }
}

#[derive(Default)]
struct CopyEntries {
    directories: HashSet<RetainedFileIdentity>,
    files: HashSet<RetainedFileIdentity>,
    bytes: u64,
}

impl CopyEntries {
    fn copy_entry(
        &mut self,
        handoff: &VerifiedHandoff,
        source: &Path,
        target: &Path,
        only_file: Option<&OsStr>,
    ) -> Result<(), Refusal> {
        let relative = handoff.relative_source(source)?;
        let mut pending = vec![(relative.to_owned(), target.to_owned())];
        while let Some((relative, target)) = pending.pop() {
            let directory = SourceDirectory::open(handoff, &relative)?;
            let id = retained_file_identity(&directory.file).map_err(scratch_io)?;
            if !self.directories.insert(id) {
                return Err(Refusal::invalid_handoff());
            }
            create_private_directory_exclusive(&target).map_err(scratch_io)?;
            let mut names = HashSet::new();
            directory.for_each_child(handoff, |name, is_directory| {
                check_child_name(name, &mut names)?;
                if only_file.is_some_and(|expected| is_directory || name != expected) {
                    return Err(Refusal::invalid_handoff());
                }
                let path = target.join(name);
                if is_directory {
                    pending.push((relative.join(name), path));
                } else {
                    let mut source = open_single_link_file_nofollow_at(&directory.file, name)
                        .map_err(open_child_error)?
                        .ok_or_else(Refusal::invalid_handoff)?;
                    let id = retained_file_identity(&source).map_err(scratch_io)?;
                    if id == handoff.live_database_id() || !self.files.insert(id) {
                        return Err(Refusal::invalid_handoff());
                    }
                    let mut target = create_private_file(&path).map_err(scratch_io)?;
                    copy_bytes(&mut source, &mut target, &mut self.bytes)?;
                }
                Ok(())
            })?;
            if only_file.is_some() && names.len() != 1 {
                return Err(Refusal::invalid_handoff());
            }
        }
        Ok(())
    }
}

struct SourceDirectory {
    file: File,
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    _ancestors: Vec<File>,
}

impl SourceDirectory {
    fn open(handoff: &VerifiedHandoff, relative: &Path) -> Result<Self, Refusal> {
        let (root, root_id) = handoff.prepared_directory();
        let mut file = open_directory_nofollow_all(root).map_err(open_source_error)?;
        if retained_file_identity(&file).map_err(scratch_io)? != root_id {
            return Err(Refusal::invalid_handoff());
        }
        #[cfg(windows)]
        let mut path = root.to_owned();
        #[cfg(windows)]
        let mut ancestors = Vec::new();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(Refusal::invalid_handoff());
            };
            #[cfg(unix)]
            {
                file = open_directory_nofollow_at(&file, name)
                    .map_err(open_child_error)?
                    .ok_or_else(Refusal::invalid_handoff)?;
            }
            #[cfg(windows)]
            {
                // Windows enumerates by path. Retain every checked ancestor below the trusted
                // parent without delete sharing so that path cannot be redirected mid-listing.
                ancestors.push(file);
                path.push(name);
                file = open_directory_nofollow_all(&path).map_err(open_source_error)?;
            }
            handoff.check_copy_directory(retained_file_identity(&file).map_err(scratch_io)?)?;
        }
        Ok(Self {
            file,
            #[cfg(windows)]
            path,
            #[cfg(windows)]
            _ancestors: ancestors,
        })
    }

    #[cfg(unix)]
    fn for_each_child(
        &self,
        handoff: &VerifiedHandoff,
        mut visit: impl FnMut(&OsStr, bool) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        use rustix::fs::{statat, AtFlags, Dir, FileType};
        use std::os::unix::ffi::OsStrExt;

        for child in Dir::read_from(&self.file).map_err(|error| scratch_io(error.into()))? {
            let child = child.map_err(|error| scratch_io(error.into()))?;
            let name = child.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let stat = statat(&self.file, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| source_lookup_io(error.into()))?;
            let is_directory = match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => true,
                FileType::RegularFile => {
                    let live = handoff.live_database_id();
                    // Closing a descriptor for an alias of the live database can drop SQLite's
                    // locks on Unix. Check the directory entry before opening it, too.
                    #[allow(clippy::unnecessary_cast)] // The Unix stat types vary by platform.
                    let is_live =
                        stat.st_dev as u64 == live.device && stat.st_ino as u64 == live.inode;
                    if is_live {
                        return Err(Refusal::invalid_handoff());
                    }
                    false
                }
                _ => return Err(Refusal::invalid_handoff()),
            };
            visit(OsStr::from_bytes(name.to_bytes()), is_directory)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn for_each_child(
        &self,
        _: &VerifiedHandoff,
        mut visit: impl FnMut(&OsStr, bool) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        for child in fs::read_dir(&self.path).map_err(source_lookup_io)? {
            let child = child.map_err(source_lookup_io)?;
            let kind = child.file_type().map_err(source_lookup_io)?;
            if !kind.is_dir() && !kind.is_file() {
                return Err(Refusal::invalid_handoff());
            }
            visit(&child.file_name(), kind.is_dir())?;
        }
        Ok(())
    }
}

fn copy_bytes(
    input: &mut impl Read,
    output: &mut impl Write,
    bytes: &mut u64,
) -> Result<(), Refusal> {
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(scratch_io(error)),
        };
        let next = bytes
            .checked_add(count as u64)
            .ok_or_else(Refusal::needs_bytes_overflow)?;
        output.write_all(&buffer[..count]).map_err(scratch_io)?;
        *bytes = next;
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        subc_os::windows_acl::create_private_file(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }
}

fn scratch_io(error: io::Error) -> Refusal {
    Refusal::scratch_io(error, None, None)
}

fn source_lookup_io(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Refusal::invalid_handoff(),
        _ => scratch_io(error),
    }
}

fn open_source_error(error: OpenRegularError) -> Refusal {
    match error {
        OpenRegularError::Io(error) => source_lookup_io(error),
        OpenRegularError::Symlink | OpenRegularError::NotRegularFile => Refusal::invalid_handoff(),
    }
}

fn open_child_error(error: OpenRetainedError) -> Refusal {
    match error {
        OpenRetainedError::Io(error) => source_lookup_io(error),
        OpenRetainedError::Symlink
        | OpenRetainedError::NotRegular
        | OpenRetainedError::Hardlinked => Refusal::invalid_handoff(),
    }
}

#[cfg(test)]
#[path = "scratch_tests.rs"]
mod tests;
