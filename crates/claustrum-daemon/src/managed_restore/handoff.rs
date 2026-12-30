use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File},
    path::{Component, Path, PathBuf},
};

use cortexkit_restore::folder::{Destination as Target, FolderEntry, Handoff, DOCUMENT_NAME};
use cortexkit_store::StorageBackend;
use credentials_core::contract::MODULE_ID;
use subc_os::{
    open_directory_nofollow_all, open_directory_nofollow_at, open_single_link_file_nofollow_at,
    retained_file_identity, RetainedFileIdentity,
};

use super::{
    plan::{
        AdmittedPlan, RECOVERY_ENTRY, SIGNED_ENVELOPES_ENTRY, SIGNED_PAYLOADS_ENTRY, STORE_ENTRY,
    },
    refusal::Refusal,
};

/// Authenticated copy inputs. The paths still name the original handoff, which
/// must not be opened with SQLite.
pub(super) struct VerifiedHandoff {
    store: (FolderEntry, PathBuf),
    recovery: (FolderEntry, PathBuf),
    original_root: PathBuf,
    prepared: DirectoryLocation,
    live: LiveVault,
}

impl VerifiedHandoff {
    /// The service must keep `restore.json` and every entry under the prepared
    /// folder unchanged from `Handoff::open` through the adapter's last read.
    /// The adapter does not copy the document or the `signed-payloads` and
    /// `signed-envelopes` trees, so it cannot detect later changes to them.
    pub(super) fn open(plan: &AdmittedPlan<'_>) -> Result<Self, Refusal> {
        let step = plan.step();
        let live = LiveVault::read(&step.destination().descriptor().backend)?;
        let mut files = HandoffFiles::open(step.folder(), live)?;

        let handoff = Handoff::open(step.folder(), MODULE_ID)?;
        if handoff.document_sha256()? != step.document_sha256() {
            return Err(Refusal::binding_changed());
        }
        if handoff.restore_run.as_deref() != Some(step.run()) {
            return Err(Refusal::invalid_handoff());
        }
        handoff.check_source(step.plan())?;
        if step.plan().this_computer {
            let machine = handoff
                .computer
                .as_ref()
                .and_then(|computer| computer.machine_id.as_deref());
            // A confirmed same-computer plan alone does not establish where the
            // folder was made. Its own ID must agree with the live destination.
            if machine != Some(step.plan().here.machine_id.as_str())
                || machine != Some(step.destination().machine_id())
            {
                return Err(Refusal::invalid_handoff());
            }
        }

        let planned: HashSet<_> = plan.entries().iter().map(String::as_str).collect();
        let actual: HashSet<_> = handoff
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        if actual.len() != handoff.entries.len() || actual != planned {
            return Err(Refusal::invalid_handoff());
        }

        let mut store = None;
        let mut recovery = None;
        for entry in &handoff.entries {
            let target = match entry.id.as_str() {
                STORE_ENTRY => Target::File("store.db"),
                RECOVERY_ENTRY => Target::Folder("recovery"),
                SIGNED_PAYLOADS_ENTRY => Target::Folder("signed-payloads"),
                SIGNED_ENVELOPES_ENTRY => Target::Folder("signed-envelopes"),
                _ => return Err(Refusal::invalid_handoff()),
            };
            if entry.digest.is_none() || entry.destination() != Some(target) {
                return Err(Refusal::invalid_handoff());
            }
            let path = handoff.entry(&entry.id)?;
            let file =
                files.check_tree(handoff.root(), &path, matches!(target, Target::File(_)))?;
            if let Some(file) = file {
                store = Some((entry.clone(), file));
            } else if entry.id == RECOVERY_ENTRY {
                recovery = Some((entry.clone(), path));
            }
        }
        handoff.verify()?;

        Ok(Self {
            store: store.ok_or_else(Refusal::invalid_handoff)?,
            recovery: recovery.ok_or_else(Refusal::invalid_handoff)?,
            original_root: handoff.root().to_owned(),
            prepared: files.location,
            live: files.live,
        })
    }

    /// The store entry metadata and its one actual file, with the original name.
    pub(super) fn store(&self) -> (&FolderEntry, &Path) {
        (&self.store.0, &self.store.1)
    }

    /// The recovery entry metadata and the root of its contents.
    pub(super) fn recovery(&self) -> (&FolderEntry, &Path) {
        (&self.recovery.0, &self.recovery.1)
    }

    pub(super) fn check_scratch_parent(
        &self,
        parent: &Path,
        id: RetainedFileIdentity,
    ) -> Result<(), Refusal> {
        let parent = DirectoryLocation {
            path: parent.to_owned(),
            id,
        };
        let overlaps = |other| {
            parent
                .overlaps(other)
                .map_err(|_| Refusal::unsuitable_scratch_parent())
        };
        if overlaps(&self.prepared)? || overlaps(&self.live.directory)? {
            return Err(Refusal::unsuitable_scratch_parent());
        }
        Ok(())
    }

    pub(super) fn prepared_directory(&self) -> (&Path, RetainedFileIdentity) {
        (&self.prepared.path, self.prepared.id)
    }

    pub(super) fn relative_source<'a>(&self, path: &'a Path) -> Result<&'a Path, Refusal> {
        checked(path.strip_prefix(&self.original_root))
    }

    pub(super) fn check_copy_directory(&self, id: RetainedFileIdentity) -> Result<(), Refusal> {
        if id == self.live.directory.id {
            return Err(Refusal::invalid_handoff());
        }
        Ok(())
    }

    pub(super) fn live_database_id(&self) -> RetainedFileIdentity {
        self.live.database_id
    }
}

struct DirectoryLocation {
    path: PathBuf,
    id: RetainedFileIdentity,
}

impl DirectoryLocation {
    fn overlaps(&self, other: &Self) -> Result<bool, Refusal> {
        Ok(self.id == other.id || self.has_ancestor(other.id)? || other.has_ancestor(self.id)?)
    }

    fn has_ancestor(&self, id: RetainedFileIdentity) -> Result<bool, Refusal> {
        for path in self
            .path
            .ancestors()
            .skip(1)
            .take_while(|path| path.is_absolute())
        {
            if directory_id(path)? == id {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct LiveVault {
    directory: DirectoryLocation,
    database_id: RetainedFileIdentity,
}

impl LiveVault {
    fn read(backend: &StorageBackend) -> Result<Self, Refusal> {
        let StorageBackend::Sqlite { path } = backend else {
            return Err(Refusal::invalid_handoff());
        };
        let database = Path::new(path);
        let parent = database
            .parent()
            .filter(|path| !path.as_os_str().is_empty());
        let directory = checked(fs::canonicalize(parent.unwrap_or(Path::new("."))))?;
        Ok(Self {
            directory: DirectoryLocation {
                id: directory_id(&directory)?,
                path: directory,
            },
            database_id: live_database_id(database)?,
        })
    }
}

#[cfg(unix)]
fn live_database_id(path: &Path) -> Result<RetainedFileIdentity, Refusal> {
    // Closing a separate descriptor for a live SQLite database can drop the process's locks.
    subc_os::file_identity(path).ok_or_else(Refusal::invalid_handoff)
}

#[cfg(windows)]
fn live_database_id(path: &Path) -> Result<RetainedFileIdentity, Refusal> {
    let path = checked(fs::canonicalize(path))?;
    // Keep write sharing enabled for the already-open SQLite connection.
    let file = checked(subc_os::open_regular_nofollow(&path))?;
    checked(retained_file_identity(&file))
}

fn directory_id(path: &Path) -> Result<RetainedFileIdentity, Refusal> {
    let directory = checked(open_directory_nofollow_all(path))?;
    checked(retained_file_identity(&directory))
}

struct HandoffFiles {
    root: File,
    location: DirectoryLocation,
    live: LiveVault,
    directories: HashMap<RetainedFileIdentity, PathBuf>,
    spellings: HashMap<String, PathBuf>,
    files: HashSet<RetainedFileIdentity>,
}

impl HandoffFiles {
    fn open(folder: &Path, live: LiveVault) -> Result<Self, Refusal> {
        if folder.components().any(|part| part == Component::ParentDir) {
            return Err(Refusal::invalid_handoff());
        }
        // Resolve only the service's trusted ancestors. Open the root itself and everything
        // below it without following links, including the document before the library reads it.
        let leaf = folder.file_name().ok_or_else(Refusal::invalid_handoff)?;
        let parent = folder.parent().ok_or_else(Refusal::invalid_handoff)?;
        let parent = checked(fs::canonicalize(parent))?;
        let anchor = checked(open_directory_nofollow_all(&parent))?;
        let root = open_child_directory(&anchor, leaf)?;
        let id = checked(retained_file_identity(&root))?;
        let location = DirectoryLocation {
            path: parent.join(leaf),
            id,
        };
        // Compare object identities in both directions, including on case-insensitive volumes.
        if location.overlaps(&live.directory)? {
            return Err(Refusal::invalid_handoff());
        }

        let mut files = Self {
            root,
            location,
            live,
            directories: HashMap::from([(id, PathBuf::new())]),
            spellings: HashMap::new(),
            files: HashSet::new(),
        };
        files.check_file(None, &parent.join(leaf).join(DOCUMENT_NAME))?;
        Ok(files)
    }

    fn open_directory(&mut self, root: &Path, path: &Path) -> Result<File, Refusal> {
        let relative = checked(path.strip_prefix(root))?;
        let mut components = relative.components();
        let first = components.next().ok_or_else(Refusal::invalid_handoff)?;
        let mut prefix = PathBuf::from(first.as_os_str());
        let mut directory = open_child_directory(&self.root, first.as_os_str())?;
        self.register_directory(&directory, &prefix)?;
        for component in components {
            directory = open_child_directory(&directory, component.as_os_str())?;
            prefix.push(component.as_os_str());
            self.register_directory(&directory, &prefix)?;
        }
        Ok(directory)
    }

    fn register_directory(&mut self, directory: &File, relative: &Path) -> Result<(), Refusal> {
        let id = checked(retained_file_identity(directory))?;
        if id == self.live.directory.id {
            return Err(Refusal::invalid_handoff());
        }
        // Distinct declared roots can share a parent. Check its spelling even if the
        // two roots' full paths do not collide under the library's document checks.
        let folded = relative
            .to_str()
            .ok_or_else(Refusal::invalid_handoff)?
            .to_ascii_lowercase();
        let spelling = self
            .spellings
            .entry(folded)
            .or_insert_with(|| relative.to_owned());
        let previous = self
            .directories
            .entry(id)
            .or_insert_with(|| relative.to_owned());
        if spelling.as_os_str() != relative.as_os_str()
            || previous.as_os_str() != relative.as_os_str()
        {
            return Err(Refusal::invalid_handoff());
        }
        Ok(())
    }

    fn check_file(&mut self, parent: Option<&File>, path: &Path) -> Result<(), Refusal> {
        // Check before acquiring a descriptor on Unix, even for an alias introduced by a mount.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = checked(fs::symlink_metadata(path))?;
            if metadata.dev() == self.live.database_id.device
                && metadata.ino() == self.live.database_id.inode
            {
                return Err(Refusal::invalid_handoff());
            }
        }
        let name = path.file_name().ok_or_else(Refusal::invalid_handoff)?;
        let file = checked(open_single_link_file_nofollow_at(
            parent.unwrap_or(&self.root),
            name,
        ))?
        .ok_or_else(Refusal::invalid_handoff)?;
        let id = checked(retained_file_identity(&file))?;
        if id == self.live.database_id || !self.files.insert(id) {
            return Err(Refusal::invalid_handoff());
        }
        Ok(())
    }

    fn check_tree(
        &mut self,
        root: &Path,
        entry: &Path,
        single_file: bool,
    ) -> Result<Option<PathBuf>, Refusal> {
        let mut pending = vec![entry.to_owned()];
        let mut only_file = None;
        while let Some(path) = pending.pop() {
            let directory = self.open_directory(root, &path)?;
            let mut names = HashSet::new();
            for child in checked(fs::read_dir(&path))? {
                let child = checked(child)?;
                check_child_name(&child.file_name(), &mut names)?;
                let kind = checked(child.file_type())?;
                let child = child.path();
                if kind.is_file() {
                    self.check_file(Some(&directory), &child)?;
                    if single_file && only_file.replace(child).is_some() {
                        return Err(Refusal::invalid_handoff());
                    }
                } else if kind.is_dir() && !single_file {
                    pending.push(child);
                } else {
                    return Err(Refusal::invalid_handoff());
                }
            }
        }
        if single_file && only_file.is_none() {
            return Err(Refusal::invalid_handoff());
        }
        Ok(only_file)
    }
}

pub(super) fn check_child_name(
    name: &OsStr,
    siblings: &mut HashSet<String>,
) -> Result<(), Refusal> {
    let name = name.to_str().ok_or_else(Refusal::invalid_handoff)?;
    // The verifier checks only the paths declared in restore.json for portability.
    // A restore can cross operating systems, so check the names inside each folder too.
    checked(cortexkit_restore::check_relative_path(name))?;
    if !siblings.insert(name.to_ascii_lowercase()) {
        return Err(Refusal::invalid_handoff());
    }
    Ok(())
}

fn open_child_directory(parent: &File, name: &OsStr) -> Result<File, Refusal> {
    checked(open_directory_nofollow_at(parent, name))?.ok_or_else(Refusal::invalid_handoff)
}

fn checked<T, E>(result: Result<T, E>) -> Result<T, Refusal> {
    result.map_err(|_| Refusal::invalid_handoff())
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
