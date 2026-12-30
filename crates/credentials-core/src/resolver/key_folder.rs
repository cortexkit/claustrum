//! The private folder beside a vault that holds its encrypted key files.
//!
//! It is `<canonical vault folder>-key`: never inside the vault's folder, so that a copy
//! of that folder alone never holds both the records and the key, and one per vault, so
//! that two vaults of one account never meet in it. The files in it are encrypted by the
//! store that writes them; this module only keeps them private and whole.
//!
//! The name inside such a key comes from the real path of the vault's folder, so the key
//! opens only while the folder has that path. The path stands in the open beside each key
//! file, as `<file>.folder`: it is no secret, and without it a moved folder looks like a
//! wrong password or a lost key. Versions that don't know this file leave it alone.

use super::{fsync_parent_dir, open_checked_key_file, write_key_file, MadeFor, MasterKeyError};
use std::{
    ffi::OsString,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

pub(super) struct KeyFolder {
    path: PathBuf,
    /// The real path of the vault's folder.
    vault: PathBuf,
}

fn folder_note(name: &str) -> String {
    format!("{name}.folder")
}

impl KeyFolder {
    pub(super) fn for_vault(data_dir: &Path) -> Result<Self, MasterKeyError> {
        let vault = data_dir.canonicalize().map_err(MasterKeyError::Io)?;
        let name = vault.file_name().ok_or_else(|| {
            MasterKeyError::KeyPathInvalid("the vault's folder must have a name".into())
        })?;
        let mut folder = name.to_os_string();
        folder.push("-key");
        Ok(Self {
            path: vault.with_file_name(folder),
            vault,
        })
    }

    /// Read a whole file, or `None` when the file or the folder doesn't exist. The folder
    /// and the open file must both belong to this account and be closed to others.
    pub(super) fn read(
        &self,
        name: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, MasterKeyError> {
        use std::io::Read;
        if !self.check()? {
            return Ok(None);
        }
        let path = self.path.join(name);
        let file = match open_checked_key_file(&path) {
            Ok(file) => file,
            Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(max_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(MasterKeyError::Io)?;
        if bytes.len() as u64 > max_bytes {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{} is larger than any file this vault writes there",
                path.display()
            )));
        }
        Ok(Some(bytes))
    }

    /// Replace a file as a whole: written beside it, saved to disk, then renamed over it.
    /// A stop at any point leaves the old file or the new one, never a part of either.
    #[cfg(test)]
    pub(super) fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), MasterKeyError> {
        self.replace_checked(name, bytes, || Ok(()))
    }

    pub(super) fn replace_checked(
        &self,
        name: &str,
        bytes: &[u8],
        check: impl Fn() -> Result<(), MasterKeyError>,
    ) -> Result<(), MasterKeyError> {
        let here = [self.vault.as_os_str().as_bytes(), b"\n"].concat();
        self.replace_made_for(name, bytes, Some(&here), check)
    }

    /// Keep a copy of the file `from` of `other` as `name`. The key in it still opens only
    /// for the folder that it was made for.
    pub(super) fn copy_from(
        &self,
        other: &Self,
        from: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), MasterKeyError> {
        self.copy_from_checked(other, from, name, bytes, || Ok(()))
    }

    pub(super) fn copy_from_checked(
        &self,
        other: &Self,
        from: &str,
        name: &str,
        bytes: &[u8],
        check: impl Fn() -> Result<(), MasterKeyError>,
    ) -> Result<(), MasterKeyError> {
        check()?;
        let made_for = other.read_folder_note(from)?;
        self.replace_made_for(name, bytes, made_for.as_deref(), check)
    }

    /// The note comes first. If a stop separates the two, the old key beside a new note is
    /// harmless, but a new key beside an old note would call a folder moved that isn't.
    fn replace_made_for(
        &self,
        name: &str,
        bytes: &[u8],
        folder: Option<&[u8]>,
        check: impl Fn() -> Result<(), MasterKeyError>,
    ) -> Result<(), MasterKeyError> {
        check()?;
        self.create()?;
        let note = folder_note(name);
        match folder {
            Some(folder) => self.write(&note, folder, &check)?,
            None => remove_if_present(&self.path.join(&note))?,
        }
        self.write(name, bytes, &check)
    }

    fn read_folder_note(&self, name: &str) -> Result<Option<Vec<u8>>, MasterKeyError> {
        // No system has paths that come near this length.
        self.read(&folder_note(name), u64::from(u16::MAX))
    }

    /// Whether the key in this file was made for the folder that the vault is in now.
    pub(super) fn made_for(&self, name: &str) -> MadeFor {
        let Ok(Some(mut folder)) = self.read_folder_note(name) else {
            return MadeFor::Unknown;
        };
        if folder.last() == Some(&b'\n') {
            folder.pop();
        }
        let folder = PathBuf::from(OsString::from_vec(folder));
        if folder == self.vault {
            MadeFor::Here
        } else if folder.is_absolute() {
            MadeFor::Elsewhere(folder)
        } else {
            MadeFor::Unknown
        }
    }

    fn write(
        &self,
        name: &str,
        bytes: &[u8],
        check: impl Fn() -> Result<(), MasterKeyError>,
    ) -> Result<(), MasterKeyError> {
        let path = self.path.join(name);
        // One fixed name: the vault's writer lease or this folder's lock allows one writer,
        // and a file that a stopped write left behind is replaced here instead of piling up.
        let temp = self.path.join(format!(".{name}.tmp"));
        check()?;
        remove_if_present(&temp)?;
        let written = write_key_file(&temp, bytes).and_then(|()| {
            check()?;
            cortexkit_lease::durable_replace(&temp, &path).map_err(MasterKeyError::Io)
        });
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written
    }

    /// Give a file another name in the same folder.
    pub(super) fn keep_as(&self, name: &str, new_name: &str) -> Result<(), MasterKeyError> {
        cortexkit_lease::durable_replace(&self.path.join(name), &self.path.join(new_name))
            .map_err(MasterKeyError::Io)
    }

    /// Remove a file, and the folder with it once nothing is left inside.
    pub(super) fn remove(&self, name: &str) -> Result<(), MasterKeyError> {
        if !self.check()? {
            return Ok(());
        }
        let path = self.path.join(name);
        remove_if_present(&path)?;
        let note = folder_note(name);
        remove_if_present(&self.path.join(&note))?;
        for name in [name, note.as_str()] {
            remove_if_present(&self.path.join(format!(".{name}.tmp")))?;
        }
        fsync_parent_dir(&path).map_err(MasterKeyError::Io)?;
        // Refused by the system while any other file is in it, which is what we want.
        let _ = std::fs::remove_dir(&self.path);
        Ok(())
    }

    /// Keep other commands from changing a file here until the returned lock is dropped.
    /// For a store whose changes don't all run under the vault's writer lease.
    pub(super) fn lock(&self) -> Result<std::fs::File, MasterKeyError> {
        self.create()?;
        let folder = std::fs::File::open(&self.path).map_err(MasterKeyError::Io)?;
        folder.lock().map_err(MasterKeyError::Io)?;
        Ok(folder)
    }

    fn create(&self) -> Result<(), MasterKeyError> {
        if self.check()? {
            return Ok(());
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&self.path).map_err(|e| {
            MasterKeyError::KeyStoreUnwritable(format!(
                "cannot create the key folder {}: {e}",
                self.path.display()
            ))
        })?;
        fsync_parent_dir(&self.path).map_err(MasterKeyError::Io)?;
        self.check().map(drop)
    }

    /// Whether the folder exists. One that exists but isn't a private folder of this
    /// account is an error: somebody else could have put the files there.
    fn check(&self) -> Result<bool, MasterKeyError> {
        let metadata = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(MasterKeyError::Io(e)),
        };
        let shown = self.path.display();
        if !metadata.is_dir() {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{shown} must be a folder, not a link or a file"
            )));
        }
        let uid = rustix::process::geteuid().as_raw();
        if metadata.uid() != uid {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{shown} is owned by uid {}, not by this account (uid {uid}); run chown {uid} {shown}",
                metadata.uid()
            )));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(MasterKeyError::KeyPathUnsafe(format!(
                "{shown} is open to other accounts; run chmod 700 {shown}"
            )));
        }
        Ok(true)
    }
}

fn remove_if_present(path: &Path) -> Result<(), MasterKeyError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(MasterKeyError::Io(e)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;

    #[test]
    fn a_folder_or_file_of_another_account_is_refused() {
        let root = TestTempDir::new(format!("key-folder-owner-{}", std::process::id()));
        // Only an administrator can give files away. Everybody else finds the
        // administrator's own on every system.
        let (folder, file) = if rustix::process::geteuid().is_root() {
            let (folder, file) = (root.join("folder"), root.join("file"));
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(&file, b"key").unwrap();
            for path in [&folder, &file] {
                std::os::unix::fs::chown(path, Some(1), None).unwrap();
            }
            (folder, file)
        } else {
            ("/".into(), "/etc/passwd".into())
        };
        let folder = KeyFolder {
            path: folder,
            vault: root.join("vault"),
        };
        let refusals = [
            folder.read("key", 1).err(),
            folder.replace("key", b"key").err(),
            folder.remove("key").err(),
            open_checked_key_file(&file).err(),
        ];
        for refusal in refusals {
            let refusal = refusal.expect("it belongs to another account").to_string();
            assert!(refusal.contains("is owned by uid"), "{refusal}");
        }
    }

    #[test]
    fn a_key_file_tells_which_folder_it_was_made_for() {
        let root = TestTempDir::new(format!("key-folder-note-{}", std::process::id()));
        let root = root.canonicalize().unwrap();
        let (old, new) = (root.join("old"), root.join("new"));
        std::fs::create_dir(&old).unwrap();
        let folder = || KeyFolder::for_vault(&old).unwrap();
        assert_eq!(folder().made_for("key"), MadeFor::Unknown);
        folder().replace("key", b"sealed").unwrap();
        assert_eq!(folder().made_for("key"), MadeFor::Here);

        // The vault and the folder of its key move together, as with the home folder. A
        // link at the old place changes nothing: the real path counts.
        std::fs::rename(&old, &new).unwrap();
        std::fs::rename(root.join("old-key"), root.join("new-key")).unwrap();
        std::os::unix::fs::symlink(&new, &old).unwrap();
        for way in [&old, &new] {
            let moved = KeyFolder::for_vault(way).unwrap();
            assert_eq!(moved.made_for("key"), MadeFor::Elsewhere(old.clone()));
        }

        // A copy for another folder still names the only place where the key opens.
        let moved = KeyFolder::for_vault(&new).unwrap();
        let aside = root.join("aside");
        std::fs::create_dir(&aside).unwrap();
        let aside = KeyFolder::for_vault(&aside).unwrap();
        aside.copy_from(&moved, "key", "key", b"sealed").unwrap();
        assert_eq!(aside.made_for("key"), MadeFor::Elsewhere(old));

        // An earlier version wrote no note, so nothing is known.
        std::fs::remove_file(root.join("new-key/key.folder")).unwrap();
        assert_eq!(moved.made_for("key"), MadeFor::Unknown);
        aside.copy_from(&moved, "key", "key", b"sealed").unwrap();
        assert_eq!(aside.made_for("key"), MadeFor::Unknown);

        moved.replace("key", b"sealed again").unwrap();
        assert_eq!(moved.made_for("key"), MadeFor::Here);
        // Nothing stays that would keep the folder there.
        moved.remove("key").unwrap();
        assert!(!root.join("new-key").exists());
    }
}
