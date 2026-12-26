//! The private folder beside a vault that holds its encrypted key files.
//!
//! It is `<canonical vault folder>-key`: never inside the vault's folder, so that a copy
//! of that folder alone never holds both the records and the key, and one per vault, so
//! that two vaults of one account never meet in it. The files in it are encrypted by the
//! store that writes them; this module only keeps them private and whole.

use super::{fsync_parent_dir, open_checked_key_file, write_key_file, MasterKeyError};
use std::{
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(super) struct KeyFolder {
    path: PathBuf,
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
    pub(super) fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), MasterKeyError> {
        self.create()?;
        let path = self.path.join(name);
        // One fixed name: the vault's writer lease or this folder's lock allows one writer,
        // and a file that a
        // stopped write left behind is replaced here instead of piling up.
        let temp = self.path.join(format!(".{name}.tmp"));
        remove_if_present(&temp)?;
        let written = write_key_file(&temp, bytes).and_then(|()| {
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
        remove_if_present(&self.path.join(format!(".{name}.tmp")))?;
        let path = self.path.join(name);
        remove_if_present(&path)?;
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
        let folder = KeyFolder { path: folder };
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
}
