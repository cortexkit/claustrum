//! The folder that holds a vault's sealed master key as files: `<vault folder>-key`, beside
//! the vault's folder. It is never inside it, because a copy of the vault's folder alone
//! must not hold the sealed records and the sealed key together.

use super::MasterKeyError;
use std::path::{Path, PathBuf};

/// Where the folder is, for a vault folder that exists. A second vault beside the first
/// has another folder name, so the two never share a file.
pub(super) fn path_for(data_dir: &Path) -> Result<PathBuf, MasterKeyError> {
    let vault = data_dir.canonicalize().map_err(MasterKeyError::Io)?;
    let (Some(parent), Some(name)) = (vault.parent(), vault.file_name()) else {
        return Err(MasterKeyError::KeyPathInvalid(
            "the vault folder has no parent folder for its key folder".into(),
        ));
    };
    let mut name = name.to_os_string();
    name.push("-key");
    Ok(parent.join(name))
}

/// Create the folder if it is missing, then check it. An existing folder is never
/// loosened or tightened: a folder that another account can open is refused instead.
pub(super) fn ensure(data_dir: &Path) -> Result<PathBuf, MasterKeyError> {
    let folder = path_for(data_dir)?;
    match create(&folder) {
        Ok(()) => super::fsync_parent_dir(&folder).map_err(MasterKeyError::Io)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(MasterKeyError::Io(e)),
    }
    check(&folder)?;
    Ok(folder)
}

#[cfg(unix)]
fn create(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(folder)
}

#[cfg(unix)]
pub(super) fn check(folder: &Path) -> Result<(), MasterKeyError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = folder.symlink_metadata().map_err(MasterKeyError::Io)?;
    let uid = rustix::process::geteuid().as_raw();
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(MasterKeyError::KeyPathUnsafe(format!(
            "{} must be a real folder that only your account can open; check its owner, then run chmod 700 {}",
            folder.display(),
            folder.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn create(folder: &Path) -> std::io::Result<()> {
    if folder.try_exists()? {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }
    subc_os::windows_acl::create_private_dir(folder)
}

#[cfg(windows)]
pub(super) fn check(folder: &Path) -> Result<(), MasterKeyError> {
    subc_os::windows_acl::verify_private_dir(folder).map_err(MasterKeyError::Io)
}

#[cfg(not(any(unix, windows)))]
fn create(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir(folder)
}

#[cfg(not(any(unix, windows)))]
pub(super) fn check(_: &Path) -> Result<(), MasterKeyError> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_key_folder_lies_beside_the_vault_folder_and_each_vault_has_its_own() {
        let root = TestTempDir::new(format!("key-folder-{}", std::process::id()));
        let root = root.canonicalize().unwrap();
        for (vault, folder) in [("claustrum", "claustrum-key"), ("second", "second-key")] {
            std::fs::create_dir(root.join(vault)).unwrap();
            let made = ensure(&root.join(vault)).unwrap();
            assert_eq!(made, root.join(folder));
            let mode = made.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o700);
            // A second call finds the folder and leaves it as it is.
            assert_eq!(ensure(&root.join(vault)).unwrap(), made);
        }
    }

    #[test]
    fn a_key_folder_that_others_can_open_or_that_is_a_link_is_refused() {
        let root = TestTempDir::new(format!("key-folder-unsafe-{}", std::process::id()));
        let vault = root.join("claustrum");
        std::fs::create_dir(&vault).unwrap();
        let folder = ensure(&vault).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o710)).unwrap();
        assert!(matches!(
            ensure(&vault),
            Err(MasterKeyError::KeyPathUnsafe(_))
        ));
        std::fs::remove_dir(&folder).unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        assert!(matches!(
            ensure(&vault),
            Err(MasterKeyError::KeyPathUnsafe(_))
        ));
    }
}
