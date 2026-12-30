//! Moving a vault out of the way of a recovery, or only the key that a moved vault left
//! behind. Nothing is lost: the key is copied to the name that belongs to the new folder
//! and read back there before it is removed here, so the vault opens where it is now.
//!
//! A stop at any point leaves the vault openable, in one of the two places. A key that
//! was copied but not yet removed is recognised at the next try and removed then.
//!
//! The file of a key behind a password is copied as it is, because only the person could
//! open it. It is sealed for the vault's old folder, so such a vault opens only after its
//! folder and its key's folder have their old names back.

use super::{
    choice::{sources_for, Backends},
    ensure_vault_dir, fsync_parent_dir, password, source_record, Custody, CustodyOperation,
    CustodyState, KeyId, KeySlot, KeySource, MasterKeyError, MasterKeyStore,
};
use cortexkit_store::StoreLease;
use std::path::{Path, PathBuf};

const SLOTS: [KeySlot; 2] = [KeySlot::Current, KeySlot::Next];

/// The first free name `<vault>.aside-<date>` beside the vault.
pub fn aside_folder(data_dir: &Path, date: &str) -> PathBuf {
    let name = data_dir.file_name().unwrap_or_default();
    (1..)
        .map(|n| {
            let mut aside = name.to_os_string();
            aside.push(format!(".aside-{date}"));
            if n > 1 {
                aside.push(format!("-{n}"));
            }
            data_dir.with_file_name(aside)
        })
        .find(|aside| {
            let mut key_folder = aside.clone().into_os_string();
            key_folder.push("-key");
            aside.symlink_metadata().is_err() && Path::new(&key_folder).symlink_metadata().is_err()
        })
        .expect("the names don't run out")
}

impl Custody {
    /// Move an unscoped vault and its key under the writer lease. An empty vault can
    /// move even when its key can't be read: that key opens nothing worth keeping.
    pub fn set_vault_aside(
        &self,
        date: &str,
        lease: StoreLease,
        never_held_anything: bool,
    ) -> Result<PathBuf, MasterKeyError> {
        set_vault_aside_with(
            self,
            date,
            lease,
            never_held_anything,
            std::env::consts::OS,
            &KeySource::backend,
        )
    }

    /// Keep a key left behind by a moved unscoped vault for the folder returned.
    pub fn set_key_aside(&self, date: &str) -> Result<PathBuf, MasterKeyError> {
        set_key_aside_with(self, date, std::env::consts::OS, &KeySource::backend)
    }

    /// Remove duplicate keys left behind by an interrupted unscoped move. Scoped
    /// vaults never move or look for duplicates, even if their folder is missing.
    pub fn finish_setting_aside(&self) -> Result<(), MasterKeyError> {
        finish_setting_aside_with(self, std::env::consts::OS, &KeySource::backend)
    }
}

pub(super) fn set_vault_aside_with(
    here: &Custody,
    date: &str,
    lease: StoreLease,
    never_held_anything: bool,
    platform: &str,
    backends: Backends,
) -> Result<PathBuf, MasterKeyError> {
    here.require_legacy(false, CustodyOperation::Normal)?;
    let data_dir = here.vault_dir();
    // Read the recorded backend again under the lease: legacy discovery can publish it without one.
    let current = here.for_folder(data_dir);
    current.require_legacy(false, CustodyOperation::Normal)?;
    let recorded = match current.state() {
        CustodyState::Selected(source) if !never_held_anything => Some(source),
        _ => None,
    };
    let aside = aside_folder(data_dir, date);
    let there = here.for_folder(&aside);
    let copied = copy_keys(here, &there, recorded, platform, backends)?;
    // Only Linux keeps a key behind a password.
    let sealed = if platform == "linux" {
        password::copy_sealed_file(here, &there)
    } else {
        Ok(None)
    };
    let sealed = match sealed {
        Ok(sealed) => sealed,
        Err(error) => {
            give_up(&there, &copied, backends);
            return Err(error);
        }
    };
    if let Err(error) = here.recheck(data_dir).and_then(|()| there.recheck(&aside)) {
        give_up(&there, &copied, backends);
        return Err(error);
    }
    // Windows doesn't rename a folder that has an open file, and doesn't rename over
    // another folder.
    #[cfg(windows)]
    let cleared = {
        drop(lease);
        std::fs::remove_dir(&aside)
    };
    #[cfg(not(windows))]
    let cleared = Ok(());
    let moved = cleared.and_then(|()| std::fs::rename(data_dir, &aside));
    if let Err(error) = moved {
        give_up(&there, &copied, backends);
        return Err(MasterKeyError::Io(error));
    }
    #[cfg(not(windows))]
    drop(lease);
    fsync_parent_dir(&aside).map_err(MasterKeyError::Io)?;
    if !copied.is_empty() {
        // The vault has moved and opens in its new place, so this is no failure any more.
        // A key that stays here is found and removed by `finish_setting_aside`.
        let _ = there.recheck(&aside).and_then(|()| {
            here.recheck(data_dir)?;
            with_folder(here, || {
                clear(here, &copied, backends, || there.recheck(&aside))
            })
        });
    }
    if let Some(sealed) = sealed {
        let _ = there
            .recheck(&aside)
            .and_then(|()| here.recheck(data_dir))
            .and_then(|()| password::remove_sealed_file(&sealed));
    }
    Ok(aside)
}

pub(super) fn set_key_aside_with(
    here: &Custody,
    date: &str,
    platform: &str,
    backends: Backends,
) -> Result<PathBuf, MasterKeyError> {
    here.require_legacy(false, CustodyOperation::Normal)?;
    let data_dir = here.vault_dir();
    let aside = aside_folder(data_dir, date);
    let there = here.for_folder(&aside);
    with_folder(here, || {
        let copied = copy_keys(here, &there, None, platform, backends)?;
        if let Some(source) = copied.first() {
            let check = || here.recheck(data_dir).and_then(|()| there.recheck(&aside));
            if let Err(error) = source_record::record_source_checked(&aside, source, check) {
                // A failed flush can leave a visible record. Keep the copy rather than
                // removing a record that another writer may have published.
                if matches!(
                    there.for_folder(&aside).source_object(),
                    super::SourceObject::Absent
                ) {
                    give_up(&there, &copied, backends);
                }
                return Err(error);
            }
        }
        clear(here, &copied, backends, || there.recheck(&aside))
    })?;
    Ok(aside)
}

pub(super) fn finish_setting_aside_with(
    custody: &Custody,
    platform: &str,
    backends: Backends,
) -> Result<(), MasterKeyError> {
    if custody.scope().is_some() {
        return Ok(());
    }
    custody.require_legacy(false, CustodyOperation::Recovery)?;
    let data_dir = custody.vault_dir();
    let mut prefix = data_dir.file_name().unwrap_or_default().to_os_string();
    prefix.push(".aside-");
    let Some(parent) = data_dir.parent().filter(|parent| parent.exists()) else {
        return Ok(());
    };
    let prefix = prefix.to_string_lossy().into_owned();
    let earlier: Vec<Custody> = std::fs::read_dir(parent)
        .map_err(MasterKeyError::Io)?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with(&prefix) && !name.ends_with("-key") && path.is_dir()
        })
        .map(|path| custody.for_folder(&path))
        .filter(|aside| {
            aside
                .require_legacy(false, CustodyOperation::Normal)
                .is_ok()
        })
        .collect();
    if earlier.is_empty() {
        return Ok(());
    }
    with_folder(custody, || {
        for source in sources_for(platform) {
            let backend = custody.guard_backend(backends(&source));
            let Ok(here) = key_ids(backend.as_ref(), data_dir) else {
                continue;
            };
            if !here.is_empty()
                && here.iter().all(|id| {
                    earlier.iter().any(|aside| {
                        let backend = aside.guard_backend(backends(&source));
                        key_ids(backend.as_ref(), aside.vault_dir())
                            .is_ok_and(|kept| kept.contains(id))
                    })
                })
            {
                clear(custody, std::slice::from_ref(&source), backends, || {
                    earlier
                        .iter()
                        .try_for_each(|aside| aside.recheck(aside.vault_dir()))
                })?;
            }
        }
        if platform == "linux" {
            password::remove_file_that_moved(custody, &earlier)?;
        }
        custody.recheck(data_dir)
    })
}

/// The name of a stored key comes from the folder's real path, so the folder must exist
/// while its keys are read. One that wasn't there is removed again.
fn with_folder<T>(
    custody: &Custody,
    work: impl FnOnce() -> Result<T, MasterKeyError>,
) -> Result<T, MasterKeyError> {
    let data_dir = custody.vault_dir();
    custody.recheck(data_dir)?;
    let there = data_dir.exists();
    if !there {
        ensure_vault_dir(data_dir)?;
    }
    let result = work();
    if !there && custody.recheck(data_dir).is_ok() {
        let _ = std::fs::remove_dir(data_dir);
    }
    result
}

fn key_ids(backend: &dyn MasterKeyStore, dir: &Path) -> Result<Vec<KeyId>, MasterKeyError> {
    let mut ids = Vec::new();
    for slot in SLOTS {
        ids.extend(backend.load_slot(dir, slot)?.map(|key| key.key_id()));
    }
    Ok(ids)
}

/// Copy every key stored for `from` to the same store under the new folder's name, and
/// return the stores that had one. The new folder is made here. On an error nothing stays.
fn copy_keys(
    here: &Custody,
    there: &Custody,
    recorded: Option<&KeySource>,
    platform: &str,
    backends: Backends,
) -> Result<Vec<KeySource>, MasterKeyError> {
    let from = here.vault_dir();
    let to = there.vault_dir();
    there.require_legacy(false, CustodyOperation::Normal)?;
    here.recheck(from)?;
    ensure_vault_dir(to)?;
    let mut copied = Vec::new();
    // The path of a key file stands in the vault's record and doesn't depend on its
    // folder: such a key stays where it is and still opens the vault.
    for source in sources_for(platform) {
        let reader = here.guard_backend(backends(&source));
        let writer = there.guard_backend(backends(&source));
        let result = key_ids(reader.as_ref(), from).and_then(|ids| {
            if ids.is_empty() {
                return Ok(false);
            }
            copied.push(source.clone());
            for slot in SLOTS {
                if let Some(key) = reader.load_slot(from, slot)? {
                    writer.store_slot(to, slot, &key)?;
                }
            }
            if key_ids(writer.as_ref(), to)? != ids {
                return Err(MasterKeyError::KeyStoreUnwritable(
                    "the copied key could not be read back".into(),
                ));
            }
            Ok(true)
        });
        match result {
            Ok(_) => {}
            // A store that this vault doesn't use may be shut, as the keyring is over SSH.
            Err(MasterKeyError::NativeStoreUnavailable { .. })
                if recorded != Some(&source) && !copied.contains(&source) => {}
            Err(error) => {
                give_up(there, &copied, backends);
                return Err(error);
            }
        }
    }
    Ok(copied)
}

fn give_up(there: &Custody, copied: &[KeySource], backends: Backends) {
    // The keys still are where they were. A copy that can't be removed is no harm.
    let aside = there.vault_dir();
    if there.recheck(aside).is_err() {
        return;
    }
    if aside.exists() || ensure_vault_dir(aside).is_ok() {
        let _ = clear(there, copied, backends, || Ok(()));
        if there.recheck(aside).is_ok() {
            let _ = password::remove_sealed_copy(aside);
            // Only ever an empty folder: whatever went wrong, no vault is deleted here.
            let _ = std::fs::remove_dir(aside);
        }
    }
}

fn clear(
    custody: &Custody,
    sources: &[KeySource],
    backends: Backends,
    check_copy: impl Fn() -> Result<(), MasterKeyError>,
) -> Result<(), MasterKeyError> {
    for source in sources {
        let backend = custody.guard_backend(backends(source));
        for slot in SLOTS {
            check_copy()?;
            backend.clear_slot(custody.vault_dir(), slot)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "aside_tests.rs"]
mod tests;
