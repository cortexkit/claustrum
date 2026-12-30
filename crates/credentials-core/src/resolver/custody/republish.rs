use super::super::{fsync_parent_dir, write_key_file};
use super::{
    changed_custody, read_machine_id, Custody, CustodyState, KeyNameObservation, KeyNameRecord,
    KeyNameState, MasterKeyError, KEY_NAME, MACHINE_ID,
};
use cortexkit_store::SqliteStore;
use std::{fs, path::Path};

#[derive(PartialEq, Eq)]
struct Publication {
    previous: Option<KeyNameRecord>,
    current: KeyNameRecord,
}

impl Custody {
    /// Refresh the name record only for the already-open store holding the writer lease.
    pub(crate) fn republish_key_name(&self, store: &SqliteStore) -> Result<(), MasterKeyError> {
        if !self.ordinary
            || self.scope.is_none()
            || !matches!(self.state, CustodyState::Selected(_))
        {
            return Ok(());
        }
        let vault_dir = self.vault_dir.canonicalize().map_err(MasterKeyError::Io)?;
        let same_folder = store
            .with_conn(|conn| {
                Ok(conn
                    .path()
                    .and_then(|path| Path::new(path).parent())
                    .is_some_and(|parent| {
                        parent.canonicalize().is_ok_and(|path| path == vault_dir)
                    }))
            })
            .unwrap_or(false);
        if !same_folder {
            return Err(changed_custody());
        }
        self.publish_key_name(|| {}, || {})
    }

    fn publication(&self, root: &Path) -> Option<Publication> {
        let (previous, machine_id) = match self.key_name {
            KeyNameObservation::Absent => (None, read_machine_id(&root.join(MACHINE_ID)).ok()?),
            KeyNameObservation::Stale { record, machine_id } => (Some(record), machine_id),
            KeyNameObservation::Matching(_) | KeyNameObservation::Unsafe(_) => return None,
        };
        Some(Publication {
            previous,
            current: KeyNameRecord {
                machine_id,
                scope: self.scope?,
            },
        })
    }

    fn reread_for_key_name(&self) -> Result<Self, MasterKeyError> {
        let now = Self::read(&self.vault_dir, &self.data_home);
        if !now.ordinary
            || now.scope != self.scope
            || now.source != self.source
            || now.state != self.state
        {
            return Err(changed_custody());
        }
        Ok(now)
    }

    fn publish_key_name(
        &self,
        before_publication: impl FnOnce(),
        after_publication: impl FnOnce(),
    ) -> Result<(), MasterKeyError> {
        let root = self.data_home.join("cortexkit");
        let Some(publication) = self.reread_for_key_name()?.publication(&root) else {
            return Ok(());
        };
        let dest = root.join(KEY_NAME);
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
        let temp = root.join(format!(
            ".{KEY_NAME}.{:032x}.tmp",
            u128::from_be_bytes(nonce)
        ));
        let written = write_key_file(&temp, &publication.current.encode());
        if matches!(written, Err(MasterKeyError::KeyAlreadyProvisioned(_))) {
            return written;
        }
        let result = written.and_then(|()| {
            before_publication();
            let now = self.reread_for_key_name()?.publication(&root);
            if now.as_ref() != Some(&publication) {
                return Err(changed_custody());
            }
            #[cfg(test)]
            tests::AFTER_PUBLICATION_CHECK.with(|hook| {
                if let Some(run) = hook.take() {
                    run();
                }
            });
            if publication.previous.is_some() {
                // The store lease excludes other vault writers. The reread is the
                // last check before rename; it cannot lock out service or operator edits.
                cortexkit_lease::durable_replace(&temp, &dest).map_err(MasterKeyError::Io)?;
            } else {
                // A file that appears after the reread must not be overwritten.
                fs::hard_link(&temp, &dest).map_err(MasterKeyError::Io)?;
                fs::remove_file(&temp).map_err(MasterKeyError::Io)?;
                // Windows has no parent flush here. If a power cut loses the
                // link, the next writer can publish it from key-source again.
                fsync_parent_dir(&dest).map_err(MasterKeyError::Io)?;
            }
            after_publication();
            if self.reread_for_key_name()?.key_name() != KeyNameState::Matching(publication.current)
            {
                return Err(changed_custody());
            }
            Ok(())
        });
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        resolver::{self, memory_stores::descriptor},
        test_support::{open_ready_sqlite, TestTempDir},
    };
    use std::path::PathBuf;

    thread_local! {
        pub(super) static AFTER_PUBLICATION_CHECK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::Cell::new(None) };
    }

    const OLD: &str = "0123456789abcdef0123456789abcdef";
    const NEW: &str = "fedcba9876543210fedcba9876543210";
    const SOURCE: &[u8] = b"version:2\nscope:12121212121212121212121212121212\npassword\n";

    struct Vault {
        _dir: TestTempDir,
        group: PathBuf,
        dir: PathBuf,
        name: PathBuf,
    }

    impl Vault {
        fn new(case: &str) -> Self {
            let root = TestTempDir::new(format!("custody-republish-{case}"));
            let group = root.canonicalize().unwrap().join("cortexkit");
            let dir = group.join(crate::contract::MODULE_ID);
            resolver::ensure_vault_dir(&group).unwrap();
            resolver::ensure_vault_dir(&dir).unwrap();
            fs::write(dir.join("key-source"), SOURCE).unwrap();
            fs::write(group.join(MACHINE_ID), NEW).unwrap();
            let name = group.join(KEY_NAME);
            resolver::write_key_file(&name, &Self::name_bytes(OLD)).unwrap();
            Self {
                _dir: root,
                group,
                dir,
                name,
            }
        }

        fn name_bytes(id: &str) -> Vec<u8> {
            format!("version:1\nmachine-id:{id}\nscope:12121212121212121212121212121212\n")
                .into_bytes()
        }

        fn custody(&self) -> Custody {
            Custody::read(&self.dir, self.group.parent().unwrap())
        }

        fn assert_no_temp(&self) {
            assert_eq!(fs::read_dir(&self.group).unwrap().count(), 3);
        }
    }

    #[test]
    fn republish_refuses_a_store_opened_in_another_folder() {
        let vault = Vault::new("wrong-store");
        let other = vault.group.parent().unwrap().join("other");
        resolver::ensure_vault_dir(&other).unwrap();
        let store = open_ready_sqlite(&descriptor(&other)).unwrap();
        let custody = vault.custody();

        let result = custody.republish_key_name(&store);

        assert!(
            matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("custody changed"))
        );
        assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(OLD));
        let store = open_ready_sqlite(&descriptor(&vault.dir)).unwrap();
        custody.republish_key_name(&store).unwrap();
        assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(NEW));
        vault.assert_no_temp();
    }

    #[test]
    fn republish_is_a_no_op_for_a_vault_outside_the_ordinary_folder() {
        let vault = Vault::new("nonordinary");
        let home = vault.group.parent().unwrap();
        let other = home.join("other");
        resolver::ensure_vault_dir(&other).unwrap();
        fs::write(other.join("key-source"), SOURCE).unwrap();
        let store = open_ready_sqlite(&descriptor(&other)).unwrap();
        let custody = Custody::read(&other, home);
        assert!(matches!(custody.state(), CustodyState::Selected(_)));
        assert!(custody.scope().is_some());

        custody.republish_key_name(&store).unwrap();

        assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(OLD));
        vault.assert_no_temp();
    }

    #[test]
    fn republish_does_not_prepare_a_replacement_for_an_existing_unsafe_record() {
        let vault = Vault::new("unsafe-at-entry");
        let unsafe_record = b"bad record";
        fs::write(&vault.name, unsafe_record).unwrap();
        let custody = vault.custody();
        assert!(matches!(custody.key_name(), KeyNameState::Unsafe(_)));
        assert!(matches!(custody.state(), CustodyState::Selected(_)));

        custody
            .publish_key_name(
                || panic!("an unsafe record must not get a replacement"),
                || panic!("an unsafe record must not be changed"),
            )
            .unwrap();

        assert_eq!(fs::read(&vault.name).unwrap(), unsafe_record);
        vault.assert_no_temp();
    }

    #[test]
    fn republish_never_touches_a_new_matching_or_unsafe_record() {
        for (case, arrived) in [
            ("matching", Vault::name_bytes(NEW)),
            ("unsafe", b"bad record".to_vec()),
        ] {
            let vault = Vault::new(case);
            let custody = vault.custody();
            let result = custody.publish_key_name(
                || fs::write(&vault.name, &arrived).unwrap(),
                || panic!("a refused publication must not reach readback"),
            );
            assert!(matches!(result, Err(MasterKeyError::KeySourceInvalid(_))));
            assert_eq!(fs::read(&vault.name).unwrap(), arrived);
            assert_eq!(fs::read(vault.dir.join("key-source")).unwrap(), SOURCE);
            vault.assert_no_temp();
        }
    }

    #[test]
    fn republish_keeps_a_new_record_that_appears_after_the_absence_check() {
        let vault = Vault::new("after-absence-check");
        fs::remove_file(&vault.name).unwrap();
        let custody = vault.custody();
        let arrived = Vault::name_bytes(OLD);
        let name = vault.name.clone();
        let bytes = arrived.clone();
        AFTER_PUBLICATION_CHECK.with(|hook| {
            hook.set(Some(Box::new(move || {
                resolver::write_key_file(&name, &bytes).unwrap();
            })));
        });

        let result = custody.publish_key_name(|| {}, || {});

        assert_eq!(fs::read(&vault.name).unwrap(), arrived);
        assert!(
            matches!(result, Err(MasterKeyError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists)
        );
        vault.assert_no_temp();
    }

    #[test]
    fn republish_rechecks_the_machine_id_and_selected_source_before_writing() {
        for (case, path, changed) in [
            (
                "machine-id",
                MACHINE_ID,
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(),
            ),
            (
                "key-source",
                "claustrum/key-source",
                b"version:3\npassword\n".as_slice(),
            ),
        ] {
            let vault = Vault::new(case);
            let result = vault.custody().publish_key_name(
                || fs::write(vault.group.join(path), changed).unwrap(),
                || panic!("a refused publication must not reach readback"),
            );
            assert!(matches!(result, Err(MasterKeyError::KeySourceInvalid(_))));
            assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(OLD));
            assert_eq!(fs::read(vault.group.join(path)).unwrap(), changed);
            vault.assert_no_temp();
        }
    }

    #[test]
    fn republish_rechecks_after_rename_and_parent_flush() {
        let vault = Vault::new("readback");
        let result = vault.custody().publish_key_name(
            || {},
            || {
                assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(NEW));
                fs::write(vault.group.join(MACHINE_ID), OLD).unwrap();
            },
        );
        assert!(
            matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("custody changed"))
        );
        assert_eq!(fs::read(&vault.name).unwrap(), Vault::name_bytes(NEW));
        assert_eq!(vault.custody().key_name(), KeyNameState::None);
        vault.assert_no_temp();
    }
}
