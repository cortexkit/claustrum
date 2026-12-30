use super::*;
use crate::resolver::{
    self,
    aside::{finish_setting_aside_with, set_vault_aside_with},
    memory_stores::{descriptor, names, Stores},
    OperatorPathStore,
};
use crate::store::EncryptedStore;
use crate::test_support::open_ready_sqlite;
use crate::test_support::TestTempDir;
use cortexkit_store::{
    acquire_store_lease, Isolation, SqliteStore, StorageBackend, StorageDescriptor,
};
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

thread_local! {
    pub(super) static BEFORE_REMOVING_MOVED_FILE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// The cheapest settings that a file may have, so a test spends no time on them.
const CHEAP: Cost = Cost {
    m_kib: 32 * 1024,
    t: 1,
    p: 1,
};
const FIRST: &str = "correct horse battery";
const SECOND: &str = "staple correct horse";

fn password(text: &str) -> VaultPassword {
    VaultPassword::new(&Secret::new(text.to_owned())).unwrap()
}

impl PasswordStore {
    // The password command is Linux-only. Even on a Mac, look for a Linux
    // password file without consulting any of the host's native key stores.
    fn bootstrap_with(
        &self,
        dir: &Path,
        password: &VaultPassword,
        cost: Cost,
    ) -> Result<MasterKey, MasterKeyError> {
        let stores = Stores::new(&[]);
        self.bootstrap_using(dir, password, cost, "linux", &|source| match source {
            KeySource::Password => source.backend(),
            _ => stores.backend(source),
        })
    }
}

struct Vault {
    root: TestTempDir,
    dir: PathBuf,
}

impl Vault {
    fn new(tag: &str) -> Self {
        let root = TestTempDir::new(format!("password-{tag}-{}", std::process::id()));
        let dir = root.canonicalize().unwrap().join("claustrum");
        std::fs::create_dir(&dir).unwrap();
        Self { root, dir }
    }

    fn bootstrapped(tag: &str) -> (Self, MasterKey) {
        let vault = Self::new(tag);
        let key = PasswordStore::system()
            .bootstrap_with(&vault.dir, &password(FIRST), CHEAP)
            .unwrap();
        (vault, key)
    }

    fn file(&self) -> PathBuf {
        self.dir.with_file_name("claustrum-key").join(FILE_NAME)
    }

    fn config(&self) -> ResolverConfig {
        ResolverConfig {
            data_dir: self.dir.clone(),
            source: KeySource::Password,
        }
    }

    fn restart_computer(&self) {
        PasswordStore::system().restart_computer_for_test(&self.dir);
    }

    fn opens_with(&self, text: &str, key: &MasterKey) -> bool {
        self.restart_computer();
        match PasswordStore::system().unlock(&self.dir, &password(text), Some(key.key_id())) {
            Ok(()) => {
                let opened = resolver::resolve_for_db_read_only(&self.config(), key.key_id());
                same_key(&opened.unwrap(), key)
            }
            Err(MasterKeyError::WrongPassword(_)) => false,
            Err(error) => panic!("{error}"),
        }
    }

    fn open_store(&self) -> SqliteStore {
        open_ready_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap()
    }
}

#[test]
fn a_new_password_accepts_12_characters_and_refuses_11() {
    let new = |text: &str| VaultPassword::new(&Secret::new(text.to_owned()));
    assert!(new("123456789012").is_ok());
    assert!(matches!(
        new("12345678901"),
        Err(MasterKeyError::PasswordTooShort)
    ));
    // Characters count, not bytes, and an accent typed separately is part of its letter.
    assert!(new(&"\u{e9}".repeat(12)).is_ok());
    assert!(new(&"\u{e9}".repeat(11)).is_err());
    assert!(new(&"e\u{301}".repeat(12)).is_ok());
    assert!(new(&"e\u{301}".repeat(11)).is_err());
}

#[test]
fn a_password_and_its_keys_are_never_printed() {
    let password = password(FIRST);
    assert!(!format!("{password:?}").contains("horse"));
    let key = WrappingKey::new([0xab; WRAPPING_KEY_BYTES]);
    assert_eq!(format!("{key:?}"), "<redacted>");
}

#[test]
fn a_vault_with_a_password_is_locked_after_a_restart_until_the_password_is_entered() {
    let (vault, key) = Vault::bootstrapped("unlock");
    let store = PasswordStore::system();
    assert_eq!(
        resolver::read_key_source(&vault.dir).unwrap(),
        Some(KeySource::Password)
    );
    assert_eq!(
        std::fs::read_to_string(vault.dir.join("key-source")).unwrap(),
        "version:1\npassword\n"
    );
    assert!(!store.is_locked(&vault.dir).unwrap());
    vault.restart_computer();
    assert!(store.is_locked(&vault.dir).unwrap());
    let error = resolver::resolve(&vault.config(), None).unwrap_err();
    assert!(matches!(error, MasterKeyError::PasswordNeeded), "{error}");
    assert!(error.is_vault_locked());
    assert_eq!(
        error.to_string(),
        "Locked. Enter the vault's password with `ck auth unlock`."
    );
    let error = resolver::resolve_for_db_read_only(&vault.config(), key.key_id()).unwrap_err();
    assert!(matches!(error, MasterKeyError::PasswordNeeded), "{error}");

    let before = std::fs::read(vault.file()).unwrap();
    let wrong = store.unlock(&vault.dir, &password(SECOND), Some(key.key_id()));
    assert!(matches!(wrong, Err(MasterKeyError::WrongPassword(_))));
    assert!(store.is_locked(&vault.dir).unwrap());
    store
        .unlock(&vault.dir, &password(FIRST), Some(key.key_id()))
        .unwrap();
    assert!(!store.is_locked(&vault.dir).unwrap());
    assert_eq!(std::fs::read(vault.file()).unwrap(), before);
    let opened = resolver::resolve(&vault.config(), None).unwrap();
    assert!(same_key(&opened, &key));
}

/// After a move of the home folder the right password doesn't open the key either.
#[test]
fn a_password_refused_after_a_move_names_the_folder_where_the_key_opens() {
    let (vault, key) = Vault::bootstrapped("moved");
    vault.restart_computer();
    let store = PasswordStore::system();
    let refusal = |dir: &Path, text| {
        let error = store.unlock(dir, &password(text), None).unwrap_err();
        assert!(matches!(error, MasterKeyError::WrongPassword(_)));
        error.to_string()
    };
    let wrong = "the password is wrong; nothing was changed";
    assert_eq!(refusal(&vault.dir, SECOND), wrong);

    let moved = vault.dir.with_file_name("moved");
    let key_folder = vault.file().parent().unwrap().to_owned();
    std::fs::rename(&vault.dir, &moved).unwrap();
    std::fs::rename(&key_folder, moved.with_file_name("moved-key")).unwrap();
    let expected = format!(
        "the key didn't open; nothing was changed. CortexKit's folder has moved: it was at {}. \
         The key opens only there. Give the folder its old path back (a mount, not a link), or \
         use your recovery key: ck auth recover.",
        vault.dir.display()
    );
    assert_eq!(refusal(&moved, FIRST), expected);
    let change = store.change_password_with(
        &moved,
        &password(FIRST),
        &password(SECOND),
        CHEAP,
        &mut |_| {},
    );
    assert_eq!(change.unwrap_err().to_string(), expected);

    // An earlier version didn't write the folder down, so it is only a possibility.
    let note = moved
        .with_file_name("moved-key")
        .join("sealed-key.json.folder");
    std::fs::remove_file(note).unwrap();
    let unknown = refusal(&moved, FIRST);
    assert!(unknown.starts_with(wrong), "{unknown}");
    assert!(
        unknown.contains("if CortexKit's folder has moved"),
        "{unknown}"
    );

    // What the sentence says is true.
    std::fs::rename(&moved, &vault.dir).unwrap();
    std::fs::rename(moved.with_file_name("moved-key"), &key_folder).unwrap();
    assert!(vault.opens_with(FIRST, &key));
}

#[test]
fn a_password_that_opens_another_key_does_not_unlock_the_vault() {
    let (vault, _) = Vault::bootstrapped("other-key");
    vault.restart_computer();
    let expected = MasterKey::from_bytes([9; 32]).key_id();
    let error = PasswordStore::system()
        .unlock(&vault.dir, &password(FIRST), Some(expected))
        .unwrap_err();
    assert!(matches!(error, MasterKeyError::NoSlotMatchesDb { .. }));
    assert!(PasswordStore::system().is_locked(&vault.dir).unwrap());
}

#[test]
fn the_sealed_file_is_private_and_a_file_that_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let (vault, _) = Vault::bootstrapped("private");
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&vault.file()), 0o600);
    assert_eq!(mode(vault.file().parent().unwrap()), 0o700);
    std::fs::set_permissions(vault.file(), std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        resolver::resolve(&vault.config(), None),
        Err(MasterKeyError::KeyPathUnsafe(_))
    ));
}

#[test]
fn a_sealed_key_file_accepts_4096_bytes_and_refuses_4097() {
    let (vault, key) = Vault::bootstrapped("size");
    let mut bytes = std::fs::read(vault.file()).unwrap();
    bytes.resize(4096, b' ');
    std::fs::write(vault.file(), &bytes).unwrap();
    assert!(same_key(
        &resolver::resolve(&vault.config(), None).unwrap(),
        &key
    ));
    bytes.push(b' ');
    std::fs::write(vault.file(), &bytes).unwrap();
    assert!(resolver::resolve(&vault.config(), None).is_err());
}

#[test]
fn two_vaults_in_one_account_do_not_share_a_file_or_a_key() {
    let (first, first_key) = Vault::bootstrapped("two");
    let second = first.dir.with_file_name("second");
    std::fs::create_dir(&second).unwrap();
    let store = PasswordStore::system();
    let second_key = store
        .bootstrap_with(&second, &password(SECOND), CHEAP)
        .unwrap();
    let load = |dir: &Path| store.load_slot(dir, KeySlot::Current);
    assert!(same_key(&load(&first.dir).unwrap().unwrap(), &first_key));
    assert!(same_key(&load(&second).unwrap().unwrap(), &second_key));

    // The first vault's file in the second vault's place opens with no password.
    let second_file = second.with_file_name("second-key").join(FILE_NAME);
    std::fs::copy(first.file(), &second_file).unwrap();
    assert!(matches!(load(&second), Err(MasterKeyError::PasswordNeeded)));
    for text in [FIRST, SECOND] {
        assert!(matches!(
            store.unlock(&second, &password(text), None),
            Err(MasterKeyError::WrongPassword(_))
        ));
    }
}

#[test]
fn rotation_uses_both_slots_while_open_and_needs_the_password_while_locked() {
    let (vault, first) = Vault::bootstrapped("rotation");
    let config = vault.config();
    let next = MasterKey::from_bytes([5; 32]);
    resolver::stage_next(&config, &next).unwrap();
    for key in [&first, &next] {
        assert!(vault.opens_with(FIRST, key));
    }
    resolver::promote_next(&config).unwrap();
    let file = read_file(&vault.dir).unwrap().unwrap();
    assert!(file.has(KeySlot::Current) && !file.has(KeySlot::Next));
    assert!(vault.opens_with(FIRST, &next));
    vault.restart_computer();
    assert!(matches!(
        resolver::stage_next(&config, &first),
        Err(MasterKeyError::PasswordNeeded)
    ));
}

#[test]
fn bootstrap_never_replaces_a_key_and_resumes_a_stopped_first_setup() {
    let store = PasswordStore::system();
    let again = |vault: &Vault, text| store.bootstrap_with(&vault.dir, &password(text), CHEAP);
    let (vault, key) = Vault::bootstrapped("bootstrap");
    for locked in [false, true] {
        if locked {
            vault.restart_computer();
        }
        assert!(matches!(
            again(&vault, SECOND),
            Err(MasterKeyError::KeyAlreadyProvisioned(_))
        ));
        // The plain first run also counts a locked key as a key.
        assert!(matches!(
            resolver::bootstrap(&vault.config()),
            Err(MasterKeyError::KeyAlreadyProvisioned(_))
        ));
    }
    assert!(vault.opens_with(FIRST, &key));

    // Stopped after the key was written and before the source was recorded.
    std::fs::remove_file(vault.dir.join("key-source")).unwrap();
    vault.restart_computer();
    assert!(matches!(
        again(&vault, FIRST),
        Err(MasterKeyError::KeyAlreadyProvisioned(_))
    ));
    assert!(vault.opens_with(FIRST, &key));
    let replaced = again(&vault, SECOND).unwrap();
    assert!(vault.opens_with(SECOND, &replaced));

    // A vault whose records are sealed under some key never gets another one.
    let (vault, key) = Vault::bootstrapped("bootstrap-keyed");
    let db = vault.open_store();
    EncryptedStore::migrate(&db).unwrap();
    EncryptedStore::open(db, key).unwrap();
    std::fs::remove_file(vault.dir.join("key-source")).unwrap();
    // It came back from a backup, which has no record. Its key is still there, also locked.
    for locked in [false, true] {
        if locked {
            vault.restart_computer();
        }
        assert!(matches!(
            again(&vault, SECOND),
            Err(MasterKeyError::KeyAlreadyProvisioned(_))
        ));
    }
    std::fs::remove_file(vault.file()).unwrap();
    assert!(matches!(
        again(&vault, FIRST),
        Err(MasterKeyError::StoreAlreadySealed(_))
    ));
    assert!(!vault.file().exists());
}

#[test]
fn bootstrap_refuses_a_vault_whose_key_is_kept_another_way() {
    let vault = Vault::new("bootstrap-other-way");
    let config = ResolverConfig {
        data_dir: vault.dir.clone(),
        source: KeySource::OperatorPath {
            path: vault.root.canonicalize().unwrap().join("master.key"),
        },
    };
    resolver::bootstrap(&config).unwrap();
    assert!(matches!(
        PasswordStore::system().bootstrap_with(&vault.dir, &password(FIRST), CHEAP),
        Err(MasterKeyError::KeySourceConflict { .. })
    ));
    assert!(!vault.file().exists());
}

/// Run `change` and stop it at `at` the way a killed process stops: nothing after that
/// point runs, cleanup included.
fn stopped_at(at: Step, change: impl FnOnce(&mut dyn FnMut(Step))) {
    let stopped = catch_unwind(AssertUnwindSafe(|| {
        change(&mut |step| {
            if step == at {
                panic!("stopped at {step:?}");
            }
        });
    }));
    assert!(stopped.is_err(), "the change never reached {at:?}");
}

#[test]
fn a_password_change_stopped_at_any_point_leaves_one_password_that_opens() {
    for (at, opens, refused) in [
        (Step::KeyRemembered, FIRST, SECOND),
        (Step::FileReplaced, SECOND, FIRST),
    ] {
        let (vault, key) = Vault::bootstrapped("change-stopped");
        let next = MasterKey::from_bytes([6; 32]);
        resolver::stage_next(&vault.config(), &next).unwrap();
        stopped_at(at, |step| {
            PasswordStore::system()
                .change_password_with(&vault.dir, &password(FIRST), &password(SECOND), CHEAP, step)
                .unwrap();
        });
        // The vault that was open stays open without a question, at every point.
        let opened = resolver::resolve(&vault.config(), None).unwrap();
        assert!(same_key(&opened, &key), "{at:?}");
        for key in [&key, &next] {
            assert!(vault.opens_with(opens, key), "{at:?}");
            assert!(!vault.opens_with(refused, key), "{at:?}");
        }
    }
}

#[test]
fn a_finished_password_change_forgets_the_old_key_and_a_wrong_password_changes_nothing() {
    let (vault, key) = Vault::bootstrapped("change");
    let store = PasswordStore::system();
    let service = KeychainCli::service_for(&vault.dir, None).unwrap();
    let old_name = read_file(&vault.dir)
        .unwrap()
        .unwrap()
        .kdf
        .memory_name(&service)
        .unwrap();
    let before = std::fs::read(vault.file()).unwrap();
    let change = |old, new| {
        store.change_password_with(
            &vault.dir,
            &password(old),
            &password(new),
            CHEAP,
            &mut |_| {},
        )
    };
    assert!(matches!(
        change(SECOND, "another new password"),
        Err(MasterKeyError::WrongPassword(_))
    ));
    assert_eq!(std::fs::read(vault.file()).unwrap(), before);
    assert!(key_memory::system().get(&old_name).unwrap().is_some());

    change(FIRST, SECOND).unwrap();
    assert!(key_memory::system().get(&old_name).unwrap().is_none());
    assert!(same_key(
        &resolver::resolve(&vault.config(), None).unwrap(),
        &key
    ));
    assert!(vault.opens_with(SECOND, &key));
    assert!(!vault.opens_with(FIRST, &key));
}

#[test]
fn a_password_change_never_drops_a_damaged_slot() {
    let (vault, _) = Vault::bootstrapped("change-damaged");
    resolver::stage_next(&vault.config(), &MasterKey::from_bytes([6; 32])).unwrap();
    let text = std::fs::read_to_string(vault.file()).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    json["slots"]["next"] = json["slots"]["current"].clone();
    std::fs::write(vault.file(), json.to_string()).unwrap();
    let result = PasswordStore::system().change_password_with(
        &vault.dir,
        &password(FIRST),
        &password(SECOND),
        CHEAP,
        &mut |_| {},
    );
    assert!(matches!(result, Err(MasterKeyError::InvalidKeyMaterial(_))));
    assert_eq!(
        std::fs::read_to_string(vault.file()).unwrap(),
        json.to_string()
    );
}

fn operator_vault(tag: &str) -> (Vault, ResolverConfig, MasterKey, MasterKey) {
    let vault = Vault::new(tag);
    let path = vault.root.canonicalize().unwrap().join("master.key");
    let config = ResolverConfig {
        data_dir: vault.dir.clone(),
        source: KeySource::OperatorPath { path },
    };
    let current = resolver::bootstrap(&config).unwrap();
    let next = MasterKey::from_bytes([4; 32]);
    resolver::stage_next(&config, &next).unwrap();
    (vault, config, current, next)
}

fn move_with(
    config: &ResolverConfig,
    old: &dyn MasterKeyStore,
    expected: KeyId,
    step: &mut dyn FnMut(Step),
) -> Result<MoveOutcome, MasterKeyError> {
    PasswordStore::system().move_from_with(
        config,
        old,
        Some(expected),
        &password(FIRST),
        CHEAP,
        step,
    )
}

#[test]
fn a_move_from_another_store_stopped_at_any_point_leaves_a_vault_that_opens() {
    for at in [
        Step::KeyRemembered,
        Step::FileReplaced,
        Step::SourceReplaced,
    ] {
        let (vault, config, current, next) = operator_vault("move-stopped");
        let old = config.source.backend();
        stopped_at(at, |step| {
            move_with(&config, old.as_ref(), next.key_id(), step)
                .map(|_| ())
                .unwrap();
        });
        let source = resolver::read_key_source(&vault.dir).unwrap().unwrap();
        let moved = at == Step::SourceReplaced;
        assert_eq!(source == KeySource::Password, moved, "{at:?}");
        let recorded = ResolverConfig {
            data_dir: vault.dir.clone(),
            source,
        };
        for key in [&current, &next] {
            let opened = resolver::resolve_for_db_read_only(&recorded, key.key_id()).unwrap();
            assert!(same_key(&opened, key), "{at:?}");
        }
        // Run it again: it finishes, and both keys open with the password.
        if !moved {
            move_with(&config, old.as_ref(), next.key_id(), &mut |_| {}).unwrap();
        }
        assert!(vault.opens_with(FIRST, &current) && vault.opens_with(FIRST, &next));
    }
}

#[test]
fn a_finished_move_deletes_the_old_key_from_both_slots() {
    let (vault, config, current, _) = operator_vault("move");
    let old = config.source.backend();
    let outcome = move_with(&config, old.as_ref(), current.key_id(), &mut |_| {}).unwrap();
    assert!(outcome.old_key_left.is_none());
    for slot in SLOTS {
        assert!(old.load_slot(&vault.dir, slot).unwrap().is_none());
    }
    assert!(vault.opens_with(FIRST, &current));
}

/// A store that reads but can't delete, such as a key file on a read-only mount.
struct ReadOnly(Box<dyn MasterKeyStore>);

impl MasterKeyStore for ReadOnly {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.0.load_slot(dir, slot)
    }
    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        unreachable!("a move writes nothing to the old store")
    }
    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        Err(MasterKeyError::KeyStoreUnwritable("read-only".into()))
    }
}

#[test]
fn a_move_reports_an_old_key_it_could_not_delete_and_checks_the_key_first() {
    let (vault, config, current, _) = operator_vault("move-left");
    let old = ReadOnly(config.source.backend());
    let stranger = MasterKey::from_bytes([8; 32]).key_id();
    assert!(matches!(
        move_with(&config, &old, stranger, &mut |_| {}),
        Err(MasterKeyError::NoSlotMatchesDb { .. })
    ));
    assert!(!vault.file().exists());
    let outcome = move_with(&config, &old, current.key_id(), &mut |_| {}).unwrap();
    assert!(outcome.old_key_left.is_some());
    assert!(vault.opens_with(FIRST, &current));
}

#[test]
fn a_recovery_under_a_new_password_keeps_the_replaced_file_aside() {
    let (vault, key) = Vault::bootstrapped("recover");
    let forgotten = std::fs::read(vault.file()).unwrap();
    vault.restart_computer();
    let sources = || vec![KeySource::SecretService, KeySource::SystemCredential];
    // Neither of the system's own stores works, as on an older server.
    let backends = |source: &KeySource| -> Box<dyn MasterKeyStore> {
        match source {
            KeySource::Password => source.backend(),
            _ => Box::new(Refusing),
        }
    };
    let look =
        |id| crate::resolver::choice::recovery_source(&vault.dir, Some(id), sources(), &backends);
    assert_eq!(look(key.key_id()), Err(RecoveryCustodyError::Unavailable));

    let new = NewPassword::with_cost(&password(SECOND), CHEAP).unwrap();
    let custody = RecoveryCustody::with_derived_password(&vault.dir, new);
    assert!(!custody.current_matches);
    // Asking for the password wrote nothing.
    assert_eq!(std::fs::read(vault.file()).unwrap(), forgotten);
    custody.install_current(&key).unwrap();
    custody.replace_source_record().unwrap();
    let aside = vault.file().with_file_name("sealed-key.replaced.json");
    assert_eq!(std::fs::read(aside).unwrap(), forgotten);
    assert!(vault.opens_with(SECOND, &key));
    // Open and with the right key: a second recovery has nothing to ask.
    assert_eq!(look(key.key_id()), Ok((KeySource::Password, true)));
    let other = MasterKey::from_bytes([3; 32]).key_id();
    assert_eq!(look(other), Err(RecoveryCustodyError::Occupied));
}

/// A store that this computer doesn't have.
struct Refusing;

impl MasterKeyStore for Refusing {
    fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        Err(MasterKeyError::VaultLocked)
    }
    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        Err(MasterKeyError::VaultLocked)
    }
    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        Err(MasterKeyError::VaultLocked)
    }
}

#[test]
fn a_missing_or_empty_password_file_is_a_fault_and_not_a_locked_vault() {
    let vault = Vault::new("missing-file");
    let store = PasswordStore::system();
    std::fs::write(vault.dir.join("key-source"), "version:1\npassword\n").unwrap();
    assert!(!store.is_locked(&vault.dir).unwrap());
    let id = MasterKey::from_bytes([1; 32]).key_id();
    let error = resolver::resolve_for_db_read_only(&vault.config(), id).unwrap_err();
    assert!(matches!(error, MasterKeyError::NoKeyVisible { .. }));
    // Another store with a missing key stays a fault as well.
    let other = OperatorPathStore {
        path: vault.root.join("absent.key"),
    };
    assert!(other
        .load_slot(&vault.dir, KeySlot::Current)
        .unwrap()
        .is_none());
}

fn set_aside(vault: &Vault) -> Result<PathBuf, MasterKeyError> {
    let stores = Stores::new(&[]);
    let lease = acquire_store_lease(&descriptor(&vault.dir)).unwrap();
    let custody = Custody::read(&vault.dir, &vault.root);
    set_vault_aside_with(&custody, "2026-12-24", lease, true, "linux", &|source| {
        stores.backend(source)
    })
}

#[test]
fn a_locked_vault_set_aside_takes_its_sealed_file_along_and_opens_under_its_old_name() {
    let (vault, key) = Vault::bootstrapped("aside");
    drop(vault.open_store());
    let sealed = std::fs::read(vault.file()).unwrap();
    vault.restart_computer();
    let aside = set_aside(&vault).unwrap();
    assert!(!vault.dir.exists());
    assert_eq!(
        names(&vault.root),
        [
            "claustrum.aside-2026-12-24",
            "claustrum.aside-2026-12-24-key"
        ]
    );
    let aside_key = vault.root.join("claustrum.aside-2026-12-24-key");
    assert_eq!(std::fs::read(aside_key.join(FILE_NAME)).unwrap(), sealed);

    let file = vault.file();
    let key_folder = file.parent().unwrap();
    for (from, to) in [(aside, vault.dir.as_path()), (aside_key, key_folder)] {
        std::fs::rename(from, to).unwrap();
    }
    let store = PasswordStore::system();
    store
        .unlock(&vault.dir, &password(FIRST), Some(key.key_id()))
        .unwrap();
    assert!(vault.opens_with(FIRST, &key));
}

#[test]
fn finishing_a_stopped_move_removes_the_old_sealed_file_only_if_its_copy_is_still_valid() {
    let (vault, _) = Vault::bootstrapped("aside-stopped");
    drop(vault.open_store());
    let sealed = std::fs::read(vault.file()).unwrap();
    let aside = set_aside(&vault).unwrap();
    // As if the program had been stopped before it removed the old file.
    let folder = KeyFolder::for_vault(&aside).unwrap();
    std::fs::create_dir(&vault.dir).unwrap();
    KeyFolder::for_vault(&vault.dir)
        .unwrap()
        .replace(FILE_NAME, &sealed)
        .unwrap();
    std::fs::remove_dir(&vault.dir).unwrap();
    let finish = || {
        let stores = Stores::new(&[]);
        let custody = Custody::read(&vault.dir, &vault.root);
        finish_setting_aside_with(&custody, "linux", &|source| stores.backend(source))
    };
    let record = aside.join("key-source");
    let original_source = std::fs::read(&record).unwrap();
    let changed = record.clone();
    let distinct_scope = resolver::encode_key_source_v2(
        resolver::KeyScope::from_bytes([7; 16]),
        Some(&KeySource::Password),
    )
    .unwrap();
    BEFORE_REMOVING_MOVED_FILE.with(|hook| {
        hook.set(Some(Box::new(move || {
            std::fs::write(changed, distinct_scope).unwrap();
        })));
    });
    let result = finish();
    assert!(
        std::fs::read(vault.file()).is_ok_and(|bytes| bytes == sealed),
        "if the copy changes custody, the original sealed key must stay"
    );
    assert!(matches!(result, Err(MasterKeyError::KeySourceInvalid(_))));

    std::fs::write(record, original_source).unwrap();
    finish().unwrap();
    assert!(!vault.file().parent().unwrap().exists());
    assert!(!vault.dir.exists() && aside.exists());
    assert_eq!(
        folder.read(FILE_NAME, MAX_FILE_BYTES).unwrap(),
        Some(sealed)
    );

    // Another vault's file in the same place stays.
    std::fs::create_dir(&vault.dir).unwrap();
    PasswordStore::system()
        .bootstrap_with(&vault.dir, &password(SECOND), CHEAP)
        .unwrap();
    let other = std::fs::read(vault.file()).unwrap();
    finish().unwrap();
    assert_eq!(std::fs::read(vault.file()).unwrap(), other);
}

#[test]
fn a_vault_stays_when_its_sealed_file_cannot_be_copied() {
    use std::os::unix::fs::PermissionsExt;
    let (vault, key) = Vault::bootstrapped("aside-unsafe");
    drop(vault.open_store());
    let mode = |mode| {
        std::fs::set_permissions(vault.file(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o644);
    assert!(matches!(
        set_aside(&vault),
        Err(MasterKeyError::KeyPathUnsafe(_))
    ));
    assert_eq!(names(&vault.root), ["claustrum", "claustrum-key"]);
    mode(0o600);
    assert!(vault.opens_with(FIRST, &key));
}

/// A key memory whose names a test can look at. Without `reads` it takes a key and has
/// none when asked, as a kernel that drops keys at once.
struct Kept {
    keys: Arc<Mutex<HashMap<String, WrappingKey>>>,
    reads: bool,
}

impl KeyMemory for Kept {
    fn get(&self, name: &str) -> Result<Option<WrappingKey>, MasterKeyError> {
        let kept = self.keys.lock().unwrap().get(name).cloned();
        Ok(kept.filter(|_| self.reads))
    }
    fn put(&self, name: &str, key: &WrappingKey) -> Result<(), MasterKeyError> {
        self.keys.lock().unwrap().insert(name.into(), key.clone());
        Ok(())
    }
    fn forget(&self, name: &str) -> Result<(), MasterKeyError> {
        self.keys.lock().unwrap().remove(name);
        Ok(())
    }
}

#[test]
fn scoped_password_unlock_change_and_rotation_leave_legacy_file_and_memory_alone() {
    use crate::resolver::{encode_key_source_v2, Custody, KeyScope};
    use std::{fs, os::unix::fs::PermissionsExt};

    let vault = Vault::new("scoped-password");
    let dir = &vault.dir;
    let keys = Arc::<Mutex<HashMap<_, _>>>::default();
    let memory = || {
        Box::new(Kept {
            keys: keys.clone(),
            reads: true,
        })
    };
    let legacy = PasswordStore {
        memory: memory(),
        names: SlotNames::default(),
    };
    let old_key = MasterKey::from_bytes([9; 32]);
    let first = NewPassword::with_cost(&password(FIRST), CHEAP).unwrap();
    let publish = |store: &PasswordStore, key: &MasterKey| {
        let lock = FolderLock::take(dir).unwrap();
        store
            .publish(dir, &lock, &first, [Some(key), None], &mut |_| {})
            .unwrap();
    };
    publish(&legacy, &old_key);
    let legacy_memory = first
        .kdf
        .memory_name(&crate::contract::keychain_service_for(dir).unwrap())
        .unwrap();
    let snapshot = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        (
            fs::read(path).unwrap(),
            metadata.permissions().mode(),
            metadata.modified().unwrap(),
        )
    };
    let before: Vec<_> = fs::read_dir(vault.file().parent().unwrap())
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = snapshot(&path);
            (path, bytes)
        })
        .collect();

    let scope = KeyScope::from_bytes([0x3c; 16]);
    let record = dir.join("key-source");
    fs::write(
        &record,
        encode_key_source_v2(scope, Some(&KeySource::Password)).unwrap(),
    )
    .unwrap();
    let custody = Custody::read(dir, &vault.root);
    let store = PasswordStore {
        memory: memory(),
        names: custody.names(),
    };
    assert!(!store.has_entry(dir, KeySlot::Current).unwrap());
    assert!(!store.is_locked(dir).unwrap());
    let current = MasterKey::from_bytes([21; 32]);
    publish(&store, &current);
    assert!(vault
        .file()
        .with_file_name(format!("sealed-key-{scope}.json"))
        .is_file());
    // Both files deliberately use the same salt. Only the service keeps the memory
    // names apart, so a scoped lock must not make the legacy wrapping key disappear.
    store.restart_computer_for_test(dir);
    assert!(keys.lock().unwrap().contains_key(&legacy_memory));
    assert!(store.is_locked(dir).unwrap());
    assert!(store.has_entry(dir, KeySlot::Current).unwrap());
    assert!(!store.has_entry(dir, KeySlot::Next).unwrap());
    store
        .unlock(dir, &password(FIRST), Some(current.key_id()))
        .unwrap();
    store
        .change_password_with(dir, &password(FIRST), &password(SECOND), CHEAP, &mut |_| {})
        .unwrap();
    store.restart_computer_for_test(dir);
    assert!(matches!(
        store.unlock(dir, &password(FIRST), None),
        Err(MasterKeyError::WrongPassword(_))
    ));
    store
        .unlock(dir, &password(SECOND), Some(current.key_id()))
        .unwrap();
    let next = MasterKey::from_bytes([22; 32]);
    store.store_slot(dir, KeySlot::Next, &next).unwrap();
    resolver::promote_slots(dir, &store).unwrap();
    assert_eq!(
        store
            .load_slot(dir, KeySlot::Current)
            .unwrap()
            .unwrap()
            .key_id(),
        next.key_id()
    );
    assert!(!store.has_entry(dir, KeySlot::Next).unwrap());
    store.clear_slot(dir, KeySlot::Current).unwrap();
    assert!(!store.has_entry(dir, KeySlot::Current).unwrap());
    assert!(keys.lock().unwrap().contains_key(&legacy_memory));
    for (path, original) in before {
        assert!(snapshot(&path) == original, "legacy password file changed");
    }
}

#[test]
fn a_new_password_is_tried_out_without_leaving_anything_behind() {
    let (vault, key) = Vault::bootstrapped("trial");
    let before = std::fs::read(vault.file()).unwrap();
    for reads in [true, false] {
        let keys = Arc::<Mutex<HashMap<_, _>>>::default();
        let store = PasswordStore {
            names: SlotNames::default(),
            memory: Box::new(Kept {
                keys: keys.clone(),
                reads,
            }),
        };
        let tried = store.try_new_password_with(&vault.dir, &password(SECOND), CHEAP);
        assert_eq!(tried.is_ok(), reads);
        assert!(keys.lock().unwrap().is_empty());
        assert_eq!(names(&vault.root), ["claustrum", "claustrum-key"]);
    }
    assert_eq!(std::fs::read(vault.file()).unwrap(), before);
    assert!(vault.opens_with(FIRST, &key));
}

#[test]
fn a_tried_password_sets_up_a_new_vault_and_never_replaces_a_key() {
    let vault = Vault::new("tried");
    let store = PasswordStore::system();
    let new = store
        .try_new_password_with(&vault.dir, &password(FIRST), CHEAP)
        .unwrap();
    let key = store.bootstrap_tried(&vault.dir, &new).unwrap();
    assert!(vault.opens_with(FIRST, &key));
    // Also not one that a stopped first setup left without a record.
    for _ in 0..2 {
        assert!(matches!(
            store.bootstrap_tried(&vault.dir, &new),
            Err(MasterKeyError::KeyAlreadyProvisioned(_))
        ));
        let _ = std::fs::remove_file(vault.dir.join("key-source"));
    }
    assert!(vault.opens_with(FIRST, &key));
}
