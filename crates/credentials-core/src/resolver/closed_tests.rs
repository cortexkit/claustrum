use super::*;
use crate::{
    key::MasterKey,
    record::{CredentialKind, VaultRecord},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{
        memory_stores::{descriptor, names, seal, Fails, Stores},
        MasterKeyStore,
    },
    store::EncryptedStore,
    test_support::{open_ready_sqlite, TestTempDir},
};
use cortexkit_store::{acquire_store_lease, open_sqlite};
use std::fs;

/// The byte that the test vault's own key is made of.
const OWN: u8 = 1;
const OTHER: u8 = 2;

#[derive(Clone, Copy)]
enum Holds {
    Nothing,
    Credential,
    RecoveryKey,
}

struct Vault {
    root: TestTempDir,
    dir: PathBuf,
}

impl Vault {
    /// A vault that nobody has set up.
    fn new(tag: &str) -> Self {
        let root = TestTempDir::new(format!("closed-{tag}"));
        let dir = root.canonicalize().unwrap().join("vault");
        fs::create_dir(&dir).unwrap();
        Self { root, dir }
    }

    /// A vault that has been in use with this source, and is stopped now.
    fn sealed(tag: &str, source: &KeySource) -> Self {
        let vault = Self::new(tag);
        seal(&vault.dir, OWN);
        source_record::record_source(&vault.dir, source).unwrap();
        vault
    }

    fn look(&self, stores: &Stores, platform: &str) -> Result<StartLook, MasterKeyError> {
        look(&self.dir, None, None, platform, &|source| {
            stores.backend(source)
        })
    }

    /// A look with the real key file store.
    fn look_at_file(&self) -> Result<StartLook, MasterKeyError> {
        look(&self.dir, None, None, "linux", &KeySource::backend)
    }

    /// Every file with its content.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        let mut folders = vec![self.root.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for name in names(&folder) {
                let path = folder.join(name);
                if path.is_dir() {
                    folders.push(path);
                } else {
                    files.push((path.clone(), fs::read(&path).unwrap()));
                }
            }
        }
        files
    }

    /// Leave something in the vault that only a person puts there.
    fn hold(&self, what: Holds) {
        let sqlite = open_ready_sqlite(&descriptor(&self.dir)).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([OWN; 32])).unwrap();
        match what {
            Holds::Nothing => {}
            Holds::Credential => {
                let kind = CredentialKind::ApiKey;
                let record = VaultRecord::new_static(kind, "operator", b"x".to_vec(), None);
                store.create("apikey:one", &record).unwrap();
            }
            Holds::RecoveryKey => {
                let key = RecoveryKey::new([5; 32]);
                store
                    .stage_recovery_key(RecoveryChange::Created, &key)
                    .unwrap();
                store.publish_recovery_wrap(&self.dir, &key).unwrap();
                store
                    .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                    .unwrap();
            }
        }
    }
}

fn closed(look: Result<StartLook, MasterKeyError>) -> ClosedVault {
    match look.unwrap() {
        StartLook::Closed(vault, _) => vault,
        other => panic!("the vault isn't closed: {other:?}"),
    }
}

fn found(look: Result<StartLook, MasterKeyError>) -> bool {
    matches!(look, Ok(StartLook::KeyFound))
}

fn key_file(vault: &Vault) -> KeySource {
    KeySource::OperatorPath {
        path: vault.dir.with_file_name("master.key"),
    }
}

#[test]
fn a_vault_without_its_key_is_closed_until_the_right_key_is_there() {
    for (source, platform) in [
        (KeySource::CredentialManager, "windows"),
        (KeySource::SecretService, "linux"),
        (KeySource::SystemCredential, "linux"),
        // Here the sealed file itself is missing.
        (KeySource::Password, "linux"),
    ] {
        let vault = Vault::sealed(source.name(), &source);
        let stores = Stores::new(&[]);
        let before = vault.files();
        let expected = MasterKey::from_bytes([OWN; 32]).key_id();
        match vault.look(&stores, platform).unwrap() {
            StartLook::Closed(found, MasterKeyError::NoKeyVisible { expected: id, .. }) => {
                assert_eq!((found.state, id), (ClosedState::KeyMissing, expected));
                assert_eq!(found.source, source);
            }
            other => panic!("{source:?}: {other:?}"),
        }
        stores.put(&source, &vault.dir, KeySlot::Current, OTHER);
        match vault.look(&stores, platform).unwrap() {
            StartLook::Closed(found, MasterKeyError::NoSlotMatchesDb { .. }) => {
                assert_eq!(found.state, ClosedState::KeyMissing);
            }
            other => panic!("{source:?}: {other:?}"),
        }
        // A stopped rotation leaves the right key in the second slot, as at the start.
        stores.put(&source, &vault.dir, KeySlot::Next, OWN);
        assert!(found(vault.look(&stores, platform)), "{source:?}");
        assert_eq!(vault.files(), before, "a look changed a file");
    }
}

#[test]
fn a_look_takes_no_lease_and_needs_none() {
    let vault = Vault::sealed("lease", &KeySource::SecretService);
    let stores = Stores::new(&[]);
    let lease = acquire_store_lease(&descriptor(&vault.dir)).unwrap();
    let epoch = lease.epoch();
    closed(vault.look(&stores, "linux"));
    drop(lease);
    closed(vault.look(&stores, "linux"));
    // Whoever takes the lease raises its counter, also if it is given back at once.
    let lease = acquire_store_lease(&descriptor(&vault.dir)).unwrap();
    assert_eq!(lease.epoch(), epoch + 1);
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn a_held_lease_is_seen_without_taking_it() {
    let vault = Vault::sealed("in-use", &KeySource::SecretService);
    assert!(!store_in_use(&vault.dir));
    let lease = acquire_store_lease(&descriptor(&vault.dir)).unwrap();
    assert!(store_in_use(&vault.dir));
    drop(lease);
    assert!(!store_in_use(&vault.dir));
    assert!(!store_in_use(&vault.dir.join("absent")));
}

#[test]
fn a_look_reads_the_newest_state_while_the_store_is_open() {
    let vault = Vault::sealed("open-store", &KeySource::SecretService);
    let store = open_ready_sqlite(&descriptor(&vault.dir)).unwrap();
    let other = MasterKey::from_bytes([OTHER; 32]).key_id();
    store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE vault_secrets SET key_id = ?1 WHERE name = ?2",
                [other.to_hex().as_str(), crate::store::AUDIT_KEY_SECRET_NAME],
            )
        })
        .unwrap();
    assert!(vault.dir.join("store.db-wal").metadata().unwrap().len() > 0);
    let stores = Stores::new(&[]);
    stores.put(
        &KeySource::SecretService,
        &vault.dir,
        KeySlot::Current,
        OTHER,
    );
    assert!(found(vault.look(&stores, "linux")));
    drop(store);
}

/// Entries of a keychain that would show a window if somebody opened one.
struct WouldAsk(bool);

impl MasterKeyStore for WouldAsk {
    fn has_entry(&self, _: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        Ok(self.0 && slot == KeySlot::Next)
    }
    fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        panic!("a look must not open a keychain entry")
    }
    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        panic!("a look must not write a key")
    }
    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        panic!("a look must not delete a key")
    }
}

#[test]
fn the_login_keychain_is_only_asked_whether_there_is_an_entry() {
    let vault = Vault::sealed("keychain", &KeySource::Keychain);
    let look = |there| {
        look(&vault.dir, None, None, "macos", &|_| {
            Box::new(WouldAsk(there))
        })
    };
    assert_eq!(closed(look(false)).state, ClosedState::KeyMissing);
    // The start opens the entry, and reports one that doesn't fit.
    assert!(found(look(true)));

    // A vault from before the record of its key's place.
    fs::remove_file(vault.dir.join("key-source")).unwrap();
    assert_eq!(closed(look(false)).source, KeySource::Keychain);
}

#[test]
fn a_vault_that_was_never_set_up_is_not_closed() {
    let fails = [
        ("secret-service", Fails::Load),
        ("system-credential", Fails::Load),
    ];
    for (tag, stores) in [("empty", Stores::new(&[])), ("shut", Stores::new(&fails))] {
        let vault = Vault::new(tag);
        let not_set_up = || matches!(vault.look(&stores, "linux"), Ok(StartLook::NotSetUp));
        assert!(not_set_up());
        // A first start opens the store before there is a key.
        drop(open_sqlite(&descriptor(&vault.dir)).unwrap());
        assert!(not_set_up());
        let absent = vault.root.join("absent.key");
        let named = look(
            &vault.dir,
            Some(&absent),
            None,
            "linux",
            &KeySource::backend,
        );
        assert!(matches!(named, Ok(StartLook::NotSetUp)));
        assert!(stores.asked.borrow().is_empty(), "no key store was asked");
        // Its folder isn't there yet either.
        fs::remove_dir_all(&vault.dir).unwrap();
        assert!(not_set_up());
        assert!(!vault.dir.exists());
    }
}

#[test]
fn a_shut_key_store_closes_only_a_vault_that_has_been_set_up() {
    let shut = |source: &KeySource| Stores::new(&[(source.name(), Fails::Load)]);
    for (source, platform, state) in [
        (
            KeySource::SecretService,
            "linux",
            ClosedState::KeyStoreUnavailable,
        ),
        (
            KeySource::CredentialManager,
            "windows",
            ClosedState::KeyStoreUnavailable,
        ),
        // Nobody can unlock what systemd doesn't open.
        (
            KeySource::SystemCredential,
            "linux",
            ClosedState::KeyMissing,
        ),
    ] {
        let used = Vault::sealed("shut-used", &source);
        // Set up, and not started yet.
        let fresh = Vault::new("shut-fresh");
        source_record::record_source(&fresh.dir, &source).unwrap();
        for vault in [used, fresh] {
            assert_eq!(closed(vault.look(&shut(&source), platform)).state, state);
            // A record that came from a computer with another system.
            assert!(matches!(
                vault.look(&shut(&source), "macos"),
                Err(MasterKeyError::NativeStoreUnavailable { .. })
            ));
        }
    }
}

#[test]
fn a_key_file_closes_the_vault_only_while_it_is_missing_or_another_vaults() {
    let vault = Vault::new("file");
    let drive = vault.dir.with_file_name("drive");
    let path = drive.join("master.key");
    seal(&vault.dir, OWN);
    source_record::record_source(&vault.dir, &KeySource::OperatorPath { path: path.clone() })
        .unwrap();
    // The drive isn't connected.
    assert_eq!(closed(vault.look_at_file()).state, ClosedState::KeyMissing);
    crate::resolver::ensure_vault_dir(&drive).unwrap();
    assert_eq!(closed(vault.look_at_file()).state, ClosedState::KeyMissing);
    let write = |byte| {
        let _ = fs::remove_file(&path);
        let key = crate::resolver::encode_hex_key(&MasterKey::from_bytes([byte; 32]));
        crate::resolver::write_key_file(&path, key.as_bytes()).unwrap();
    };
    write(OTHER);
    assert_eq!(closed(vault.look_at_file()).state, ClosedState::KeyMissing);
    write(OWN);
    assert!(found(vault.look_at_file()));
    // Half a key is no key, and says so.
    fs::write(&path, b"0101").unwrap();
    assert!(matches!(
        vault.look_at_file(),
        Err(MasterKeyError::InvalidKeyMaterial(_))
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        write(OWN);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            vault.look_at_file(),
            Err(MasterKeyError::KeyPathUnsafe(_))
        ));
        // Something else stands where the folder was. No drive that comes back mends that.
        let broken = Vault::new("file-folder");
        seal(&broken.dir, OWN);
        let place = broken.dir.with_file_name("drive");
        let source = KeySource::OperatorPath {
            path: place.join("keys").join("master.key"),
        };
        source_record::record_source(&broken.dir, &source).unwrap();
        assert_eq!(closed(broken.look_at_file()).state, ClosedState::KeyMissing);
        fs::write(&place, b"").unwrap();
        assert!(matches!(
            broken.look_at_file(),
            Err(MasterKeyError::KeyPathInvalid(_))
        ));
    }
    let named = look(
        &vault.dir,
        Some(&vault.root.join("b")),
        None,
        "linux",
        &|_| panic!("no store is asked"),
    );
    assert!(matches!(
        named,
        Err(MasterKeyError::KeySourceConflict { .. })
    ));
}

#[test]
fn other_faults_are_left_to_the_start() {
    let source = KeySource::SecretService;
    // The first setup stopped before it wrote the key.
    let vault = Vault::new("stopped-setup");
    source_record::record_source(&vault.dir, &source).unwrap();
    assert!(matches!(
        vault.look(&Stores::new(&[]), "linux"),
        Err(MasterKeyError::NotBootstrapped)
    ));

    let vault = Vault::sealed("bad-record", &source);
    fs::write(vault.dir.join("key-source"), "version:9\nfile:/x\n").unwrap();
    assert!(matches!(
        vault.look(&Stores::new(&[]), "linux"),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));

    let vault = Vault::sealed("bad-store", &source);
    fs::write(vault.dir.join("store.db"), [7; 4096]).unwrap();
    assert!(vault.look(&Stores::new(&[]), "linux").is_err());

    // A key file in the vault's own folder is refused, whether the file is there or not.
    let vault = Vault::sealed("inside", &source);
    let path = vault.dir.join("master.key");
    fs::write(
        vault.dir.join("key-source"),
        format!("version:1\nfile:{}\n", path.display()),
    )
    .unwrap();
    assert!(matches!(
        vault.look_at_file(),
        Err(MasterKeyError::KeyPathUnderDataDir { .. })
    ));
}

#[test]
fn a_closed_vault_says_what_brings_its_key_back() {
    let sentence = |source: &KeySource, what: Holds| {
        let vault = Vault::sealed("words", source);
        vault.hold(what);
        let platform = match source {
            KeySource::CredentialManager => "windows",
            _ => "linux",
        };
        let vault = closed(vault.look(&Stores::new(&[]), platform));
        assert_eq!(vault.metric(), "key_missing");
        vault.sentence()
    };
    let recover = "Bring it back with your recovery key: run `ck auth recover`.";
    let missing = "The vault's key can't be found on this computer";
    let no_key = format!(
        "{missing}, and this vault has no recovery key. Restore the key from a backup of this \
         computer."
    );
    for source in [KeySource::SecretService, KeySource::Password] {
        assert_eq!(
            sentence(&source, Holds::RecoveryKey),
            format!("{missing}. {recover}")
        );
        assert_eq!(sentence(&source, Holds::Credential), no_key);
        assert_eq!(
            sentence(&source, Holds::Nothing),
            format!(
                "{missing}. Nothing is saved in this vault yet: run `ck auth bootstrap \
                 --replace-empty`."
            )
        );
    }
    let windows = KeySource::CredentialManager;
    assert_eq!(
        sentence(&windows, Holds::RecoveryKey),
        format!("{missing}. Windows forgets it when somebody else resets your password. {recover}")
    );
    assert_eq!(sentence(&windows, Holds::Credential), no_key);
    // An empty vault can't be replaced there while its module runs.
    assert_eq!(sentence(&windows, Holds::Nothing), no_key);

    let file = Vault::new("words-file");
    seal(&file.dir, OWN);
    let source = key_file(&file);
    source_record::record_source(&file.dir, &source).unwrap();
    let KeySource::OperatorPath { path } = &source else {
        unreachable!()
    };
    let shown = path.display();
    for (what, way) in [
        (Holds::Nothing, ""),
        (
            Holds::RecoveryKey,
            ", or run `ck auth recover` with your recovery key",
        ),
    ] {
        file.hold(what);
        let vault = closed(file.look_at_file());
        let rest = format!("can't be found or doesn't fit this vault. Put it back{way}.");
        assert_eq!(
            vault.sentence(),
            format!("The vault's key file `{shown}` {rest}")
        );
        assert_eq!(
            vault.sentence_without_path(),
            format!("The vault's key file {rest}")
        );
    }

    let shut = Vault::sealed("words-shut", &KeySource::SecretService);
    let shut = closed(shut.look(&Stores::new(&[("secret-service", Fails::Load)]), "linux"));
    assert_eq!(shut.metric(), "key_store_unavailable");
    assert_eq!(
        shut.sentence(),
        "This computer's password store is locked or doesn't answer. Unlock it, then the vault \
         opens by itself."
    );
}

#[test]
fn a_closed_vault_tells_whether_it_has_a_recovery_key() {
    let vault = Vault::new("recovery-key-made");
    let has_one = || vault_has_recovery_key(&vault.dir);
    assert_eq!(has_one(), None, "no vault is there");
    fs::write(vault.dir.join("store.db"), "not a database").unwrap();
    assert_eq!(has_one(), None, "the store can't be read");
    fs::remove_file(vault.dir.join("store.db")).unwrap();

    seal(&vault.dir, OWN);
    vault.hold(Holds::Credential);
    assert_eq!(has_one(), Some(false));
    let before = vault.files();
    assert_eq!(has_one(), Some(false));
    assert_eq!(vault.files(), before, "it only reads");

    vault.hold(Holds::RecoveryKey);
    assert_eq!(has_one(), Some(true));
    // A running vault writes a lost file again, so the listed key still counts.
    fs::remove_dir_all(vault.dir.join("recovery")).unwrap();
    assert_eq!(has_one(), Some(true));
}

/// A new recovery key opens the vault as soon as its file is written, also if the vault was
/// stopped before it could list the key. Before that, its words open nothing.
#[test]
fn a_recovery_key_counts_from_the_moment_it_opens_the_vault() {
    let vault = Vault::new("recovery-key-unlisted");
    seal(&vault.dir, OWN);
    let sqlite = open_ready_sqlite(&descriptor(&vault.dir)).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([OWN; 32])).unwrap();
    let key = RecoveryKey::new([5; 32]);
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    assert_eq!(vault_has_recovery_key(&vault.dir), Some(false));
    store.publish_recovery_wrap(&vault.dir, &key).unwrap();
    assert_eq!(vault_has_recovery_key(&vault.dir), Some(true));
}
