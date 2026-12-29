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
struct WouldAsk(Result<bool, &'static str>);

impl MasterKeyStore for WouldAsk {
    fn has_entry(&self, _: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        match self.0 {
            Ok(present) => Ok(present && slot == KeySlot::Next),
            Err(reason) => Err(MasterKeyError::KeySourceInvalid(reason.into())),
        }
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
            Box::new(WouldAsk(Ok(there)))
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
fn a_keychain_custody_refusal_is_not_evidence_of_a_key() {
    let vault = Vault::sealed("keychain-custody-refused", &KeySource::Keychain);
    let result = look(&vault.dir, None, None, "macos", &|_| {
        Box::new(WouldAsk(Err("custody changed")))
    });
    assert!(
        matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason == "custody changed")
    );
}

/// A backup never has the `key-source` record, so a vault that came back from one lacks it.
#[test]
fn a_restored_vault_without_a_record_finds_its_key_in_this_systems_ways() {
    let restored = |tag: &str| {
        let vault = Vault::new(tag);
        seal(&vault.dir, OWN);
        vault
    };
    for (source, platform) in [
        (KeySource::CredentialManager, "windows"),
        (KeySource::SecretService, "linux"),
        (KeySource::SystemCredential, "linux"),
        (KeySource::Password, "linux"),
    ] {
        let vault = restored(&format!("restored-{}", source.name()));
        // Another vault's key is no key for this one, and no other way is ruled out by it.
        let stores = Stores::new(&[]);
        stores.put(&source, &vault.dir, KeySlot::Current, OTHER);
        let before = vault.files();
        let missing = closed(vault.look(&stores, platform));
        assert_eq!(missing.metric(), "key_missing");
        // Also behind an unfinished rotation.
        stores.put(&source, &vault.dir, KeySlot::Next, OWN);
        assert!(found(vault.look(&stores, platform)), "{source:?}");
        assert_eq!(vault.files(), before, "a look changed a file");
    }

    let vault = restored("restored-locked");
    let locked = [("secret-service", Fails::Load), ("password", Fails::Locked)];
    match vault.look(&Stores::new(&locked), "linux").unwrap() {
        StartLook::Closed(vault, MasterKeyError::PasswordNeeded) => {
            assert_eq!(vault.metric(), "password_needed");
            assert_eq!(vault.sentence(), LOCKED_SENTENCE);
        }
        other => panic!("{other:?}"),
    }
}

/// The folder of a Mac's vault, from a backup without the record or copied with it.
#[test]
fn a_macs_vault_on_another_system_leads_to_the_recovery_key() {
    for (platform, shut) in [
        ("linux", "secret-service"),
        ("linux", "none"),
        ("windows", "none"),
    ] {
        for copied_record in [false, true] {
            let vault = Vault::new("from-a-mac");
            seal(&vault.dir, OWN);
            vault.hold(Holds::RecoveryKey);
            if copied_record {
                source_record::record_source(&vault.dir, &KeySource::Keychain).unwrap();
            }
            // An error of the keyring must not end the vault, or hide the way back.
            let vault = closed(vault.look(&Stores::new(&[(shut, Fails::Load)]), platform));
            assert_eq!(vault.metric(), "key_missing");
            assert!(vault.sentence().ends_with("run `ck auth recover`."));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_moved_folder_is_named_when_the_systems_key_file_does_not_open() {
    use crate::resolver::SystemCredential;
    let vault = Vault::sealed("moved", &KeySource::SystemCredential);
    let program = vault.root.canonicalize().unwrap().join("systemd-creds");
    let stand_in = "tests/fixtures/systemd-creds-stand-in.sh";
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join(stand_in);
    std::os::unix::fs::symlink(stand_in, &program).unwrap();
    let store = || SystemCredential::with_program(&program, std::time::Duration::from_secs(10));
    let look = |dir: &Path| {
        look(dir, None, None, "linux", &|source| match source {
            KeySource::SystemCredential => Box::new(store()),
            source => Stores::new(&[("secret-service", Fails::Load)]).backend(source),
        })
    };
    let key = MasterKey::from_bytes([OWN; 32]);
    store()
        .store_slot(&vault.dir, KeySlot::Current, &key)
        .unwrap();
    assert!(found(look(&vault.dir)));
    vault.hold(Holds::Credential);

    let moved = vault.dir.with_file_name("moved");
    fs::rename(&vault.dir, &moved).unwrap();
    fs::rename(
        vault.dir.with_file_name("vault-key"),
        moved.with_file_name("moved-key"),
    )
    .unwrap();
    // Without the record it says the same: the file that doesn't open is the vault's.
    for recorded in [true, false] {
        if !recorded {
            fs::remove_file(moved.join("key-source")).unwrap();
        }
        let closed = closed(look(&moved));
        assert_eq!(closed.metric(), "key_missing");
        assert_eq!(
            closed.sentence(),
            format!(
                "CortexKit's folder has moved: it was at {}. The key opens only there. Give the \
                 folder its old path back (a mount, not a link).",
                vault.dir.display()
            )
        );
        assert_eq!(
            closed.sentence_without_path(),
            "CortexKit's folder has moved. The key opens only at its old path. Give the folder \
             its old path back (a mount, not a link)."
        );
    }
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
fn a_closed_scoped_vault_does_not_suggest_replacing_it() {
    let source = KeySource::SystemCredential;
    let vault = Vault::sealed("scoped-closed-advice", &source);
    let scope = super::super::KeyScope::from_bytes([1; 16]);
    fs::write(
        vault.dir.join("key-source"),
        super::super::encode_key_source_v2(scope, Some(&source)).unwrap(),
    )
    .unwrap();
    let custody = Custody::read(&vault.dir, &vault.root);
    let stores = Stores::new(&[]);
    let decision = closed(look_with_custody(
        &vault.dir,
        None,
        None,
        "linux",
        &|source| stores.backend(source),
        Some(&custody),
    ));
    assert_eq!(decision.state, ClosedState::KeyMissing);
    assert!(decision.never_used);
    for (cause, sentence) in [decision.advice(true), decision.advice(false)] {
        assert_eq!(cause, "key_missing_without_recovery");
        assert!(!sentence.contains("--replace-empty"));
        assert!(!sentence.contains("--set-aside"));
    }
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
    // It promises no command, because there is none for a vault that holds something.
    let lost = |rest: &str| {
        format!(
            "{missing}, and this vault has no recovery key.{rest} Without the key, nothing in it \
             can be opened."
        )
    };
    let no_key = lost(" If a backup of this computer has the key, restore it.");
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
    let reset = " Windows forgets it when somebody else resets your password.";
    assert_eq!(
        sentence(&windows, Holds::RecoveryKey),
        format!("{missing}.{reset} {recover}")
    );
    assert_eq!(sentence(&windows, Holds::Credential), lost(reset));
    // An empty vault can't be replaced there while its module runs.
    assert_eq!(sentence(&windows, Holds::Nothing), lost(reset));

    let system = KeySource::SystemCredential;
    let firmware = " An update of this computer's firmware or of Secure Boot can do this.";
    assert_eq!(
        sentence(&system, Holds::RecoveryKey),
        format!("{missing}.{firmware} {recover}")
    );
    assert_eq!(sentence(&system, Holds::Credential), lost(firmware));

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

/// The health summary and `ck doctor` drop a longer sentence.
#[test]
fn a_sentence_without_a_path_has_at_most_200_characters() {
    let folder = PathBuf::from("/home/somebody/.local/share/cortexkit/claustrum");
    for source in [
        KeySource::Keychain,
        KeySource::CredentialManager,
        KeySource::SecretService,
        KeySource::SystemCredential,
        KeySource::Password,
        KeySource::OperatorPath {
            path: folder.clone(),
        },
    ] {
        for state in [
            ClosedState::PasswordNeeded,
            ClosedState::KeyMissing,
            ClosedState::KeyStoreUnavailable,
        ] {
            for (has_recovery_key, never_used, moved) in [
                (false, false, false),
                (false, true, false),
                (true, false, false),
                (false, false, true),
                (true, false, true),
            ] {
                let vault = ClosedVault {
                    scoped: false,
                    state,
                    source: source.clone(),
                    has_recovery_key: Some(has_recovery_key),
                    never_used,
                    made_for: if moved {
                        MadeFor::Elsewhere(folder.clone())
                    } else {
                        MadeFor::Unknown
                    },
                };
                let sentence = vault.sentence_without_path();
                assert!(sentence.chars().count() <= 200, "{sentence}");
                assert!(!sentence.contains("/home"), "{sentence}");
            }
        }
    }
}

#[test]
fn a_missing_key_does_not_imply_that_recovery_was_set_up() {
    let mut vault = ClosedVault {
        scoped: false,
        state: ClosedState::KeyMissing,
        source: KeySource::CredentialManager,
        has_recovery_key: None,
        never_used: false,
        made_for: MadeFor::Unknown,
    };
    for (available, code) in [
        (None, "vault_locked"),
        (Some(true), "key_missing_recoverable"),
        (Some(false), "key_missing_without_recovery"),
    ] {
        vault.has_recovery_key = available;
        assert_eq!(vault.advice(false).0, code);
        assert_eq!(vault.advice(true).0, code);
    }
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
