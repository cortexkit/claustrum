use super::*;
use crate::{
    resolver::{
        bootstrap_with_backend,
        memory_stores::{names, seal, Fails, Stores},
    },
    test_support::TestTempDir,
};
use std::fs;

impl Stores {
    fn choose(&self, dir: &Path, platform: &str) -> Result<KeyChoice, MasterKeyError> {
        choose(dir, None, None, platform, &|source| self.backend(source))
    }
}

#[cfg(unix)]
#[test]
fn recorded_recovery_stops_when_the_key_name_starts_matching() {
    use crate::resolver::{Custody, KeyNameRecord, KeyScope};

    let root = TestTempDir::new("recorded-recovery-custody-change");
    let home = root.canonicalize().unwrap();
    let data = home.join("cortexkit/claustrum");
    fs::create_dir_all(&data).unwrap();
    let path = home.join("operator.key");
    fs::write(
        data.join("key-source"),
        format!("version:1\nfile:{}\n", path.display()),
    )
    .unwrap();
    let key = MasterKey::from_bytes([0x62; 32]);
    KeySource::OperatorPath { path }
        .backend()
        .store_slot(&data, KeySlot::Next, &key)
        .unwrap();

    let custody = Custody::read(&data, &home);
    assert!(custody.recorded_custody(key.key_id()).unwrap().is_some());

    let machine_id = "0123456789abcdef0123456789abcdef";
    fs::write(data.with_file_name("machine-id"), machine_id).unwrap();
    let name = data.with_file_name("vault-key-name");
    fs::write(
        &name,
        KeyNameRecord {
            machine_id: machine_id.parse().unwrap(),
            scope: KeyScope::from_bytes([0x51; 16]),
        }
        .encode(),
    )
    .unwrap();
    cortexkit_lease::protect_file(&name).unwrap();
    assert!(matches!(
        custody.recorded_custody(key.key_id()),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));
}

#[test]
fn a_new_vault_takes_the_first_way_that_really_works() {
    use Fails::*;
    let root = TestTempDir::new("choice-order");
    let vault = root.join("data/cortexkit/claustrum");
    for (keyring, system, expected) in [
        (Never, Never, Some("secret-service")),
        (Store, Never, Some("system-credential")),
        (AfterStore, Never, Some("system-credential")),
        (Load, Never, Some("system-credential")),
        (OtherValue, Never, Some("system-credential")),
        (Clear, Never, Some("system-credential")),
        (Never, Store, Some("secret-service")),
        (Store, Store, None),
        (Load, OtherValue, None),
    ] {
        let stores = Stores::new(&[
            ("secret-service", keyring.clone()),
            ("system-credential", system.clone()),
        ]);
        let choice = stores.choose(&vault, "linux").unwrap();
        assert_eq!(choice.source.as_ref().map(KeySource::name), expected);
        assert!(!choice.existing);
        let refused = match expected {
            Some("secret-service") => 0,
            Some(_) => 1,
            None => 2,
        };
        assert_eq!(choice.refused.len(), refused);
        assert_eq!(
            choice.why().as_deref(),
            match refused {
                0 => None,
                1 => Some("No keyring is open."),
                _ => Some(
                    "No keyring is open, and the system could not encrypt a test key for \
                     this account."
                ),
            }
        );
        // The trial has a name of its own, and nothing of it stays, failed or not.
        assert!(stores.asked.borrow().iter().all(|asked| *asked != vault));
        assert!(stores.keys.borrow().is_empty(), "{keyring:?} {system:?}");
        assert!(names(&root).is_empty());
    }
}

#[test]
fn a_trial_leaves_folders_alone_that_were_there() {
    let root = TestTempDir::new("choice-parents");
    fs::create_dir(root.join("data")).unwrap();
    let stores = Stores::new(&[]);
    let vault = root.join("data/cortexkit/claustrum");
    stores.choose(&vault, "linux").unwrap();
    assert_eq!(names(&root), ["data"]);
    assert!(names(&root.join("data")).is_empty());
    fs::create_dir_all(&vault).unwrap();
    stores.choose(&vault, "linux").unwrap();
    assert_eq!(names(&root.join("data/cortexkit")), ["claustrum"]);
    assert!(names(&vault).is_empty());
}

#[test]
fn macos_and_windows_have_one_way_and_report_its_fault() {
    let root = TestTempDir::new("choice-one-way");
    for (platform, name) in [("macos", "keychain"), ("windows", "credential-manager")] {
        let choice = Stores::new(&[]).choose(&root.join("vault"), platform);
        assert_eq!(choice.unwrap().source.unwrap().name(), name);
        let broken = Stores::new(&[(name, Fails::Store)]);
        let error = broken.choose(&root.join("vault"), platform).unwrap_err();
        assert!(matches!(
            error,
            MasterKeyError::NativeStoreUnavailable { .. }
        ));
    }
}

#[test]
fn a_vault_that_has_a_key_keeps_its_way() {
    let root = TestTempDir::new("choice-keeps");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    source_record::record_source(&vault, &KeySource::SystemCredential).unwrap();
    // The keyring works now, and the system can't open the key: still no other way.
    for fails in [Fails::Never, Fails::Load] {
        let stores = Stores::new(&[("system-credential", fails)]);
        let choice = stores.choose(&vault, "linux").unwrap();
        assert_eq!(choice.source, Some(KeySource::SystemCredential));
        assert!(choice.existing);
        assert!(stores.keys.borrow().is_empty());
    }

    // A record that a stopped setup left without a key names the way for the new one.
    let unfinished = root.join("unfinished");
    fs::create_dir(&unfinished).unwrap();
    source_record::record_source(&unfinished, &KeySource::SystemCredential).unwrap();
    let choice = Stores::new(&[]).choose(&unfinished, "linux").unwrap();
    assert_eq!(choice.source, Some(KeySource::SystemCredential));
    assert!(!choice.existing);
}

#[test]
fn a_sealed_store_without_a_record_never_gets_a_new_key() {
    let root = TestTempDir::new("choice-sealed");
    let vault = root.join("the vault");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    let stores = Stores::new(&[]);
    for platform in ["linux", "windows", "macos"] {
        let error = stores.choose(&vault, platform).unwrap_err();
        assert!(matches!(error, MasterKeyError::StoreAlreadySealed(_)));
        let message = error.to_string();
        assert!(
            message.contains("ck auth recover --data-dir '"),
            "{message}"
        );
    }

    let native = native_source_for(std::env::consts::OS);
    let config = ResolverConfig {
        data_dir: vault.clone(),
        source: native.clone(),
    };
    let bootstrap = || bootstrap_with_backend(&config, stores.backend(&native).as_ref());
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::StoreAlreadySealed(_))
    ));
    assert!(stores.keys.borrow().is_empty());
    assert!(!vault.join("key-source").exists());

    // The key of another vault doesn't count as this vault's.
    stores.put(&native, &vault, KeySlot::Current, 2);
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::StoreAlreadySealed(_))
    ));
    assert_eq!(stores.keys.borrow().len(), 1);
    stores.put(&native, &vault, KeySlot::Current, 1);
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::KeyAlreadyProvisioned(_))
    ));
}

/// `bootstrap` finds the key of a vault that came back from a backup, which has no record,
/// and doesn't say that the key is gone.
#[test]
fn a_sealed_store_without_a_record_keeps_the_way_that_has_its_key() {
    let root = TestTempDir::new("choice-restored");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    for (source, platform) in [
        (KeySource::SecretService, "linux"),
        (KeySource::SystemCredential, "linux"),
        (KeySource::Password, "linux"),
        (KeySource::CredentialManager, "windows"),
    ] {
        let stores = Stores::new(&[]);
        stores.put(&source, &vault, KeySlot::Current, 1);
        let choice = stores.choose(&vault, platform).unwrap();
        assert_eq!(choice.source, Some(source));
        assert!(choice.existing);
    }
    let locked = Stores::new(&[("password", Fails::Locked)]);
    let choice = locked.choose(&vault, "linux").unwrap();
    assert_eq!(choice.source, Some(KeySource::Password));
    assert!(choice.existing);

    // The keyring isn't open. That doesn't hide the way that has the key.
    let shut = Stores::new(&[("secret-service", Fails::Load)]);
    shut.put(&KeySource::SystemCredential, &vault, KeySlot::Next, 1);
    let choice = shut.choose(&vault, "linux").unwrap();
    assert_eq!(choice.source, Some(KeySource::SystemCredential));
    assert!(!vault.join("key-source").exists());
}

#[test]
fn a_setup_stopped_before_its_record_is_finished_by_the_next_one() {
    let root = TestTempDir::new("choice-unrecorded");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let native = native_source_for(std::env::consts::OS);
    let stores = Stores::new(&[]);
    stores.put(&native, &vault, KeySlot::Current, 1);
    let choice = stores.choose(&vault, std::env::consts::OS).unwrap();
    assert!(choice.existing);
    let config = ResolverConfig {
        data_dir: vault.clone(),
        source: native.clone(),
    };
    assert!(matches!(
        bootstrap_with_backend(&config, stores.backend(&native).as_ref()),
        Err(MasterKeyError::KeyAlreadyProvisioned(_))
    ));
    assert_eq!(
        source_record::read_key_source(&vault).unwrap(),
        Some(native)
    );
}

#[test]
fn recovery_puts_the_key_where_a_new_vault_would_have_it() {
    use RecoveryCustodyError::{Occupied, Unavailable};
    let root = TestTempDir::new("choice-recovery");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let id = MasterKey::from_bytes([1; 32]).key_id();
    let find = |stores: &Stores, id| {
        let backends = |source: &KeySource| stores.backend(source);
        recovery_source(&vault, id, sources_for("linux"), &backends)
    };
    let keyring_shut = [("secret-service", Fails::Load)];
    let (keyring, system) = (KeySource::SecretService, KeySource::SystemCredential);

    assert_eq!(
        find(&Stores::new(&[]), Some(id)),
        Ok((keyring.clone(), false))
    );
    let stores = Stores::new(&keyring_shut);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), false)));
    // It can be read but not written: the trial finds that out before anything changes.
    let stores = Stores::new(&[("secret-service", Fails::Store)]);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), false)));
    let stores = Stores::new(&[
        ("secret-service", Fails::Load),
        ("system-credential", Fails::Store),
    ]);
    assert_eq!(find(&stores, Some(id)), Err(Unavailable));
    // A key file from another computer doesn't open here, and gives way if the system
    // works, but not if it doesn't.
    for (fails, expected) in [
        (Fails::LoadFor(vault.clone()), Ok((system.clone(), false))),
        (Fails::Load, Err(Unavailable)),
    ] {
        let stores = Stores::new(&[
            ("secret-service", Fails::Load),
            ("system-credential", fails),
        ]);
        assert_eq!(find(&stores, Some(id)), expected);
    }

    // Recovered earlier over SSH: the key stays there although the keyring is open now.
    let stores = Stores::new(&[]);
    stores.put(&system, &vault, KeySlot::Current, 1);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), true)));
    // Before the download nobody knows whose key it is.
    assert_eq!(find(&stores, None), Err(Occupied));
    for (source, slot) in [
        (&keyring, KeySlot::Current),
        (&keyring, KeySlot::Next),
        (&system, KeySlot::Current),
        (&system, KeySlot::Next),
    ] {
        let stores = Stores::new(&[]);
        stores.put(source, &vault, slot, 2);
        assert_eq!(find(&stores, Some(id)), Err(Occupied));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_older_linux_is_named_as_the_reason() {
    use crate::resolver::SystemCredential;
    use std::{os::unix::fs::symlink, time::Duration};
    let root = TestTempDir::new("choice-older-linux");
    let old = root.join("systemd-creds");
    let stand_in = "tests/fixtures/systemd-creds-stand-in.sh";
    symlink(Path::new(env!("CARGO_MANIFEST_DIR")).join(stand_in), &old).unwrap();
    // What systemd 255 says to `--user`.
    fs::write(root.join("mode"), "older\n").unwrap();
    for program in [old, root.join("missing")] {
        let vault = root.join("data/claustrum");
        let choice = choose(&vault, None, None, "linux", &|source| match source {
            KeySource::SystemCredential => Box::new(SystemCredential::with_program(
                &program,
                Duration::from_secs(10),
            )),
            source => Stores::new(&[("secret-service", Fails::Load)]).backend(source),
        })
        .unwrap();
        assert!(choice.source.is_none());
        assert_eq!(
            choice.why().unwrap(),
            "No keyring is open, and this Linux has no systemd credentials for accounts."
        );
        assert!(!root.join("data").exists());
    }
}

#[test]
fn a_key_file_is_tried_out_beside_its_place_and_nothing_is_left() {
    let root = TestTempDir::new("choice-key-file");
    let vault = root.join("claustrum");
    let keys = root.join("keys");
    let file = keys.join("master.key");
    assert!(try_key_file(&vault, &file).is_err());
    fs::create_dir(&keys).unwrap();
    try_key_file(&vault, &file).unwrap();
    assert!(names(&keys).is_empty());
    assert_eq!(names(&root), ["keys"]);
}
