use super::*;
use crate::{
    resolver::{
        encode_hex_key, heal_pending_rotation_with, promote_next_with, resolve_for_db_with,
        stage_next_with, KeySource, ResolverConfig,
    },
    test_support::TestTempDir,
};
use std::{
    cell::Cell,
    fs,
    os::unix::fs::{symlink, PermissionsExt},
};

const STAND_IN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/systemd-creds-stand-in.sh"
);

/// A vault folder and a stand-in for systemd-creds, with nothing shared between tests.
struct Place {
    root: TestTempDir,
    store: SystemCredential,
}

impl Place {
    fn new(tag: &str) -> Self {
        Self::with_limit(tag, CALL_LIMIT)
    }

    fn with_limit(tag: &str, limit: Duration) -> Self {
        let root = TestTempDir::new(format!("system-credential-{tag}-{}", std::process::id()));
        fs::create_dir(root.join("vault")).unwrap();
        let program = root.join("systemd-creds");
        symlink(STAND_IN, &program).unwrap();
        Self {
            store: SystemCredential::with_program(program, limit),
            root,
        }
    }

    fn vault(&self) -> PathBuf {
        self.root.join("vault")
    }

    fn mode(&self, mode: &str) {
        fs::write(self.root.join("mode"), format!("{mode}\n")).unwrap();
    }

    fn seen(&self, what: &str) -> String {
        fs::read_to_string(self.root.join(what)).unwrap()
    }

    fn file(&self, slot: KeySlot) -> PathBuf {
        self.root
            .join("vault-key")
            .join(file_name(&self.store.names, slot))
    }

    fn id(&self, slot: KeySlot) -> Option<crate::KeyId> {
        let key = self.store.load_slot(&self.vault(), slot).unwrap();
        key.map(|key| key.key_id())
    }

    fn put(&self, slot: KeySlot, byte: u8) -> crate::KeyId {
        let key = MasterKey::from_bytes([byte; 32]);
        self.store.store_slot(&self.vault(), slot, &key).unwrap();
        key.key_id()
    }
}

fn message<T>(result: Result<T, MasterKeyError>) -> String {
    result.err().expect("expected a refusal").to_string()
}

/// Move a file or folder as a person would.
fn move_to(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    fs::rename(from, to).unwrap();
}

#[test]
fn system_credential_keeps_both_slots_in_private_files_beside_the_vault() {
    let place = Place::new("slots");
    assert_eq!(place.id(KeySlot::Current), None);
    assert!(!place.root.join("vault-key").exists());

    let current = place.put(KeySlot::Current, 11);
    let next = place.put(KeySlot::Next, 22);
    assert_eq!(place.id(KeySlot::Current), Some(current));
    assert_eq!(place.id(KeySlot::Next), Some(next));

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&place.root.join("vault-key")), 0o700);
    for slot in [KeySlot::Current, KeySlot::Next] {
        assert_eq!(mode(&place.file(slot)), 0o600);
    }
    // A copy of the vault's folder alone must not hold the key.
    assert_eq!(fs::read_dir(place.vault()).unwrap().count(), 0);

    place
        .store
        .clear_slot(&place.vault(), KeySlot::Next)
        .unwrap();
    assert_eq!(place.id(KeySlot::Next), None);
    assert_eq!(place.id(KeySlot::Current), Some(current));
    for _ in 0..2 {
        place
            .store
            .clear_slot(&place.vault(), KeySlot::Current)
            .unwrap();
        assert!(!place.root.join("vault-key").exists());
    }
}

#[test]
fn scoped_system_credentials_rotate_beside_legacy_files_without_touching_them() {
    use crate::resolver::{encode_key_source_v2, Custody, KeyScope};

    let place = Place::new("scoped-slots");
    let dir = place.vault();
    place.put(KeySlot::Current, 11);
    place.put(KeySlot::Next, 22);
    let legacy = place.root.join("vault-key");
    let snapshot = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        (
            fs::read(path).unwrap(),
            metadata.permissions().mode(),
            metadata.modified().unwrap(),
        )
    };
    let before: Vec<_> = fs::read_dir(&legacy)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = snapshot(&path);
            (path, bytes)
        })
        .collect();
    let source = KeySource::SystemCredential;
    let scope = KeyScope::from_bytes([0x3c; 16]);
    fs::write(
        dir.join("key-source"),
        encode_key_source_v2(scope, Some(&source)).unwrap(),
    )
    .unwrap();
    let custody = Custody::read(&dir, &place.root);
    let mut store = SystemCredential::with_program(&place.store.program, CALL_LIMIT);
    store.names = custody.names();

    // Both legacy slots exist, but the new names are empty until explicitly written.
    let config = ResolverConfig {
        data_dir: dir.clone(),
        source,
    };
    for slot in [KeySlot::Current, KeySlot::Next] {
        assert!(!store.has_entry(&dir, slot).unwrap());
    }
    let first = MasterKey::from_bytes([33; 32]);
    let next = MasterKey::from_bytes([44; 32]);
    store.store_slot(&dir, KeySlot::Current, &first).unwrap();
    store.store_slot(&dir, KeySlot::Next, &next).unwrap();
    assert!(legacy.join(format!("master-key-{scope}.cred")).is_file());
    assert!(legacy
        .join(format!("master-key-next-{scope}.cred"))
        .is_file());
    let expected_service = format!(
        "{}-{scope}",
        crate::contract::keychain_service_for(&dir).unwrap()
    )
    .replace(':', "-");
    assert_eq!(
        credential_name(&store.names, &dir, KeySlot::Next).unwrap(),
        format!("{expected_service}.master-key-next")
    );
    assert_eq!(
        store
            .load_slot(&dir, KeySlot::Current)
            .unwrap()
            .unwrap()
            .key_id(),
        first.key_id()
    );
    crate::resolver::promote_slots(&config.data_dir, &store).unwrap();
    assert_eq!(
        store
            .load_slot(&dir, KeySlot::Current)
            .unwrap()
            .unwrap()
            .key_id(),
        next.key_id()
    );
    assert!(!store.has_entry(&dir, KeySlot::Next).unwrap());
    store.clear_slot(&dir, KeySlot::Current).unwrap();
    assert_eq!(fs::read_dir(&legacy).unwrap().count(), before.len());
    for (path, original) in before {
        assert!(
            snapshot(&path) == original,
            "legacy credential file changed"
        );
    }
}

#[test]
fn system_credential_passes_the_key_through_pipes_only() {
    let place = Place::new("pipes");
    let key = MasterKey::from_bytes([0xa7; 32]);
    let hex = encode_hex_key(&key);
    place
        .store
        .store_slot(&place.vault(), KeySlot::Current, &key)
        .unwrap();
    place.id(KeySlot::Current).unwrap();

    // The program did get the key, so the two checks below look at a real call.
    assert!(place.seen("input").contains(hex.as_str()));
    for place_others_can_read in ["arguments", "environment"] {
        let seen = place.seen(place_others_can_read);
        assert!(!seen.to_lowercase().contains(hex.as_str()));
        assert!(!seen.contains(&"a7".repeat(4)));
    }
    let streams = place.seen("streams");
    assert_eq!(streams.lines().count(), 3);
    assert!(streams.lines().all(|line| line == "pipes"));

    let name = credential_name(&place.store.names, &place.vault(), KeySlot::Current).unwrap();
    // systemd refuses a colon in the name of a credential.
    assert!(name.starts_with("cortexkit-credentials-") && !name.contains(':'));
    assert!(name.ends_with(".master-key"));
    let call = |verb| format!("{verb}\n--user\n--name={name}\n-\n-\n");
    assert_eq!(
        place.seen("arguments"),
        [call("encrypt"), call("decrypt"), call("decrypt")].concat()
    );
}

#[test]
fn system_credential_does_not_pass_the_callers_environment_on() {
    let place = Place::new("environment");
    assert!(std::env::vars().any(|(name, _)| name.starts_with("CARGO")));
    place.put(KeySlot::Current, 3);
    let seen = place.seen("environment");
    assert!(seen.contains("LC_ALL=C"));
    assert!(!seen.contains("CARGO"));
}

#[test]
fn system_credential_ends_a_program_that_hangs_or_asks() {
    for mode in ["hang", "ask"] {
        let place = Place::with_limit(mode, Duration::from_millis(1));
        place.mode(mode);
        // The stand-in would wait far longer than any test may take, so returning at all
        // shows that it was ended.
        let refusal = message(place.store.store_slot(
            &place.vault(),
            KeySlot::Current,
            &MasterKey::from_bytes([5; 32]),
        ));
        assert!(refusal.contains("did not answer within"), "{refusal}");
        assert!(!place.root.join("vault-key").exists());
    }
    assert_eq!(SystemCredential::default().limit, CALL_LIMIT);
    assert_eq!(
        SystemCredential::default().program,
        Path::new("/usr/bin/systemd-creds")
    );
}

#[test]
fn system_credential_call_may_take_just_under_ten_seconds_but_not_ten() {
    let started = Instant::now();
    let deadline = Deadline {
        started,
        limit: CALL_LIMIT,
    };
    let last = Duration::from_millis(9_999);
    assert_eq!(
        deadline.left(started + last),
        Some(Duration::from_millis(1))
    );
    assert_eq!(deadline.left(started + Duration::from_secs(10)), None);
    assert_eq!(deadline.left(started + Duration::from_secs(11)), None);
}

#[test]
fn system_credential_refuses_bad_answers_and_keeps_the_key_it_has() {
    let place = Place::new("answers");
    let key = MasterKey::from_bytes([0xc9; 32]);
    let hex = encode_hex_key(&key);
    let held = place.put(KeySlot::Current, 8);
    for (mode, expected) in [
        ("garbage", "isn't a credential"),
        ("fill 0", "isn't a credential"),
        ("other-key", "did not give back the same key"),
        ("refuse", "refused to encrypt: no permission"),
        ("tell", "refused to encrypt (exit status: 1)"),
    ] {
        place.mode(mode);
        let result = place
            .store
            .store_slot(&place.vault(), KeySlot::Current, &key);
        let refusal = message(result);
        assert!(refusal.contains(expected), "{mode}: {refusal}");
        assert!(!refusal.contains(hex.as_str()), "{mode}");
        place.mode("ok");
        assert_eq!(place.id(KeySlot::Current), Some(held), "{mode}");
    }
    for mode in ["garbage", "refuse", "tell"] {
        place.mode(mode);
        let result = place.store.load_slot(&place.vault(), KeySlot::Current);
        assert!(matches!(
            result,
            Err(MasterKeyError::NativeStoreUnavailable { .. })
        ));
    }
    let missing = SystemCredential::with_program(place.root.join("not-there"), CALL_LIMIT);
    let refusal = message(missing.load_slot(&place.vault(), KeySlot::Current));
    assert!(refusal.contains("has no systemd-creds"), "{refusal}");
}

#[test]
fn system_credential_refuses_the_key_of_another_name() {
    let place = Place::new("names");
    place.put(KeySlot::Current, 1);
    place.put(KeySlot::Next, 2);
    fs::copy(place.file(KeySlot::Next), place.file(KeySlot::Current)).unwrap();
    // First as systemd behaves, then with a program that doesn't look at the name.
    for (mode, expected) in [
        ("ok", "the credential is for another name"),
        ("any-name", "a different credential"),
    ] {
        place.mode(mode);
        let refusal = message(place.store.load_slot(&place.vault(), KeySlot::Current));
        assert!(refusal.contains(expected), "{refusal}");
    }
}

#[test]
fn system_credential_output_accepts_65536_bytes_and_refuses_65537() {
    let place = Place::new("size");
    let run = || place.store.run("encrypt", "name", Zeroizing::new(vec![]));
    place.mode("fill 65536");
    assert_eq!(run().unwrap().len(), 65536);
    place.mode("fill 65537");
    let refusal = message(run());
    assert!(refusal.contains("too much"), "{refusal}");

    place.mode("ok");
    let held = place.put(KeySlot::Current, 6);
    let file = place.file(KeySlot::Current);
    let mut sealed = fs::read(&file).unwrap();
    sealed.resize(65536, b'\n');
    fs::write(&file, &sealed).unwrap();
    assert_eq!(place.id(KeySlot::Current), Some(held));
    sealed.push(b'\n');
    fs::write(&file, &sealed).unwrap();
    let refusal = message(place.store.load_slot(&place.vault(), KeySlot::Current));
    assert!(refusal.contains("larger than any file"), "{refusal}");
}

#[test]
fn system_credential_refuses_a_folder_or_file_open_to_others() {
    let place = Place::new("modes");
    place.put(KeySlot::Current, 4);
    let folder = place.root.join("vault-key");
    let file = place.file(KeySlot::Current);
    let set = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let load = || place.store.load_slot(&place.vault(), KeySlot::Current);
    for (path, open, private, remedy) in [
        (&folder, 0o750, 0o700, "chmod 700"),
        (&folder, 0o701, 0o700, "chmod 700"),
        (&file, 0o640, 0o600, "chmod 600"),
        (&file, 0o604, 0o600, "chmod 600"),
    ] {
        set(path, open);
        assert!(message(load()).contains(remedy));
        set(path, private);
        load().unwrap().unwrap();
    }
    // Writing and clearing must not trust such a folder either.
    set(&folder, 0o770);
    let key = MasterKey::from_bytes([9; 32]);
    let store = &place.store;
    assert!(message(store.store_slot(&place.vault(), KeySlot::Next, &key)).contains("chmod 700"));
    assert!(message(store.clear_slot(&place.vault(), KeySlot::Current)).contains("chmod 700"));
    set(&folder, 0o700);

    let elsewhere = place.root.join("elsewhere");
    move_to(&file, &elsewhere);
    symlink(&elsewhere, &file).unwrap();
    assert!(message(load()).contains("not a symlink"));
    move_to(&folder, place.root.join("real"));
    symlink(place.root.join("real"), &folder).unwrap();
    assert!(message(load()).contains("not a link"));
}

#[test]
fn system_credential_keeps_two_vaults_of_one_account_apart() {
    let place = Place::new("two");
    let other = place.root.join("other");
    fs::create_dir(&other).unwrap();
    let mine = place.put(KeySlot::Current, 1);
    let key = MasterKey::from_bytes([2; 32]);
    place
        .store
        .store_slot(&other, KeySlot::Current, &key)
        .unwrap();
    let id = |vault: &Path| {
        let key = place.store.load_slot(vault, KeySlot::Current).unwrap();
        key.unwrap().key_id()
    };
    assert_eq!(id(&place.vault()), mine);
    assert_eq!(id(&other), key.key_id());

    let others_file = place
        .root
        .join("other-key")
        .join(file_name(&place.store.names, KeySlot::Current));
    fs::copy(others_file, place.file(KeySlot::Current)).unwrap();
    for mode in ["ok", "any-name"] {
        place.mode(mode);
        assert!(place
            .store
            .load_slot(&place.vault(), KeySlot::Current)
            .is_err());
    }
    place
        .store
        .clear_slot(&place.vault(), KeySlot::Current)
        .unwrap();
    place.mode("ok");
    assert_eq!(id(&other), key.key_id());
}

#[test]
fn system_credential_write_replaces_what_a_stopped_write_left() {
    let place = Place::new("leftover");
    let held = place.put(KeySlot::Current, 1);
    let left = place.root.join("vault-key/.master-key.cred.tmp");
    fs::write(&left, "half a file").unwrap();
    assert_eq!(place.id(KeySlot::Current), Some(held));
    let new = place.put(KeySlot::Current, 2);
    assert_eq!(place.id(KeySlot::Current), Some(new));
    assert!(!left.exists());
}

#[test]
fn system_credential_keeps_a_file_that_only_another_computer_can_open() {
    let place = Place::new("moved-home");
    place.put(KeySlot::Next, 1);
    // What this computer can't open looks like the credential of another name.
    move_to(place.file(KeySlot::Next), place.file(KeySlot::Current));
    let foreign = fs::read(place.file(KeySlot::Current)).unwrap();
    assert!(place
        .store
        .load_slot(&place.vault(), KeySlot::Current)
        .is_err());
    let new = place.put(KeySlot::Current, 2);
    assert_eq!(place.id(KeySlot::Current), Some(new));
    let kept = place.root.join("vault-key/master-key.cred.unopened");
    assert_eq!(fs::read(kept).unwrap(), foreign);
}

/// Does what the store does, and fails from the given write on, like a computer that
/// stops there.
struct StopsBeforeWrite<'a> {
    store: &'a SystemCredential,
    writes_left: Cell<usize>,
}

impl StopsBeforeWrite<'_> {
    fn write(&self) -> Result<(), MasterKeyError> {
        let left = self.writes_left.get().checked_sub(1);
        self.writes_left
            .set(left.ok_or_else(|| refused("stopped here"))?);
        Ok(())
    }
}

impl MasterKeyStore for StopsBeforeWrite<'_> {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.store.load_slot(dir, slot)
    }
    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        self.write()?;
        self.store.store_slot(dir, slot, key)
    }
    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        self.write()?;
        self.store.clear_slot(dir, slot)
    }
}

#[test]
fn system_credential_rotation_stopped_at_any_point_leaves_a_vault_that_opens() {
    for stop in 0..=3 {
        let place = Place::new(&format!("rotation-{stop}"));
        let old = place.put(KeySlot::Current, 1);
        let config = ResolverConfig {
            data_dir: place.vault(),
            source: KeySource::SystemCredential,
        };
        let new_key = MasterKey::from_bytes([2; 32]);
        let new = new_key.key_id();
        let stopping = StopsBeforeWrite {
            store: &place.store,
            writes_left: Cell::new(stop),
        };
        // Rotation is: write Next, change the database to the new key, write Current,
        // clear Next. `sealed_under` is the key the database has at the stop.
        let mut sealed_under = old;
        let finished = (|| {
            heal_pending_rotation_with(&config, old, &stopping)?;
            stage_next_with(&config, &new_key, &stopping)?;
            sealed_under = new;
            promote_next_with(&config, &stopping)
        })();
        assert_eq!(finished.is_ok(), stop == 3);
        assert_eq!(sealed_under == new, stop > 0);

        let opened = resolve_for_db_with(&config, sealed_under, &place.store).unwrap();
        assert_eq!(opened.key_id(), sealed_under);
        // The next rotation tidies up first, and then the vault opens from Current alone.
        heal_pending_rotation_with(&config, sealed_under, &place.store).unwrap();
        assert_eq!(place.id(KeySlot::Current), Some(sealed_under));
    }
}

/// The real program, where the computer has it. The report of the test run says whether
/// it was there.
#[test]
fn system_credential_works_with_the_systemd_of_this_computer() {
    let version = Command::new(SYSTEMD_CREDS).arg("--version").output();
    let version = version.ok().and_then(|output| {
        let text = String::from_utf8(output.stdout).ok()?;
        text.split_whitespace().nth(1)?.parse::<u32>().ok()
    });
    let reachable = Path::new("/run/systemd/io.systemd.Credentials").exists();
    println!("systemd-creds here: version {version:?}, service reachable: {reachable}");
    if version.is_none_or(|version| version < 256) || !reachable {
        println!("not tried with the real systemd-creds");
        return;
    }
    let place = Place::new("real");
    let store = SystemCredential::default();
    let vault = place.vault();
    for (slot, byte) in [(KeySlot::Current, 1), (KeySlot::Next, 2)] {
        let key = MasterKey::from_bytes([byte; 32]);
        store.store_slot(&vault, slot, &key).unwrap();
        let read = store.load_slot(&vault, slot).unwrap().unwrap();
        assert_eq!(read.key_id(), key.key_id());
    }
    fs::copy(place.file(KeySlot::Next), place.file(KeySlot::Current)).unwrap();
    assert!(store.load_slot(&vault, KeySlot::Current).is_err());
    println!("tried with the real systemd-creds");
}
