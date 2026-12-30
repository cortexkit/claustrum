use cortexkit_doctor::{runner, CheckOutput, EvidenceValue, Finding, FixClass, Mode, Severity};
use cortexkit_doctor_conformance::{Adapter, Outcome};
use cortexkit_store::{
    acquire_store_lease, open_sqlite, Isolation, StorageBackend, StorageDescriptor,
};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    key::MasterKey,
    record::{CredentialKind, VaultRecord},
    resolver::{self, KeySlot, KeySource, MasterKeyStore, OperatorPathStore, ResolverConfig},
    store::{newest_migration_version, EncryptedStore},
    test_support::TestTempDir,
};
use rusqlite::Connection;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

const PROGRAM: &str = env!("CARGO_BIN_EXE_ck-claustrum");
const CRASH_FIXTURE_DIR: &str = "CLAUSTRUM_DOCTOR_CRASH_FIXTURE_DIR";
const MACHINE: &str = "0123456789abcdef0123456789abcdef";
#[cfg(unix)]
const OTHER_MACHINE: &str = "fedcba9876543210fedcba9876543210";
const CUSTODY_SCOPE: resolver::KeyScope = resolver::KeyScope::from_bytes([0x12; 16]);

struct Vault {
    root: TestTempDir,
    data: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let root = common::tmp_root("doctor");
        #[cfg(unix)]
        let data = root.join("data ? #");
        #[cfg(windows)]
        let data = root.join("data #");
        Self { root, data }
    }

    fn dir(&self) -> PathBuf {
        vault_dir(&self.data)
    }

    fn seed(&self) -> Connection {
        seed(&self.data).unwrap()
    }

    fn seed_encrypted(&self) {
        let dir = self.dir();
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        cortexkit_lease::create_private_dir(&dir).unwrap();
        let raw = credentials_core::test_support::open_ready_sqlite(&descriptor(&dir)).unwrap();
        let key = fixture_key();
        EncryptedStore::migrate_with_key(&raw, &key).unwrap();
        drop(EncryptedStore::open(raw, key).unwrap());
        // Its key is there, so that the vault could start.
        let path = self.key_file();
        let store = OperatorPathStore { path: path.clone() };
        store
            .store_slot(&dir, KeySlot::Current, &fixture_key())
            .unwrap();
        resolver::record_resolved_key_source(&ResolverConfig {
            data_dir: dir,
            source: KeySource::OperatorPath { path },
        })
        .unwrap();
    }

    fn key_file(&self) -> PathBuf {
        // Windows checks that the folder of a key file is private.
        let folder = self.root.canonicalize().unwrap().join("keys");
        cortexkit_lease::create_private_dir(&folder).unwrap();
        folder.join("master.key")
    }

    fn commit_wal_then_crash(&self) {
        let db = self.dir().join("store.db");
        let before = fs::read(&db).unwrap();
        assert!(!self.dir().join("store.db-wal").exists());
        assert!(Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_fixture_writer"])
            .env(CRASH_FIXTURE_DIR, self.dir())
            .status()
            .unwrap()
            .success());
        assert!(
            before == fs::read(db).unwrap(),
            "committed row must be WAL-only"
        );
        assert!(fs::metadata(self.dir().join("store.db-wal")).unwrap().len() > 0);
        assert!(self.dir().join("store.db-shm").is_file());
    }

    fn check(&self, mode: Mode) -> CheckOutput {
        let config = self.root.join("config");
        fs::create_dir_all(&config).unwrap();
        runner::check(
            PROGRAM,
            mode,
            &runner::Options::new()
                .with_data_home(&self.data)
                .with_config_home(config),
        )
        .unwrap()
    }

    fn custody_file(&self, name: &str) -> PathBuf {
        self.dir().parent().unwrap().join(name)
    }

    fn source(&self, bytes: &[u8]) {
        write_private(&self.dir().join("key-source"), bytes);
    }

    fn machine(&self, bytes: &[u8]) {
        write_private(&self.custody_file("machine-id"), bytes);
    }

    fn key_name(&self, bytes: &[u8]) {
        write_private(&self.custody_file("vault-key-name"), bytes);
    }

    fn matching_name(&self) {
        self.machine(MACHINE.as_bytes());
        self.key_name(&key_name_bytes(MACHINE));
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    cortexkit_lease::protect_file(path).unwrap();
}

fn key_name_bytes(machine: &str) -> Vec<u8> {
    let id = machine.parse().unwrap();
    resolver::KeyNameRecord {
        machine_id: id,
        scope: CUSTODY_SCOPE,
    }
    .encode()
}

fn scoped_source() -> Vec<u8> {
    resolver::encode_key_source_v2(CUSTODY_SCOPE, Some(&KeySource::Password)).unwrap()
}

fn descriptor(dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_str().unwrap().into(),
        },
    }
}

fn fixture_key() -> MasterKey {
    MasterKey::from_bytes([23; 32])
}

fn writer(dir: &Path) -> EncryptedStore {
    EncryptedStore::open(open_sqlite(&descriptor(dir)).unwrap(), fixture_key()).unwrap()
}

fn write_login(store: &EncryptedStore) {
    let id = "apikey:openai:wal-test";
    store
        .create(
            id,
            &VaultRecord::new_static(CredentialKind::ApiKey, "openai", b"fixture".to_vec(), None),
        )
        .unwrap();
    store.mark_needs_reauth_retaining_intent(id).unwrap();
}

#[test]
fn crash_fixture_writer() {
    let Some(dir) = std::env::var_os(CRASH_FIXTURE_DIR) else {
        return;
    };
    let store = writer(Path::new(&dir));
    write_login(&store);
    // Exit without dropping SQLite so its last close doesn't checkpoint the WAL.
    std::process::exit(0);
}

fn vault_dir(home: &Path) -> PathBuf {
    home.join("cortexkit").join("claustrum")
}

fn seed(home: &Path) -> io::Result<Connection> {
    let dir = vault_dir(home);
    fs::create_dir_all(dir.parent().unwrap())?;
    cortexkit_lease::create_private_dir(&dir)?;
    let path = dir.join("store.db");
    let conn = Connection::open(&path).map_err(io::Error::other)?;
    cortexkit_lease::protect_file(&path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE cortexkit_schema_version (
           namespace TEXT, version INTEGER, applied_at_unix INTEGER
         );
         CREATE TABLE credentials (
           credential_id TEXT PRIMARY KEY, state TEXT, refresh_adapter TEXT
         );
         CREATE TABLE refresh_intent (credential_id TEXT PRIMARY KEY);",
    )
    .map_err(io::Error::other)?;
    conn.execute(
        "INSERT INTO cortexkit_schema_version VALUES ('credentials', ?1, 0)",
        [newest_migration_version()],
    )
    .map_err(io::Error::other)?;
    let path = dir.join("key-source");
    let mut record = cortexkit_lease::create_private_file(&path)?;
    // The test deliberately does not install a key at that source.
    record.write_all(b"version:1\nkeychain\n")?;
    Ok(conn)
}

fn get<'a>(output: &'a CheckOutput, id: &str, severity: Severity) -> &'a Finding {
    let found = output
        .findings()
        .iter()
        .find(|f| f.id().as_str() == id)
        .unwrap_or_else(|| panic!("missing doctor finding {id}"));
    assert_eq!(found.severity(), severity);
    assert_eq!(found.fix().class(), FixClass::None);
    assert!(!found.fix().needs_stop());
    found
}

fn assert_custody_findings(output: &CheckOutput, expected: &[(&str, Severity)]) {
    let mut actual: Vec<_> = output
        .findings()
        .iter()
        .filter_map(|finding| {
            let id = finding.id().as_str();
            (id.starts_with("key_name.") || id.starts_with("key_source."))
                .then_some((id, finding.severity()))
        })
        .collect();
    actual.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(actual, expected);
}

#[cfg(unix)]
#[test]
fn data_permissions_lists_directory_and_each_file_with_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let vault = Vault::new();
    drop(vault.seed());
    let lease = vault.dir().join("fixture.lease");
    drop(cortexkit_lease::create_private_file(&lease).unwrap());
    let recovery = vault.dir().join("recovery");
    cortexkit_lease::create_private_dir(&recovery).unwrap();
    let copy = recovery.join("master-key.0011223344556677.wrapped");
    drop(cortexkit_lease::create_private_file(&copy).unwrap());
    assert!(vault.check(Mode::Quick).findings().is_empty());
    for (path, loose, owner_only) in [
        (vault.dir(), 0o750, 0o700),
        (vault.dir().join("store.db"), 0o640, 0o600),
        (vault.dir().join("key-source"), 0o604, 0o600),
        (lease, 0o640, 0o600),
        // As a backup puts it back.
        (recovery, 0o755, 0o700),
        (copy, 0o644, 0o600),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(loose)).unwrap();
        let output = vault.check(Mode::Quick);
        let finding = get(&output, "data.permissions", Severity::Warning);
        assert_eq!(finding.summary(), "Other accounts on this computer can read the Credential Vault's data folder or files. Run `chmod -R go-rwx` on the folder shown so only you can read them.");
        assert!(
            matches!(finding.evidence()[1].value(), EvidenceValue::Path { path: value, .. } if Path::new(value) == path)
        );
        assert_eq!(
            finding.evidence()[2].value(),
            &EvidenceValue::Code(format!("{loose:04o}"))
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            loose
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(owner_only)).unwrap();
    }
}

/// A person moved the data to a bigger disk and left a link. It can stand at the vault's own
/// folder, at CortexKit's, or above both.
#[cfg(unix)]
#[test]
fn a_vault_behind_a_link_is_checked_like_any_other() {
    use std::os::unix::fs::PermissionsExt;
    for linked in ["", "cortexkit", "cortexkit/claustrum"] {
        let vault = Vault::new();
        vault.seed_encrypted();
        vault.commit_wal_then_crash();
        let place = if linked.is_empty() {
            vault.data.clone()
        } else {
            vault.data.join(linked)
        };
        let disk = vault.root.canonicalize().unwrap().join("bigger-disk");
        fs::rename(&place, &disk).unwrap();
        std::os::unix::fs::symlink(&disk, &place).unwrap();
        for mode in [Mode::Quick, Mode::Full] {
            // The store behind the link was really read.
            assert_affected_login(&vault.check(mode));
        }
        fs::set_permissions(vault.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        let output = vault.check(Mode::Quick);
        get(&output, "data.permissions", Severity::Warning);
    }

    // The link leads nowhere: the disk isn't there, so nothing can be said.
    let vault = Vault::new();
    fs::create_dir_all(&vault.data).unwrap();
    std::os::unix::fs::symlink(vault.root.join("absent"), vault.data.join("cortexkit")).unwrap();
    let config = vault.root.join("config");
    fs::create_dir_all(&config).unwrap();
    let options = runner::Options::new()
        .with_data_home(&vault.data)
        .with_config_home(config);
    assert!(runner::check(PROGRAM, Mode::Quick, &options).is_err());
}

#[cfg(windows)]
#[test]
fn data_permissions_names_the_entry_with_an_inherited_dacl() {
    let vault = Vault::new();
    drop(vault.seed());
    let path = vault.dir().join("key-source");
    cortexkit_lease::reset_to_inherited(&path, false).unwrap();
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "data.permissions", Severity::Warning);
    assert_eq!(
        finding.summary(),
        "Other accounts on this computer can open the Credential Vault's data folder or files. In the Properties of what is shown, under Security and Advanced, turn off inheritance and keep only your access."
    );
    assert!(finding
        .evidence()
        .iter()
        .any(|entry| matches!(entry.value(),
        EvidenceValue::Path { path: value, .. } if Path::new(value) == path)));
}

#[test]
fn key_source_unreadable_only_reports_records_that_startup_refuses() {
    let vault = Vault::new();
    drop(vault.seed());
    let path = vault.dir().join("key-source");
    fs::remove_file(&path).unwrap();
    assert!(vault.check(Mode::Quick).findings().is_empty());

    let canary = "malformed-record-canary";
    fs::write(&path, canary).unwrap();
    cortexkit_lease::protect_file(&path).unwrap();
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "key_source.unreadable", Severity::Error);
    assert_eq!(finding.summary(), "The Credential Vault can't read its record of where the master key is kept, so it won't start. Send a doctor report so it can be repaired.");
    assert_eq!(finding.commands(), ["ck auth key status"]);
    assert!(!serde_json::to_string(&output).unwrap().contains(canary));

    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    get(
        &vault.check(Mode::Quick),
        "key_source.unreadable",
        Severity::Error,
    );
}

#[test]
fn doctor_reads_pending_and_selected_v2_without_looking_for_a_key() {
    let vault = Vault::new();
    drop(vault.seed());
    let path = vault.dir().join("key-source");
    for source in [None, Some(&KeySource::Password)] {
        let good = resolver::encode_key_source_v2(CUSTODY_SCOPE, source).unwrap();
        fs::write(&path, &good).unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
        vault.matching_name();
        assert!(vault.check(Mode::Quick).findings().is_empty());
        assert_eq!(fs::read(&path).unwrap(), good);

        fs::remove_file(vault.custody_file("vault-key-name")).unwrap();
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        get(
            &vault.check(Mode::Quick),
            "key_source.unreadable",
            Severity::Error,
        );
    }
}

#[test]
fn doctor_custody_not_current_advice_depends_on_machine_id() {
    let vault = Vault::new();
    drop(vault.seed());
    vault.source(&scoped_source());
    vault.matching_name();
    let _lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    assert_custody_findings(&vault.check(Mode::Quick), &[]);
    fs::remove_file(vault.custody_file("vault-key-name")).unwrap();

    let check = |step: &str| {
        let output = vault.check(Mode::Quick);
        assert_custody_findings(&output, &[("key_name.not_current", Severity::Warning)]);
        let finding = get(&output, "key_name.not_current", Severity::Warning);
        assert_eq!(
            finding.summary(),
            format!("The protection of the Credential Vault key's name is not up to date. {step}")
        );
        assert!(!vault.custody_file("vault-key-name").exists());
    };
    check("Restart the vault.");
    let restart_service =
        "Restart the CortexKit service. If this finding stays, send a doctor report.";
    fs::remove_file(vault.custody_file("machine-id")).unwrap();
    check(restart_service);
    vault.machine(b"unknown ID\n");
    check(restart_service);
}

#[test]
fn doctor_custody_unsafe_name_severity_depends_on_selected_source() {
    let vault = Vault::new();
    drop(vault.seed());
    let selected = scoped_source();
    vault.source(&selected);
    vault.matching_name();
    let lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    assert_custody_findings(&vault.check(Mode::Quick), &[]);

    vault.key_name(b"malformed name fixture");
    let check = |severity| {
        let output = vault.check(Mode::Quick);
        assert_custody_findings(&output, &[("key_name.unreadable", severity)]);
        let finding = get(&output, "key_name.unreadable", severity);
        assert!(finding.summary().contains("vault-key-name is malformed"));
        assert!(finding
            .summary()
            .contains("send a doctor report and do not delete vault-key-name"));
        assert!(!finding.summary().contains("malformed name fixture"));
        assert_eq!(
            finding.detail(),
            Some("Without the record, the vault may use the old key names.")
        );
    };
    check(Severity::Warning);

    vault.source(&resolver::encode_key_source_v2(CUSTODY_SCOPE, None).unwrap());
    check(Severity::Error);
    vault.source(b"version:1\nkeychain\n");
    check(Severity::Error);
    fs::remove_file(vault.dir().join("key-source")).unwrap();
    check(Severity::Error);

    vault.source(&selected[..selected.len() - 1]);
    assert_custody_findings(
        &vault.check(Mode::Quick),
        &[
            ("key_name.unreadable", Severity::Error),
            ("key_source.unreadable", Severity::Error),
        ],
    );

    drop(lease);
    vault.source(&selected);
    write_private(&vault.dir().join("store.db"), b"not SQLite");
    check(Severity::Warning);
}

#[test]
fn doctor_custody_unsafe_name_is_reported_without_the_vault_folder() {
    let vault = Vault::new();
    fs::create_dir_all(vault.dir().parent().unwrap()).unwrap();
    vault.matching_name();
    assert_custody_findings(&vault.check(Mode::Quick), &[]);

    fs::remove_file(vault.custody_file("machine-id")).unwrap();
    let output = vault.check(Mode::Quick);
    assert_custody_findings(&output, &[("key_name.unreadable", Severity::Error)]);
    let finding = get(&output, "key_name.unreadable", Severity::Error);
    assert!(finding
        .summary()
        .contains("vault-key-name cannot be checked because machine-id is absent"));
    assert!(finding
        .summary()
        .contains("start the CortexKit service, which makes it"));
    // The record is fine here, so nothing may suggest that it's lost.
    assert_eq!(finding.detail(), None);
    assert!(!vault.dir().exists());
}

fn assert_mismatch(output: &CheckOutput, step: &str, command: &str) {
    assert_custody_findings(output, &[("key_source.not_this_computer", Severity::Error)]);
    let finding = get(output, "key_source.not_this_computer", Severity::Error);
    assert_eq!(
        finding.summary(),
        format!("The Credential Vault's key record doesn't belong to this computer. {step}")
    );
    assert_eq!(finding.commands(), [command]);
}

fn assert_uncertain_mismatch(output: &CheckOutput) {
    assert_mismatch(
        output,
        "Run `ck auth key status` to see the next step. Do not remove the record.",
        "ck auth key status",
    );
}

#[test]
fn doctor_custody_mismatch_replaces_unreadable_except_for_unknown_version() {
    let vault = Vault::new();
    drop(vault.seed());
    vault.matching_name();
    vault.source(&scoped_source());
    let _lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    assert_custody_findings(&vault.check(Mode::Quick), &[]);

    let other_scope = resolver::KeyScope::from_bytes([0x34; 16]);
    let other = resolver::encode_key_source_v2(other_scope, Some(&KeySource::Password)).unwrap();
    for wrong_source in [
        b"version:1\nkeychain\n".as_slice(),
        b"version:1\nmade-up-way\n",
        b"",
        b"version:2\nscope:bad\npending\n",
        &other,
    ] {
        vault.source(wrong_source);
        assert_uncertain_mismatch(&vault.check(Mode::Quick));
        assert_eq!(
            fs::read(vault.dir().join("key-source")).unwrap(),
            wrong_source
        );
    }

    vault.source(b"version:3\nunknown\n");
    let generic = [("key_source.unreadable", Severity::Error)];
    assert_custody_findings(&vault.check(Mode::Quick), &generic);
    let source_path = vault.dir().join("key-source");
    fs::remove_file(&source_path).unwrap();
    fs::create_dir(&source_path).unwrap();
    assert_custody_findings(&vault.check(Mode::Quick), &generic);
    fs::remove_dir(&source_path).unwrap();
    vault.source(b"version:3\nunknown\n");
    fs::remove_file(vault.dir().join("store.db")).unwrap();
    assert_custody_findings(&vault.check(Mode::Quick), &generic);
}

#[test]
fn doctor_custody_mismatch_advice_only_uses_proven_store_state() {
    let vault = Vault::new();
    vault.seed_encrypted();
    vault.matching_name();
    vault.source(&scoped_source());
    assert_custody_findings(&vault.check(Mode::Quick), &[]);
    vault.source(b"version:1\nkeychain\n");
    let db = vault.dir().join("store.db");

    let lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    let output = vault.check(Mode::Quick);
    get(&output, "store.in_use", Severity::Info);
    assert_uncertain_mismatch(&output);
    drop(lease);
    assert_mismatch(
        &vault.check(Mode::Quick),
        "Run `ck auth recover` to repair it.",
        "ck auth recover",
    );

    fs::remove_file(&db).unwrap();
    let never_keyed = || {
        assert_mismatch(
            &vault.check(Mode::Quick),
            "Move `key-source` out of the vault folder and run `ck auth bootstrap`.",
            "ck auth bootstrap",
        );
    };
    let lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    assert_uncertain_mismatch(&vault.check(Mode::Quick));
    drop(lease);
    never_keyed();

    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("PRAGMA user_version = 1").unwrap();
    drop(conn);
    cortexkit_lease::protect_file(&db).unwrap();
    never_keyed();

    write_private(&db, b"this is not SQLite");
    assert_uncertain_mismatch(&vault.check(Mode::Quick));
    assert_uncertain_mismatch(&vault.check(Mode::Full));

    // A store that this user can't open says nothing about its key, either.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db, fs::Permissions::from_mode(0o000)).unwrap();
        // The superuser can read it anyway; then this repeats the check above.
        assert_uncertain_mismatch(&vault.check(Mode::Full));
    }
}

#[cfg(unix)]
#[test]
fn doctor_custody_not_current_ends_after_successful_publication() {
    use std::os::unix::fs::PermissionsExt;

    let vault = Vault::new();
    vault.seed_encrypted();
    vault.source(&scoped_source());
    vault.matching_name();
    let opened = writer(&vault.dir());
    assert!(resolver::store_in_use(&vault.dir()));
    assert_custody_findings(&vault.check(Mode::Quick), &[]);

    vault.machine(OTHER_MACHINE.as_bytes());
    let outdated = [("key_name.not_current", Severity::Warning)];
    assert_custody_findings(&vault.check(Mode::Quick), &outdated);
    let custody = resolver::Custody::read(&vault.dir(), &vault.data);
    let dir = vault.dir();
    let fleet = dir.parent().unwrap();
    fs::set_permissions(fleet, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = fs::write(fleet.join("write-probe"), b"");
    opened.refresh_key_name_record(&custody);
    fs::set_permissions(fleet, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(probe.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read(vault.custody_file("vault-key-name")).unwrap(),
        key_name_bytes(MACHINE)
    );
    assert_custody_findings(&vault.check(Mode::Quick), &outdated);

    opened.refresh_key_name_record(&custody);
    assert_eq!(
        fs::read(vault.custody_file("vault-key-name")).unwrap(),
        key_name_bytes(OTHER_MACHINE)
    );
    assert_custody_findings(&vault.check(Mode::Quick), &[]);
}

#[test]
fn a_cause_is_added_only_for_a_reader_that_asked_for_it() {
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use serde_json::{json, Value};
    let vault = Vault::new();
    vault.seed_encrypted();
    fs::remove_file(vault.key_file()).unwrap();
    let read = |reads: &str| {
        let output = dev_command(ckdev_binary(PROGRAM))
            .args(["doctor", "check", "--json"])
            .env_remove("CK_MASTER_KEY_PATH")
            .env("XDG_DATA_HOME", &vault.data)
            .env("XDG_CONFIG_HOME", vault.root.join("config"))
            .env("XDG_STATE_HOME", vault.root.join("state"))
            .env("CORTEXKIT_DOCTOR_READS", reads)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let old = read("finding-extras/v1");
    let mut current = read("finding-extras/v1,causes/v1");
    assert_eq!(old["findings"][0]["id"], "key.missing");
    assert!(old["findings"][0].get("causes").is_none());
    let facts = current["findings"][0]
        .as_object_mut()
        .unwrap()
        .remove("causes");
    assert_eq!(
        facts,
        Some(json!([{"code":"key_file_missing", "group":"vault_locked"}]))
    );
    assert_eq!(old, current);
}

#[test]
fn a_missing_key_names_the_same_way_back_as_the_vaults_health() {
    let vault = Vault::new();
    vault.seed_encrypted();
    assert!(vault.check(Mode::Quick).findings().is_empty());
    let key_file = vault.key_file();
    fs::remove_file(&key_file).unwrap();
    let before = snapshot(&vault.dir());
    for mode in [Mode::Quick, Mode::Full] {
        let output = vault.check(mode);
        let finding = get(&output, "key.missing", Severity::Error);
        // The report may be sent away, so the file is named as a path, which can be hidden.
        assert_eq!(
            finding.summary(),
            "The vault's key file can't be found or doesn't fit this vault. Put it back."
        );
        assert!(matches!(finding.evidence()[0].value(),
            EvidenceValue::Path { path, .. } if Path::new(path) == key_file));
        assert_eq!(output.findings().len(), 1);
    }
    assert!(snapshot(&vault.dir()) == before, "doctor changed the vault");

    // A vault that holds its lease has its key, whatever this session can see.
    let _lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    let output = vault.check(Mode::Quick);
    get(&output, "store.in_use", Severity::Info);
    assert_eq!(output.findings().len(), 1);
}

#[test]
fn store_newer_than_program_uses_namespace_and_not_header_version() {
    let vault = Vault::new();
    let conn = vault.seed();
    let future = newest_migration_version() + 1;
    conn.execute(
        "INSERT INTO cortexkit_schema_version VALUES ('other', ?1, 0)",
        [future],
    )
    .unwrap();
    drop(conn);
    assert!(vault.check(Mode::Quick).findings().is_empty());
    let conn = Connection::open(vault.dir().join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO cortexkit_schema_version VALUES ('credentials', ?1, 0)",
        [future],
    )
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "store.newer_than_program", Severity::Error);
    assert_eq!(finding.summary(), "The Credential Vault's store was upgraded by a newer build, so this build won't start on it. Run `ck upgrade` to install the newest release.");
    assert_eq!(
        finding.evidence()[0].value(),
        &EvidenceValue::Count(u64::from(future))
    );
    assert_eq!(
        finding.evidence()[1].value(),
        &EvidenceValue::Count(u64::from(newest_migration_version()))
    );
}

#[test]
fn store_in_use_skips_a_running_vault_even_if_only_its_writer_lease_is_held() {
    let vault = Vault::new();
    vault.seed_encrypted();
    let assert_skipped = || {
        for mode in [Mode::Quick, Mode::Full] {
            let output = vault.check(mode);
            let finding = get(&output, "store.in_use", Severity::Info);
            assert_eq!(
                finding.summary(),
                "The store is in use, so it wasn't checked."
            );
            assert_eq!(output.findings().len(), 1);
        }
    };

    let store = writer(&vault.dir());
    write_login(&store);
    assert_skipped();
    drop(store);

    // At startup the writer can hold its lease before SQLite opens the database.
    assert!(!vault.dir().join("store.db-wal").exists());
    assert!(!vault.dir().join("store.db-shm").exists());
    let lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    assert_skipped();
    drop(lease);
    assert_affected_login(&vault.check(Mode::Quick));
}

#[test]
fn login_needs_reauth_maps_real_provider_and_id_without_exposing_key_rows() {
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute_batch(
        "INSERT INTO credentials VALUES
        ('oauth:anthropic:work', 'needs_reauth', 'anthropic'),
        ('antigravity:google:personal', 'needs_reauth', 'antigravity'),
        ('apikey:openai:work', 'needs_reauth', ''),
        ('chatgpt:openai:work', 'needs_reauth', 'openai'),
        ('oauth:anthropic:ignored', 'active', 'anthropic'),
        ('kem:local', 'needs_reauth', ''),
        ('signing:local', 'needs_reauth', '');",
    )
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "login.needs_reauth", Severity::Warning);
    let entries: Vec<_> = finding
        .evidence()
        .iter()
        .map(|e| (e.name(), e.value().clone()))
        .collect();
    assert_eq!(entries, [
        ("command_1", EvidenceValue::Ref("ck auth login --provider antigravity --id antigravity:google:personal --replace".into())),
        ("command_2", EvidenceValue::Ref("ck auth login --provider openai --id apikey:openai:work --replace".into())),
        ("command_3", EvidenceValue::Ref("ck auth login --provider openai --id chatgpt:openai:work --replace".into())),
        ("command_4", EvidenceValue::Ref("ck auth login --provider anthropic --id oauth:anthropic:work --replace".into())),
    ]);
    assert_eq!(
        finding.summary(),
        "Some sign-ins need signing in again. Run the command shown for each."
    );
}

/// Such an id would name the wrong provider, and the command would replace the login with one
/// of that provider. A store that a vault hasn't upgraded yet can't tell, so it says as little.
#[test]
fn login_needs_reauth_shows_no_command_when_the_id_does_not_tell_whose_login_it_is() {
    let detail =
        Some("Where no command is shown, run ck auth usable. It says how to sign in again.");
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute_batch(
        "INSERT INTO credentials VALUES
        ('oauth:digitalocean:work', 'needs_reauth', 'devin'),
        ('oauth:xai', 'needs_reauth', 'xai');
        INSERT INTO refresh_intent VALUES ('oauth:digitalocean:work');",
    )
    .unwrap();
    // Doctor reads nothing from a store that a program has open without the vault's lease.
    drop(conn);
    let evidence = |id: &str| {
        let output = vault.check(Mode::Quick);
        let finding = get(&output, id, Severity::Warning);
        assert_eq!(finding.detail(), detail);
        let found = finding.evidence().iter();
        found
            .map(|e| (e.name().to_owned(), e.value().clone()))
            .collect::<Vec<_>>()
    };
    let id = |n: usize, id: &str| (format!("login_{n}"), EvidenceValue::Ref(id.into()));
    let xai = "ck auth login --provider xai --id oauth:xai --replace";
    assert_eq!(
        evidence("login.needs_reauth"),
        [
            id(1, "oauth:digitalocean:work"),
            ("command_2".to_owned(), EvidenceValue::Ref(xai.into())),
        ]
    );
    assert_eq!(
        evidence("refresh.intent_left"),
        [id(1, "oauth:digitalocean:work")]
    );

    let conn = Connection::open(vault.dir().join("store.db")).unwrap();
    conn.execute_batch("ALTER TABLE credentials DROP COLUMN refresh_adapter")
        .unwrap();
    drop(conn);
    assert_eq!(
        evidence("login.needs_reauth"),
        [id(1, "oauth:digitalocean:work"), id(2, "oauth:xai")]
    );
}

#[test]
fn login_needs_reauth_bounds_evidence_and_quotes_labels() {
    let vault = Vault::new();
    let conn = vault.seed();
    for i in 0..15 {
        conn.execute(
            "INSERT INTO credentials VALUES (?1, 'needs_reauth', 'anthropic')",
            [format!("oauth:anthropic:work {i:02}")],
        )
        .unwrap();
    }
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "login.needs_reauth", Severity::Warning);
    assert_eq!(finding.evidence().len(), 15);
    assert_eq!(
        finding.evidence()[0].value(),
        &EvidenceValue::Ref(
            "ck auth login --provider anthropic --id 'oauth:anthropic:work 00' --replace".into()
        )
    );

    let conn = Connection::open(vault.dir().join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO credentials VALUES ('oauth:anthropic:work 15', 'needs_reauth', 'anthropic')",
        [],
    )
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "login.needs_reauth", Severity::Warning);
    assert_eq!(finding.evidence().len(), 16);
    assert_eq!(finding.evidence()[15].name(), "more");
    assert_eq!(finding.evidence()[15].value(), &EvidenceValue::Count(1));
}

/// A Devin login can't be renewed, and the vault knows when its token ends. After that time
/// the person has to sign in again, although the stored state is still `active`. A one-year
/// Claude token is served until Anthropic refuses it, so its end alone asks for nothing.
#[test]
fn a_login_that_is_over_at_its_known_end_needs_a_new_sign_in() {
    let vault = Vault::new();
    let conn = vault.seed();
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = now.unwrap().as_millis() as i64;
    conn.execute_batch(&format!(
        "ALTER TABLE credentials ADD COLUMN incarnation TEXT DEFAULT 'a';
         ALTER TABLE credentials ADD COLUMN record_version INTEGER DEFAULT 1;
         CREATE TABLE credential_token_ends (credential_id TEXT, incarnation TEXT,
           record_version INTEGER, ends_at_ms INTEGER);
         INSERT INTO credentials (credential_id, state, refresh_adapter) VALUES
           ('oauth:devin:over', 'active', 'devin'), ('oauth:devin:good', 'active', 'devin'),
           ('oauth:devin:renewed', 'active', 'devin'), ('oauth:anthropic:work', 'active', 'devin'),
           ('oauth:anthropic:year', 'active', 'anthropic'), ('apikey:exa', 'active', '');
         INSERT INTO credential_token_ends VALUES ('oauth:devin:over', 'a', 1, {now}),
           ('oauth:devin:good', 'a', 1, {later}), ('oauth:devin:renewed', 'a', 0, {now}),
           ('oauth:anthropic:work', 'a', 1, {now}), ('oauth:anthropic:year', 'a', 1, {now}),
           ('apikey:exa', 'a', 1, {now});",
        later = now + 3_600_000,
    ))
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "login.needs_reauth", Severity::Warning);
    let values: Vec<_> = finding.evidence().iter().map(|e| e.value()).collect();
    let command = "ck auth login --provider devin --id oauth:devin:over --replace";
    // The first id names another provider than the login is from, so it gets no command.
    let expected = ["oauth:anthropic:work", command].map(|text| EvidenceValue::Ref(text.into()));
    assert_eq!(values, expected.iter().collect::<Vec<_>>());
}

#[test]
fn shared_logins_that_this_version_can_not_read_are_named() {
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute_batch(
        "CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT, updated_at_ms INTEGER);
         CREATE TABLE hub_login_homes (home_member TEXT PRIMARY KEY, generation INTEGER,
           pairing_id TEXT, skipped_ids_json TEXT, reapply INTEGER);
         INSERT INTO hub_login_homes VALUES ('home', 7, 'pair', '[]', 0), ('gone', 7, NULL, '[]', 0),
           ('newer', 8, 'pair', '[]', 0);
         INSERT INTO settings VALUES ('hub_logins.unread',
           '{\"home\":{\"generation\":7,\"ids\":[\"oauth:openai:work\"]},
             \"gone\":{\"generation\":7,\"ids\":[\"oauth:gone\"]},
             \"newer\":{\"generation\":7,\"ids\":[\"oauth:newer\"]}}', 0);",
    )
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "login.shared_unread", Severity::Warning);
    let evidence: Vec<_> = finding
        .evidence()
        .iter()
        .map(|entry| (entry.name(), entry.value()))
        .collect();
    let id = EvidenceValue::Ref("oauth:openai:work".into());
    assert_eq!(evidence, [("login_1", &id)]);

    // With login sharing off, a later version of the vault wouldn't take these logins either.
    let conn = Connection::open(vault.dir().join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO settings VALUES ('federation.login_sharing', 'false', 0)",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(vault.check(Mode::Quick).findings().is_empty());
}

#[test]
fn refresh_intent_left_lists_the_real_login_command() {
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute_batch(
        "INSERT INTO credentials VALUES ('oauth:anthropic:stalled', 'active', 'anthropic');
         INSERT INTO refresh_intent VALUES ('oauth:anthropic:stalled');",
    )
    .unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "refresh.intent_left", Severity::Warning);
    assert_eq!(finding.summary(), "A sign-in was being renewed when the vault stopped, so it will need signing in again. Run the command shown.");
    assert_eq!(finding.evidence()[0].name(), "command_1");
    assert_eq!(
        finding.evidence()[0].value(),
        &EvidenceValue::Ref(
            "ck auth login --provider anthropic --id oauth:anthropic:stalled --replace".into()
        )
    );
}

#[test]
fn store_corrupt_rows_points_to_replacement_in_place() {
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute_batch("INSERT INTO credentials VALUES ('apikey:openai', 'corrupt', NULL), ('oauth:anthropic', 'active', 'anthropic')").unwrap();
    drop(conn);
    let output = vault.check(Mode::Quick);
    let finding = get(&output, "store.corrupt_rows", Severity::Warning);
    assert_eq!(finding.summary(), "Some saved keys or sign-ins can't be read. Sign in again, replace a signing key with `ck auth mint-signing-key --replace`, or replace an API key with `ck auth put --replace`.");
    assert_eq!(
        finding.evidence()[0].value(),
        &EvidenceValue::Ref("apikey:openai".into())
    );
}

/// SQLite refuses a no-follow open when any folder above the store is a link,
/// and macOS reaches its temporary folders through one. A data home behind a
/// linked folder must still be read, with nothing to report in either mode.
#[cfg(unix)]
#[test]
fn data_home_behind_a_linked_folder_is_read() {
    let vault = Vault::new();
    let real = vault.root.join("real");
    fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink(&real, vault.root.join("linked")).unwrap();
    let data = vault.root.join("linked").join("data ? #");
    drop(seed(&data).unwrap());
    let config = vault.root.join("config");
    fs::create_dir_all(&config).unwrap();
    for (label, mode) in [("quick", Mode::Quick), ("full", Mode::Full)] {
        let output = runner::check(
            PROGRAM,
            mode,
            &runner::Options::new()
                .with_data_home(&data)
                .with_config_home(&config),
        )
        .unwrap();
        assert!(
            output.findings().is_empty(),
            "{label} check reported findings"
        );
    }
}

#[test]
fn store_quick_check_reports_a_damaged_page_with_leftover_wal_only_in_full_mode() {
    let vault = Vault::new();
    vault.seed_encrypted();
    let conn = Connection::open(vault.dir().join("store.db")).unwrap();
    conn.execute_batch("CREATE TABLE damaged_page (value TEXT)")
        .unwrap();
    let page: u32 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'damaged_page'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let size: u32 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    drop(conn);
    assert!(vault.check(Mode::Full).findings().is_empty());
    vault.commit_wal_then_crash();

    // Damage a page the WAL-only credential write did not touch.
    let mut store = fs::OpenOptions::new()
        .write(true)
        .open(vault.dir().join("store.db"))
        .unwrap();
    store
        .seek(SeekFrom::Start(u64::from(page - 1) * u64::from(size)))
        .unwrap();
    store.write_all(&[0]).unwrap();
    drop(store);
    let quick = vault.check(Mode::Quick);
    assert_affected_login(&quick);
    assert_eq!(quick.findings().len(), 1);
    let output = vault.check(Mode::Full);
    assert_affected_login(&output);
    let finding = get(&output, "store.corrupt", Severity::Error);
    assert_eq!(finding.summary(), "The Credential Vault's store failed its integrity check. Send a doctor report before changing anything, so no key is lost.");
    assert_eq!(finding.commands(), ["ck module stop claustrum"]);
    assert!(finding
        .detail()
        .unwrap()
        .contains("does not repair damaged data"));
}

fn assert_affected_login(output: &CheckOutput) {
    let finding = get(output, "login.needs_reauth", Severity::Warning);
    assert_eq!(
        finding.evidence()[0].value(),
        &EvidenceValue::Ref(
            "ck auth login --provider openai --id apikey:openai:wal-test --replace".into()
        )
    );
}

#[test]
fn stopped_vault_with_both_leftover_sidecars_reads_the_wal_only_login() {
    let vault = Vault::new();
    vault.seed_encrypted();
    vault.commit_wal_then_crash();
    for mode in [Mode::Quick, Mode::Full] {
        let output = vault.check(mode);
        assert_affected_login(&output);
        assert_eq!(output.findings().len(), 1);
    }
}

#[test]
fn stopped_vault_with_wal_but_no_shm_reports_why_it_was_not_checked() {
    let vault = Vault::new();
    vault.seed_encrypted();
    vault.commit_wal_then_crash();
    fs::remove_file(vault.dir().join("store.db-shm")).unwrap();
    let before = snapshot(&vault.dir());
    let output = vault.check(Mode::Full);
    let finding = get(&output, "store.not_checked", Severity::Info);
    assert_eq!(finding.summary(), "The store's newest changes can't be read without changing its files, so it wasn't checked.");
    assert_eq!(output.findings().len(), 1);
    assert!(
        snapshot(&vault.dir()) == before,
        "doctor changed files beside the store"
    );
}

fn filenames(path: &Path) -> Vec<OsString> {
    let mut files: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    files.sort();
    files
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    folder_modified: SystemTime,
    files: Vec<(OsString, SystemTime, Vec<u8>)>,
}

fn snapshot(dir: &Path) -> Snapshot {
    Snapshot {
        // A temporary file that is created and then removed changes the folder too.
        folder_modified: fs::metadata(dir).unwrap().modified().unwrap(),
        files: filenames(dir)
            .into_iter()
            .map(|name| {
                let path = dir.join(&name);
                (
                    name,
                    fs::metadata(&path).unwrap().modified().unwrap(),
                    fs::read(&path).unwrap(),
                )
            })
            .collect(),
    }
}

#[test]
fn copied_vault_recovery_checks_piped_words_even_if_the_key_is_already_available() {
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use credentials_core::recovery::{
        encode_words, generate_recovery_key, RecoveryChange, RecoveryChangeActor,
    };
    use std::process::Stdio;

    let vault = Vault::new();
    vault.seed_encrypted();
    let key = generate_recovery_key().unwrap();
    let db = open_sqlite(&descriptor(&vault.dir())).unwrap();
    let store = EncryptedStore::open(db, fixture_key()).unwrap();
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store.publish_recovery_wrap(&vault.dir(), &key).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);

    // Both attempts must leave the database, recovery files and existing key
    // untouched. The test vault uses a key file, not the system key store.
    let unchanged = || {
        (
            snapshot(&vault.dir().join("recovery")),
            fs::read(vault.dir().join("store.db")).unwrap(),
            fs::read(vault.dir().join("key-source")).unwrap(),
            fs::read(vault.key_file()).unwrap(),
        )
    };
    let before = unchanged();
    let wrong = generate_recovery_key().unwrap();
    for (input, expected) in [(&wrong, 13), (&key, 0)] {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        let mut child = command
            .env("XDG_DATA_HOME", &vault.data)
            .args(["recover", "--words-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(encode_words(input).expose().as_bytes())
            .unwrap();
        pipe.write_all(b"\r\n").unwrap();
        drop(pipe);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(expected));
        if expected == 13 {
            assert!(output.stdout.is_empty());
            assert!(output.stderr == b"refused: recovery_input_invalid\n");
        } else {
            assert!(output.stderr.is_empty());
            assert!(
                output.stdout
                    == format!("already_recovered {}\n", fixture_key().key_id().to_hex())
                        .as_bytes()
            );
        }
        assert!(unchanged() == before);
    }
}

#[test]
fn copied_vault_check_reads_the_stopped_store_and_never_guesses() {
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use credentials_core::recovery::{generate_recovery_key, write_wrap_file};
    use serde_json::{json, Value};

    let vault = Vault::new();
    let run = |args: &[&str]| {
        let mut command = dev_command(ckdev_binary(PROGRAM));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .env("XDG_DATA_HOME", &vault.data)
            .args(args)
            .output()
            .unwrap()
    };
    let args = ["copied", "--check", "--json"];
    let absent = run(&args);
    assert_eq!(absent.status.code(), Some(1));
    assert!(absent.stdout.is_empty());
    assert!(!vault.dir().exists());

    vault.seed_encrypted();
    let check = |expected: Value| {
        let before = snapshot(&vault.dir());
        let output = run(&args);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            expected
        );
        assert!(snapshot(&vault.dir()) == before);
    };
    check(json!({"opens": true}));
    let mixed = run(&["copied", "--check", "--json", "--subc", "file"]);
    assert_eq!(mixed.status.code(), Some(2));
    assert!(mixed.stdout.is_empty());
    vault.commit_wal_then_crash();
    check(json!({"opens": true}));
    fs::remove_file(vault.key_file()).unwrap();
    check(json!({"opens": false, "reason": "key_missing", "ways": []}));

    // A matching recovery file is a way to try, not proof that the vault opens.
    let lease = acquire_store_lease(&descriptor(&vault.dir())).unwrap();
    write_wrap_file(
        &vault.dir(),
        &generate_recovery_key().unwrap(),
        &fixture_key(),
    )
    .unwrap();
    drop(lease);
    let recovery = vault.dir().join("recovery");
    let before = snapshot(&recovery);
    let locked = run(&args);
    assert!(locked.status.success(), "{locked:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&locked.stdout).unwrap(),
        json!({"opens": false, "reason": "key_missing", "ways": ["recovery_key"]})
    );
    assert!(snapshot(&recovery) == before);

    fs::write(vault.dir().join("key-source"), b"malformed").unwrap();
    let unknown = run(&args);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());
}

#[test]
fn doctor_check_leaves_files_unchanged_with_leftover_wal_and_shm() {
    let vault = Vault::new();
    vault.seed_encrypted();
    vault.commit_wal_then_crash();
    let before = snapshot(&vault.dir());
    for mode in [Mode::Quick, Mode::Full] {
        let output = vault.check(mode);
        assert_affected_login(&output);
        assert!(
            snapshot(&vault.dir()) == before,
            "doctor changed files beside the store"
        );
    }
}

#[test]
fn doctor_check_creates_no_files_in_stopped_wal_store() {
    let vault = Vault::new();
    let conn = vault.seed();
    conn.execute(
        "INSERT INTO credentials VALUES ('oauth:anthropic:work', 'needs_reauth', 'anthropic')",
        [],
    )
    .unwrap();
    drop(conn);
    let before = filenames(&vault.dir());
    assert_eq!(before, ["key-source", "store.db"]);
    for mode in [Mode::Quick, Mode::Full] {
        let output = vault.check(mode);
        // A finding from SQLite proves the check did not simply skip the store.
        get(&output, "login.needs_reauth", Severity::Warning);
        assert_eq!(filenames(&vault.dir()), before);
    }
}

/// The command that writes `doctor-manifest.json`, printed when the committed file is stale.
const REGENERATE_MANIFEST: &str =
    "cargo install cortexkit-log-manifest --version 0.3.5 --locked && \
    cortexkit-log-manifest --crate crates/claustrum-daemon --crate crates/claustrum-model \
    --crate crates/claustrum-outbound --crate crates/claustrum-providers \
    --crate crates/credentials-core --crate crates/recovery-file \
    --out crates/credentials-module/doctor-manifest.json --module-id claustrum \
    --repository https://github.com/cortexkit/claustrum --log-glob 'logs/claustrum.*.log'";

// The doctor scan matches log lines against the templates in the committed manifest,
// so a log line added or reworded without regenerating it goes unrecognised in the
// field. Generating the manifest here with the same library and metadata as the
// command above, and comparing bytes, refuses that stale file in every test run.
#[test]
fn doctor_manifest_matches_the_log_templates_in_source() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let metadata = cortexkit_log_manifest::ManifestMetadata::new(
        cortexkit_doctor::ModuleId::new("claustrum").unwrap(),
        "https://github.com/cortexkit/claustrum",
        vec![cortexkit_doctor::LogSource::new("logs/claustrum.*.log").unwrap()],
    );
    // The daemon writes the lines of every crate that is part of it, so a new crate counts
    // unless it is named here. The command writes no log, the client library is part of other
    // programs, and this crate only starts the two programs.
    let elsewhere = ["claustrum-cli", "claustrum-client", "credentials-module"];
    let mut sources: Vec<_> = fs::read_dir(crate_dir.join(".."))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().join("Cargo.toml").is_file())
        .filter(|entry| !elsewhere.iter().any(|name| entry.file_name() == *name))
        .map(|entry| entry.path())
        .collect();
    sources.sort();
    for source in &sources {
        let name = source.file_name().unwrap().to_str().unwrap();
        assert!(
            REGENERATE_MANIFEST.contains(&format!("--crate crates/{name} ")),
            "{name} is missing in the command that writes the manifest"
        );
    }
    let (manifest, _skipped_sites) = cortexkit_log_manifest::generate_many(&sources, &metadata)
        .unwrap_or_else(|err| panic!("generating the doctor manifest failed: {err}"));
    let generated = manifest.to_canonical_bytes().unwrap();
    let committed = fs::read(crate_dir.join("doctor-manifest.json")).unwrap();
    // A line without a `target:` is recorded under its crate's name. These names are public:
    // the daemon's own module paths begin with `ck_claustrum::`, whatever its crate is called.
    assert!(
        !String::from_utf8_lossy(&generated).contains("\"target\":\"claustrum_"),
        "a daemon log line has no explicit target: \"ck_claustrum::<module>\""
    );
    assert!(
        committed == generated,
        "crates/credentials-module/doctor-manifest.json does not match the log call sites \
         in the source ({} committed bytes, {} generated). Regenerate it from the \
         repository root and commit the result:\n\n    {REGENERATE_MANIFEST}\n",
        committed.len(),
        generated.len(),
    );
}

struct DoctorAdapter;

impl Adapter for DoctorAdapter {
    fn program(&self) -> &Path {
        Path::new(PROGRAM)
    }

    fn seed(&mut self, data: &Path, _: &Path) -> io::Result<()> {
        let conn = seed(data)?;
        conn.execute(
            "INSERT INTO credentials VALUES ('oauth:anthropic:work', 'needs_reauth', 'anthropic')",
            [],
        )
        .map_err(io::Error::other)?;
        Ok(())
    }
}

#[test]
fn doctor_v1_conformance() {
    let results = cortexkit_doctor_conformance::run(&mut DoctorAdapter);
    for rule in &results {
        println!("{}: {:?}", rule.name, rule.outcome);
        if rule.name.starts_with("fix.") {
            // None of the vault's findings advertises an automatic fix.
            assert!(
                matches!(rule.outcome, Outcome::Skipped { .. }),
                "{}: {:?}",
                rule.name,
                rule.outcome
            );
        } else {
            assert_eq!(rule.outcome, Outcome::Passed, "{}", rule.name);
        }
    }
}
