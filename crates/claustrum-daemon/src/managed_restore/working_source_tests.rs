use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use cortexkit_restore::{
    answer::AnswerResult,
    call::Call,
    folder::{Computer, FolderEntry, Handoff, DOCUMENT_NAME},
    run::Phase,
};
use credentials_core::{
    recovery::{
        lock_entry::LockEntry,
        lock_file::{seal_lock_file, seal_lock_file_with_id_for_test},
        seal_wrap_file,
    },
    store::{newest_migration_version, EncryptedStore, RestoreSourceError},
    test_support::{open_ready_sqlite, TestTempDir},
    CredentialKind, MasterKey, VaultRecord,
};
use sha2::{Digest, Sha256};
use subc_os::create_private_directory_exclusive;

use super::*;
use crate::managed_restore::{
    call::ManagedCall,
    handoff::VerifiedHandoff,
    plan::{AdmittedPlan, BackupSelection, RECOVERY_ENTRY, STORE_ENTRY},
    scratch::with_verified_copy,
    step::VerifiedStep,
    test_support::{running_reply, TestDestination, BACKUP_DEVICE, COMMIT_HASH, MANIFEST_ID, RUN},
};

const STORE: &str = "prepared-database";
const STORE_FILE: &str = "synthetic-source.sqlite";
const WRAPS: &str = "prepared-keys";
const INHERITED_EPOCH: i64 = 20_000;

fn source_key() -> MasterKey {
    MasterKey::from_bytes([61; 32])
}

fn foreign_key() -> MasterKey {
    MasterKey::from_bytes([62; 32])
}

fn wrap_name(key: &MasterKey) -> String {
    format!("master-key.{}.wrapped", key.key_id().to_hex())
}

struct Fixture {
    _root: TestTempDir,
    prepared: PathBuf,
    scratch: PathBuf,
    live: TestDestination,
    recovery_key: RecoveryKey,
}

impl Fixture {
    fn new() -> Self {
        Self::with_seed(|_| ())
    }

    fn with_seed(seed: impl FnOnce(&EncryptedStore)) -> Self {
        let root = TestTempDir::new("managed-restore-working-source");
        let prepared = root.join("prepared");
        let scratch = root.join("scratch");
        create_private_directory_exclusive(&prepared).unwrap();
        create_private_directory_exclusive(&scratch).unwrap();
        fs::create_dir(prepared.join(STORE)).unwrap();
        fs::create_dir(prepared.join(WRAPS)).unwrap();

        let seed_path = root.join("seed.db");
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: seed_path.to_str().unwrap().into(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        let store = EncryptedStore::open(sqlite, source_key()).unwrap();
        seed(&store);
        drop(store);
        rusqlite::Connection::open(&seed_path)
            .unwrap()
            .execute("UPDATE cortexkit_fence SET epoch = ?1", [INHERITED_EPOCH])
            .unwrap();
        fs::copy(seed_path, prepared.join(STORE).join(STORE_FILE)).unwrap();

        Self {
            _root: root,
            prepared,
            scratch,
            live: TestDestination::new("working-source-live"),
            recovery_key: RecoveryKey::new([63; 32]),
        }
    }

    fn database(&self) -> PathBuf {
        self.prepared.join(STORE).join(STORE_FILE)
    }

    fn write_wrap(&self, name_key: &MasterKey, wrapped_key: &MasterKey) -> PathBuf {
        let path = self.prepared.join(WRAPS).join(wrap_name(name_key));
        fs::write(
            &path,
            seal_wrap_file(&self.recovery_key, wrapped_key).unwrap(),
        )
        .unwrap();
        path
    }

    fn write_lock(&self, advertised_id: Option<[u8; 16]>) {
        let account = "01K00000000000000000000080";
        let entry = LockEntry::build(account, &self.recovery_key, None, None)
            .unwrap()
            .validate(account)
            .unwrap();
        let master = source_key();
        let bytes = match advertised_id {
            Some(id) => seal_lock_file_with_id_for_test(&entry, &master, id),
            None => seal_lock_file(&entry, &master),
        }
        .unwrap();
        let path = self
            .prepared
            .join(WRAPS)
            .join(format!("master-key.{}.locked", master.key_id().to_hex()));
        fs::write(path, bytes).unwrap();
    }

    fn visit<T>(
        &self,
        visit: impl FnOnce(&VerifiedCopy, &Destination<'_>, &RestoreRunContext) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let entries = vec![
            entry(&self.prepared, STORE_ENTRY, STORE, "store.db", "file"),
            entry(&self.prepared, RECOVERY_ENTRY, WRAPS, "recovery", "folder"),
        ];
        Handoff::new(MODULE_ID, entries)
            .with_restore_run(RUN)
            .with_computer(Computer {
                machine_id: Some("synthetic-lost-machine".into()),
                ..Computer::default()
            })
            .write(&self.prepared)
            .unwrap();

        let destination = self.live.destination();
        let parsed =
            Call::parse([self.prepared.to_str().unwrap(), "--check", "--run", RUN]).unwrap();
        let call = ManagedCall::try_from(&parsed).unwrap();
        let mut reply = running_reply(Phase::Check, &self.prepared, &destination);
        let document = fs::read(self.prepared.join(DOCUMENT_NAME)).unwrap();
        reply.step.as_mut().unwrap().document_sha256 =
            Some(format!("{:x}", Sha256::digest(document)));
        let bytes = serde_json::to_vec(&reply).unwrap();
        let step = VerifiedStep::read(&call, &destination, Some(&bytes)).unwrap();
        let selection = BackupSelection::new(BACKUP_DEVICE, MANIFEST_ID, COMMIT_HASH);
        let plan = AdmittedPlan::admit(&step, &selection).unwrap();
        let handoff = VerifiedHandoff::open(&plan).unwrap();
        let (result, cleanup_failed) = with_verified_copy(Some(&self.scratch), &handoff, |copy| {
            visit(copy, &destination, plan.context())
        });
        assert!(!cleanup_failed);
        assert!(fs::read_dir(&self.scratch).unwrap().next().is_none());
        result
    }
}

fn entry(base: &Path, id: &str, folder: &str, target: &str, kind: &str) -> FolderEntry {
    let files = fs::read_dir(base.join(folder))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| (entry.file_name().into_string().unwrap(), entry.path()))
        .collect::<BTreeMap<_, _>>();
    let mut listing = Sha256::new();
    for (name, path) in files {
        let bytes = fs::read(path).unwrap();
        listing.update(format!("{:x}  {name}\n", Sha256::digest(bytes)));
    }
    FolderEntry {
        to: Some(target.into()),
        to_is: Some(kind.into()),
        digest: Some(format!("{:x}", listing.finalize())),
        ..FolderEntry::new(id, folder)
    }
}

fn fence_epoch(path: &Path) -> i64 {
    open_store_read_only(path)
        .unwrap()
        .query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM cortexkit_fence",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn core_uses_the_copied_wrap_and_resets_only_the_working_fence() {
    let fixture = Fixture::new();
    let wrap = fixture.write_wrap(&source_key(), &source_key());
    let original_db = fs::read(fixture.database()).unwrap();
    let original_wrap = fs::read(&wrap).unwrap();
    let writes = fixture.live.destination().store().subscribe_writes();
    fixture
        .visit(|copy, destination, context| {
            let source = WorkingSource::prepare(copy)?;
            assert!(copy.database() != fixture.database());
            assert_eq!(fence_epoch(copy.database()), INHERITED_EPOCH);
            let report = source.restore(
                destination,
                &fixture.recovery_key,
                context,
                RestoreMode::Check,
            )?;
            assert!(!report.replay);
            assert_ne!(fence_epoch(copy.database()), INHERITED_EPOCH);
            Ok(())
        })
        .unwrap();
    assert!(fs::read(fixture.database()).unwrap() == original_db);
    assert!(fs::read(wrap).unwrap() == original_wrap);
    assert!(!writes.has_changed().unwrap());
}

fn assert_source_error(
    fixture: &Fixture,
    recovery_key: &RecoveryKey,
    expected: RestoreSourceError,
    code: &str,
) {
    let refusal = fixture.visit(|copy, destination, context| {
        let source = WorkingSource::prepare(copy)?;
        if matches!(
            expected,
            RestoreSourceError::SchemaTooNew | RestoreSourceError::DatabaseDamaged
        ) {
            assert!(matches!(source.wrap, WrapRead::Absent));
        }
        let actual = source.restore(destination, recovery_key, context, RestoreMode::Check);
        assert_eq!(actual.as_ref().err(), Some(&RestoreError::Source(expected)));
        actual.map_err(Refusal::from)
    });
    assert_refused(fixture, refusal.unwrap_err(), code);
}

fn assert_refused(fixture: &Fixture, refusal: Refusal, code: &str) {
    let debug = format!("{refusal:?}");
    let answer = refusal.into_answer();
    assert_eq!(answer.result, AnswerResult::Refused);
    let mut wire = Vec::new();
    assert_eq!(answer.write_to(&mut wire).unwrap(), 1);
    let wire = String::from_utf8(wire).unwrap();
    let response: serde_json::Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(response["code"], code);
    assert!(response.get("todo").is_none());
    for text in [
        fixture.prepared.to_str().unwrap(),
        fixture.scratch.to_str().unwrap(),
        &source_key().key_id().to_hex(),
        &foreign_key().key_id().to_hex(),
        STORE_FILE,
        RUN,
    ] {
        assert!(!wire.contains(text) && !debug.contains(text));
    }
}

#[test]
fn a_wrap_only_at_another_id_is_absent() {
    let fixture = Fixture::new();
    fixture.write_wrap(&foreign_key(), &foreign_key());
    assert_source_error(
        &fixture,
        &fixture.recovery_key,
        RestoreSourceError::WrapAbsent,
        "folder_unreadable",
    );
}

#[test]
fn a_wrap_at_the_recorded_id_rejects_the_wrong_recovery_key() {
    let fixture = Fixture::new();
    fixture.write_wrap(&source_key(), &source_key());
    assert_source_error(
        &fixture,
        &RecoveryKey::new([64; 32]),
        RestoreSourceError::WrongRecoveryKey,
        "recovery_key_wrong",
    );
}

#[test]
fn an_authenticated_wrap_named_for_the_wrong_key_is_stale() {
    let fixture = Fixture::new();
    fixture.write_wrap(&source_key(), &foreign_key());
    assert_source_error(
        &fixture,
        &fixture.recovery_key,
        RestoreSourceError::WrapStale,
        "folder_unreadable",
    );
}

#[test]
fn managed_restore_places_an_item_from_a_lock_only_backup() {
    let item = "apikey:lock-only-source";
    let payload = b"synthetic restore payload";
    let fixture = Fixture::with_seed(|source| {
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", payload.to_vec(), None);
        source.create(item, &record).unwrap();
    });
    fixture.write_lock(None);
    fixture
        .visit(|copy, destination, context| {
            assert_ne!(destination.store().key_id(), source_key().key_id());
            let source = WorkingSource::prepare(copy)?;
            let report = source.restore(
                destination,
                &fixture.recovery_key,
                context,
                RestoreMode::Apply,
            )?;
            assert!(!report.replay);
            let restored = destination.store().get(item).unwrap();
            assert!(restored.payload.expose() == payload);
            Ok(())
        })
        .unwrap();
}

#[test]
fn managed_restore_calls_a_wrong_lock_recovery_id_stale_unless_the_own_wrap_opens() {
    let fixture = Fixture::new();
    fixture.write_lock(Some([0; 16]));
    assert_source_error(
        &fixture,
        &fixture.recovery_key,
        RestoreSourceError::WrapStale,
        "folder_unreadable",
    );

    fixture.write_wrap(&source_key(), &source_key());
    fixture
        .visit(|copy, destination, context| {
            let source = WorkingSource::prepare(copy)?;
            source.restore(
                destination,
                &fixture.recovery_key,
                context,
                RestoreMode::Check,
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn newer_schema_without_a_readable_key_id_still_requires_an_update() {
    let fixture = Fixture::new();
    let db = fixture.database();
    fs::remove_file(&db).unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch("CREATE TABLE cortexkit_schema_version (namespace TEXT, version INTEGER)")
        .unwrap();
    conn.execute(
        "INSERT INTO cortexkit_schema_version VALUES ('credentials', ?1)",
        [i64::from(newest_migration_version()) + 1],
    )
    .unwrap();
    drop(conn);

    assert_source_error(
        &fixture,
        &fixture.recovery_key,
        RestoreSourceError::SchemaTooNew,
        "update_required",
    );
}

#[test]
fn damaged_database_without_a_readable_key_id_still_reaches_core() {
    let fixture = Fixture::new();
    fs::write(fixture.database(), b"synthetic bytes, not a database").unwrap();
    assert_source_error(
        &fixture,
        &fixture.recovery_key,
        RestoreSourceError::DatabaseDamaged,
        "folder_unreadable",
    );
}

#[test]
fn unreadable_wrap_is_a_working_copy_failure() {
    let fixture = Fixture::new();
    // The verified entry may contain directories, but the exact wrap path must be a file.
    fs::create_dir(fixture.prepared.join(WRAPS).join(wrap_name(&source_key()))).unwrap();
    let result = fixture.visit(|copy, _, _| WorkingSource::prepare(copy).map(|_| ()));
    assert_refused(&fixture, result.unwrap_err(), "recovery_write_failed");
}
