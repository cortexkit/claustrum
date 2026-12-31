use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};

use cortexkit_restore::{
    answer::{read_lines, Answer, AnswerResult, CountRow},
    call::Call,
    folder::{Computer, FolderEntry, Handoff, DOCUMENT_NAME},
    manifest::How,
    plan::Plan,
    run::{Phase, RestoreRunReply, RunState, Step, OP_RESTORE_RUN},
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    record::{CredentialKind, VaultRecord},
    recovery::{seal_wrap_file, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    store::{EncryptedStore, RestoreMode, RestoreReport},
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_os::create_private_directory_exclusive;

use super::{
    call::ManagedCall,
    check::{run, Outcome},
    destination::Destination,
    handoff::VerifiedHandoff,
    place::PlaceInputs,
    plan::{
        AdmittedPlan, BackupSelection, RECOVERY_ENTRY, SIGNED_ENVELOPES_ENTRY,
        SIGNED_PAYLOADS_ENTRY, STORE_ENTRY,
    },
    scratch::with_verified_copy,
    serve::{self, Service, Vault},
    step::VerifiedStep,
    working_source::WorkingSource,
};

pub(super) const RUN: &str = "rr_9da95001c17845e88500869270afb3ab";
pub(crate) const MACHINE: &str = "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b";
pub(crate) const ACCOUNT: &str = "synthetic-restore-account";
pub(super) const NAMESPACE: &str = "synthetic-restore-namespace";
pub(super) const BACKUP_DEVICE: &str = "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";
pub(super) const MANIFEST_ID: &str = "acacacacacacacacacacacacacacacac";
pub(super) const COMMIT_HASH: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
pub(super) const DOCUMENT_SHA256: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreEvent {
    CopyVerified,
    Callback,
    Apply,
}

#[derive(Default)]
struct RestoreControls {
    fail_scratch_removal: bool,
    events: Vec<RestoreEvent>,
    on_copy_verified: Option<Box<dyn FnOnce()>>,
}

thread_local! {
    static RESTORE_CONTROLS: RefCell<Option<RestoreControls>> = const { RefCell::new(None) };
}

pub(super) fn with_restore_controls<T>(
    fail_scratch_removal: bool,
    run: impl FnOnce() -> T,
) -> (T, Vec<RestoreEvent>) {
    with_controls(
        RestoreControls {
            fail_scratch_removal,
            ..RestoreControls::default()
        },
        run,
    )
}

pub(super) fn with_copy_verified_observer<T>(
    observer: impl FnOnce() + 'static,
    run: impl FnOnce() -> T,
) -> (T, Vec<RestoreEvent>) {
    with_controls(
        RestoreControls {
            on_copy_verified: Some(Box::new(observer)),
            ..RestoreControls::default()
        },
        run,
    )
}

fn with_controls<T>(controls: RestoreControls, run: impl FnOnce() -> T) -> (T, Vec<RestoreEvent>) {
    struct Reset(Option<RestoreControls>);
    impl Drop for Reset {
        fn drop(&mut self) {
            RESTORE_CONTROLS.set(self.0.take());
        }
    }
    let _reset = Reset(RESTORE_CONTROLS.replace(Some(controls)));
    let result = run();
    let events = RESTORE_CONTROLS.take().unwrap().events;
    (result, events)
}

pub(super) fn record_restore_event(event: RestoreEvent) {
    let observer = RESTORE_CONTROLS.with_borrow_mut(|controls| {
        let controls = controls.as_mut()?;
        let observer = if event == RestoreEvent::CopyVerified {
            controls.on_copy_verified.take()
        } else {
            None
        };
        controls.events.push(event);
        observer
    });
    // Drop the borrow before the observer runs; it may do more restore work that records events.
    if let Some(observer) = observer {
        observer();
    }
}

pub(super) fn scratch_removal_fails() -> bool {
    RESTORE_CONTROLS.with_borrow(|controls| {
        controls
            .as_ref()
            .is_some_and(|controls| controls.fail_scratch_removal)
    })
}

pub(super) struct TestDestination {
    store: std::sync::Arc<EncryptedStore>,
    descriptor: StorageDescriptor,
    root: TestTempDir,
}

impl TestDestination {
    pub(super) fn new(label: &str) -> Self {
        Self::with_key(label, MasterKey::from_bytes([37; 32]))
    }

    fn with_key(label: &str, key: MasterKey) -> Self {
        let root = TestTempDir::new(format!("managed-restore-{label}"));
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_str().unwrap().into(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, key).unwrap().into();
        Self {
            store,
            descriptor,
            root,
        }
    }

    pub(super) fn destination(&self) -> Destination<'_> {
        Destination::new(&self.store, &self.descriptor, MACHINE, ACCOUNT)
    }

    pub(super) fn share_store(&self) -> std::sync::Arc<EncryptedStore> {
        std::sync::Arc::clone(&self.store)
    }

    pub(super) fn descriptor(&self) -> &StorageDescriptor {
        &self.descriptor
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}

pub(super) fn running_reply(
    phase: Phase,
    folder: &Path,
    destination: &Destination<'_>,
) -> RestoreRunReply {
    let plan = Plan::from_value(json!({
        "schema": "cortexkit.restore-plan/v1",
        "this_computer": false,
        "lost": {"machine_id": "synthetic-lost-machine", "name": "Replacement fixture"},
        "here": {"machine_id": MACHINE},
        "joined": false,
        "backup": {
            "account_id": ACCOUNT,
            "commit_hash": COMMIT_HASH,
            "device": BACKUP_DEVICE,
            "manifest_id": MANIFEST_ID,
            "made_at_ms": 1,
        },
        "modules": [{
            "module": MODULE_ID,
            "version": "1.0.0",
            "how": "running",
            "entries": ["claustrum/store", "claustrum/recovery"],
        }],
        "secrets": {"claustrum": ["fixture."]},
    }))
    .unwrap();
    RestoreRunReply {
        op: OP_RESTORE_RUN.into(),
        run: RUN.into(),
        state: RunState::Running,
        confirmed_at_ms: Some(2),
        plan_sha256: Some(plan.canonical_digest().unwrap()),
        plan: Some(plan),
        step: Some(Step {
            module: MODULE_ID.into(),
            phase,
            folder: Some(folder.to_owned()),
            document_sha256: Some(DOCUMENT_SHA256.into()),
            storage: Some(serde_json::to_value(destination.descriptor()).unwrap()),
            ..Step::default()
        }),
        extra: Default::default(),
    }
}

pub(super) const ITEM: &str = "opaque:synthetic-restored-item";
pub(super) const OLD_MACHINE: &str = "synthetic-lost-machine";
pub(super) const INHERITED_EPOCH: i64 = 1_000_000;

pub(super) struct Fixture {
    _root: TestTempDir,
    pub(super) prepared: PathBuf,
    pub(super) scratch: PathBuf,
    pub(super) database: PathBuf,
    pub(super) wrap: PathBuf,
    pub(super) document_digest: String,
    entries: Vec<FolderEntry>,
    recovery_key: Option<RecoveryKey>,
    pub(super) live: TestDestination,
}

pub(crate) struct EarlierFixture(Fixture);

#[test]
fn restore_earlier_key_id_only_comes_from_the_verified_copy() {
    use super::check::{run_keyed, StepKey};
    use super::serve::Material;
    use credentials_core::recovery::recovery_key_id;

    let earlier_key = EarlierFixture::source_key();
    let fixture = EarlierFixture::new(Some(&earlier_key)).0;
    let database = fixture.database.clone();
    let (outcome, events) = with_copy_verified_observer(
        move || {
            let conn = Connection::open(database).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE audit_log SET payload_hash = ?1 WHERE op = 'recovery_key_created'",
                    ["ee".repeat(16)],
                )
                .unwrap(),
                1
            );
        },
        || {
            run_keyed(
                &fixture.call(Phase::Check),
                &fixture.live.destination(),
                &selection(),
                Some(&serde_json::to_vec(&fixture.reply(Phase::Check, &fixture.live)).unwrap()),
                Some(&fixture.scratch),
                StepKey::Route(Box::new(|| {
                    Ok(Some(Material {
                        key: RecoveryKey::new([42; 32]),
                        earlier: None,
                        device: BACKUP_DEVICE.into(),
                        manifest_id: MANIFEST_ID.into(),
                        commit_hash: COMMIT_HASH.into(),
                    }))
                })),
                None,
            )
            .unwrap()
        },
    );
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert_eq!(outcome.answer.code, "recovery_key_earlier");
    assert_eq!(
        outcome.earlier.unwrap().needs_key_id,
        Some(recovery_key_id(&earlier_key))
    );
}

impl EarlierFixture {
    pub(crate) fn new(listed: Option<&RecoveryKey>) -> Self {
        Self(Fixture::with_seed(false, |store| {
            seed_one_credential(store);
            if let Some(key) = listed {
                store
                    .stage_recovery_key(RecoveryChange::Created, key)
                    .unwrap();
                store
                    .confirm_recovery_key(RecoveryChangeActor::Vault)
                    .unwrap();
            }
        }))
    }

    pub(crate) fn source_key() -> RecoveryKey {
        RecoveryKey::new([63; 32])
    }

    pub(crate) fn store(&self) -> Weak<EncryptedStore> {
        Arc::downgrade(&self.0.live.store)
    }

    pub(crate) fn inspect(&self) -> Connection {
        self.0.inspect_destination()
    }

    pub(crate) fn reply(&self, phase: Phase) -> RestoreRunReply {
        let mut reply = self.0.reply(phase, &self.0.live);
        reply.step.as_mut().unwrap().undo = Some(self.0.scratch.clone());
        reply
    }

    pub(crate) async fn step(
        &self,
        routes: &Arc<crate::RouteEpochs>,
        reply: RestoreRunReply,
    ) -> (Call, Answer) {
        struct Reply(Vec<u8>);
        #[async_trait::async_trait]
        impl Service for Reply {
            async fn ask(&self, _: &str) -> Option<Vec<u8>> {
                Some(self.0.clone())
            }
        }
        let mut call = self.0.call(reply.step.as_ref().unwrap().phase);
        call.run = Some(reply.run.clone());
        let vault = Vault {
            store: self.0.live.share_store(),
            descriptor: self.0.live.descriptor().clone(),
            machine_id: MACHINE.into(),
            account_id: ACCOUNT.into(),
        };
        let key_routes = Arc::clone(routes);
        let answer = serve::run(
            routes.restore_keys().steps(),
            vault,
            call.clone(),
            Arc::new(Reply(serde_json::to_vec(&reply).unwrap())),
            move |run, reply| {
                crate::restore_key_route::material_for_step(
                    key_routes.restore_keys(),
                    ACCOUNT,
                    run,
                    reply,
                )
                .map_err(|()| super::refusal::Refusal::binding_changed())
            },
        )
        .await
        .unwrap();
        (call, answer)
    }

    pub(crate) fn reopen(&mut self, remove_source: bool) {
        if remove_source {
            self.0.remove_copy_inputs();
        }
        let live = std::mem::replace(&mut self.0.live, TestDestination::new("temporary"));
        let TestDestination {
            store,
            descriptor,
            root,
        } = live;
        assert_eq!(
            Arc::strong_count(&store),
            1,
            "close the original store before reopening it"
        );
        drop(store);
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([37; 32]))
            .unwrap()
            .into();
        self.0.live = TestDestination {
            store,
            descriptor,
            root,
        };
    }
}

impl Fixture {
    pub(super) fn new() -> Self {
        Self::with_backup_seed_sql(|_| {})
    }

    pub(super) fn use_same_master_key(&mut self) {
        self.live = TestDestination::with_key("same-master", fixture_source_key());
    }

    pub(super) fn with_backup_seed_sql(edit_seed: impl FnOnce(&Connection)) -> Self {
        Self::build(true, seed_one_credential, edit_seed)
    }

    pub(super) fn with_seed(damaged: bool, seed_records: impl FnOnce(&EncryptedStore)) -> Self {
        Self::build(damaged, seed_records, |_| {})
    }

    pub(super) fn build(
        damaged: bool,
        seed_records: impl FnOnce(&EncryptedStore),
        edit_seed: impl FnOnce(&Connection),
    ) -> Self {
        let root = TestTempDir::new("managed-restore-fixture");
        let prepared = root.join("prepared");
        let scratch = root.join("scratch");
        create_private_directory_exclusive(&prepared).unwrap();
        create_private_directory_exclusive(&scratch).unwrap();
        fs::create_dir(prepared.join("backup-db")).unwrap();
        fs::create_dir(prepared.join("backup-wraps")).unwrap();

        let seed = root.join("seed.db");
        let master = fixture_source_key();
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: seed.to_str().unwrap().into(),
            },
        };
        let source = EncryptedStore::open(
            open_ready_sqlite(&descriptor).unwrap(),
            fixture_source_key(),
        )
        .unwrap();
        seed_records(&source);
        drop(source);
        let seed_db = Connection::open(&seed).unwrap();
        assert_eq!(
            seed_db
                .execute("UPDATE cortexkit_fence SET epoch = ?1", [INHERITED_EPOCH])
                .unwrap(),
            1,
        );
        if damaged {
            seed_db.execute(
                "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope,
                                          updated_at_ms, created_at_ms)
                 VALUES ('opaque:synthetic-damaged', 1, ?1, 'corrupt', x'', 1, 1)",
                [master.key_id().to_hex()],
            )
            .unwrap();
        }
        edit_seed(&seed_db);
        drop(seed_db);
        let database = prepared.join("backup-db/source.sqlite");
        fs::copy(seed, &database).unwrap();

        let recovery_key = RecoveryKey::new([63; 32]);
        let wrap = prepared
            .join("backup-wraps")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        fs::write(&wrap, seal_wrap_file(&recovery_key, &master).unwrap()).unwrap();
        let entries = vec![
            single_file_entry(STORE_ENTRY, "backup-db", "store.db", "file", &database),
            single_file_entry(RECOVERY_ENTRY, "backup-wraps", "recovery", "folder", &wrap),
        ];
        let mut fixture = Self {
            _root: root,
            prepared,
            scratch,
            database,
            wrap,
            document_digest: String::new(),
            entries,
            recovery_key: Some(recovery_key),
            live: TestDestination::new("fixture-live"),
        };
        fixture.write_handoff();
        fixture
    }

    pub(super) fn with_historical_entries(mut self) -> Self {
        for (id, path, to) in [
            (SIGNED_PAYLOADS_ENTRY, "old-payloads", "signed-payloads"),
            (SIGNED_ENVELOPES_ENTRY, "old-envelopes", "signed-envelopes"),
        ] {
            fs::create_dir(self.prepared.join(path)).unwrap();
            let file = self.prepared.join(path).join("historical.bin");
            fs::write(&file, b"synthetic-historical-content").unwrap();
            self.entries
                .push(single_file_entry(id, path, to, "folder", &file));
        }
        self.write_handoff();
        self
    }

    pub(super) fn remove_copy_inputs(&mut self) {
        fs::remove_dir_all(&self.prepared).unwrap();
        fs::remove_dir(&self.scratch).unwrap();
        assert!(self.recovery_key.take().is_some());
    }

    pub(super) fn refresh_required_entries(&mut self, recovery_file: &Path) {
        self.entries[0] =
            single_file_entry(STORE_ENTRY, "backup-db", "store.db", "file", &self.database);
        self.entries[1] = single_file_entry(
            RECOVERY_ENTRY,
            "backup-wraps",
            "recovery",
            "folder",
            recovery_file,
        );
        self.write_handoff();
    }

    fn write_handoff(&mut self) {
        self.write_handoff_from(Some(OLD_MACHINE), false);
    }

    pub(super) fn write_handoff_from(&mut self, machine: Option<&str>, this_computer: bool) {
        let mut handoff = Handoff::new(MODULE_ID, self.entries.clone()).with_restore_run(RUN);
        if let Some(machine) = machine {
            handoff = handoff.with_computer(Computer {
                machine_id: Some(machine.into()),
                ..Computer::default()
            });
        }
        handoff.this_computer = this_computer;
        handoff.write(&self.prepared).unwrap();
        self.document_digest = format!(
            "{:x}",
            Sha256::digest(fs::read(self.prepared.join(DOCUMENT_NAME)).unwrap())
        );
    }

    pub(super) fn call(&self, phase: Phase) -> Call {
        Self::call_for(phase, &self.prepared)
    }

    pub(super) fn call_for(phase: Phase, folder: &Path) -> Call {
        let mut args = vec![folder.to_str().unwrap(), "--run", RUN, "--json"];
        if phase == Phase::Check {
            args.push("--check");
        }
        Call::parse(args).unwrap()
    }

    pub(super) fn reply(&self, phase: Phase, live: &TestDestination) -> RestoreRunReply {
        let mut reply = running_reply(phase, &self.prepared, &live.destination());
        reply.step.as_mut().unwrap().document_sha256 = Some(self.document_digest.clone());
        let plan = reply.plan.as_mut().unwrap();
        plan.modules[0].entries = self.entries.iter().map(|entry| entry.id.clone()).collect();
        let mut other = plan.modules[0].clone();
        other.module = "synthetic-other".into();
        other.how = How::Command;
        other.entries.clear();
        plan.modules.push(other);
        plan.secrets
            .insert("synthetic-other".into(), vec!["other.".into()]);
        reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
        reply
    }

    pub(super) fn same_computer_reply(&self, phase: Phase) -> RestoreRunReply {
        let mut reply = self.reply(phase, &self.live);
        let plan = reply.plan.as_mut().unwrap();
        plan.this_computer = true;
        reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
        reply
    }

    pub(super) fn run(
        &self,
        call: &Call,
        reply: &RestoreRunReply,
        with_copy_inputs: bool,
    ) -> Outcome {
        self.run_with_place(call, reply, with_copy_inputs, None)
    }

    pub(super) fn run_with_place(
        &self,
        call: &Call,
        reply: &RestoreRunReply,
        with_copy_inputs: bool,
        place: Option<PlaceInputs<'_>>,
    ) -> Outcome {
        run(
            call,
            &self.live.destination(),
            &selection(),
            Some(&serde_json::to_vec(reply).unwrap()),
            with_copy_inputs.then_some(self.scratch.as_path()),
            if with_copy_inputs {
                self.recovery_key()
            } else {
                None
            },
            place,
        )
        .unwrap()
    }

    pub(super) fn recovery_key(&self) -> Option<&RecoveryKey> {
        self.recovery_key.as_ref()
    }

    // Commit independently of the adapter dispatch to simulate a competing place.
    pub(super) fn commit_receipt(&self) -> RestoreReport {
        let destination = self.live.destination();
        let call = self.call(Phase::Place);
        let call = ManagedCall::try_from(&call).unwrap();
        let bytes = serde_json::to_vec(&self.reply(Phase::Place, &self.live)).unwrap();
        let step = VerifiedStep::read(&call, &destination, Some(&bytes)).unwrap();
        let plan = AdmittedPlan::admit(&step, &selection()).unwrap();
        let handoff = VerifiedHandoff::open(&plan).unwrap();
        let (report, cleanup_failed) = with_verified_copy(Some(&self.scratch), &handoff, |copy| {
            Ok(WorkingSource::prepare(copy)?.restore(
                &destination,
                self.recovery_key.as_ref().unwrap(),
                plan.context(),
                RestoreMode::Apply,
            )?)
        });
        assert!(!cleanup_failed);
        let report = report.unwrap();
        assert!(!report.replay);
        assert_eq!(report.summary.totals().restored, 1);
        assert_eq!(report.summary.totals().unreadable, 1);
        report
    }

    pub(super) fn inspect_destination(&self) -> Connection {
        credentials_core::usable::open_store_read_only(&self.live.root().join("store.db")).unwrap()
    }
}

pub(super) fn fixture_source_key() -> MasterKey {
    MasterKey::from_bytes([61; 32])
}

fn seed_one_credential(source: &EncryptedStore) {
    let record = VaultRecord::new_static(
        CredentialKind::Opaque,
        "synthetic-provenance",
        b"synthetic-private-value".to_vec(),
        None,
    );
    source.create(ITEM, &record).unwrap();
}

pub(super) fn selection() -> BackupSelection<'static> {
    BackupSelection::new(BACKUP_DEVICE, MANIFEST_ID, COMMIT_HASH)
}

fn single_file_entry(id: &str, directory: &str, to: &str, to_is: &str, file: &Path) -> FolderEntry {
    let leaf = file.file_name().unwrap().to_str().unwrap();
    let hash = Sha256::digest(fs::read(file).unwrap());
    let listing = format!("{hash:x}  {leaf}\n");
    FolderEntry {
        to: Some(to.into()),
        to_is: Some(to_is.into()),
        digest: Some(format!("{:x}", Sha256::digest(listing))),
        ..FolderEntry::new(id, directory)
    }
}

pub(super) fn destination_state(db: &Connection) -> (i64, i64, i64, i64) {
    db.query_row(
        "SELECT (SELECT data_version FROM pragma_data_version),
                (SELECT count(*) FROM credentials),
                (SELECT count(*) FROM audit_log),
                (SELECT count(*) FROM restore_receipts)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .unwrap()
}

pub(super) fn wire(outcome: &Outcome, call: &Call, exit: i32) -> Value {
    let mut bytes = Vec::new();
    assert_eq!(outcome.answer.write_to(&mut bytes).unwrap(), exit);
    let decoded = read_lines(bytes.as_slice(), call, exit).unwrap();
    assert!(decoded.progress.is_empty());
    assert_eq!(decoded.answer, outcome.answer);
    let line = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(line.lines().count(), 1);
    let debug = format!("{outcome:?}");
    for private in [
        "synthetic",
        RUN,
        ACCOUNT,
        OLD_MACHINE,
        BACKUP_DEVICE,
        "backup-wraps",
    ] {
        assert!(!line.contains(private) && !debug.contains(private));
    }
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) fn assert_check(outcome: &Outcome, call: &Call, needs_bytes: u64) {
    assert_eq!(outcome.answer.result, AnswerResult::WouldPlace);
    assert_eq!(outcome.answer.comes_back, [CountRow::new("credentials", 1)]);
    assert_eq!(outcome.answer.needs_bytes, Some(needs_bytes));
    assert_eq!(
        outcome.answer.sentence,
        "The restore would bring back 1 credential. The backup contains 1 damaged item."
    );
    let wire = wire(outcome, call, 0);
    assert_eq!(wire["needs_bytes"], needs_bytes);
    assert!(wire.get("todo").is_none());
    assert!(wire.get("lost_here").is_none());
}

pub(super) fn assert_refusal(outcome: &Outcome, call: &Call, code: &str) {
    assert_eq!(outcome.answer.result, AnswerResult::Refused);
    assert!(outcome.answer.todo.is_empty());
    assert!(outcome.checked.is_none());
    let wire = wire(outcome, call, 1);
    assert_eq!(wire["result"], "refused");
    assert_eq!(wire["code"], code);
    assert!(wire.get("todo").is_none());
}

pub(super) fn assert_placed(outcome: &Outcome, call: &Call) {
    assert_eq!(outcome.answer.result, AnswerResult::Placed);
    assert!(outcome.checked.is_none());
    let wire = wire(outcome, call, 0);
    assert_eq!(
        wire["comes_back"],
        json!([{"what": "credentials", "count": 1}])
    );
    assert_eq!(
        wire["todo"],
        json!([
            {"code": "restore_unreadable", "group": "disk", "values": {"count": 1}}
        ])
    );
    assert!(wire.get("needs_bytes").is_none());
}
