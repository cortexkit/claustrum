use std::{cell::Cell, fs, path::PathBuf, rc::Rc};

use cortexkit_restore::{
    answer::{read_lines, AnswerResult, CountRow},
    folder::{Computer, FolderEntry, Handoff, DOCUMENT_NAME},
    manifest::How,
    run::{RestoreRunReply, RunState},
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    record::{CredentialKind, VaultRecord},
    recovery::seal_wrap_file,
    store::{EncryptedStore, RestoreReport},
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_os::create_private_directory_exclusive;

use super::*;
use crate::managed_restore::{
    plan::{RECOVERY_ENTRY, STORE_ENTRY},
    test_support::{
        running_reply, with_copy_verified_observer, with_restore_controls, RestoreEvent,
        TestDestination, ACCOUNT, BACKUP_DEVICE, COMMIT_HASH, DOCUMENT_SHA256, MACHINE,
        MANIFEST_ID, RUN,
    },
};

const ITEM: &str = "opaque:synthetic-restored-item";
const OLD_MACHINE: &str = "synthetic-lost-machine";

struct Fixture {
    _root: TestTempDir,
    prepared: PathBuf,
    scratch: PathBuf,
    database: PathBuf,
    wrap: PathBuf,
    document_digest: String,
    recovery_key: RecoveryKey,
    live: TestDestination,
}

impl Fixture {
    fn new() -> Self {
        let root = TestTempDir::new("managed-restore-check");
        let prepared = root.join("prepared");
        let scratch = root.join("scratch");
        create_private_directory_exclusive(&prepared).unwrap();
        create_private_directory_exclusive(&scratch).unwrap();
        fs::create_dir(prepared.join("backup-db")).unwrap();
        fs::create_dir(prepared.join("backup-wraps")).unwrap();

        let seed = root.join("seed.db");
        let master = MasterKey::from_bytes([61; 32]);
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
            MasterKey::from_bytes([61; 32]),
        )
        .unwrap();
        let record = VaultRecord::new_static(
            CredentialKind::Opaque,
            "synthetic-provenance",
            b"synthetic-private-value".to_vec(),
            None,
        );
        source.create(ITEM, &record).unwrap();
        drop(source);
        Connection::open(&seed)
            .unwrap()
            .execute(
                "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope,
                                          updated_at_ms, created_at_ms)
                 VALUES ('opaque:synthetic-damaged', 1, ?1, 'corrupt', x'', 1, 1)",
                [master.key_id().to_hex()],
            )
            .unwrap();
        let database = prepared.join("backup-db/source.sqlite");
        fs::copy(seed, &database).unwrap();

        let recovery_key = RecoveryKey::new([63; 32]);
        let wrap = prepared
            .join("backup-wraps")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        fs::write(&wrap, seal_wrap_file(&recovery_key, &master).unwrap()).unwrap();
        Handoff::new(
            MODULE_ID,
            vec![
                single_file_entry(STORE_ENTRY, "backup-db", "store.db", "file", &database),
                single_file_entry(RECOVERY_ENTRY, "backup-wraps", "recovery", "folder", &wrap),
            ],
        )
        .with_restore_run(RUN)
        .with_computer(Computer {
            machine_id: Some(OLD_MACHINE.into()),
            ..Computer::default()
        })
        .write(&prepared)
        .unwrap();
        let document_digest = format!(
            "{:x}",
            Sha256::digest(fs::read(prepared.join(DOCUMENT_NAME)).unwrap())
        );

        Self {
            _root: root,
            prepared,
            scratch,
            database,
            wrap,
            document_digest,
            recovery_key,
            live: TestDestination::new("check-live"),
        }
    }

    fn call(&self, phase: Phase) -> Call {
        let mut args = vec![self.prepared.to_str().unwrap(), "--run", RUN, "--json"];
        if phase == Phase::Check {
            args.push("--check");
        }
        Call::parse(args).unwrap()
    }

    fn reply(&self, phase: Phase, live: &TestDestination) -> RestoreRunReply {
        let mut reply = running_reply(phase, &self.prepared, &live.destination());
        reply.step.as_mut().unwrap().document_sha256 = Some(self.document_digest.clone());
        let plan = reply.plan.as_mut().unwrap();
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

    fn run(&self, call: &Call, reply: &RestoreRunReply, with_copy_inputs: bool) -> Outcome {
        run(
            call,
            &self.live.destination(),
            &selection(),
            Some(&serde_json::to_vec(reply).unwrap()),
            with_copy_inputs.then_some(self.scratch.as_path()),
            with_copy_inputs.then_some(&self.recovery_key),
        )
        .unwrap()
    }

    // Use core to commit a receipt because this adapter only previews or replays.
    fn commit_receipt(&self) -> RestoreReport {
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
                &self.recovery_key,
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

    fn inspect_destination(&self) -> Connection {
        credentials_core::usable::open_store_read_only(&self.live.root().join("store.db")).unwrap()
    }
}

fn selection() -> BackupSelection<'static> {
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

fn destination_state(db: &Connection) -> (i64, i64, i64, i64) {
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

fn wire(outcome: &Outcome, call: &Call, exit: i32) -> Value {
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

fn assert_check(outcome: &Outcome, call: &Call, needs_bytes: u64) {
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

fn assert_refusal(outcome: &Outcome, call: &Call, code: &str) {
    assert_eq!(outcome.answer.result, AnswerResult::Refused);
    assert!(outcome.checked.is_none());
    let wire = wire(outcome, call, 1);
    assert_eq!(wire["code"], code);
    assert!(wire.get("todo").is_none());
}

#[test]
fn check_miss_counts_copied_bytes_and_produces_an_exact_binding_without_writes() {
    let fixture = Fixture::new();
    let source = fs::read(&fixture.database).unwrap();
    let wrap = fs::read(&fixture.wrap).unwrap();
    assert!(!source.is_empty() && !wrap.is_empty());
    assert_ne!(source.len(), wrap.len());
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = fixture.live.destination().store().subscribe_writes();
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    let (outcome, events) = with_restore_controls(false, || fixture.run(&call, &reply, true));
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert_check(&outcome, &call, (source.len() + wrap.len()) as u64);
    assert!(!outcome.cleanup_failed);
    let checked = outcome.checked.unwrap();
    assert!(checked.run == RUN);
    assert!(Some(&checked.plan_sha256) == reply.plan_sha256.as_ref());
    assert!(checked.document_sha256 == fixture.document_digest);
    assert!(checked.module_prefixes == reply.plan.unwrap().secrets);
    assert_eq!(checked.module_prefixes.len(), 2);
    assert!(checked.backup_device == BACKUP_DEVICE);
    assert!(checked.backup_manifest_id == MANIFEST_ID);
    assert!(checked.backup_commit_hash == COMMIT_HASH);
    assert!(checked.source_machine == OLD_MACHINE);
    assert!(checked.target_machine == MACHINE);
    assert!(checked.account_id == ACCOUNT);
    assert!(Some(checked.registered_storage) == reply.step.unwrap().storage);
    assert!(checked.folder == fixture.prepared.as_os_str());
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
    assert!(fs::read(&fixture.database).unwrap() == source);
    assert!(fs::read(&fixture.wrap).unwrap() == wrap);
}

#[test]
fn first_lookup_replays_both_phases_after_source_and_restored_item_are_removed() {
    let fixture = Fixture::new();
    let committed = fixture.commit_receipt();
    let destination = fixture.live.destination();
    destination
        .store()
        .remove_audited(ITEM, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    fs::remove_dir_all(&fixture.prepared).unwrap();
    fs::remove_dir(&fixture.scratch).unwrap();
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = destination.store().subscribe_writes();

    for phase in [Phase::Check, Phase::Place] {
        let call = fixture.call(phase);
        let reply = fixture.reply(phase, &fixture.live);
        let (outcome, events) = with_restore_controls(false, || fixture.run(&call, &reply, false));
        assert!(events.is_empty());
        assert!(outcome.checked.is_none());
        assert!(!outcome.cleanup_failed);
        if phase == Phase::Check {
            assert_check(&outcome, &call, 0);
        } else {
            assert_eq!(outcome.answer, answer::placed(&committed.summary).unwrap());
            assert_eq!(outcome.answer.result, AnswerResult::Placed);
            let wire = wire(&outcome, &call, 0);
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
        assert!(destination.store().get(ITEM).is_err());
        assert_eq!(destination_state(&db), before);
        assert!(!writes.has_changed().unwrap());
        assert!(!fixture.prepared.exists() && !fixture.scratch.exists());
    }
}

#[test]
fn check_late_core_replay_discards_copy_size_and_does_not_issue_a_binding() {
    let fixture = Rc::new(Fixture::new());
    let db = Rc::new(fixture.inspect_destination());
    let after_commit = Rc::new(Cell::new(None));
    let observer = {
        let (fixture, db, after_commit) = (
            Rc::clone(&fixture),
            Rc::clone(&db),
            Rc::clone(&after_commit),
        );
        move || {
            // Commit under a distinct working copy before the in-flight check enters core.
            let (_, events) = with_restore_controls(false, || fixture.commit_receipt());
            assert_eq!(events, [RestoreEvent::CopyVerified]);
            after_commit.set(Some(destination_state(&db)));
        }
    };
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    let (outcome, events) =
        with_copy_verified_observer(observer, || fixture.run(&call, &reply, true));
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert_check(&outcome, &call, 0);
    assert!(outcome.checked.is_none());
    assert!(!outcome.cleanup_failed);
    assert_eq!(Some(destination_state(&db)), after_commit.get());
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
}

#[test]
fn receipt_mismatch_is_not_a_miss_even_without_copy_inputs() {
    let fixture = Fixture::new();
    fixture.commit_receipt();
    assert!(fixture.document_digest != DOCUMENT_SHA256);
    for phase in [Phase::Check, Phase::Place] {
        let call = fixture.call(phase);
        let mut reply = fixture.reply(phase, &fixture.live);
        reply.step.as_mut().unwrap().document_sha256 = Some(DOCUMENT_SHA256.into());
        let outcome = fixture.run(&call, &reply, false);
        assert_refusal(&outcome, &call, "plan_changed");
        assert!(!outcome.cleanup_failed);
    }
}

#[test]
fn authorization_and_registration_are_checked_before_a_damaged_receipt() {
    let fixture = Fixture::new();
    let live_b = &fixture.live;
    let live_a = TestDestination::new("check-other-store");
    fixture.commit_receipt();
    assert_eq!(
        Connection::open(live_b.root().join("store.db"))
            .unwrap()
            .execute("UPDATE restore_receipts SET summary = x''", [])
            .unwrap(),
        1,
    );

    for phase in [Phase::Check, Phase::Place] {
        let call = fixture.call(phase);
        let mut reply = fixture.reply(phase, live_b);
        assert_refusal(&fixture.run(&call, &reply, false), &call, "here_unreadable");

        let other_registration = fixture.reply(phase, &live_a);
        // The known-damaged receipt would answer here_unreadable if store B were consulted.
        assert_refusal(
            &fixture.run(&call, &other_registration, false),
            &call,
            "plan_changed",
        );

        let wrong_selection = BackupSelection::new(BACKUP_DEVICE, "other-manifest", COMMIT_HASH);
        let outcome = run(
            &call,
            &live_b.destination(),
            &wrong_selection,
            Some(&serde_json::to_vec(&reply).unwrap()),
            None,
            None,
        )
        .unwrap();
        assert_refusal(&outcome, &call, "plan_changed");

        reply.state = RunState::Expired;
        assert_refusal(&fixture.run(&call, &reply, false), &call, "run_unknown");
    }
}

#[test]
fn a_miss_requires_a_key_for_check_and_a_checked_binding_for_place() {
    let fixture = Fixture::new();
    let check = fixture.call(Phase::Check);
    let place = fixture.call(Phase::Place);
    let ((), events) = with_restore_controls(false, || {
        assert_refusal(
            &fixture.run(&check, &fixture.reply(Phase::Check, &fixture.live), false),
            &check,
            "needs_recovery_key",
        );
        assert_refusal(
            &fixture.run(&place, &fixture.reply(Phase::Place, &fixture.live), true),
            &place,
            "plan_changed",
        );
    });
    assert!(events.is_empty());
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
}

#[test]
fn cleanup_failure_does_not_replace_a_preview_or_a_core_refusal() {
    let fixture = Fixture::new();
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    let (outcome, events) = with_restore_controls(true, || fixture.run(&call, &reply, true));
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert!(outcome.cleanup_failed);
    assert!(outcome.checked.is_some());
    assert_check(
        &outcome,
        &call,
        fs::metadata(&fixture.database).unwrap().len() + fs::metadata(&fixture.wrap).unwrap().len(),
    );

    let (outcome, events) = with_restore_controls(true, || {
        run(
            &call,
            &fixture.live.destination(),
            &selection(),
            Some(&serde_json::to_vec(&reply).unwrap()),
            Some(&fixture.scratch),
            Some(&RecoveryKey::new([67; 32])),
        )
        .unwrap()
    });
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert!(outcome.cleanup_failed);
    assert_refusal(&outcome, &call, "recovery_key_wrong");
}
