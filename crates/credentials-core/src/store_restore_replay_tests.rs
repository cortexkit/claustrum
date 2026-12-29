use super::*;
use crate::{
    audit::{AuditCtx, AuditOp},
    store::{sync_local::tests::item_meta, SyncName},
};
use std::{
    sync::{mpsc, Arc, Mutex},
    thread,
};

const KEY: &str = "apikey:openrouter:replay-id-sentinel";
const SECOND_RUN: &str = "second-restore-run-sentinel";
const MODES: [RestoreMode; 2] = [RestoreMode::Check, RestoreMode::Apply];

fn request(
    run: &str,
    plan: u8,
    document: u8,
    source: &str,
    target: &str,
    prefixes: &[(&str, &[&str])],
) -> RestoreRunContext {
    RestoreRunContext::new(
        RestoreRunId::new(run).unwrap(),
        RestorePlanDigest::from_hex(&format!("{plan:02x}").repeat(32)).unwrap(),
        RestoreDocumentDigest::from_hex(&format!("{document:02x}").repeat(32)).unwrap(),
        Some(RestoreMachineId::new(source).unwrap()),
        RestoreMachineId::new(target).unwrap(),
        RestoreModulePrefixes::new(
            prefixes
                .iter()
                .map(|&(module, prefixes)| {
                    (
                        module.into(),
                        prefixes.iter().map(|&prefix| prefix.into()).collect(),
                    )
                })
                .collect(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn put_replay_key(store: &EncryptedStore) {
    put_key(store, KEY, CredentialKind::ApiKey, "active", PAYLOAD);
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO sync_credential_labels VALUES (?1, ?2)",
            params![KEY, LABEL],
        )
    });
}

fn enable_sync_publication(dest: &EncryptedStore) {
    assert_eq!(
        sql(dest, |conn| conn
            .execute("UPDATE sync_state SET ever_published = 1", [])),
        1
    );
}

fn remove_key(dest: &EncryptedStore) {
    dest.remove_audited(KEY, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert!(dest.get(KEY).is_err());
    assert!(item_meta(dest, SyncName::Credential(KEY)).is_none());
}

fn assert_replay(report: RestoreReport, summary: &RestoreSummary) {
    assert!(report.replay);
    assert!(
        report.summary == *summary,
        "replay changed the committed summary"
    );
    assert!(!format!("{report:?}").contains("-sentinel"));
}

fn assert_static(summary: &RestoreSummary, outcome: RestoreOutcome) {
    assert_eq!(summary.count(RestoreItemType::StaticKey, outcome, None), 1);
    assert!(summary.entries().iter().any(|entry| {
        entry.item_type() == RestoreItemType::StaticKey
            && entry.position() == 1
            && entry.outcome() == outcome
            && entry.reason().is_none()
    }));
}

fn run_with_source(
    dest: &EncryptedStore,
    copy: &WorkingCopy,
    db: &Path,
    wrap: &WrapRead,
    request: &RestoreRunContext,
    mode: RestoreMode,
) -> Result<RestoreReport, RestoreError> {
    dest.restore_running_vault(&descriptor(db), wrap, &copy.recovery_key, request, mode)
}

struct Snapshot {
    state: (u64, Vec<i64>, i64, i64),
    rows: RowsByTable,
}

impl Snapshot {
    fn read(dest: &EncryptedStore) -> Self {
        Self {
            state: destination_state(dest),
            rows: destination_rows(dest),
        }
    }

    fn assert_unchanged(&self, dest: &EncryptedStore) {
        assert_eq!(destination_state(dest), self.state);
        let rows = destination_rows(dest);
        assert!(rows.keys().eq(self.rows.keys()));
        for (table, before) in &self.rows {
            assert!(rows[table] == *before, "unexpected change to {table}");
        }
    }
}

#[test]
fn replay_after_deletion_needs_neither_a_working_source_nor_a_valid_wrap() {
    let (root, source) = rig("restore-replay-source", 171);
    let (_dest_root, dest) = rig("restore-replay-dest", 172);
    put_replay_key(&source);
    put_secret(&source, SECRET_A);
    // Both rows have the same item name; their table positions are by module id first.
    put_module(&source, MODULE_B, MODULE_NAME, false);
    put_module(&source, MODULE_A, MODULE_NAME, false);
    sql(&source, |conn| {
        conn.execute(
            "UPDATE module_secrets SET envelope = x'' WHERE module_id = ?1 AND name = ?2",
            params![MODULE_A, MODULE_NAME],
        )
    });
    let copy = WorkingCopy::from_source(root.path(), source);
    let missing_db = root.join("missing-path-sentinel").join("store.db");
    let request = context(
        5,
        BTreeMap::from([
            (MODULE_A.into(), vec!["probe.".into()]),
            (MODULE_B.into(), vec!["probe.".into()]),
        ]),
    )
    .unwrap();
    enable_sync_publication(&dest);
    let mut watch = dest.subscribe_writes();
    let before = Snapshot::read(&dest);
    for mode in MODES {
        assert_eq!(
            run_with_source(&dest, &copy, &missing_db, &copy.wrap, &request, mode),
            Err(RestoreError::Source(RestoreSourceError::StoreUnreadable))
        );
        assert_eq!(
            run_with_source(&dest, &copy, &copy.db, &WrapRead::Invalid, &request, mode),
            Err(RestoreError::Source(RestoreSourceError::WrapInvalid))
        );
    }
    let check = capture_restore_logs(|| copy.check(&dest, &request)).unwrap();
    before.assert_unchanged(&dest);
    assert!(!watch.has_changed().unwrap());
    let applied = capture_restore_logs(|| copy.run(&dest, &request, RestoreMode::Apply)).unwrap();
    assert!(!applied.replay && applied == check);
    assert!(watch.has_changed().unwrap());
    assert!(item_meta(&dest, SyncName::Credential(KEY)).is_some());
    assert_eq!(destination_state(&dest).3, 1);
    assert_static(&applied.summary, RestoreOutcome::Restored);
    assert_eq!(
        applied
            .summary
            .count(RestoreItemType::SavedSecret, RestoreOutcome::Restored, None),
        1
    );
    assert_eq!(
        applied
            .summary
            .entries()
            .iter()
            .filter(|entry| entry.item_type() == RestoreItemType::ModuleItem)
            .map(|entry| (
                entry.position(),
                entry.outcome(),
                entry.reason(),
                entry.module_id()
            ))
            .collect::<Vec<_>>(),
        [
            (
                1,
                RestoreOutcome::Damaged,
                Some(RestoreReason::Unreadable),
                Some(MODULE_A)
            ),
            (2, RestoreOutcome::Restored, None, Some(MODULE_B)),
        ]
    );
    assert!(!format!("{request:?} {check:?} {applied:?}").contains("-sentinel"));
    sql(&dest, |conn| {
        let summary: Vec<u8> =
            conn.query_row("SELECT summary FROM restore_receipts", [], |row| row.get(0))?;
        assert!(!summary
            .windows(b"-sentinel".len())
            .any(|window| window == b"-sentinel"));
        Ok(())
    });

    remove_key(&dest);
    let owner = ModuleSecretOwner::new(MODULE_B).unwrap();
    dest.delete_module_secret(&owner, MODULE_NAME, Some(1))
        .unwrap();
    watch.borrow_and_update();
    let after_deletion = Snapshot::read(&dest);
    capture_restore_logs(|| {
        for mode in MODES {
            let report =
                run_with_source(&dest, &copy, &copy.db, &WrapRead::Invalid, &request, mode)
                    .unwrap();
            assert_replay(report, &applied.summary);
            after_deletion.assert_unchanged(&dest);
            assert!(!watch.has_changed().unwrap());
        }
        fs::remove_file(&copy.db).unwrap();
        for mode in MODES {
            assert_replay(copy.run(&dest, &request, mode).unwrap(), &applied.summary);
            after_deletion.assert_unchanged(&dest);
            assert!(!watch.has_changed().unwrap());
        }
    });
}

#[test]
fn replay_matches_only_the_canonical_binding_in_both_modes() {
    let (root, source) = rig("restore-replay-binding-source", 171);
    let (_dest_root, dest) = rig("restore-replay-binding-dest", 172);
    put_replay_key(&source);
    let copy = WorkingCopy::from_source(root.path(), source);
    let prefixes = [(MODULE_A, &["probe.", "test-"][..])];
    let original = request(RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, &prefixes);
    let applied = copy.run(&dest, &original, RestoreMode::Apply).unwrap();
    assert!(!applied.replay);
    assert_static(&applied.summary, RestoreOutcome::Restored);
    fs::remove_file(&copy.db).unwrap();
    let before = Snapshot::read(&dest);
    let watch = dest.subscribe_writes();
    let changed = [
        request(RUN, 3, 2, OLD_MACHINE, NEW_MACHINE, &prefixes),
        request(RUN, 1, 3, OLD_MACHINE, NEW_MACHINE, &prefixes),
        request(RUN, 1, 2, "changed-source-sentinel", NEW_MACHINE, &prefixes),
        request(RUN, 1, 2, OLD_MACHINE, "changed-target-sentinel", &prefixes),
        request(
            RUN,
            1,
            2,
            OLD_MACHINE,
            NEW_MACHINE,
            &[(MODULE_A, &["probe."])],
        ),
    ];
    let reordered = [(MODULE_A, &["test-", "probe."][..])];
    let repeated = [(MODULE_A, &["probe.", "probe.", "test-"][..])];
    let with_empty = [prefixes[0], (MODULE_B, &[][..])];
    capture_restore_logs(|| {
        for mode in MODES {
            for changed in &changed {
                let error = copy.run(&dest, changed, mode).unwrap_err();
                assert_eq!(error, RestoreError::ReceiptBindingMismatch);
                assert!(!format!("{error:?} {error}").contains("-sentinel"));
                before.assert_unchanged(&dest);
                assert!(!watch.has_changed().unwrap());
            }
            for prefixes in [&reordered[..], &repeated[..], &with_empty[..]] {
                let request = request(RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, prefixes);
                assert_replay(copy.run(&dest, &request, mode).unwrap(), &applied.summary);
                before.assert_unchanged(&dest);
                assert!(!watch.has_changed().unwrap());
            }
        }
    });
}

#[test]
fn apply_with_no_inserts_records_a_result_that_survives_deletion() {
    let (root, source) = rig("restore-replay-zero-source", 171);
    let (_dest_root, dest) = rig("restore-replay-zero-dest", 172);
    put_replay_key(&source);
    enable_sync_publication(&dest);
    let copy = WorkingCopy::from_source(root.path(), source);
    let first = request(RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, &[]);
    let second = request(SECOND_RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, &[]);
    copy.run(&dest, &first, RestoreMode::Apply).unwrap();
    let before = Snapshot::read(&dest);
    let mut watch = dest.subscribe_writes();

    let check = copy.check(&dest, &second).unwrap();
    assert_static(&check.summary, RestoreOutcome::AlreadyHere);
    before.assert_unchanged(&dest);
    let applied = copy.run(&dest, &second, RestoreMode::Apply).unwrap();
    assert!(!applied.replay && applied == check);
    assert_eq!(destination_state(&dest).3, 2);
    let after = destination_rows(&dest);
    for (table, rows) in &before.rows {
        if table != "restore_receipts" {
            assert!(after[table] == *rows, "zero inserts changed {table}");
        }
    }
    assert!(!watch.has_changed().unwrap());

    remove_key(&dest);
    watch.borrow_and_update();
    let after_deletion = Snapshot::read(&dest);
    for mode in MODES {
        assert_replay(copy.run(&dest, &second, mode).unwrap(), &applied.summary);
        after_deletion.assert_unchanged(&dest);
        assert!(!watch.has_changed().unwrap());
    }
}

#[test]
fn a_second_run_of_the_same_backup_can_restore_a_deleted_item() {
    let (root, source) = rig("restore-replay-new-run-source", 171);
    let (_dest_root, dest) = rig("restore-replay-new-run-dest", 172);
    put_replay_key(&source);
    enable_sync_publication(&dest);
    let copy = WorkingCopy::from_source(root.path(), source);
    let first = request(RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, &[]);
    let second = request(SECOND_RUN, 1, 2, OLD_MACHINE, NEW_MACHINE, &[]);
    let applied = copy.run(&dest, &first, RestoreMode::Apply).unwrap();
    assert!(!applied.replay);
    assert_static(&applied.summary, RestoreOutcome::Restored);
    let old_item = item_meta(&dest, SyncName::Credential(KEY)).unwrap();
    let old_receipt = destination_rows(&dest)["restore_receipts"][0].clone();
    remove_key(&dest);
    let watch = dest.subscribe_writes();

    let restored = copy.run(&dest, &second, RestoreMode::Apply).unwrap();
    assert!(!restored.replay);
    assert!(restored.summary == applied.summary);
    assert!(dest.get(KEY).unwrap().payload.expose() == PAYLOAD);
    let new_item = item_meta(&dest, SyncName::Credential(KEY)).unwrap();
    assert_ne!(new_item.0, old_item.0);
    assert_eq!(new_item.1, 1);
    assert!(watch.has_changed().unwrap());
    let receipts = &destination_rows(&dest)["restore_receipts"];
    assert_eq!(receipts.len(), 2);
    assert!(receipts.contains(&old_receipt));
    for (run, report) in [(&first, &applied), (&second, &restored)] {
        assert_replay(copy.check(&dest, run).unwrap(), &report.summary);
    }
}

#[derive(Clone, Copy)]
enum Damage {
    Binding,
    Summary,
}

fn damage_receipt(dest: &EncryptedStore, damage: Damage) {
    let (statement, bytes): (_, &[u8]) = match damage {
        Damage::Binding => (
            "UPDATE restore_receipts SET binding = ?1",
            b"binding-sentinel",
        ),
        Damage::Summary => (
            "UPDATE restore_receipts SET summary = ?1",
            b"summary-sentinel",
        ),
    };
    assert_eq!(sql(dest, |conn| conn.execute(statement, [bytes])), 1);
}

fn assert_receipt_damaged(result: Result<RestoreReport, RestoreError>) {
    let error = result.unwrap_err();
    assert_eq!(error, RestoreError::ReceiptDamaged);
    assert_eq!(
        format!("{error:?}: {error}"),
        "ReceiptDamaged: restore receipt is damaged"
    );
}

#[test]
fn damaged_receipts_refuse_both_modes_with_a_valid_source_and_a_free_name() {
    for damage in [Damage::Binding, Damage::Summary] {
        let (root, source) = rig("restore-replay-damaged-source", 171);
        let (_dest_root, dest) = rig("restore-replay-damaged-dest", 172);
        put_replay_key(&source);
        enable_sync_publication(&dest);
        let copy = WorkingCopy::from_source(root.path(), source);
        let original = context(5, BTreeMap::new()).unwrap();
        let first = copy.run(&dest, &original, RestoreMode::Apply).unwrap();
        assert_static(&first.summary, RestoreOutcome::Restored);
        remove_key(&dest);
        // A different run against the same source can still read and restore the row.
        let other = request(SECOND_RUN, 0x12, 5, OLD_MACHINE, NEW_MACHINE, &[]);
        assert_static(
            &copy.check(&dest, &other).unwrap().summary,
            RestoreOutcome::Restored,
        );

        damage_receipt(&dest, damage);
        let corrupted = Snapshot::read(&dest);
        let watch = dest.subscribe_writes();
        for mode in MODES {
            assert_receipt_damaged(capture_restore_logs(|| copy.run(&dest, &original, mode)));
            corrupted.assert_unchanged(&dest);
            assert!(!watch.has_changed().unwrap());
        }
    }
}

type ApplyResult = Result<RestoreReport, RestoreError>;

struct PausedApply<'scope> {
    classified: RestoreSummary,
    resume: mpsc::Sender<()>,
    thread: thread::ScopedJoinHandle<'scope, ApplyResult>,
}

impl PausedApply<'_> {
    fn finish(self) -> ApplyResult {
        self.resume.send(()).unwrap();
        self.thread.join().unwrap()
    }
}

fn classify_then_pause<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    dest: &'scope EncryptedStore,
    copy: &'scope WorkingCopy,
    db: &'scope Path,
    request: &'scope RestoreRunContext,
) -> PausedApply<'scope> {
    let (classified_tx, classified_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    // The thread, not the hook, keeps the sender alive. If apply exits before the
    // hook, recv observes the disconnection rather than waiting on the store.
    let sender = Arc::new(classified_tx);
    let notify = Arc::downgrade(&sender);
    let resume_rx = Mutex::new(Some(resume_rx));
    dest.set_restore_after_classification_hook(move |_, summary| {
        let resume = resume_rx.lock().unwrap().take().expect("second pause");
        notify.upgrade().unwrap().send(summary.clone()).unwrap();
        // Dropping the sender also lets the scoped thread exit on a failed assertion.
        resume.recv().unwrap();
    });
    let thread = scope.spawn(move || {
        let _sender = sender;
        capture_restore_logs(|| {
            run_with_source(dest, copy, db, &copy.wrap, request, RestoreMode::Apply)
        })
    });
    PausedApply {
        classified: classified_rx
            .recv()
            .expect("apply did not reach classification"),
        resume: resume_tx,
        thread,
    }
}

#[test]
fn receipt_damaged_after_classification_refuses_inside_the_write_transaction() {
    for damage in [Damage::Binding, Damage::Summary] {
        let (root, source) = rig("restore-replay-late-damage-source", 171);
        let (_dest_root, dest) = rig("restore-replay-late-damage-dest", 172);
        put_replay_key(&source);
        enable_sync_publication(&dest);
        let copy = WorkingCopy::from_source(root.path(), source);
        let later_db = WorkingCopy::copy_database(&copy.db, &root.join("second-private-copy"));
        let request = context(5, BTreeMap::new()).unwrap();

        thread::scope(|scope| {
            let winner = classify_then_pause(scope, &dest, &copy, &copy.db, &request);
            let later = classify_then_pause(scope, &dest, &copy, &later_db, &request);
            assert_static(&later.classified, RestoreOutcome::Restored);
            assert_eq!(destination_state(&dest).3, 0);
            let applied = winner.finish().unwrap();
            assert!(!applied.replay);
            assert_static(&applied.summary, RestoreOutcome::Restored);
            remove_key(&dest);
            damage_receipt(&dest, damage);
            let corrupted = Snapshot::read(&dest);
            let watch = dest.subscribe_writes();

            assert_receipt_damaged(later.finish());
            corrupted.assert_unchanged(&dest);
            assert!(!watch.has_changed().unwrap());
        });
    }
}

#[derive(Clone, Copy)]
enum CompetingBinding {
    Same,
    Prefixes,
    Document,
}

fn race_applies(binding: CompetingBinding) {
    let (root, source) = rig("restore-replay-race-source", 171);
    let (_dest_root, dest) = rig("restore-replay-race-dest", 172);
    put_replay_key(&source);
    put_module(&source, MODULE_A, MODULE_NAME, false);
    put_module(&source, MODULE_B, MODULE_NAME, false);
    let copy = WorkingCopy::from_source(root.path(), source);
    let later_db = WorkingCopy::copy_database(&copy.db, &root.join("second-private-copy"));
    enable_sync_publication(&dest);
    let context_with = |document, module: &str| {
        context(
            document,
            BTreeMap::from([(module.into(), vec!["probe.".into()])]),
        )
        .unwrap()
    };
    let winner_request = context_with(5, MODULE_A);
    let (later_request, later_module, later_position) = match binding {
        CompetingBinding::Same => (context_with(5, MODULE_A), MODULE_A, 1),
        CompetingBinding::Prefixes => (context_with(5, MODULE_B), MODULE_B, 2),
        CompetingBinding::Document => (context_with(6, MODULE_A), MODULE_A, 1),
    };
    let before = Snapshot::read(&dest);
    let mut watch = dest.subscribe_writes();

    thread::scope(|scope| {
        // Both database copies are already prepared. The first hook remains blocked
        // independently while the other caller opens its copy and reaches its own hook.
        let winner = classify_then_pause(scope, &dest, &copy, &copy.db, &winner_request);
        let later = classify_then_pause(scope, &dest, &copy, &later_db, &later_request);
        for (classified, module, position) in [
            (&winner.classified, MODULE_A, 1),
            (&later.classified, later_module, later_position),
        ] {
            assert_static(classified, RestoreOutcome::Restored);
            assert_eq!(classified.entries().len(), 2);
            let entry = &classified.entries()[1];
            assert_eq!(
                (
                    entry.item_type(),
                    entry.position(),
                    entry.outcome(),
                    entry.module_id()
                ),
                (
                    RestoreItemType::ModuleItem,
                    position,
                    RestoreOutcome::Restored,
                    Some(module)
                )
            );
        }
        before.assert_unchanged(&dest);
        assert_eq!(before.state.3, 0);
        assert!(!watch.has_changed().unwrap());

        let expected = winner.classified.clone();
        let applied = winner.finish().unwrap();
        assert!(!applied.replay && applied.summary == expected);
        assert_eq!(destination_state(&dest).3, 1);
        assert_eq!(destination_state(&dest).2 - before.state.2, 2);
        assert!(dest.get(KEY).unwrap().payload.expose() == PAYLOAD);
        assert_eq!(item_meta(&dest, SyncName::Credential(KEY)).unwrap().1, 1);
        let module_a = ModuleSecretOwner::new(MODULE_A).unwrap();
        let module_b = ModuleSecretOwner::new(MODULE_B).unwrap();
        assert_eq!(
            dest.get_module_secret(&module_a, MODULE_NAME)
                .unwrap()
                .version,
            1
        );
        assert!(dest.get_module_secret(&module_b, MODULE_NAME).is_err());
        assert!(watch.has_changed().unwrap());
        watch.borrow_and_update();
        let after_winner = Snapshot::read(&dest);

        let result = later.finish();
        match binding {
            CompetingBinding::Same => assert_replay(result.unwrap(), &applied.summary),
            CompetingBinding::Prefixes | CompetingBinding::Document => {
                assert_eq!(result, Err(RestoreError::ReceiptBindingMismatch));
            }
        }
        after_winner.assert_unchanged(&dest);
        assert_replay(
            copy.check(&dest, &winner_request).unwrap(),
            &applied.summary,
        );
        after_winner.assert_unchanged(&dest);
        assert!(!watch.has_changed().unwrap());
    });
}

#[test]
fn simultaneous_applies_of_one_run_commit_once_and_return_the_same_summary() {
    race_applies(CompetingBinding::Same);
}

#[test]
fn simultaneous_apply_with_a_different_prefix_map_cannot_replace_the_receipt() {
    race_applies(CompetingBinding::Prefixes);
}

#[test]
fn simultaneous_apply_with_a_different_document_digest_cannot_replace_the_receipt() {
    race_applies(CompetingBinding::Document);
}
