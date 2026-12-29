use super::*;
use crate::store::module_secrets::MODULE_SECRET_MAX_ITEMS;
use std::{
    sync::{mpsc, Arc, Mutex},
    thread,
};

const FIRST: &str = "probe.a";
const SECOND: &str = "probe.b";
const DEST_VALUE: &[u8] = b"created on the destination";
type Decision = (u64, RestoreOutcome, Option<RestoreReason>);
const FIRST_RESTORED: Decision = (1, RestoreOutcome::Restored, None);
const SECOND_RESTORED: Decision = (2, RestoreOutcome::Restored, None);
const FIRST_TAKEN: Decision = (1, RestoreOutcome::AlreadyHere, None);
const FIRST_FULL: Decision = (1, RestoreOutcome::Skipped, Some(RestoreReason::ModuleFull));
const SECOND_FULL: Decision = (2, RestoreOutcome::Skipped, Some(RestoreReason::ModuleFull));

fn source_and_request(root: &Path, source: EncryptedStore) -> (WorkingCopy, RestoreRunContext) {
    put_module(&source, MODULE_A, SECOND, false);
    put_module(&source, MODULE_A, FIRST, false);
    (
        WorkingCopy::from_source(root, source),
        context(
            5,
            BTreeMap::from([(MODULE_A.into(), vec!["probe.".into()])]),
        )
        .unwrap(),
    )
}

fn fill_module(dest: &EncryptedStore, count: usize) {
    for index in 0..count {
        put_module(dest, MODULE_A, &format!("existing.{index}"), false);
    }
}

fn assert_decisions(summary: &RestoreSummary, expected: &[Decision]) {
    assert_eq!(
        summary
            .entries()
            .iter()
            .map(|entry| (entry.position(), entry.outcome(), entry.reason()))
            .collect::<Vec<_>>(),
        expected
    );
    for (_, outcome, reason) in expected {
        assert_eq!(
            summary.count(RestoreItemType::ModuleItem, *outcome, *reason),
            expected
                .iter()
                .filter(|(_, o, r)| o == outcome && r == reason)
                .count() as u64
        );
    }
    assert_eq!(summary.omitted(), 0);
}

fn assert_receipt(dest: &EncryptedStore, request: &RestoreRunContext, report: &RestoreReport) {
    assert!(!report.replay);
    let receipt = sql(dest, |conn| Ok(restore_receipt::lookup(conn, request))).unwrap();
    let Some(RestoreReplay(summary)) = receipt else {
        panic!("the apply did not write a receipt");
    };
    assert_eq!(summary, report.summary);
    assert_eq!(destination_state(dest).3, 1);
}

fn claim_first(dest: &EncryptedStore) {
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    dest.put_module_secret(&owner, FIRST, DEST_VALUE, None, None)
        .unwrap();
    dest.put_module_secret(&owner, FIRST, DEST_VALUE, Some(1), None)
        .unwrap();
}

fn assert_first_kept_and_second_restored(dest: &EncryptedStore) {
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    let kept = dest.get_module_secret(&owner, FIRST).unwrap();
    assert!(kept.value.expose() == DEST_VALUE);
    assert_eq!(kept.version, 2);
    let inserted = dest.get_module_secret(&owner, SECOND).unwrap();
    assert!(inserted.value.expose() == PAYLOAD);
    assert_eq!(inserted.version, 1);
}

#[test]
fn name_created_between_check_and_apply_wins() {
    let (root, source) = rig("restore-check-name-source", 171);
    let (_dest_root, dest) = rig("restore-check-name-dest", 172);
    let (copy, request) = source_and_request(root.path(), source);
    let check = copy.check(&dest, &request).unwrap();
    assert_decisions(&check.summary, &[FIRST_RESTORED, SECOND_RESTORED]);

    claim_first(&dest);
    let report = copy.run(&dest, &request, RestoreMode::Apply).unwrap();
    assert_decisions(&report.summary, &[FIRST_TAKEN, SECOND_RESTORED]);
    assert_first_kept_and_second_restored(&dest);
    assert_receipt(&dest, &request, &report);
}

#[test]
fn module_filled_between_check_and_apply_skips_both_names() {
    let (root, source) = rig("restore-check-capacity-source", 171);
    let (_dest_root, dest) = rig("restore-check-capacity-dest", 172);
    fill_module(&dest, MODULE_SECRET_MAX_ITEMS - 1);
    let (copy, request) = source_and_request(root.path(), source);
    let check = copy.check(&dest, &request).unwrap();
    assert_decisions(&check.summary, &[SECOND_FULL, FIRST_RESTORED]);

    put_module(&dest, MODULE_A, "existing.last", false);
    let watch = dest.subscribe_writes();
    let report = copy.run(&dest, &request, RestoreMode::Apply).unwrap();
    assert_decisions(&report.summary, &[FIRST_FULL, SECOND_FULL]);
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    assert!(dest.get_module_secret(&owner, FIRST).is_err());
    assert!(dest.get_module_secret(&owner, SECOND).is_err());
    assert!(dest.get_module_secret(&owner, "existing.last").is_ok());
    assert!(!watch.has_changed().unwrap());
    assert_receipt(&dest, &request, &report);
}

fn apply_with_destination_change(
    dest: &EncryptedStore,
    copy: &WorkingCopy,
    request: &RestoreRunContext,
    before: &[Decision],
    change: impl FnOnce(),
) -> RestoreReport {
    thread::scope(|scope| {
        let (classified_tx, classified_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        // The store outlives the apply thread. Its hook must not keep the channel
        // open if the apply returns or panics before reaching classification.
        let sender = Arc::new(classified_tx);
        let notify = Arc::downgrade(&sender);
        let resume_rx = Mutex::new(Some(resume_rx));
        dest.set_restore_after_classification_hook(move |_, summary| {
            let resume = resume_rx.lock().unwrap().take().expect("second pause");
            notify.upgrade().unwrap().send(summary.clone()).unwrap();
            resume.recv().unwrap();
        });
        let apply = scope.spawn(move || {
            let _sender = sender;
            copy.run(dest, request, RestoreMode::Apply)
        });
        let paused = classified_rx.recv().expect("apply did not pause");
        assert_decisions(&paused, before);
        assert_eq!(destination_state(dest).3, 0);
        change();
        assert_eq!(destination_state(dest).3, 0);
        let watch = dest.subscribe_writes();
        resume_tx.send(()).unwrap();
        let report = apply.join().unwrap().unwrap();
        assert!(watch.has_changed().unwrap());
        report
    })
}

#[test]
fn name_claimed_during_apply_wins_over_the_first_classification() {
    let (root, source) = rig("restore-apply-name-source", 171);
    let (_dest_root, dest) = rig("restore-apply-name-dest", 172);
    let (copy, request) = source_and_request(root.path(), source);
    let report = apply_with_destination_change(
        &dest,
        &copy,
        &request,
        &[FIRST_RESTORED, SECOND_RESTORED],
        || claim_first(&dest),
    );
    assert_decisions(&report.summary, &[FIRST_TAKEN, SECOND_RESTORED]);
    assert_first_kept_and_second_restored(&dest);
    assert_receipt(&dest, &request, &report);
}

#[test]
fn capacity_freed_during_apply_admits_the_next_name_in_byte_order() {
    let (root, source) = rig("restore-apply-capacity-source", 171);
    let (_dest_root, dest) = rig("restore-apply-capacity-dest", 172);
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    fill_module(&dest, MODULE_SECRET_MAX_ITEMS);
    let (copy, request) = source_and_request(root.path(), source);
    let report =
        apply_with_destination_change(&dest, &copy, &request, &[FIRST_FULL, SECOND_FULL], || {
            dest.delete_module_secret(&owner, "existing.0", Some(1))
                .unwrap()
        });
    assert_decisions(&report.summary, &[SECOND_FULL, FIRST_RESTORED]);
    let inserted = dest.get_module_secret(&owner, FIRST).unwrap();
    assert!(inserted.value.expose() == PAYLOAD);
    assert_eq!(inserted.version, 1);
    assert!(dest.get_module_secret(&owner, SECOND).is_err());
    assert!(dest.get_module_secret(&owner, "existing.0").is_err());
    assert_receipt(&dest, &request, &report);
}
