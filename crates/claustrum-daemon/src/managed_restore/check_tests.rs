use std::{cell::Cell, fs, rc::Rc};

use cortexkit_restore::run::RunState;
use credentials_core::audit::{AuditCtx, AuditOp};
use rusqlite::Connection;

use super::*;
use crate::managed_restore::{
    plan::STORE_ENTRY,
    test_support::{
        assert_check, assert_placed, assert_refusal, destination_state, selection, wire,
        with_copy_verified_observer, with_restore_controls, Fixture, RestoreEvent, TestDestination,
        ACCOUNT, BACKUP_DEVICE, COMMIT_HASH, DOCUMENT_SHA256, ITEM, MACHINE, MANIFEST_ID,
        OLD_MACHINE, RUN,
    },
};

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
    assert_eq!(checked.source_machine.as_deref(), Some(OLD_MACHINE));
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
            assert_placed(&outcome, &call);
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
fn a_backup_without_the_wrapped_master_key_ends_well_and_changes_nothing() {
    let fixture = Fixture::new();
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = fixture.live.destination().store().subscribe_writes();
    for phase in [Phase::Check, Phase::Place] {
        for with_key in [false, true] {
            let call = fixture.call(phase);
            let mut reply = fixture.reply(phase, &fixture.live);
            let plan = reply.plan.as_mut().unwrap();
            plan.modules[0].entries = vec![STORE_ENTRY.into()];
            reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
            let (outcome, events) =
                with_restore_controls(false, || fixture.run(&call, &reply, with_key));
            assert!(events.is_empty());
            assert!(outcome.checked.is_none());
            let wire = wire(&outcome, &call, 0);
            assert_eq!(wire["result"], "nothing");
            assert_eq!(
                wire["sentence"],
                "The sign-ins and keys in this backup can't come back. The computer it is from \
                 had no recovery key."
            );
            assert_eq!(
                wire["todo"],
                serde_json::json!([{"code":"restore_no_recovery_key", "group":"sign_in"}])
            );
            // Nobody opened the copy, so nobody knows how much it holds.
            assert!(wire.get("comes_back").is_none());
        }
    }
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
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
            None,
        )
        .unwrap()
    });
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert!(outcome.cleanup_failed);
    assert_refusal(&outcome, &call, "recovery_key_wrong");
}
