use std::{cell::Cell, fs, rc::Rc};

use cortexkit_restore::run::{Phase, RestoreRunReply, RunState};

use super::PlaceInputs;
use crate::managed_restore::{
    answer,
    check::CheckedBinding,
    test_support::{
        assert_check, assert_placed, assert_refusal, destination_state, record_restore_event,
        with_copy_verified_observer, with_restore_controls, Fixture, RestoreEvent, TestDestination,
        DOCUMENT_SHA256, ITEM,
    },
};

const APPLIED: [RestoreEvent; 3] = [
    RestoreEvent::CopyVerified,
    RestoreEvent::Callback,
    RestoreEvent::Apply,
];
const REFUSED_AT_CALLBACK: [RestoreEvent; 2] = [RestoreEvent::CopyVerified, RestoreEvent::Callback];

fn checked(fixture: &Fixture) -> CheckedBinding {
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    fixture.run(&call, &reply, true).checked.unwrap()
}

fn encoded(reply: &RestoreRunReply) -> Vec<u8> {
    serde_json::to_vec(reply).unwrap()
}

#[test]
fn place_revalidates_the_verified_copy_and_check_and_first_replays_skip_callback() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let mut fresh = fixture.reply(Phase::Place, &fixture.live);
    fresh.confirmed_at_ms = Some(3);
    let check_call = fixture.call(Phase::Check);
    let check_reply = fixture.reply(Phase::Check, &fixture.live);
    let db = fixture.inspect_destination();
    let baseline = destination_state(&db);
    let destination = fixture.live.destination();
    let writes = destination.store().subscribe_writes();
    let mut unexpected_callback = || panic!("callback ran outside a place miss");

    let (preview, events) = with_restore_controls(false, || {
        fixture.run_with_place(
            &check_call,
            &check_reply,
            true,
            Some(PlaceInputs::new(Some(&binding), &mut unexpected_callback)),
        )
    });
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert!(preview.checked.is_some());
    assert_eq!(destination_state(&db), baseline);
    assert!(!writes.has_changed().unwrap());

    let source = fs::read(&fixture.database).unwrap();
    let wrap = fs::read(&fixture.wrap).unwrap();
    let (placed, events) = with_restore_controls(false, || {
        fixture.run_with_place(
            &call,
            &reply,
            true,
            Some(PlaceInputs::new(Some(&binding), &mut || {
                record_restore_event(RestoreEvent::Callback);
                assert_eq!(destination_state(&db), baseline);
                assert!(!writes.has_changed().unwrap());
                Some(encoded(&fresh))
            })),
        )
    });
    assert_eq!(events, APPLIED);
    assert_placed(&placed, &call);
    assert!(!placed.cleanup_failed);
    assert!(writes.has_changed().unwrap());
    assert!(destination.store().get(ITEM).is_ok());
    assert!(fs::read(&fixture.database).unwrap() == source);
    assert!(fs::read(&fixture.wrap).unwrap() == wrap);
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());

    fs::remove_dir_all(&fixture.prepared).unwrap();
    let after_commit = destination_state(&db);
    let writes = destination.store().subscribe_writes();
    let ((placed_again, checked_again), events) = with_restore_controls(false, || {
        let placed_again = fixture.run_with_place(
            &call,
            &reply,
            false,
            Some(PlaceInputs::new(Some(&binding), &mut unexpected_callback)),
        );
        let checked_again = fixture.run_with_place(
            &check_call,
            &check_reply,
            false,
            Some(PlaceInputs::new(Some(&binding), &mut unexpected_callback)),
        );
        (placed_again, checked_again)
    });
    assert!(events.is_empty());
    assert_eq!(placed_again.answer, placed.answer);
    assert_placed(&placed_again, &call);
    assert_check(&checked_again, &check_call, 0);
    assert!(checked_again.checked.is_none());
    assert_eq!(destination_state(&db), after_commit);
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn place_refuses_a_changed_plan_or_prefix_map_even_when_the_callback_would_agree() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    for mut reply in [
        changed_plan(&fixture, |plan| plan.joined = true),
        changed_plan(&fixture, |plan| {
            plan.secrets
                .insert("synthetic-other".into(), vec!["changed.".into()]);
        }),
    ] {
        assert!(
            reply.step.as_ref().unwrap().document_sha256.as_deref()
                == Some(fixture.document_digest.as_str())
        );
        let mut bytes = Some(encoded(&reply));
        let (outcome, events) = with_restore_controls(false, || {
            fixture.run_with_place(
                &call,
                &reply,
                true,
                Some(PlaceInputs::new(Some(&binding), &mut || {
                    record_restore_event(RestoreEvent::Callback);
                    bytes.take()
                })),
            )
        });
        assert_refusal(&outcome, &call, "plan_changed");
        assert!(events.is_empty());
        assert!(bytes.is_some());

        // The freshly changed plan is admissible on its own; it does not match the old check.
        reply.step.as_mut().unwrap().phase = Phase::Check;
        let preview = fixture.run(&fixture.call(Phase::Check), &reply, true);
        assert!(preview.checked.is_some());
        assert_eq!(destination_state(&db), before);
    }
}

fn changed_plan(
    fixture: &Fixture,
    change: impl FnOnce(&mut cortexkit_restore::plan::Plan),
) -> RestoreRunReply {
    let mut reply = fixture.reply(Phase::Place, &fixture.live);
    let plan = reply.plan.as_mut().unwrap();
    change(plan);
    reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
    reply
}

#[test]
fn unusable_callback_replies_and_verified_changes_never_reach_apply() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let destination = fixture.live.destination();
    let writes = destination.store().subscribe_writes();
    let mut wrong_run = fixture.reply(Phase::Place, &fixture.live);
    wrong_run.run = "rr_7dae65e82ac64d85843dbd5c99775dee".into();
    let mut changed_document = fixture.reply(Phase::Place, &fixture.live);
    assert!(fixture.document_digest != DOCUMENT_SHA256);
    changed_document.step.as_mut().unwrap().document_sha256 = Some(DOCUMENT_SHA256.into());
    let mut missing_document = fixture.reply(Phase::Place, &fixture.live);
    missing_document.step.as_mut().unwrap().document_sha256 = None;
    let mut changed_folder = fixture.reply(Phase::Place, &fixture.live);
    changed_folder.step.as_mut().unwrap().folder = Some(fixture.prepared.join("other"));
    let other_live = TestDestination::new("callback-other-vault");
    let changed_destination = fixture.reply(Phase::Place, &other_live);
    let changed_phase = fixture.reply(Phase::Check, &fixture.live);
    let changed_selection = changed_plan(&fixture, |plan| {
        plan.backup.manifest_id = "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae".into();
    });
    let changed_prefixes = changed_plan(&fixture, |plan| {
        plan.secrets
            .insert("claustrum".into(), vec!["changed.".into()]);
    });

    for (mut bytes, code) in [
        (None, "run_unknown"),
        (Some(b"{".to_vec()), "run_unknown"),
        (Some(encoded(&wrong_run)), "run_unknown"),
        (Some(encoded(&missing_document)), "run_unknown"),
        (Some(encoded(&changed_document)), "plan_changed"),
        (Some(encoded(&changed_folder)), "plan_changed"),
        (Some(encoded(&changed_destination)), "plan_changed"),
        (Some(encoded(&changed_phase)), "plan_changed"),
        (Some(encoded(&changed_selection)), "plan_changed"),
        (Some(encoded(&changed_prefixes)), "plan_changed"),
    ] {
        let (outcome, events) = with_restore_controls(false, || {
            fixture.run_with_place(
                &call,
                &reply,
                true,
                Some(PlaceInputs::new(Some(&binding), &mut || {
                    record_restore_event(RestoreEvent::Callback);
                    bytes.take()
                })),
            )
        });
        assert_eq!(events, REFUSED_AT_CALLBACK);
        assert_refusal(&outcome, &call, code);
        assert!(!outcome.cleanup_failed);
        assert_eq!(destination_state(&db), before);
        assert!(!writes.has_changed().unwrap());
        assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
    }
}

#[test]
fn a_run_expiring_during_preparation_is_refused_after_copy_verification() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let expired = Rc::new(Cell::new(false));
    let db = fixture.inspect_destination();
    let before = destination_state(&db);

    let expire = Rc::clone(&expired);
    let (outcome, events) = with_copy_verified_observer(
        move || expire.set(true),
        || {
            fixture.run_with_place(
                &call,
                &reply,
                true,
                Some(PlaceInputs::new(Some(&binding), &mut || {
                    record_restore_event(RestoreEvent::Callback);
                    let mut fresh = fixture.reply(Phase::Place, &fixture.live);
                    if expired.get() {
                        fresh.state = RunState::Expired;
                    }
                    Some(encoded(&fresh))
                })),
            )
        },
    );
    assert_eq!(events, REFUSED_AT_CALLBACK);
    assert_refusal(&outcome, &call, "run_unknown");
    assert!(!outcome.cleanup_failed);
    assert_eq!(destination_state(&db), before);
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
}

#[test]
fn place_replays_a_receipt_committed_in_the_callback_without_a_second_write() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let destination = fixture.live.destination();
    let mut writes = destination.store().subscribe_writes();
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let mut committed = None;

    let (outcome, events) = with_restore_controls(false, || {
        fixture.run_with_place(
            &call,
            &reply,
            true,
            Some(PlaceInputs::new(Some(&binding), &mut || {
                record_restore_event(RestoreEvent::Callback);
                assert!(committed.is_none());
                assert_eq!(destination_state(&db), before);
                assert!(!writes.has_changed().unwrap());
                let (report, events) = with_restore_controls(false, || fixture.commit_receipt());
                assert_eq!(events, [RestoreEvent::CopyVerified]);
                assert!(writes.has_changed().unwrap());
                drop(writes.borrow_and_update());
                committed = Some((report, destination_state(&db)));
                Some(encoded(&reply))
            })),
        )
    });
    assert_eq!(events, APPLIED);
    let (report, after_commit) = committed.unwrap();
    assert_eq!(outcome.answer, answer::placed(&report.summary).unwrap());
    assert_placed(&outcome, &call);
    assert!(!outcome.cleanup_failed);
    assert_eq!(destination_state(&db), after_commit);
    assert!(!writes.has_changed().unwrap());
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
}

#[test]
fn cleanup_failure_keeps_a_place_refusal_and_a_committed_place_answer() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let db = fixture.inspect_destination();
    let before = destination_state(&db);

    let make_place = |fresh: Option<RestoreRunReply>| {
        with_restore_controls(true, || {
            fixture.run_with_place(
                &call,
                &reply,
                true,
                Some(PlaceInputs::new(Some(&binding), &mut || {
                    record_restore_event(RestoreEvent::Callback);
                    fresh.as_ref().map(encoded)
                })),
            )
        })
    };
    let (refused, events) = make_place(None);
    assert_eq!(events, REFUSED_AT_CALLBACK);
    assert_refusal(&refused, &call, "run_unknown");
    assert!(refused.cleanup_failed);
    assert_eq!(destination_state(&db), before);
    assert_eq!(fs::read_dir(&fixture.scratch).unwrap().count(), 1);

    let (placed, events) = make_place(Some(fixture.reply(Phase::Place, &fixture.live)));
    assert_eq!(events, APPLIED);
    assert_placed(&placed, &call);
    assert!(placed.cleanup_failed);
    assert_eq!(destination_state(&db).3, before.3 + 1);
    assert_eq!(fs::read_dir(&fixture.scratch).unwrap().count(), 2);
}
