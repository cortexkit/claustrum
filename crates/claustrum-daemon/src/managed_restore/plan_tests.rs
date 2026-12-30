use std::path::Path;

use cortexkit_restore::{
    answer::AnswerResult,
    call::Call,
    plan::{LostHere, Plan, PlanModule},
    run::{Phase, RestoreRunReply},
};
use serde_json::Value;

use super::*;
use crate::managed_restore::{
    call::ManagedCall,
    destination::Destination,
    test_support::{
        running_reply, TestDestination, ACCOUNT, BACKUP_DEVICE, COMMIT_HASH, DOCUMENT_SHA256,
        MACHINE, MANIFEST_ID, RUN,
    },
};

const LOST_ACCOUNT_DEVICE: &str =
    "3333333333333333333333333333333333333333333333333333333333333333";
const OTHER_MODULE: &str = "synthetic-other-module";

#[test]
fn joined_and_lost_account_device_do_not_control_admission() {
    let fixture = TestDestination::new("account-membership");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    for joined in [false, true] {
        for account_device in [None, Some(LOST_ACCOUNT_DEVICE)] {
            let reply = reply_with(&destination, &folder, |plan| {
                plan.joined = joined;
                plan.lost.as_mut().unwrap().account_device = account_device.map(str::to_owned);
            });
            let step = verified_step(&destination, &folder, &reply);
            let admitted = AdmittedPlan::admit(&step, &selection()).unwrap();
            assert!(std::ptr::eq(admitted.step(), &step));
            assert_eq!(admitted.entries(), [STORE_ENTRY, RECOVERY_ENTRY]);
            assert!(destination
                .store()
                .replay_restore_receipt(admitted.context())
                .unwrap()
                .is_none());
            assert_redacted(
                &format!("{admitted:?} {:?}", admitted.context()),
                step.plan_sha256(),
            );
        }
    }
}

#[test]
fn accepts_any_combination_and_order_of_optional_entries_and_losses_in_another_module() {
    let fixture = TestDestination::new("approved-inventory");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    for entries in [
        &[RECOVERY_ENTRY, STORE_ENTRY][..],
        &[STORE_ENTRY, SIGNED_PAYLOADS_ENTRY, RECOVERY_ENTRY],
        &[SIGNED_ENVELOPES_ENTRY, RECOVERY_ENTRY, STORE_ENTRY],
        &[
            SIGNED_ENVELOPES_ENTRY,
            STORE_ENTRY,
            RECOVERY_ENTRY,
            SIGNED_PAYLOADS_ENTRY,
        ],
    ] {
        let reply = reply_with(&destination, &folder, |plan| {
            plan.modules[0].entries = entries.iter().copied().map(str::to_owned).collect();
            plan.modules.insert(
                0,
                PlanModule {
                    module: OTHER_MODULE.into(),
                    how: How::Command,
                    lost_here: vec![synthetic_loss()],
                    ..PlanModule::default()
                },
            );
            plan.secrets
                .insert(OTHER_MODULE.into(), vec!["synthetic-other.".into()]);
        });
        let step = verified_step(&destination, &folder, &reply);
        assert_eq!(
            AdmittedPlan::admit(&step, &selection()).unwrap().entries(),
            entries
        );
    }
}

#[test]
fn refuses_missing_duplicate_or_non_running_vault_rows_and_vault_losses() {
    let fixture = TestDestination::new("vault-row");
    assert_plan_changes(&fixture, "wrong module", |plan| {
        plan.modules[0].module = OTHER_MODULE.into();
    });
    assert_plan_changes(&fixture, "duplicate vault rows", |plan| {
        plan.modules.push(plan.modules[0].clone());
    });
    assert_plan_changes(&fixture, "wrong restore mode", |plan| {
        plan.modules[0].how = How::Command;
    });
    assert_plan_changes(&fixture, "vault losses", |plan| {
        plan.modules[0].lost_here.push(synthetic_loss());
    });
    assert_plan_changes(&fixture, "unreadable vault inventory", |plan| {
        plan.modules[0].lost_here.push(LostHere::unreadable_store());
    });
}

#[test]
fn refuses_missing_duplicate_and_unrecognized_entries_in_the_vault_inventory() {
    let fixture = TestDestination::new("wrong-inventory");
    for (case, entries) in [
        ("missing store", &[RECOVERY_ENTRY][..]),
        ("missing recovery", &[STORE_ENTRY][..]),
        (
            "duplicate store",
            &[STORE_ENTRY, RECOVERY_ENTRY, STORE_ENTRY],
        ),
        (
            "duplicate recovery",
            &[STORE_ENTRY, RECOVERY_ENTRY, RECOVERY_ENTRY],
        ),
        (
            "duplicate historical tree",
            &[
                STORE_ENTRY,
                RECOVERY_ENTRY,
                SIGNED_PAYLOADS_ENTRY,
                SIGNED_PAYLOADS_ENTRY,
            ],
        ),
        (
            "unrecognized entry",
            &[STORE_ENTRY, RECOVERY_ENTRY, "claustrum/synthetic-entry"],
        ),
    ] {
        assert_plan_changes(&fixture, case, |plan| {
            plan.modules[0].entries = entries.iter().copied().map(str::to_owned).collect();
        });
    }
}

#[test]
fn refuses_invalid_or_mismatched_machines() {
    let fixture = TestDestination::new("machine-binding");
    assert_plan_changes(&fixture, "same machine", |plan| {
        plan.lost.as_mut().unwrap().machine_id = MACHINE.into();
    });
    assert_plan_changes(&fixture, "wrong destination machine", |plan| {
        plan.here.machine_id = "synthetic-other-machine".into();
    });
    assert_plan_changes(&fixture, "invalid lost machine", |plan| {
        plan.lost.as_mut().unwrap().machine_id.clear();
    });
}

#[test]
fn same_computer_admission_does_not_use_the_lost_account_entry() {
    let fixture = TestDestination::new("same-computer-plan");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    for keep_lost in [false, true] {
        let reply = reply_with(&destination, &folder, |plan| {
            plan.this_computer = true;
            if !keep_lost {
                plan.lost = None;
            }
        });
        let step = verified_step(&destination, &folder, &reply);
        let admitted = AdmittedPlan::admit(&step, &selection()).unwrap();
        assert_eq!(admitted.source_machine(), Some(MACHINE));
    }
}

#[test]
fn refuses_each_mismatched_backup_field() {
    let fixture = TestDestination::new("backup-binding");
    assert_plan_changes(&fixture, "wrong account", |plan| {
        plan.backup.account_id = "synthetic-other-account".into();
    });
    assert_plan_changes(&fixture, "wrong backup device", |plan| {
        plan.backup.device = "0e".repeat(16);
    });
    assert_plan_changes(&fixture, "wrong manifest id", |plan| {
        plan.backup.manifest_id = "ab".repeat(15);
    });
    assert_plan_changes(&fixture, "wrong commit hash", |plan| {
        plan.backup.commit_hash = "44".repeat(32);
    });
}

#[test]
fn refuses_invalid_prefixes_even_in_another_modules_approved_list() {
    let fixture = TestDestination::new("prefix-binding");
    assert_plan_changes(&fixture, "invalid prefix in the complete map", |plan| {
        plan.secrets.insert(
            OTHER_MODULE.into(),
            vec!["synthetic-private-prefix:".into()],
        );
    });
}

fn selection() -> BackupSelection<'static> {
    BackupSelection::new(BACKUP_DEVICE, MANIFEST_ID, COMMIT_HASH)
}

fn synthetic_loss() -> LostHere {
    LostHere::from_all(
        "credentials",
        vec!["synthetic-private-id".into()],
        Some(vec!["Synthetic private name".into()]),
    )
    .unwrap()
}

fn reply_with(
    destination: &Destination<'_>,
    folder: &Path,
    change: impl FnOnce(&mut Plan),
) -> RestoreRunReply {
    let mut reply = running_reply(Phase::Check, folder, destination);
    let plan = reply.plan.as_mut().unwrap();
    change(plan);
    reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
    reply
}

fn verified_step<'a>(
    destination: &'a Destination<'a>,
    folder: &Path,
    reply: &RestoreRunReply,
) -> VerifiedStep<'a> {
    let parsed = Call::parse([folder.to_str().unwrap(), "--check", "--run", RUN]).unwrap();
    let call = ManagedCall::try_from(&parsed).unwrap();
    let bytes = serde_json::to_vec(reply).unwrap();
    VerifiedStep::read(&call, destination, Some(&bytes)).expect("the service step must verify")
}

fn assert_plan_changes(fixture: &TestDestination, case: &str, change: impl FnOnce(&mut Plan)) {
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    let reply = reply_with(&destination, &folder, change);
    let step = verified_step(&destination, &folder, &reply);
    let Err(refusal) = AdmittedPlan::admit(&step, &selection()) else {
        panic!("the plan must refuse: {case}");
    };
    assert_redacted(&format!("{refusal:?}"), step.plan_sha256());
    let answer = refusal.into_answer();
    assert_eq!(answer.result, AnswerResult::Refused, "{case}");
    let mut bytes = Vec::new();
    assert_eq!(answer.write_to(&mut bytes).unwrap(), 1, "{case}");
    assert_redacted(std::str::from_utf8(&bytes).unwrap(), step.plan_sha256());
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["code"], "plan_changed", "{case}");
    assert!(wire.get("todo").is_none(), "{case}");
}

fn assert_redacted(output: &str, plan_sha256: &str) {
    for sentinel in [
        "synthetic-",
        "Synthetic private name",
        "Replacement fixture",
        "fixture.",
        MODULE_ID,
        RUN,
        ACCOUNT,
        MACHINE,
        BACKUP_DEVICE,
        MANIFEST_ID,
        COMMIT_HASH,
        DOCUMENT_SHA256,
        LOST_ACCOUNT_DEVICE,
        plan_sha256,
    ] {
        assert!(!output.contains(sentinel));
    }
}
