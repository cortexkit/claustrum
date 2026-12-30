use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use cortexkit_restore::{
    call::Call,
    folder::DOCUMENT_NAME,
    manifest::How,
    plan::{LostHere, Plan},
    run::{Phase, RestoreRunReply, RunState},
};
use credentials_core::{
    recovery::seal_wrap_file, store::newest_migration_version,
    test_support::log_capture::CapturedLogs, MasterKey,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    call::ManagedCall,
    check::{run, CheckedBinding, Outcome},
    place::PlaceInputs,
    plan::AdmittedPlan,
    step::VerifiedStep,
    test_support::{
        assert_placed, assert_refusal, destination_state, record_restore_event, selection,
        with_restore_controls, Fixture, RestoreEvent, TestDestination, BACKUP_DEVICE, COMMIT_HASH,
        DOCUMENT_SHA256, ITEM, MACHINE, MANIFEST_ID, RUN,
    },
};

const STALE_RUN: &str = "rr_7dae65e82ac64d85843dbd5c99775dee";
const APPLIED: [RestoreEvent; 3] = [
    RestoreEvent::CopyVerified,
    RestoreEvent::Callback,
    RestoreEvent::Apply,
];

fn encode(reply: &RestoreRunReply) -> Vec<u8> {
    serde_json::to_vec(reply).unwrap()
}

fn checked(fixture: &Fixture) -> CheckedBinding {
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    fixture.run(&call, &reply, true).checked.unwrap()
}

fn invalid_replies(reply: &RestoreRunReply) -> Vec<(&'static str, Option<Vec<u8>>)> {
    let mut cases = vec![
        ("service unavailable", None),
        ("malformed", Some(b"{\"synthetic-private-wire\":".to_vec())),
        (
            "unknown to service",
            Some(b"{\"code\":\"not_found\"}".to_vec()),
        ),
    ];
    let valid = serde_json::to_value(reply).unwrap();
    for (case, field, invalid) in [
        ("another run", "run", json!(STALE_RUN)),
        ("expired", "state", json!(RunState::Expired)),
        ("unknown state", "state", json!("synthetic-unknown-state")),
        ("no active step", "step", Value::Null),
        ("no plan", "plan", Value::Null),
        ("wrong plan digest", "plan_sha256", json!(COMMIT_HASH)),
        ("zero confirmation", "confirmed_at_ms", json!(0)),
        ("negative confirmation", "confirmed_at_ms", json!(-1)),
    ] {
        let mut wire = valid.clone();
        wire[field] = invalid;
        cases.push((case, Some(serde_json::to_vec(&wire).unwrap())));
    }
    let mut unconfirmed = valid.clone();
    unconfirmed
        .as_object_mut()
        .unwrap()
        .remove("confirmed_at_ms");
    cases.push((
        "unconfirmed",
        Some(serde_json::to_vec(&unconfirmed).unwrap()),
    ));
    let mut no_digest = valid.clone();
    no_digest["step"]
        .as_object_mut()
        .unwrap()
        .remove("document_sha256");
    cases.push((
        "missing document digest",
        Some(serde_json::to_vec(&no_digest).unwrap()),
    ));
    for (case, field, invalid) in [
        (
            "wrong step module",
            "module",
            json!("synthetic-other-module"),
        ),
        (
            "invalid document digest",
            "document_sha256",
            json!("synthetic-invalid-digest"),
        ),
    ] {
        let mut wire = valid.clone();
        wire["step"][field] = invalid;
        cases.push((case, Some(serde_json::to_vec(&wire).unwrap())));
    }
    cases
}

#[test]
fn unverified_first_reply_refuses_before_copy_even_with_a_matching_receipt() {
    let fixture = Fixture::new();
    let db = fixture.inspect_destination();
    let destination = fixture.live.destination();
    for has_receipt in [false, true] {
        if has_receipt {
            fixture.commit_receipt();
        }
        let before = destination_state(&db);
        let writes = destination.store().subscribe_writes();
        for phase in [Phase::Check, Phase::Place] {
            let call = fixture.call(phase);
            let reply = fixture.reply(phase, &fixture.live);
            if has_receipt {
                // Prove the unmodified authorization replays the receipt without copy inputs.
                let replay = fixture.run(&call, &reply, false);
                assert_eq!(replay.answer.exit_code(), 0);
                assert!(replay.checked.is_none());
            }
            for (case, bytes) in invalid_replies(&reply) {
                let ((outcome, events), logs) = capture(|| {
                    with_restore_controls(false, || {
                        run(
                            &call,
                            &destination,
                            &selection(),
                            bytes.as_deref(),
                            None,
                            None,
                            None,
                        )
                        .unwrap()
                    })
                });
                assert!(events.is_empty(), "{case}");
                assert_refusal(&outcome, &call, "run_unknown");
                assert_redacted(&fixture, &reply, &outcome, &logs);
                assert!(!outcome.cleanup_failed, "{case}");
                assert_eq!(destination_state(&db), before, "{case}");
                assert!(!writes.has_changed().unwrap(), "{case}");
            }
        }
    }
}

#[test]
fn unverified_fresh_reply_refuses_after_copy_and_before_apply() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = fixture.live.destination().store().subscribe_writes();
    let prepared = tree(&fixture.prepared);
    for (case, mut bytes) in invalid_replies(&reply) {
        let ((outcome, events), logs) = capture(|| {
            with_restore_controls(false, || {
                fixture.run_with_place(
                    &call,
                    &reply,
                    true,
                    Some(PlaceInputs::new(Some(&binding), &mut || {
                        record_restore_event(RestoreEvent::Callback);
                        bytes.take()
                    })),
                )
            })
        });
        assert_eq!(
            events,
            [RestoreEvent::CopyVerified, RestoreEvent::Callback],
            "{case}"
        );
        assert_refusal(&outcome, &call, "run_unknown");
        assert_redacted(&fixture, &reply, &outcome, &logs);
        assert!(!outcome.cleanup_failed, "{case}");
        assert_eq!(destination_state(&db), before, "{case}");
        assert!(!writes.has_changed().unwrap(), "{case}");
        assert!(tree(&fixture.scratch).is_empty(), "{case}");
        assert!(tree(&fixture.prepared) == prepared, "{case}");
    }
}

#[test]
fn place_refuses_a_previously_checked_folder_spelled_differently() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let mut spelling = fixture.prepared.clone().into_os_string();
    spelling.push(std::path::MAIN_SEPARATOR_STR);
    let folder = PathBuf::from(spelling);
    assert_eq!(folder, fixture.prepared);
    assert_ne!(folder.as_os_str(), fixture.prepared.as_os_str());

    let call = Fixture::call_for(Phase::Place, &folder);
    let mut reply = fixture.reply(Phase::Place, &fixture.live);
    reply.step.as_mut().unwrap().folder = Some(folder);
    assert_changed_binding(&fixture, &binding, &call, &reply, &fixture.live);
}

#[test]
fn place_refuses_a_previously_checked_destination_with_a_new_registration() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let other = TestDestination::new("place-registration");
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &other);
    let original_db = fixture.inspect_destination();
    let original_state = destination_state(&original_db);
    assert_changed_binding(&fixture, &binding, &call, &reply, &other);
    assert_eq!(destination_state(&original_db), original_state);
}

fn assert_changed_binding(
    fixture: &Fixture,
    binding: &CheckedBinding,
    call: &Call,
    reply: &RestoreRunReply,
    live: &TestDestination,
) {
    let destination = live.destination();
    let bytes = encode(reply);
    let managed = ManagedCall::try_from(call).unwrap();
    let step = VerifiedStep::read(&managed, &destination, Some(&bytes)).unwrap();
    // The place's call, fresh registration and plan agree. Only the earlier check differs.
    assert!(AdmittedPlan::admit(&step, &selection()).is_ok());
    let db = Connection::open(live.root().join("store.db")).unwrap();
    let before = destination_state(&db);
    assert_eq!(before.3, 0);
    let writes = destination.store().subscribe_writes();
    let (outcome, events) = with_restore_controls(false, || {
        run(
            call,
            &destination,
            &selection(),
            Some(&bytes),
            Some(&fixture.scratch),
            fixture.recovery_key(),
            Some(PlaceInputs::new(Some(binding), &mut || {
                panic!("a mismatched check must not reach revalidation")
            })),
        )
        .unwrap()
    });
    assert_refusal(&outcome, call, "plan_changed");
    assert!(events.is_empty());
    assert!(!outcome.cleanup_failed);
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(tree(&fixture.scratch).is_empty());
}

#[test]
fn a_verified_step_can_still_disagree_with_the_call_or_actual_destination() {
    let fixture = Fixture::new();
    let call = fixture.call(Phase::Check);
    let mut changed_folder = fixture.reply(Phase::Check, &fixture.live);
    changed_folder.step.as_mut().unwrap().folder = Some(fixture.prepared.join("other"));
    let other = TestDestination::new("check-registration");
    for reply in [
        fixture.reply(Phase::Place, &fixture.live),
        fixture.reply(Phase::Check, &other),
        changed_folder,
    ] {
        assert_check_refuses(
            &fixture,
            &call,
            &reply,
            Some(&fixture.scratch),
            "plan_changed",
            &[],
        );
    }
}

#[test]
fn verified_plan_must_admit_the_selected_backup_machine_and_module_inventory() {
    let fixture = Fixture::new();
    let call = fixture.call(Phase::Check);
    for change in [
        (|plan: &mut Plan| {
            plan.modules.remove(0);
        }) as fn(&mut Plan),
        |plan| plan.modules.push(plan.modules[0].clone()),
        |plan| plan.modules[0].how = How::Command,
        |plan| plan.modules[0].lost_here.push(LostHere::unreadable_store()),
        |plan| {
            let entries = &mut plan.modules[0].entries;
            entries.push(entries[0].clone());
        },
        |plan| plan.here.machine_id = "synthetic-other-machine".into(),
        |plan| plan.lost.as_mut().unwrap().machine_id = MACHINE.into(),
        |plan| plan.backup.account_id = "synthetic-other-account".into(),
        |plan| plan.backup.manifest_id = "ae".repeat(16),
        |plan| plan.backup.device = "0e".repeat(16),
        |plan| plan.backup.commit_hash = "44".repeat(32),
    ] {
        let mut reply = fixture.reply(Phase::Check, &fixture.live);
        let plan = reply.plan.as_mut().unwrap();
        change(plan);
        reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
        assert_check_refuses(
            &fixture,
            &call,
            &reply,
            Some(&fixture.scratch),
            "plan_changed",
            &[],
        );
    }
}

#[test]
fn a_valid_step_digest_different_from_the_handoff_is_plan_changed() {
    let fixture = Fixture::new();
    let call = fixture.call(Phase::Check);
    let mut reply = fixture.reply(Phase::Check, &fixture.live);
    assert!(fixture.document_digest != DOCUMENT_SHA256);
    reply.step.as_mut().unwrap().document_sha256 = Some(DOCUMENT_SHA256.into());
    assert_check_refuses(
        &fixture,
        &call,
        &reply,
        Some(&fixture.scratch),
        "plan_changed",
        &[],
    );
}

#[test]
fn invalid_prepared_inputs_refuse_without_touching_the_prepared_tree_or_live_vault() {
    for (change, code) in [
        (
            (|fixture: &mut Fixture| {
                edit_document(fixture, |doc| {
                    doc["entries"][0].as_object_mut().unwrap().remove("digest");
                })
            }) as fn(&mut Fixture),
            "folder_unreadable",
        ),
        (
            |fixture| {
                edit_document(fixture, |doc| {
                    doc["entries"][1]["path"] = doc["entries"][0]["path"].clone();
                })
            },
            "folder_unreadable",
        ),
        (
            |fixture| edit_document(fixture, |doc| doc["module"] = json!("synthetic-other")),
            "other_module",
        ),
        (
            |fixture| fs::write(&fixture.database, b"synthetic-corrupt-backup").unwrap(),
            "folder_unreadable",
        ),
        (
            |fixture| {
                fs::hard_link(&fixture.wrap, fixture.scratch.join("synthetic-hard-link")).unwrap()
            },
            "folder_unreadable",
        ),
    ] {
        let mut fixture = Fixture::new();
        change(&mut fixture);
        let call = fixture.call(Phase::Check);
        let reply = fixture.reply(Phase::Check, &fixture.live);
        assert_check_refuses(&fixture, &call, &reply, Some(&fixture.scratch), code, &[]);
    }
}

#[test]
fn authenticated_bad_source_or_wrap_is_refused_after_copy_verification() {
    for (change, code) in [
        (
            (|fixture: &Fixture| {
                fs::write(&fixture.database, b"synthetic-not-a-database").unwrap();
                fixture.wrap.clone()
            }) as fn(&Fixture) -> PathBuf,
            "folder_unreadable",
        ),
        (
            |fixture| {
                fs::write(&fixture.wrap, b"synthetic-not-a-wrap").unwrap();
                fixture.wrap.clone()
            },
            "folder_unreadable",
        ),
        (relocate_wrap, "folder_unreadable"),
        (
            |fixture| {
                let wrong_master = MasterKey::from_bytes([69; 32]);
                let stale_wrap =
                    seal_wrap_file(fixture.recovery_key().unwrap(), &wrong_master).unwrap();
                fs::write(&fixture.wrap, stale_wrap).unwrap();
                fixture.wrap.clone()
            },
            "folder_unreadable",
        ),
        (
            |fixture| {
                let relocated = relocate_wrap(fixture);
                fs::create_dir(&fixture.wrap).unwrap();
                relocated
            },
            "recovery_write_failed",
        ),
    ] {
        let mut fixture = Fixture::new();
        let recovery_file = change(&fixture);
        fixture.refresh_required_entries(&recovery_file);
        let call = fixture.call(Phase::Check);
        let reply = fixture.reply(Phase::Check, &fixture.live);
        assert_check_refuses(
            &fixture,
            &call,
            &reply,
            Some(&fixture.scratch),
            code,
            &[RestoreEvent::CopyVerified],
        );
    }
}

fn relocate_wrap(fixture: &Fixture) -> PathBuf {
    let foreign = MasterKey::from_bytes([69; 32]);
    let relocated = fixture
        .wrap
        .with_file_name(format!("master-key.{}.wrapped", foreign.key_id().to_hex()));
    fs::rename(&fixture.wrap, &relocated).unwrap();
    relocated
}

#[test]
fn authenticated_source_database_failures_keep_their_contract_codes() {
    fn set_schema(db: &Connection, version: i64) {
        db.execute(
            "DELETE FROM cortexkit_schema_version WHERE namespace = 'credentials'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO cortexkit_schema_version (namespace, version, applied_at_unix)
             VALUES ('credentials', ?1, 0)",
            [version],
        )
        .unwrap();
    }

    for (edit_seed, code) in [
        (
            (|db: &Connection| set_schema(db, 63)) as fn(&Connection),
            "folder_unreadable",
        ),
        (
            |db| set_schema(db, i64::from(newest_migration_version()) + 1),
            "update_required",
        ),
        (
            |db| {
                db.execute_batch("ALTER TABLE cortexkit_schema_version RENAME COLUMN version TO unusable_version").unwrap()
            },
            "folder_unreadable",
        ),
        (
            |db| {
                assert!(
                    db.execute("UPDATE vault_secrets SET envelope = x'00'", [])
                        .unwrap()
                        > 0
                )
            },
            "folder_unreadable",
        ),
        (
            |db| {
                assert!(
                    db.execute(
                        "UPDATE audit_log SET actor = 'synthetic-tampered-actor'",
                        []
                    )
                    .unwrap()
                        > 0
                )
            },
            "folder_unreadable",
        ),
        (
            |db| {
                db.execute_batch(
                    "CREATE TRIGGER reject_fence_reset BEFORE DELETE ON cortexkit_fence
             BEGIN SELECT RAISE(ABORT, 'synthetic-fence-reset-message'); END;",
                )
                .unwrap()
            },
            "recovery_write_failed",
        ),
        (
            |db| {
                set_schema(db, 64);
                db.execute_batch("CREATE TABLE secret_phone_keys_v65 (synthetic_fixture TEXT)")
                    .unwrap();
            },
            "recovery_write_failed",
        ),
    ] {
        // SQL changes only the disposable seed, before the backup is published and digested.
        let fixture = Fixture::with_backup_seed_sql(edit_seed);
        assert_refuses_after_copy(&fixture, code);
    }
}

#[test]
fn a_separate_database_with_the_live_master_key_is_not_a_replacement() {
    let mut fixture = Fixture::new();
    fixture.use_same_master_key();
    assert_refuses_after_copy(&fixture, "plan_changed");
}

#[test]
fn same_computer_folder_cannot_use_the_live_store_as_its_source() {
    let mut fixture = Fixture::new();
    fixture.use_same_master_key();
    let live_db = fixture.live.root().join("store.db");
    fs::remove_file(&fixture.database).unwrap();
    fs::hard_link(live_db, &fixture.database).unwrap();
    fixture.refresh_required_entries(&fixture.wrap.clone());
    fixture.write_handoff_from(Some(super::test_support::MACHINE), true);
    let check = fixture.call(Phase::Check);
    let reply = fixture.same_computer_reply(Phase::Check);
    assert_check_refuses(
        &fixture,
        &check,
        &reply,
        Some(&fixture.scratch),
        "folder_unreadable",
        &[],
    );
}

fn assert_refuses_after_copy(fixture: &Fixture, code: &str) {
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    assert_check_refuses(
        fixture,
        &call,
        &reply,
        Some(&fixture.scratch),
        code,
        &[RestoreEvent::CopyVerified],
    );
}

#[test]
fn check_refuses_without_a_suitable_disjoint_scratch_parent() {
    let fixture = Fixture::new();
    let call = fixture.call(Phase::Check);
    let reply = fixture.reply(Phase::Check, &fixture.live);
    for parent in [
        None,
        Some(fixture.prepared.as_path()),
        Some(fixture.live.root()),
    ] {
        assert_check_refuses(&fixture, &call, &reply, parent, "no_destination", &[]);
    }
}

fn edit_document(fixture: &mut Fixture, edit: impl FnOnce(&mut Value)) {
    let path = fixture.prepared.join(DOCUMENT_NAME);
    let mut document = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut document);
    let bytes = serde_json::to_vec(&document).unwrap();
    fs::write(path, &bytes).unwrap();
    // The service confirmed these bytes; the individual handoff claims must still be checked.
    fixture.document_digest = format!("{:x}", Sha256::digest(bytes));
}

fn assert_check_refuses(
    fixture: &Fixture,
    call: &Call,
    reply: &RestoreRunReply,
    scratch_parent: Option<&Path>,
    code: &str,
    expected_events: &[RestoreEvent],
) {
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = fixture.live.destination().store().subscribe_writes();
    let prepared = tree(&fixture.prepared);
    let scratch = tree(&fixture.scratch);
    let ((outcome, events), logs) = capture(|| {
        with_restore_controls(false, || {
            run(
                call,
                &fixture.live.destination(),
                &selection(),
                Some(&encode(reply)),
                scratch_parent,
                fixture.recovery_key(),
                None,
            )
            .unwrap()
        })
    });
    assert_refusal(&outcome, call, code);
    assert_redacted(fixture, reply, &outcome, &logs);
    assert_eq!(events, expected_events);
    assert!(!outcome.cleanup_failed);
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(tree(&fixture.prepared) == prepared);
    assert!(tree(&fixture.scratch) == scratch);
}

#[test]
fn receipt_insert_abort_rolls_back_and_a_retry_performs_the_place() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let db = fixture.inspect_destination();
    let destination = fixture.live.destination();
    let writes = destination.store().subscribe_writes();
    fs::write(
        fixture.scratch.join("unrelated"),
        b"synthetic-unrelated-file",
    )
    .unwrap();
    let prepared = tree(&fixture.prepared);
    let unrelated = tree(&fixture.scratch);

    // A non-TEMP trigger also runs on the store's connection. Abort the receipt insert after
    // the in-flight transaction has already added credentials and audit rows.
    let editor = Connection::open(fixture.live.root().join("store.db")).unwrap();
    editor
        .execute_batch(
            "CREATE TRIGGER reject_restore_receipt AFTER INSERT ON restore_receipts
         BEGIN SELECT RAISE(ABORT, 'synthetic-nested-storage-message'); END;",
        )
        .unwrap();
    let before = destination_state(&db);
    let ((outcome, events), logs) = capture(|| place(&fixture, &call, &reply, &binding, false));
    assert_eq!(events, APPLIED);
    assert_refusal(&outcome, &call, "here_unreadable");
    assert_redacted(&fixture, &reply, &outcome, &logs);
    assert!(!outcome.cleanup_failed);
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(destination.store().get(ITEM).is_err());
    assert!(tree(&fixture.scratch) == unrelated);
    assert!(tree(&fixture.prepared) == prepared);

    editor
        .execute_batch("DROP TRIGGER reject_restore_receipt")
        .unwrap();
    let (retried, events) = place(&fixture, &call, &reply, &binding, false);
    assert_eq!(events, APPLIED);
    assert_placed(&retried, &call);
    assert!(!retried.cleanup_failed);
    let (_, credentials, audit, receipts) = destination_state(&db);
    assert_eq!((credentials, receipts), (before.1 + 1, before.3 + 1));
    assert!(audit > before.2);
    assert!(writes.has_changed().unwrap());
    assert!(destination.store().get(ITEM).is_ok());
    assert!(tree(&fixture.scratch) == unrelated);
    assert!(tree(&fixture.prepared) == prepared);
}

#[test]
fn committed_place_keeps_its_tasks_when_removing_scratch_fails() {
    let fixture = Fixture::new();
    let binding = checked(&fixture);
    let call = fixture.call(Phase::Place);
    let reply = fixture.reply(Phase::Place, &fixture.live);
    let prepared = tree(&fixture.prepared);
    let (placed, events) = place(&fixture, &call, &reply, &binding, true);
    assert_eq!(events, APPLIED);
    assert_placed(&placed, &call);
    assert!(placed.cleanup_failed);
    let mut children = fs::read_dir(&fixture.scratch).unwrap();
    let left = children.next().unwrap().unwrap().path();
    assert!(left.is_dir());
    assert!(children.next().is_none());
    let debug = format!("{placed:?}");
    assert!(!debug.contains(left.file_name().unwrap().to_str().unwrap()));
    let replay = fixture.run(&call, &reply, false);
    assert_eq!(placed.answer, replay.answer);
    assert!(!replay.cleanup_failed);
    assert!(tree(&fixture.prepared) == prepared);
}

fn place(
    fixture: &Fixture,
    call: &Call,
    reply: &RestoreRunReply,
    binding: &CheckedBinding,
    fail_removal: bool,
) -> (Outcome, Vec<RestoreEvent>) {
    with_restore_controls(fail_removal, || {
        fixture.run_with_place(
            call,
            reply,
            true,
            Some(PlaceInputs::new(Some(binding), &mut || {
                record_restore_event(RestoreEvent::Callback);
                Some(encode(reply))
            })),
        )
    })
}

const CAPTURE_PROBE: &str = "restore refusal capture active";

fn capture<T>(operation: impl FnOnce() -> T) -> (T, CapturedLogs) {
    let logs = CapturedLogs::new();
    let result = logs.during(|| {
        // The adapter need not log. A span proves the collector was listening during the call.
        tracing::info_span!(target: "test.managed_restore", "capture", probe = CAPTURE_PROBE)
            .in_scope(operation)
    });
    (result, logs)
}

fn assert_redacted(
    fixture: &Fixture,
    reply: &RestoreRunReply,
    outcome: &Outcome,
    logs: &CapturedLogs,
) {
    let mut wire = Vec::new();
    outcome.answer.write_to(&mut wire).unwrap();
    let wire = std::str::from_utf8(&wire).unwrap();
    let paths = [
        fixture.prepared.as_path(),
        fixture.scratch.as_path(),
        fixture.live.root(),
    ];
    // Include JSON-escaped spellings of paths (notably for Windows).
    let escaped_paths = paths.map(|path| serde_json::to_string(path).unwrap());
    let wrap_name = fixture.wrap.file_name().unwrap().to_str().unwrap();
    let key_id = wrap_name
        .strip_prefix("master-key.")
        .unwrap()
        .strip_suffix(".wrapped")
        .unwrap();
    let mut forbidden = vec![
        "synthetic",
        RUN,
        STALE_RUN,
        ITEM,
        BACKUP_DEVICE,
        MANIFEST_ID,
        COMMIT_HASH,
        DOCUMENT_SHA256,
        fixture.document_digest.as_str(),
        reply.plan_sha256.as_deref().unwrap(),
        "source.sqlite",
        "backup-wraps",
        wrap_name,
        key_id,
    ];
    forbidden.extend(paths.map(|path| path.to_str().unwrap()));
    forbidden.extend(escaped_paths.iter().map(|value| &value[1..value.len() - 1]));
    let debug = format!("{outcome:?}");
    for (index, &sentinel) in forbidden.iter().enumerate() {
        assert!(
            !debug.contains(sentinel)
                && !wire.contains(sentinel)
                && !outcome.answer.sentence.contains(sentinel),
            "private fixture value {index} reached the answer or debug output"
        );
    }
    logs.assert_never_logged(CAPTURE_PROBE, forbidden);
}

#[derive(PartialEq, Eq)]
enum TreeEntry {
    Directory,
    File(Vec<u8>),
    Link(PathBuf),
}

fn tree(root: &Path) -> BTreeMap<PathBuf, TreeEntry> {
    fn visit(root: &Path, path: &Path, files: &mut BTreeMap<PathBuf, TreeEntry>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            let kind = entry.file_type().unwrap();
            let contents = if kind.is_dir() {
                visit(root, &path, files);
                TreeEntry::Directory
            } else if kind.is_symlink() {
                TreeEntry::Link(fs::read_link(path).unwrap())
            } else {
                assert!(kind.is_file());
                TreeEntry::File(fs::read(path).unwrap())
            };
            files.insert(relative, contents);
        }
    }
    let mut files = BTreeMap::new();
    visit(root, root, &mut files);
    files
}
