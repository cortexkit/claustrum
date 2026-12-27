use cortexkit_restore::{
    answer::AnswerResult,
    call::Call,
    run::{RunError, RunState, OP_RESTORE_RUN},
};
use serde_json::{json, Value};

use super::*;
use crate::managed_restore::test_support::{
    running_reply, TestDestination, ACCOUNT, COMMIT_HASH, DOCUMENT_SHA256, MACHINE, NAMESPACE, RUN,
};

#[test]
fn verified_check_and_place_bind_the_destination_without_an_undo_folder() {
    let fixture = TestDestination::new("verified");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    for phase in [Phase::Check, Phase::Place] {
        let parsed = call(phase, &folder, RUN);
        let parsed = ManagedCall::try_from(&parsed).unwrap();
        let request = run_request(&parsed);
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({"op": OP_RESTORE_RUN, "run": RUN})
        );

        let reply = running_reply(phase, &folder, &destination);
        let wire = serde_json::to_value(&reply).unwrap();
        assert!(wire["step"].get("undo").is_none());
        let bytes = serde_json::to_vec(&reply).unwrap();
        let verified = VerifiedStep::read(&parsed, &destination, Some(&bytes)).unwrap();
        assert_eq!(verified.run(), RUN);
        assert_eq!(verified.phase(), phase);
        assert_eq!(verified.folder().as_os_str(), folder.as_os_str());
        assert_eq!(verified.document_sha256(), DOCUMENT_SHA256);
        assert_eq!(verified.plan_sha256(), reply.plan_sha256.unwrap());
        assert_eq!(verified.plan().backup.commit_hash, COMMIT_HASH);
        assert_ne!(verified.plan_sha256(), verified.document_sha256());
        assert_ne!(verified.plan_sha256(), verified.plan().backup.commit_hash);
        assert!(std::ptr::eq(verified.destination(), &destination));
        assert!(std::ptr::eq(
            verified.destination().store(),
            destination.store()
        ));
        assert_eq!(verified.destination().machine_id(), MACHINE);
        assert_eq!(verified.destination().account_id(), ACCOUNT);
        for output in [format!("{verified:?}"), format!("{destination:?}")] {
            assert_redacted(&output);
        }
    }
}

#[test]
fn unavailable_or_unverified_service_replies_are_run_unknown() {
    let fixture = TestDestination::new("unverified");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    let parsed = call(Phase::Check, &folder, RUN);
    let parsed = ManagedCall::try_from(&parsed).unwrap();
    let reply = running_reply(Phase::Check, &folder, &destination);

    for bytes in [
        None,
        Some(&b"{"[..]),
        Some(&b"{\"code\":\"not_found\"}"[..]),
    ] {
        assert_refused(
            VerifiedStep::read(&parsed, &destination, bytes),
            "run_unknown",
        );
    }

    for (field, invalid) in [
        ("op", json!("synthetic-private-operation")),
        ("run", json!("synthetic-other-run")),
        ("state", json!(RunState::Expired)),
        ("state", json!("synthetic-unknown-state")),
        ("plan", Value::Null),
        ("plan", json!({"schema": "synthetic-private-schema"})),
        ("step", Value::Null),
        ("plan_sha256", json!(COMMIT_HASH)),
        ("confirmed_at_ms", Value::Null),
        ("confirmed_at_ms", json!(0)),
        ("confirmed_at_ms", json!(-1)),
    ] {
        let mut wire = serde_json::to_value(&reply).unwrap();
        wire[field] = invalid;
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert_refused(
            VerifiedStep::read(&parsed, &destination, Some(&bytes)),
            "run_unknown",
        );
    }

    for (field, invalid) in [
        ("module", json!("synthetic-other-module")),
        ("document_sha256", Value::Null),
        ("document_sha256", json!("synthetic-invalid-digest")),
    ] {
        let mut wire = serde_json::to_value(&reply).unwrap();
        wire["step"][field] = invalid;
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert_refused(
            VerifiedStep::read(&parsed, &destination, Some(&bytes)),
            "run_unknown",
        );
    }
}

#[test]
fn verified_step_for_store_a_refuses_a_destination_for_store_b() {
    let store_a = TestDestination::new("store-a");
    let store_b = TestDestination::new("store-b");
    let destination_a = store_a.destination();
    let destination_b = store_b.destination();
    let folder = store_a.root().join("synthetic-prepared");
    let parsed = call(Phase::Place, &folder, RUN);
    let parsed = ManagedCall::try_from(&parsed).unwrap();
    let reply = running_reply(Phase::Place, &folder, &destination_a);
    let bytes = serde_json::to_vec(&reply).unwrap();
    assert!(VerifiedStep::read(&parsed, &destination_a, Some(&bytes)).is_ok());
    assert_refused(
        VerifiedStep::read(&parsed, &destination_b, Some(&bytes)),
        "plan_changed",
    );
}

#[test]
fn verified_step_must_match_action_absolute_folder_and_entire_registration() {
    let fixture = TestDestination::new("mismatches");
    let destination = fixture.destination();
    let folder = fixture.root().join("synthetic-prepared");
    let parsed = call(Phase::Check, &folder, RUN);
    let parsed = ManagedCall::try_from(&parsed).unwrap();
    let reply = running_reply(Phase::Check, &folder, &destination);

    let mut changed_storage = reply.step.as_ref().unwrap().storage.clone().unwrap();
    changed_storage["storage_namespace"] = json!("synthetic-other-namespace");

    let alias = fixture.root().join(".").join("synthetic-prepared");
    assert_eq!(alias, folder);
    assert_ne!(alias.as_os_str(), folder.as_os_str());

    for (field, mismatch) in [
        ("phase", json!(Phase::Place)),
        ("folder", Value::Null),
        ("folder", json!(alias)),
        ("folder", json!(folder.join("child"))),
        ("storage", Value::Null),
        ("storage", changed_storage),
    ] {
        let mut wire = serde_json::to_value(&reply).unwrap();
        wire["step"][field] = mismatch;
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert_refused(
            VerifiedStep::read(&parsed, &destination, Some(&bytes)),
            "plan_changed",
        );
    }

    let relative_folder = Path::new("synthetic-prepared");
    let parsed = call(Phase::Check, relative_folder, RUN);
    let parsed = ManagedCall::try_from(&parsed).unwrap();
    let reply = running_reply(Phase::Check, relative_folder, &destination);
    let bytes = serde_json::to_vec(&reply).unwrap();
    assert_refused(
        VerifiedStep::read(&parsed, &destination, Some(&bytes)),
        "plan_changed",
    );
}

#[test]
fn pinned_run_example_is_not_authority_for_this_module() {
    let fixture = TestDestination::new("pinned-example");
    let destination = fixture.destination();
    let reply = RestoreRunReply::decode(PINNED_RUN_EXAMPLE.as_bytes()).unwrap();
    assert!(matches!(
        reply.verify_step_for(&reply.run, MODULE_ID),
        Err(RunError::OtherModulesStep)
    ));
    let folder = reply.step.as_ref().unwrap().folder.as_deref().unwrap();
    let parsed = call(Phase::Check, folder, &reply.run);
    let parsed = ManagedCall::try_from(&parsed).unwrap();
    assert_refused(
        VerifiedStep::read(&parsed, &destination, Some(PINNED_RUN_EXAMPLE.as_bytes())),
        "run_unknown",
    );
}

fn call(phase: Phase, folder: &Path, run: &str) -> Call {
    let mut args = vec![folder.to_str().unwrap(), "--run", run];
    if phase == Phase::Check {
        args.push("--check");
    }
    Call::parse(args).unwrap()
}

fn assert_refused(result: Result<VerifiedStep<'_>, Refusal>, code: &str) {
    let refusal = result.unwrap_err();
    assert_redacted(&format!("{refusal:?}"));
    let answer = refusal.into_answer();
    assert_eq!(answer.result, AnswerResult::Refused);
    let mut bytes = Vec::new();
    assert_eq!(answer.write_to(&mut bytes).unwrap(), 1);
    assert_redacted(std::str::from_utf8(&bytes).unwrap());
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["code"], code);
    assert!(wire.get("todo").is_none());
}

fn assert_redacted(output: &str) {
    for sentinel in [
        "synthetic-",
        RUN,
        ACCOUNT,
        MACHINE,
        NAMESPACE,
        COMMIT_HASH,
        DOCUMENT_SHA256,
    ] {
        assert!(!output.contains(sentinel));
    }
}

// This synthetic preview reply names `example`, not `claustrum`. Keep it inline
// so the test does not depend on separately distributed preview files.
const PINNED_RUN_EXAMPLE: &str = r#"{
  "confirmed_at_ms": 1798290000000,
  "finished": [
    {"counts": true, "module": "example", "phase": "here", "status": "done"},
    {"counts": true, "module": "remove_lost", "phase": "place", "status": "done"},
    {"code": "example_folder_unavailable", "counts": false, "module": "example", "phase": "prepare", "status": "refused"},
    {"counts": true, "module": "example", "phase": "prepare", "status": "done"},
    {"counts": true, "module": "settings", "phase": "place", "status": "done"}
  ],
  "op": "restore.run",
  "plan": {
    "backup": {
      "account_id": "01JTESTACCT00000000000000Q",
      "commit_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "device": "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
      "made_at_ms": 1798289940000,
      "manifest_id": "acacacacacacacacacacacacacacacac"
    },
    "here": {"machine_id": "01JTESTACCT00000000000000N"},
    "joined": false,
    "lost": {
      "account_device": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "machine_id": "01JTESTACCT00000000000000M",
      "name": "Fern Study"
    },
    "modules": [
      {
        "bytes": 1048576,
        "comes_back": [{"count": 2, "what": "chats"}],
        "entries": ["example/store"],
        "how": "copy",
        "lost_here": [{"ids": ["profile_example"], "names": ["Juniper"], "what": "profiles"}],
        "module": "example",
        "replaces": "folder",
        "version": "0.2.0"
      },
      {"bytes": 0, "how": "running", "module": "astrocyte", "version": "1.0.0"}
    ],
    "schema": "cortexkit.restore-plan/v1",
    "secrets": {},
    "settings": {
      "changes": 2,
      "plan_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    },
    "this_computer": false
  },
  "plan_sha256": "a84c5c1c56d05c6724855289ba7a6eb159ce5ffa8ebcbb5c0bde9f17e6e7daf1",
  "run": "rr_9da95001c17845e88500869270afb3aa",
  "state": "running",
  "step": {
    "document_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "folder": "/example/restores/rr_9da95001c17845e88500869270afb3aa/prepared/example",
    "module": "example",
    "phase": "check",
    "storage": {"kind": "sqlite", "path": "/example/data/example/store.db"},
    "undo": "/example/restores/rr_9da95001c17845e88500869270afb3aa/undo/example"
  }
}"#;
