use super::*;
use cortexkit_restore::answer::AnswerResult;
use serde_json::{json, Value};

const PRIVATE_INPUT: &str = "synthetic-private-input";

#[test]
fn core_restore_errors_have_their_contract_codes() {
    for (error, code) in [
        (RestoreError::ReceiptBindingMismatch, "plan_changed"),
        (RestoreError::ReceiptDamaged, "here_unreadable"),
        (RestoreError::Storage, "here_unreadable"),
        (RestoreError::InvalidSummary, "here_unreadable"),
    ] {
        assert_refused(error.into(), code, None);
    }

    use RestoreSourceError::*;
    for (error, code) in [
        (SameVault, "plan_changed"),
        (SchemaTooOld, "folder_unreadable"),
        (SchemaTooNew, "update_required"),
        (DatabaseDamaged, "folder_unreadable"),
        (StoreUnreadable, "folder_unreadable"),
        (AuditKeyUnreadable, "folder_unreadable"),
        (AuditChainBroken, "folder_unreadable"),
        (WrapAbsent, "folder_unreadable"),
        (WrapInvalid, "folder_unreadable"),
        (WrapStale, "folder_unreadable"),
        (WrapForAnotherStore, "folder_unreadable"),
        (WrongRecoveryKey, "recovery_key_wrong"),
        (LeaseUnavailable, "recovery_write_failed"),
        (FenceResetFailed, "recovery_write_failed"),
        (MigrationFailed, "recovery_write_failed"),
    ] {
        assert_refused(RestoreError::Source(error).into(), code, None);
    }
}

#[test]
fn every_core_context_error_is_plan_changed() {
    use RestoreContextError::*;
    for error in [
        InvalidRestoreRunId,
        InvalidMachineId,
        SameMachine,
        InvalidPlanDigest,
        InvalidDocumentDigest,
        InvalidModuleId,
        InvalidPrefix,
        TooManyPrefixes,
        PrefixMapTooLarge,
    ] {
        assert_refused(error.into(), "plan_changed", None);
    }
}

#[test]
fn unverified_run_differs_from_a_verified_but_changed_binding() {
    for refusal in [
        Refusal::unverified_run(),
        RunError::Undecodable.into(),
        RunError::InvalidDocumentDigest.into(),
        RunError::PlanDigestMismatch {
            expected: "synthetic-expected-digest".into(),
            actual: PRIVATE_INPUT.into(),
        }
        .into(),
    ] {
        assert_refused(refusal, "run_unknown", None);
    }
    assert_refused(Refusal::binding_changed(), "plan_changed", None);
    assert_refused(Refusal::missing_check(), "plan_changed", None);
}

#[test]
fn handoff_failures_do_not_expose_module_names_or_entry_details() {
    assert_refused(
        FolderError::OtherModule {
            expected: "claustrum".into(),
            found: PRIVATE_INPUT.into(),
        }
        .into(),
        "other_module",
        None,
    );
    assert_refused(
        FolderError::DigestMismatch {
            id: PRIVATE_INPUT.into(),
            expected: "synthetic-expected-digest".into(),
            actual: "synthetic-actual-digest".into(),
        }
        .into(),
        "folder_unreadable",
        None,
    );
    assert_refused(Refusal::invalid_handoff(), "folder_unreadable", None);
}

#[test]
fn adapter_refuses_missing_key_or_unsuitable_scratch_parent() {
    assert_refused(Refusal::missing_recovery_key(), "needs_recovery_key", None);
    assert_refused(Refusal::unsuitable_scratch_parent(), "no_destination", None);
}

#[test]
fn only_typed_disk_full_during_scratch_io_is_no_room() {
    let full = || io::Error::new(io::ErrorKind::StorageFull, PRIVATE_INPUT);
    assert_refused(Refusal::scratch_io(full(), None, None), "no_room", None);
    assert_refused(
        FolderError::Io {
            path: PRIVATE_INPUT.into(),
            message: full().to_string(),
        }
        .into(),
        "folder_unreadable",
        None,
    );
    assert_refused(Refusal::wrap_read_io(full()), "recovery_write_failed", None);
    assert_refused(
        Refusal::scratch_io(
            io::Error::other(format!("No space left on device: {PRIVATE_INPUT}")),
            Some(20),
            Some(0),
        ),
        "recovery_write_failed",
        None,
    );
}

#[test]
fn no_room_serializes_only_sizes_known_to_the_caller() {
    let full = || io::Error::from(io::ErrorKind::StorageFull);
    for (needs, free, values) in [
        (Some(23), None, json!({"needs_bytes": 23})),
        (None, Some(0), json!({"free_bytes": 0})),
        (
            Some(23),
            Some(3),
            json!({"needs_bytes": 23, "free_bytes": 3}),
        ),
    ] {
        assert_refused(
            Refusal::scratch_io(full(), needs, free),
            "no_room",
            Some(values),
        );
    }
    assert_refused(Refusal::needs_bytes_overflow(), "no_room", None);
}

fn assert_refused(refusal: Refusal, code: &str, values: Option<Value>) {
    assert_redacted(&format!("{refusal:?}"));
    let answer = refusal.into_answer();
    assert_redacted(&format!("{answer:?}"));
    assert_eq!(answer.result, AnswerResult::Refused);
    assert_eq!(answer.exit_code(), 1);
    assert!(answer.todo.is_empty());

    let mut line = Vec::new();
    assert_eq!(answer.write_to(&mut line).unwrap(), 1);
    let line = String::from_utf8(line).unwrap();
    assert_redacted(&line);
    let json: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(json["result"], "refused");
    assert_eq!(json["code"], code);
    let group = match code {
        "needs_recovery_key" => Some("vault_locked"),
        "recovery_key_wrong" => Some("input"),
        "recovery_write_failed" => Some("disk"),
        _ => None,
    };
    assert_eq!(
        json.get("causes"),
        group.map(|g| json!([{"code":code,"group":g}])).as_ref()
    );
    assert!(!json["sentence"].as_str().unwrap().is_empty());
    assert!(json.get("todo").is_none());
    assert!(json.get("needs_bytes").is_none());
    assert_eq!(json.get("values"), values.as_ref());
}

fn assert_redacted(output: &str) {
    for forbidden in [
        PRIVATE_INPUT,
        "synthetic-expected-digest",
        "synthetic-actual-digest",
        "claustrum",
        "No space left on device",
    ] {
        assert!(!output.contains(forbidden));
    }
}
