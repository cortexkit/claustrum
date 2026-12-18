//! Requests filed while a vault forwarded, answered after its secrets switch commit: the
//! commit consumes them all, so a late answer mints nothing.

use super::*;
use crate::fleet_record_guard::FleetRecordGuard;

/// Prepare and commit the switch through the guard, as the operator route does.
fn commit_switch(store: &EncryptedStore) {
    let guard = FleetRecordGuard::new(MACHINE.into());
    let run = guard
        .prepare_secret_switch(store, NOW, &[])
        .unwrap()
        .unwrap();
    let now = u64::try_from(NOW).unwrap() + 1;
    guard
        .commit_secret_switch(store, &run.run_id, now)
        .unwrap()
        .unwrap();
}

fn delete_operation(store: &EncryptedStore, operation: &PhoneOperation) -> Value {
    store
        .secret_phone_operation(ROUTE_FP, Some("pair-A"), NOW, operation, || true, || NOW)
        .unwrap()
}

fn delete_commit(store: &EncryptedStore, request: &Value) -> Value {
    let bytes = serde_json::to_vec(
        &json!({"v":"ck-secret-use-envelope/v1","items":[item(request)],
        "decision":"delete","duration":"none","grant_expires_at_ms":request["expires_at_ms"],
        "device_fingerprint":ROUTE_FP,"issued_at_ms":NOW}),
    )
    .unwrap();
    let signature: p256::ecdsa::Signature = phone_key().sign(&bytes);
    delete_operation(
        store,
        &PhoneOperation::DeleteCommit {
            envelope: bytes,
            signature: signature.to_der().as_bytes().to_vec(),
        },
    )
}

#[test]
fn a_late_answer_to_a_request_filed_before_the_switch_commit_mints_nothing() {
    let (_root, store) = setup("switch-commit-late-answer");
    register_phone(&store);
    let worker = store.secret_use(&call("worker"), || NOW).unwrap().reply;
    let head = store.secret_use(&call("head"), || NOW).unwrap().reply;
    for request in [&worker, &head] {
        assert_eq!(request["status"], "approval_required", "{request}");
    }
    commit_switch(&store);
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_pending_requests WHERE consumed=0"
        ),
        0
    );

    // Signed by the consent key or by the phone's per-vault key, the answer is refused.
    let late = |request: &Value| {
        let by_phone = envelope(vec![item(request)], "once", ROUTE_FP);
        assert_eq!(
            submit(&store, by_phone, &phone_key()).unwrap(),
            refused(&[request], "mode_changed")
        );
        assert_eq!(
            approve(&store, &[request], "once"),
            refused(&[request], "mode_changed")
        );
    };
    late(&worker);
    // The commit kept each statement as filed in `"forwarded"`, so the refusal holds after
    // the consumed pending rows are deleted, as later calls' cleanup does.
    execute(&store, "DELETE FROM secret_pending_requests");
    late(&head);
    late(&worker);
    assert_eq!(grants(&store), 0);
}

#[test]
fn a_pending_delete_filed_before_the_switch_needs_a_fresh_review() {
    let (_root, store) = setup("switch-commit-pending-delete");
    register_phone(&store);
    let delete_request = PhoneOperation::DeleteRequest { name: "key".into() };
    let before = delete_operation(&store, &delete_request);
    assert_eq!(before["status"], "approval_required");
    commit_switch(&store);

    assert_eq!(
        delete_commit(&store, &before),
        refused(&[&before], "approval_invalid")
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM agent_secrets"), 1);
    let fresh = delete_operation(&store, &delete_request);
    assert_ne!(fresh["request_id"], before["request_id"]);
    assert_eq!(delete_commit(&store, &fresh), granted(&[&fresh]));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM agent_secrets"), 0);
}
