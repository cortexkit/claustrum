//! An approver whose reply was lost sends the same bytes again. The vault answers with the
//! first reply until a day after the last request the envelope names has expired, which can be
//! long after the window in which a new envelope may be accepted.

use super::*;
use crate::agent_secret::{
    FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS, SECRET_ISSUE_SKEW_LIMIT_MS,
    SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::store::{DesktopApprovalCheck, DesktopApprovalOp};

const REQUEST_EXPIRY: i64 = NOW + SECRET_PENDING_LIFETIME_LIMIT_MS;
/// One day, written out so that a change of the limit shows up here.
const DAY: i64 = 86_400_000;
/// The end of a kept reply that granted something.
const KEPT_UNTIL: i64 = REQUEST_EXPIRY + DAY;

/// The bytes of an approval for `requests`, issued at `issued` for an hour.
fn approval_bytes(requests: &[&Value], issued: i64) -> Vec<u8> {
    let items = requests.iter().map(|request| item(request)).collect();
    serde_json::to_vec(&envelope(items, "hour", issued)).unwrap()
}

/// Send `bytes` as the phone does, with a fresh signature.
fn send(store: &EncryptedStore, bytes: &[u8], now: i64) -> Value {
    phone(store, &signed_bytes(bytes.to_vec(), false), now).unwrap()
}

fn grants(store: &EncryptedStore) -> i64 {
    count(store, "SELECT COUNT(*) FROM secret_grants")
}

fn grants_created(store: &EncryptedStore) -> i64 {
    count(
        store,
        "SELECT COUNT(*) FROM audit_log WHERE op='secret_grant_create'",
    )
}

fn kept_replies(store: &EncryptedStore) -> i64 {
    count(store, "SELECT COUNT(*) FROM secret_approval_replies")
}

fn delete_request(store: &EncryptedStore, now: i64) -> Value {
    let op = PhoneOperation::DeleteRequest { name: "key".into() };
    phone(store, &op, now).unwrap()
}

#[test]
fn an_exact_resend_is_answered_until_a_day_after_the_request_expires() {
    let (_root, store, request) = approval_setup("resend-request-life");
    let bytes = approval_bytes(&[&request], NOW);
    let first = send(&store, &bytes, NOW);
    assert_eq!(first, json!({"results":[granted(&request)]}));

    for now in [NOW + 119_000, NOW + 121_000, REQUEST_EXPIRY, KEPT_UNTIL - 1] {
        assert_eq!(
            send(&store, &bytes, now),
            first,
            "{} ms after issue",
            now - NOW
        );
    }
    assert_eq!((grants(&store), grants_created(&store)), (1, 1));

    // At its end the kept reply is removed, and the refusal is not kept.
    assert_eq!(
        send(&store, &bytes, KEPT_UNTIL),
        json!({"results":[refused(&request)]})
    );
    assert_eq!(kept_replies(&store), 0);
    assert_eq!((grants(&store), grants_created(&store)), (1, 1));
}

#[test]
fn a_kept_reply_never_ends_before_the_issue_window() {
    let (_root, store, request) = approval_setup("resend-minimum");
    // Issued just before the request expires, so the issue window ends after the request.
    let issued = REQUEST_EXPIRY - 1;
    let bytes = approval_bytes(&[&request], issued);
    let first = send(&store, &bytes, issued);
    assert_eq!(first, json!({"results":[granted(&request)]}));
    let window_end = issued + SECRET_ISSUE_SKEW_LIMIT_MS;
    for now in [window_end - 1, window_end] {
        assert_eq!(send(&store, &bytes, now), first);
    }
}

#[test]
fn a_new_envelope_past_the_issue_window_is_refused_while_its_request_lives() {
    let (_root, store, request) = approval_setup("resend-new-late");
    let late = NOW + 121_000;
    let bytes = approval_bytes(&[&request], NOW);
    for _ in 0..2 {
        assert_eq!(
            send(&store, &bytes, late),
            json!({"results":[refused(&request)]})
        );
    }
    assert_eq!((grants(&store), kept_replies(&store)), (0, 0));
    // The request itself was still open: an envelope issued now is accepted.
    assert_eq!(
        send(&store, &approval_bytes(&[&request], late), late),
        json!({"results":[granted(&request)]})
    );
}

#[test]
fn a_reply_for_several_requests_is_kept_for_the_last_of_them_to_expire() {
    let (_root, store, early) = approval_setup("resend-several");
    let later = NOW + 60_000;
    let mut other = call();
    other.scope.scope_ref = "B".into();
    let late = use_reply(&store, &other, later);
    assert_eq!(late["status"], "approval_required");
    // The request that expires last comes first, so its place in the envelope cannot matter.
    let bytes = approval_bytes(&[&late, &early], later);
    let first = send(&store, &bytes, later);
    assert_eq!(first, json!({"results":[granted(&late), granted(&early)]}));

    let last_expiry = later + SECRET_PENDING_LIFETIME_LIMIT_MS;
    for now in [KEPT_UNTIL, last_expiry + DAY - 1] {
        assert_eq!(send(&store, &bytes, now), first);
    }
    assert_eq!(
        send(&store, &bytes, last_expiry + DAY),
        json!({"results":[refused(&late), refused(&early)]})
    );
    assert_eq!(grants_created(&store), 2);
}

#[test]
fn a_resend_after_use_and_after_revocation_reports_the_first_results_and_grants_nothing() {
    let (_root, store, request) = approval_setup("resend-used-revoked");
    let bytes = approval_bytes(&[&request], NOW);
    let first = send(&store, &bytes, NOW);
    assert_eq!(use_reply(&store, &call(), NOW + 1)["status"], "released");
    assert_eq!(send(&store, &bytes, NOW + 121_000), first);
    assert_eq!((grants(&store), grants_created(&store)), (1, 1));

    let listed = store.secret_permissions_list(None, NOW + 121_000).unwrap();
    let grant_id = listed["grants"][0]["id"].as_str().unwrap().to_owned();
    let revoke = PhoneOperation::Revoke { grant_id };
    assert_eq!(
        phone(&store, &revoke, NOW + 122_000).unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(send(&store, &bytes, NOW + 123_000), first);
    assert_eq!((grants(&store), grants_created(&store)), (0, 1));

    // The secret has to be asked for again. That clears the answered request's row, and the
    // reply still outlives it.
    assert_eq!(
        use_reply(&store, &call(), NOW + 124_000)["status"],
        "approval_required"
    );
    for now in [REQUEST_EXPIRY, KEPT_UNTIL - 1, KEPT_UNTIL] {
        let expected = if now < KEPT_UNTIL {
            first.clone()
        } else {
            json!({"results":[refused(&request)]})
        };
        assert_eq!(send(&store, &bytes, now), expected);
        assert_eq!((grants(&store), grants_created(&store)), (0, 1));
    }
}

#[test]
fn another_approver_with_the_same_bytes_gets_no_kept_reply() {
    const OTHER: &str = "33333333333333333333333333333333";
    let (_root, store, request) = approval_setup("resend-other-approver");
    let bytes = approval_bytes(&[&request], NOW);
    send(&store, &bytes, NOW);
    let as_other = |op: &PhoneOperation, now: i64| {
        store.secret_phone_operation(OTHER, Some("pair-other"), now, op, || true, || now)
    };
    // Even with the same approval key, so only the device differs.
    as_other(
        &PhoneOperation::Register {
            deposit_pub: vec![2; 32],
            approval_pub: signer()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        },
        NOW,
    )
    .unwrap();
    for now in [NOW + 1, NOW + 121_000] {
        assert_eq!(
            as_other(&signed_bytes(bytes.clone(), false), now),
            Err(SecretError::ApprovalInvalid)
        );
    }
}

#[test]
fn a_kept_reply_needs_the_current_pairing_and_its_registered_key() {
    let (_root, store, request) = approval_setup("resend-repaired");
    let bytes = approval_bytes(&[&request], NOW);
    let first = send(&store, &bytes, NOW);
    let late = NOW + 121_000;
    let op = signed_bytes(bytes, false);
    let resend = |pairing: Option<&str>| {
        store.secret_phone_operation(FP, pairing, late, &op, || true, || late)
    };
    let register = |pairing: &str, key: &SigningKey| {
        let op = PhoneOperation::Register {
            deposit_pub: vec![2; 32],
            approval_pub: key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        store
            .secret_phone_operation(FP, Some(pairing), late, &op, || true, || late)
            .unwrap()
    };
    // The pairing was withdrawn, or replaced by one that has registered no key yet.
    assert_eq!(resend(None), Err(SecretError::PhoneNotRegistered));
    assert_eq!(resend(Some("pair-B")), Err(SecretError::PhoneNotRegistered));
    // The same phone, paired again with the key that signed the envelope.
    register("pair-B", &signer());
    assert_eq!(resend(Some("pair-B")), Ok(first));
    // Paired again with a new key: the signature made with the old key no longer counts.
    register(
        "pair-C",
        &SigningKey::from_bytes((&[8u8; 32]).into()).unwrap(),
    );
    assert_eq!(resend(Some("pair-C")), Err(SecretError::ApprovalInvalid));
}

#[test]
fn a_resent_delete_commit_reports_the_delete_as_long_as_other_replies() {
    let (_root, store, _) = approval_setup("resend-delete");
    let request = delete_request(&store, NOW);
    let commit = signed(&envelope(vec![item(&request)], "none", NOW), true);
    // Never accepted while it was new, so it is refused although the request lives.
    assert_eq!(
        phone(&store, &commit, NOW + 121_000).unwrap(),
        json!({"results":[refused(&request)]})
    );
    let first = phone(&store, &commit, NOW).unwrap();
    assert_eq!(first, json!({"results":[granted(&request)]}));

    // A secret added again under the same name must survive the resend.
    seed(
        &store,
        "key",
        &scope(),
        &SecretMaterial::ApiKey(Secret::new(b"added-again".to_vec())),
    );
    for now in [NOW + 119_000, NOW + 121_000, REQUEST_EXPIRY, KEPT_UNTIL - 1] {
        assert_eq!(phone(&store, &commit, now).unwrap(), first);
    }
    assert_eq!(
        phone(&store, &commit, KEPT_UNTIL).unwrap(),
        json!({"results":[refused(&request)]})
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM agent_secrets"), 1);
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM audit_log WHERE op='secret_delete'"
        ),
        1
    );
}

#[test]
fn a_reply_that_granted_nothing_is_kept_only_for_the_issue_window() {
    let (_root, store, request) = approval_setup("resend-refused");
    // Signing envelopes that grant nothing costs an approver no request, so their replies
    // must not pile up for the life of the request they name.
    for (scope_ref, issued) in [("wrong-digest-1", NOW), ("wrong-digest-2", NOW + 1)] {
        let mut wrong = item(&request);
        wrong["statement_sha256"] = json!(phone::hex(&payload_hash(scope_ref.as_bytes())));
        let bytes = serde_json::to_vec(&envelope(vec![wrong], "hour", issued)).unwrap();
        assert_eq!(
            send(&store, &bytes, issued),
            json!({"results":[refused(&request)]})
        );
    }
    assert_eq!(kept_replies(&store), 2);
    let accepted = NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1;
    send(&store, &approval_bytes(&[&request], accepted), accepted);
    assert_eq!(kept_replies(&store), 1);
    assert_eq!(
        count(&store, "SELECT expires_at_ms FROM secret_approval_replies"),
        KEPT_UNTIL
    );
}

#[test]
fn a_flow_reply_is_kept_for_the_flow_request_and_across_a_restart() {
    let (root, store, _) = approval_setup("resend-flow-restart");
    let request = store_flow_tests::request(&store, &store_flow_tests::install(), NOW);
    let bytes = serde_json::to_vec(&envelope(vec![item(&request)], "version", NOW)).unwrap();
    let first = send(&store, &bytes, NOW);
    assert_eq!(first, json!({"results":[granted(&request)]}));
    drop(store);
    let sqlite = cortexkit_store::open_sqlite(&cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let store = EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([65; 32])).unwrap();
    let end = NOW + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS + DAY;
    assert_eq!(send(&store, &bytes, end - 1), first);
    assert_eq!(
        send(&store, &bytes, end),
        json!({"results":[refused(&request)]})
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_flow_grants"), 1);
}

#[test]
fn a_confirmed_desktop_resend_after_the_window_is_answered_without_a_prompt() {
    let (_root, store, request) = approval_setup("resend-desktop");
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let mut e = envelope(vec![item(&request)], "hour", NOW);
    e["device_fingerprint"] = json!(MEMBER.strip_prefix("fed-computer:").unwrap());
    let bytes = serde_json::to_vec(&e).unwrap();
    let check = |now| {
        store
            .check_desktop_approval(DesktopApprovalOp::Secret, bytes.clone(), None, now)
            .unwrap()
    };
    let DesktopApprovalCheck::Confirm(plan) = check(NOW) else {
        panic!("the first submission asks the person");
    };
    let first = store.commit_desktop_approval(plan, || NOW).unwrap();
    assert_eq!(first, json!({"results":[granted(&request)]}));
    for (now, expected) in [
        (NOW + 121_000, first.clone()),
        (KEPT_UNTIL - 1, first),
        (KEPT_UNTIL, json!({"results":[refused(&request)]})),
    ] {
        let DesktopApprovalCheck::Reply(reply) = check(now) else {
            panic!("an answered envelope never asks the person again");
        };
        assert_eq!(reply, expected);
    }
    assert_eq!(grants(&store), 1);
}
