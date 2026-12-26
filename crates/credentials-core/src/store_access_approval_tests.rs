use super::*;
use crate::admin_ops::ADMIN_OP_SCHEMA_V2;
use crate::agent_secret::SECRET_ISSUE_SKEW_LIMIT_MS;
use crate::enrollment::{RequestedGrant, RequestedGrantSelector, ENROLLMENT_PENDING_TTL_MS};
use crate::federation::SELF_MEMBER_SETTING;
use crate::store::store_agent_secrets::{
    DesktopApprovalCheck, DesktopApprovalOp, PhoneOperation, DESKTOP_CONFIRM_SETTING,
    SECRET_HOME_SETTING,
};
use crate::store::taxonomy_tests::rig;
use crate::store::{AccessRequestFiling, AccessRequestOutcome, GrantOperation, SelectorKind};
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

const NOW: i64 = 10_000_000;
const TEN_MINUTES_MS: i64 = 10 * 60 * 1000;
const FP: &str = "11111111111111111111111111111111";
const PAIRING: &str = "pair-A";
const HOME: &str = "fed-computer:22222222222222222222222222222222";
const REMOTE: &str = "fed-computer:33333333333333333333333333333333";

fn set_setting(store: &EncryptedStore, name: &str, value: &str) {
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                params![name, value],
            )
        })
        .unwrap();
}

fn signer() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

/// Register the phone whose signed approvals [`approve`] sends.
fn enable_phone(store: &EncryptedStore) {
    register_key(store, &signer());
}

/// Answer with a correctly signed envelope from the registered phone.
fn approve(
    store: &EncryptedStore,
    envelope: &[u8],
    clock: impl FnOnce() -> i64,
) -> Result<Value, SecretError> {
    store.secret_phone_operation(
        FP,
        Some(PAIRING),
        NOW,
        &signed(envelope.to_vec(), &signer()),
        || true,
        clock,
    )
}

/// The trusted desktop's answer before "Verify it's you" is asked.
fn desktop_refusal(store: &EncryptedStore, envelope: &[u8]) -> Result<Value, SecretError> {
    match store.check_desktop_approval(DesktopApprovalOp::Access, envelope.to_vec(), None, NOW)? {
        DesktopApprovalCheck::Reply(reply) => Ok(reply),
        DesktopApprovalCheck::Confirm(_) => panic!("the envelope reached the confirmation"),
    }
}

fn enroll_op(
    store: &EncryptedStore,
    proposed: &str,
    name: &str,
    grants: &[RequestedGrant],
) -> AdminOpBody {
    let proposal = store
        .propose_enrollment_with_requested_grants_at(
            proposed,
            &sha256_hex(proposed.as_bytes()),
            NOW,
            Some("Proposed label"),
            (!grants.is_empty()).then_some(grants),
        )
        .unwrap();
    AdminOpBody::EnrollApprove {
        v: ADMIN_OP_SCHEMA_V2,
        request_id: proposal.request_id,
        final_name: name.into(),
        keep_grants: false,
        display_name: Some("  Approved label  ".into()),
        grant_requested: !grants.is_empty(),
    }
}

fn enrollment_request_id(op: &AdminOpBody) -> &str {
    match op {
        AdminOpBody::EnrollApprove { request_id, .. } => request_id,
        _ => panic!("expected an enrollment op"),
    }
}

fn grant_op(kind: &str, principal: &str) -> AdminOpBody {
    AdminOpBody::GrantCreateV2 {
        v: ADMIN_OP_SCHEMA_V2,
        principal_kind: kind.into(),
        principal_id: principal.into(),
        selector_kind: SelectorKind::Exact,
        selector: "apikey:openai".into(),
        operation: GrantOperation::Read,
    }
}

fn requested_grant(selector: &str) -> RequestedGrant {
    RequestedGrant {
        selector: RequestedGrantSelector::Exact(selector.into()),
        operation: GrantOperation::Read,
    }
}

fn request(store: &EncryptedStore, op: &AdminOpBody, key: &str) -> AccessRequestFiling {
    match store.request_access(key, op, || NOW).unwrap() {
        AccessRequestOutcome::File(filing) => filing,
        AccessRequestOutcome::Reply(reply) => panic!("expected a card request, got {reply}"),
    }
}

fn envelope(filing: &AccessRequestFiling, fingerprint: &str, issued_at_ms: i64) -> Value {
    let statement = BASE64_URL_SAFE_NO_PAD
        .decode(&filing.statement_b64url)
        .unwrap();
    json!({
        "decision":"allow", "device_fingerprint":fingerprint, "issued_at_ms":issued_at_ms,
        "request_id":filing.request_id,"statement_sha256":sha256_hex(&statement),
        "v":"ck-vault-access-envelope/v1"
    })
}

fn bytes(mut envelope: Value) -> Vec<u8> {
    envelope.sort_all_objects();
    serde_json::to_vec(&envelope).unwrap()
}

fn phone_envelope(filing: &AccessRequestFiling, issued_at_ms: i64) -> Vec<u8> {
    bytes(envelope(filing, FP, issued_at_ms))
}

fn register_key(store: &EncryptedStore, signer: &SigningKey) {
    let key = signer.verifying_key().to_encoded_point(false);
    store.with_raw_conn(|conn| conn.execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms) \
         VALUES (?1, ?2, zeroblob(32), ?3, 0)",
        params![FP, PAIRING, key.as_bytes()],
    )).unwrap();
}

fn signed(envelope: Vec<u8>, signer: &SigningKey) -> PhoneOperation {
    let signature: Signature = signer.sign(&envelope);
    PhoneOperation::AccessApprove {
        envelope,
        signature: signature.to_der().as_bytes().to_vec(),
    }
}

fn phone(
    store: &EncryptedStore,
    pairing: Option<&str>,
    admitted: bool,
    op: &PhoneOperation,
) -> Result<Value, SecretError> {
    store.secret_phone_operation(FP, pairing, NOW, op, || admitted, || NOW)
}

fn sql(store: &EncryptedStore, command: &str) {
    store
        .with_raw_conn(|conn| conn.execute_batch(command))
        .unwrap();
}

fn scalar<T: rusqlite::types::FromSql>(store: &EncryptedStore, query: &str) -> T {
    store
        .with_raw_conn(|conn| conn.query_row(query, [], |row| row.get(0)))
        .unwrap()
}

fn audit_count(store: &EncryptedStore) -> i64 {
    scalar(
        store,
        "SELECT COUNT(*) FROM audit_log WHERE op = 'access_approval'",
    )
}

fn assert_no_apply(store: &EncryptedStore) {
    assert_eq!(scalar::<i64>(store, "SELECT COUNT(*) FROM read_grants"), 0);
    assert_eq!(audit_count(store), 0);
}

fn assert_no_observations(store: &EncryptedStore) {
    assert_eq!(
        scalar::<i64>(store, "SELECT COUNT(*) FROM secret_phone_observations"),
        0
    );
}

fn assert_recorded(
    store: &EncryptedStore,
    request: &AccessRequestFiling,
    (state, card): (&str, &str),
    fingerprint: &str,
    envelope: &[u8],
    now: i64,
    reply: &Value,
) {
    store.with_raw_conn(|conn| conn.query_row(
        "SELECT state, card_state, approver_fingerprint, envelope_sha256, decided_at_ms, reply_json \
         FROM access_requests WHERE request_id = ?1",
        [&request.request_id], |row| {
            assert_eq!(row.get::<_, String>(0)?, state);
            assert_eq!(row.get::<_, String>(1)?, card);
            assert_eq!(row.get::<_, String>(2)?, fingerprint);
            assert_eq!(row.get::<_, String>(3)?, sha256_hex(envelope));
            assert_eq!(row.get::<_, i64>(4)?, now);
            assert_eq!(row.get::<_, String>(5)?, reply.to_string());
            Ok(())
        },
    )).unwrap();
}

#[test]
fn approval_prefix_preserves_pairing_and_all_role_refusals_without_observing_the_phone() {
    let (_root, store) = rig("access-prefix", 165);
    let malformed = PhoneOperation::AccessApprove {
        envelope: vec![],
        signature: vec![],
    };
    for (member, expected) in [
        (
            HOME,
            json!({"error":{"code":"remote_setup_incomplete","class":"permanent","remedy_member":HOME}}),
        ),
        (
            REMOTE,
            json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME}}),
        ),
    ] {
        set_setting(&store, SECRET_HOME_SETTING, HOME);
        set_setting(&store, SELF_MEMBER_SETTING, member);
        assert_eq!(
            phone(&store, None, false, &malformed),
            Err(SecretError::PairingUnavailable)
        );
        assert_eq!(
            phone(&store, None, true, &malformed),
            Err(SecretError::PhoneNotRegistered)
        );
        // No key exists and the envelope is malformed, so this also pins the refusal order.
        assert_eq!(
            phone(&store, Some(PAIRING), true, &malformed),
            Ok(expected.clone())
        );
        set_setting(&store, DESKTOP_CONFIRM_SETTING, "false");
        assert_eq!(desktop_refusal(&store, b""), Err(SecretError::NotFound));
        set_setting(&store, DESKTOP_CONFIRM_SETTING, "true");
        assert_eq!(desktop_refusal(&store, b""), Ok(expected));
    }
    set_setting(&store, SECRET_HOME_SETTING, "invalid-role-setting");
    assert_eq!(
        phone(&store, Some(PAIRING), true, &malformed),
        Err(SecretError::StoreError)
    );
    assert_eq!(desktop_refusal(&store, b""), Err(SecretError::StoreError));
    set_setting(&store, SECRET_HOME_SETTING, "self");
    assert_eq!(
        phone(&store, Some(PAIRING), true, &malformed),
        Err(SecretError::PhoneNotRegistered)
    );
    assert_eq!(
        desktop_refusal(&store, b""),
        Err(SecretError::ApprovalInvalid)
    );
    assert_no_observations(&store);
}

#[test]
fn signed_phone_approval_applies_enrollment_and_grants_once_as_the_phone_actor() {
    let (_root, store) = rig("access-phone-enroll", 165);
    let signer = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    register_key(&store, &signer);
    let op = enroll_op(
        &store,
        "proposed",
        "approved",
        &[requested_grant("apikey:openai")],
    );
    let request = request(&store, &op, "phone-enroll-key");
    sql(
        &store,
        "UPDATE access_requests SET card_state = 'open', elicitation_id = 'card-A'",
    );
    let envelope = bytes(envelope(&request, FP, NOW));
    let approval = signed(envelope.clone(), &signer);
    assert_eq!(
        phone(&store, Some("wrong-pairing"), true, &approval),
        Err(SecretError::PhoneNotRegistered)
    );
    let wrong_key = SigningKey::from_bytes((&[8u8; 32]).into()).unwrap();
    let bad_signature = signed(envelope.clone(), &wrong_key);
    assert_eq!(
        phone(&store, Some(PAIRING), true, &bad_signature),
        Err(SecretError::ApprovalInvalid)
    );
    let reply = phone(&store, Some(PAIRING), true, &approval).unwrap();
    let enrollment_id = scalar::<String>(&store, "SELECT enrollment_id FROM enrolled_consumers");
    assert!(is_lower_hex_32(&enrollment_id));
    assert_eq!(
        reply,
        json!({"state":"approved","request_id":request.request_id,"result":{
            "enrollment_id":enrollment_id,"name":"approved","display_name":"Approved label"
        }})
    );
    assert_recorded(
        &store,
        &request,
        ("approved", "withdraw_owed"),
        FP,
        &envelope,
        NOW,
        &reply,
    );
    assert_eq!(
        phone(&store, Some(PAIRING), true, &approval),
        Ok(reply.clone())
    );
    assert_eq!(
        phone(&store, Some(PAIRING), true, &bad_signature),
        Err(SecretError::ApprovalInvalid)
    );
    assert_eq!(
        store.access_request_status(&request.request_id, || request.expires_at_ms),
        Ok(json!({
            "state":"approved", "expires_at_ms":request.expires_at_ms, "result":reply["result"]
        }))
    );
    let actor = format!("fed-phone:{FP}");
    for table in ["enrolled_consumers", "pending_enrollments"] {
        assert_eq!(
            scalar::<String>(&store, &format!("SELECT approved_by FROM {table}")),
            actor
        );
    }
    assert_eq!(
        scalar::<i64>(&store, "SELECT expires_at_ms FROM pending_enrollments"),
        request.expires_at_ms + ENROLLMENT_PENDING_TTL_MS
    );
    store.with_raw_conn(|conn| {
        let mut stmt = conn.prepare("SELECT op, actor FROM audit_log WHERE op IN ('access_approval', 'enroll.approve', 'grant_create') ORDER BY op")?;
        let mut rows = stmt.query([])?;
        for expected in ["access_approval", "enroll.approve", "grant_create"] {
            let row = rows.next()?.unwrap();
            assert_eq!(row.get::<_, String>(0)?, expected);
            assert_eq!(row.get::<_, String>(1)?, actor);
        }
        assert!(rows.next()?.is_none());
        Ok(())
    }).unwrap();
    assert_eq!(
        scalar::<String>(
            &store,
            "SELECT credential_id FROM audit_log WHERE op = 'access_approval'"
        ),
        request.request_id
    );
    assert_eq!(
        scalar::<String>(
            &store,
            "SELECT payload_hash FROM audit_log WHERE op = 'access_approval'"
        ),
        sha256_hex(&envelope)
    );
    assert_eq!(scalar::<i64>(&store, "SELECT COUNT(*) FROM read_grants"), 1);
    assert_eq!(
        scalar::<String>(&store, "SELECT provenance FROM read_grants"),
        "card"
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT created_at_ms FROM read_grants"),
        NOW
    );
    assert_no_observations(&store);
}

#[test]
fn phone_approval_replays_identical_envelope_after_issue_window() {
    let (_root, store) = rig("access-phone-replay", 165);
    let signer = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    register_key(&store, &signer);
    let request = request(&store, &grant_op("reserved", "agent"), "phone-replay-key");
    let deciding_envelope = bytes(envelope(&request, FP, NOW));
    let approval = signed(deciding_envelope.clone(), &signer);
    let reply = phone(&store, Some(PAIRING), true, &approval).unwrap();
    assert_eq!(
        reply,
        json!({"state":"approved","request_id":request.request_id,"result":{"grant_created":true}})
    );

    let later = NOW + TEN_MINUTES_MS;
    let resend = |op: &PhoneOperation| {
        store.secret_phone_operation(FP, Some(PAIRING), later, op, || true, || later)
    };
    assert_eq!(resend(&approval), Ok(reply));
    let wrong_key = SigningKey::from_bytes((&[8u8; 32]).into()).unwrap();
    assert_eq!(
        resend(&signed(deciding_envelope, &wrong_key)),
        Err(SecretError::ApprovalInvalid)
    );
    let different = signed(bytes(envelope(&request, FP, NOW + 1)), &signer);
    assert_eq!(resend(&different), Err(SecretError::ApprovalInvalid));
    assert_eq!(audit_count(&store), 1);
}

#[test]
fn stale_envelope_cannot_make_a_first_decision() {
    let (_root, store) = rig("access-first-stale", 165);
    enable_phone(&store);
    let request = request(&store, &grant_op("reserved", "agent"), "first-stale-key1");
    let later = NOW + TEN_MINUTES_MS;
    assert_eq!(
        approve(&store, &phone_envelope(&request, NOW), || later),
        Err(SecretError::ApprovalInvalid)
    );
    assert_eq!(
        store.access_request_status(&request.request_id, || later),
        Ok(json!({"state":"pending", "expires_at_ms":request.expires_at_ms}))
    );
    assert_no_apply(&store);
}

#[test]
fn confirmed_desktop_approval_without_phone_keys_extends_the_token_window() {
    let (_root, store) = rig("access-desktop-enroll", 165);
    set_setting(&store, DESKTOP_CONFIRM_SETTING, "true");
    set_setting(&store, SELF_MEMBER_SETTING, HOME);
    let computer_fingerprint = HOME.strip_prefix("fed-computer:").unwrap();
    let op = enroll_op(&store, "waiting", "approved", &[]);
    let request = request(&store, &op, "desktop-enroll-1");
    let now = request.expires_at_ms - 1;
    let check = |envelope: &[u8]| {
        store.check_desktop_approval(DesktopApprovalOp::Access, envelope.to_vec(), None, now)
    };
    for wrong in [FP, "00000000000000000000000000000000"] {
        assert!(matches!(
            check(&bytes(envelope(&request, wrong, now))),
            Err(SecretError::ApprovalInvalid)
        ));
    }
    let envelope = bytes(envelope(&request, computer_fingerprint, now));
    set_setting(&store, DESKTOP_CONFIRM_SETTING, "false");
    assert!(matches!(check(&envelope), Err(SecretError::NotFound)));
    set_setting(&store, DESKTOP_CONFIRM_SETTING, "true");
    let DesktopApprovalCheck::Confirm(checked) = check(&envelope).unwrap() else {
        panic!("a pending request must ask for confirmation");
    };
    assert_no_apply(&store);
    // A card filed by an earlier vault kept the plugin's request open only for as long as
    // the card, which would leave no time to collect the token now.
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE pending_enrollments SET expires_at_ms = ?1",
                [request.expires_at_ms],
            )
        })
        .unwrap();
    let actual = store.commit_desktop_approval(checked, || now).unwrap();
    assert_eq!(actual["state"], "approved");
    assert_recorded(
        &store,
        &request,
        ("approved", "closed"),
        computer_fingerprint,
        &envelope,
        now,
        &actual,
    );
    let extended = now + ENROLLMENT_COLLECT_MS;
    assert_eq!(
        scalar::<i64>(&store, "SELECT expires_at_ms FROM pending_enrollments"),
        extended
    );
    let actor = format!("desktop_confirmed:{HOME}");
    assert_eq!(
        scalar::<String>(&store, "SELECT approved_by FROM pending_enrollments"),
        actor
    );
    assert_eq!(
        scalar::<String>(
            &store,
            "SELECT actor FROM audit_log WHERE op = 'access_approval'"
        ),
        actor
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT COUNT(*) FROM secret_phone_keys"),
        0
    );
}

#[test]
fn envelope_and_request_mismatches_do_not_change_a_pending_request() {
    let (_root, store) = rig("access-invalid-envelope", 165);
    enable_phone(&store);
    let request = request(&store, &grant_op("reserved", "agent"), "mismatch-grant-1");
    let valid = envelope(&request, FP, NOW);
    for (field, invalid) in [
        ("v", json!("ck-broker-action-envelope/v1")),
        ("request_id", json!("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
        ("request_id", json!("a".repeat(64))),
        ("statement_sha256", json!("b".repeat(64))),
        ("decision", json!("decline")),
        ("issued_at_ms", json!(NOW - SECRET_ISSUE_SKEW_LIMIT_MS - 1)),
        ("issued_at_ms", json!(NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1)),
    ] {
        let mut changed = valid.clone();
        changed[field] = invalid;
        assert_eq!(
            approve(&store, &bytes(changed), || NOW),
            Err(SecretError::ApprovalInvalid),
            "field {field}"
        );
    }
    let mut noncanonical = bytes(valid);
    noncanonical.push(b' ');
    assert_eq!(
        approve(&store, &noncanonical, || NOW),
        Err(SecretError::ApprovalInvalid)
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT state FROM access_requests"),
        "pending"
    );
    assert_no_apply(&store);
    let reply = approve(&store, &phone_envelope(&request, NOW), || NOW).unwrap();
    assert_eq!(reply["result"], json!({"grant_created":true}));
    assert_eq!(
        approve(&store, &phone_envelope(&request, NOW + 1), || NOW + 1),
        Err(SecretError::AlreadyDecided)
    );
}

#[test]
fn an_approval_dated_up_to_120_seconds_before_the_request_counts() {
    // `now` stays inside the window around the issue time, so only the comparison with the
    // request's creation decides.
    for (behind_ms, now, counts) in [
        (1_000, NOW, true),
        (120_000, NOW, true),
        (120_001, NOW - 1, false),
    ] {
        let (_root, store) = rig(&format!("access-behind-{behind_ms}"), 165);
        enable_phone(&store);
        let request = request(&store, &grant_op("reserved", "agent"), "behind-grant-001");
        let reply = approve(&store, &phone_envelope(&request, NOW - behind_ms), || now);
        if counts {
            assert_eq!(reply.unwrap()["result"], json!({"grant_created":true}));
        } else {
            assert_eq!(reply, Err(SecretError::ApprovalInvalid));
        }
    }
}

#[test]
fn status_reads_expired_at_the_boundary_before_approval_persists_it() {
    let (_root, store) = rig("access-expire", 165);
    enable_phone(&store);
    let request = request(&store, &grant_op("reserved", "agent"), "expired-grant-01");
    sql(
        &store,
        "UPDATE access_requests SET card_state = 'open', elicitation_id = 'card-A'",
    );
    let expiry = request.expires_at_ms;
    assert_eq!(
        store.access_request_status(&request.request_id, || expiry - 1),
        Ok(json!({"state":"pending", "expires_at_ms":expiry}))
    );
    let early_envelope = phone_envelope(&request, expiry);
    assert_eq!(
        approve(&store, &early_envelope, || expiry - 1),
        Err(SecretError::ApprovalInvalid)
    );
    let status = json!({"state":"expired", "expires_at_ms":expiry});
    assert_eq!(
        store.access_request_status(&request.request_id, || expiry),
        Ok(status.clone())
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT state FROM access_requests"),
        "pending"
    );
    assert_eq!(
        approve(&store, &early_envelope, || expiry),
        Err(SecretError::Expired)
    );
    assert_eq!(
        approve(&store, &early_envelope, || expiry + 1),
        Err(SecretError::Expired)
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT state FROM access_requests"),
        "expired"
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT card_state FROM access_requests"),
        "withdraw_owed"
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT decided_at_ms FROM access_requests"),
        expiry
    );
    assert_eq!(
        store.access_request_status(&request.request_id, || expiry + 1),
        Ok(status)
    );
    sql(&store, "DELETE FROM access_requests");
    assert_eq!(
        store.access_request_status(&request.request_id, || expiry + 1),
        Err(SecretError::NotFound)
    );
    assert_eq!(
        approve(&store, &early_envelope, || expiry + 1),
        Err(SecretError::ApprovalInvalid)
    );
    assert_no_apply(&store);
}

#[test]
fn declined_request_and_no_card_success_keep_their_distinct_status() {
    let (_root, store) = rig("access-ended-status", 165);
    enable_phone(&store);
    let op = grant_op("reserved", "agent");
    let declined = request(&store, &op, "declined-grant-01");
    sql(
        &store,
        "UPDATE access_requests SET state = 'refused', card_state = 'closed'",
    );
    assert_eq!(
        approve(&store, &phone_envelope(&declined, NOW), || NOW),
        Err(SecretError::AlreadyDecided)
    );
    assert_eq!(
        store.access_request_status(&declined.request_id, || NOW),
        Ok(json!({"state":"refused","expires_at_ms":declined.expires_at_ms}))
    );
    store
        .grant_create_v2(
            "reserved",
            "agent",
            SelectorKind::Exact,
            "apikey:openai",
            GrantOperation::Read,
            "terminal",
        )
        .unwrap();
    let AccessRequestOutcome::Reply(result) = store
        .request_access("no-card-grant-001", &op, || NOW)
        .unwrap()
    else {
        panic!("a live grant does not need a card")
    };
    assert_eq!(
        result,
        json!({"grant_created":false,"already_granted":true})
    );
    let id = scalar::<String>(
        &store,
        "SELECT request_id FROM access_requests WHERE request_key = 'no-card-grant-001'",
    );
    assert_eq!(
        store.access_request_status(&id, || NOW),
        Ok(json!({"state":"approved","expires_at_ms":declined.expires_at_ms,"result":result}))
    );
    assert_eq!(audit_count(&store), 0);
}

fn assert_failed_decision(store: &EncryptedStore, request: &AccessRequestFiling, code: &str) {
    let envelope = phone_envelope(request, NOW);
    let reply = json!({"error":{"code":code,"class":"permanent"}});
    assert_eq!(approve(store, &envelope, || NOW), Ok(reply.clone()));
    assert_recorded(
        store,
        request,
        ("failed", "closed"),
        FP,
        &envelope,
        NOW,
        &reply,
    );
    assert_eq!(approve(store, &envelope, || NOW + 1), Ok(reply.clone()));
    assert_eq!(
        approve(store, &envelope, || NOW + TEN_MINUTES_MS),
        Ok(reply)
    );
    assert_eq!(
        approve(store, &phone_envelope(request, NOW + 1), || NOW + 1),
        Err(SecretError::AlreadyDecided)
    );
    assert_eq!(
        store.access_request_status(&request.request_id, || NOW),
        Ok(json!({
            "state":"failed", "expires_at_ms":request.expires_at_ms, "refusal":code
        }))
    );
    assert_no_apply(store);
}

fn enroll_from_terminal(store: &EncryptedStore, proposed: &str, name: &str) -> String {
    let op = enroll_op(store, proposed, name, &[]);
    store
        .fenced_write(|tx| {
            store.approve_enrollment_with_requested_grants_tx(
                tx,
                ApplyAuthority::AdminMac,
                enrollment_request_id(&op),
                name,
                false,
                None,
                false,
                "terminal",
                NOW,
            )
        })
        .unwrap()
        .unwrap()
        .0
}

#[test]
fn grant_approval_refuses_a_revoked_consumer_without_retargeting_a_reenrolled_name() {
    let (_root, store) = rig("access-consumer-incarnation", 165);
    enable_phone(&store);
    enroll_from_terminal(&store, "first", "plugin");
    let op = grant_op("enrolled", "plugin");
    let revoked = request(&store, &op, "revoked-grant-01");
    store.revoke_enrollment("plugin", "terminal").unwrap();
    assert_failed_decision(&store, &revoked, "principal_not_enrolled");

    let reviewed = enroll_from_terminal(&store, "second", "plugin");
    let reenrolled = request(&store, &op, "revoked-grant-02");
    store.revoke_enrollment("plugin", "terminal").unwrap();
    let replacement = enroll_from_terminal(&store, "third", "plugin");
    assert_ne!(reviewed, replacement);
    assert_failed_decision(&store, &reenrolled, "statement_changed");
}

#[test]
fn approval_rebuilds_the_statement_from_current_valid_requested_grants() {
    let (_root, store) = rig("access-snapshot-grants", 165);
    enable_phone(&store);
    let op = enroll_op(
        &store,
        "proposed",
        "approved",
        &[requested_grant("apikey:openai")],
    );
    let request = request(&store, &op, "changed-grants-1");
    let grant_json = serde_json::to_string(&[requested_grant("apikey:anthropic")]).unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE pending_enrollments SET requested_grants_json = ?1 WHERE request_id = ?2",
                params![grant_json, enrollment_request_id(&op)],
            )
        })
        .unwrap();
    assert_failed_decision(&store, &request, "statement_changed");
    assert_eq!(
        scalar::<i64>(&store, "SELECT COUNT(*) FROM enrolled_consumers"),
        0
    );
    assert_eq!(
        scalar::<String>(&store, "SELECT state FROM pending_enrollments"),
        "pending"
    );
}

#[test]
fn op_refusal_rolls_back_the_provisional_approval_before_recording_failure() {
    let (_root, store) = rig("access-refused-apply", 165);
    enable_phone(&store);
    let op = enroll_op(
        &store,
        "proposed",
        "approved",
        &[requested_grant("apikey:openai")],
    );
    let request = request(&store, &op, "refused-apply-01");
    // Let preflight see the pending enrollment, then force the shared apply to refuse it.
    sql(&store,
        "CREATE TRIGGER refuse_apply AFTER UPDATE OF state ON access_requests \
         WHEN NEW.state = 'approved' BEGIN \
             UPDATE pending_enrollments SET state = 'denied' WHERE request_id = NEW.enrollment_request_id; \
         END;",
    );
    assert_failed_decision(&store, &request, "not_found");
    assert_eq!(
        scalar::<String>(&store, "SELECT state FROM pending_enrollments"),
        "pending"
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT COUNT(*) FROM enrolled_consumers"),
        0
    );
}

#[test]
fn store_fault_after_first_apply_write_rolls_back_enrollment_and_grant_decisions() {
    let (_root, store) = rig("access-apply-fault", 165);
    enable_phone(&store);
    let enroll = enroll_op(
        &store,
        "proposed",
        "approved",
        &[requested_grant("apikey:openai")],
    );
    let enrollment = request(&store, &enroll, "fault-enroll-001");
    let grant = request(&store, &grant_op("reserved", "agent"), "fault-grant-0001");
    sql(
        &store,
        "CREATE TRIGGER enrollment_fault BEFORE UPDATE OF state ON pending_enrollments \
         WHEN NEW.state = 'approved' AND EXISTS (SELECT 1 FROM enrolled_consumers) BEGIN \
             SELECT RAISE(ABORT, 'after consumer insert'); END;
         CREATE TRIGGER grant_fault BEFORE INSERT ON audit_log \
         WHEN NEW.op = 'grant_create' AND EXISTS (SELECT 1 FROM read_grants) BEGIN \
             SELECT RAISE(ABORT, 'after grant insert'); END;",
    );
    for request in [&enrollment, &grant] {
        assert_eq!(
            approve(&store, &phone_envelope(request, NOW), || NOW),
            Err(SecretError::StoreError)
        );
        assert_eq!(
            store.access_request_status(&request.request_id, || NOW),
            Ok(json!({
                "state":"pending", "expires_at_ms":request.expires_at_ms
            }))
        );
        assert_eq!(scalar::<i64>(&store, "SELECT COUNT(*) FROM access_requests WHERE \
            decided_at_ms IS NOT NULL OR envelope_sha256 IS NOT NULL OR approver_fingerprint IS NOT NULL \
            OR reply_json IS NOT NULL OR card_state <> 'unfiled'"), 0);
        assert_eq!(
            scalar::<i64>(&store, "SELECT COUNT(*) FROM enrolled_consumers"),
            0
        );
        assert_no_apply(&store);
    }
    sql(
        &store,
        "DROP TRIGGER enrollment_fault; DROP TRIGGER grant_fault;",
    );
    for request in [&enrollment, &grant] {
        assert_eq!(
            approve(&store, &phone_envelope(request, NOW), || NOW).unwrap()["state"],
            "approved"
        );
    }
    assert_eq!(audit_count(&store), 2);
}
