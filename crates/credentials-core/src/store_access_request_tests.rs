use std::sync::Barrier;

use super::*;
use crate::admin_ops::{apply, ADMIN_OP_SCHEMA_V2};
use crate::enrollment::is_lower_hex_32;
use crate::store::taxonomy_tests::rig;
use crate::store::DeclaredGrantSet;

const NOW: i64 = 1_000_000;
const KEY: &str = "desktop-request_1";
const OTHER_KEY: &str = "desktop-request_2";
const MEMBER: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const HOME: &str = "fed-computer:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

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

fn enable_desktop_confirm(store: &EncryptedStore) {
    set_setting(store, store_agent_secrets::DESKTOP_CONFIRM_SETTING, "true");
}

fn grant(
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
) -> AdminOpBody {
    AdminOpBody::GrantCreateV2 {
        v: ADMIN_OP_SCHEMA_V2,
        principal_kind: principal_kind.into(),
        principal_id: principal_id.into(),
        selector_kind,
        selector: selector.into(),
        operation,
    }
}

fn reserved_grant(selector: &str) -> AdminOpBody {
    grant(
        "reserved",
        "agent",
        SelectorKind::Exact,
        selector,
        GrantOperation::Read,
    )
}

fn propose(store: &EncryptedStore, name: &str, grants: Option<&[RequestedGrant]>) -> String {
    store
        .propose_enrollment_with_requested_grants_at(
            name,
            &sha256_hex(name.as_bytes()),
            NOW,
            Some("  Proposed Label  "),
            grants,
        )
        .unwrap()
        .request_id
}

fn enrollment_op(request_id: &str, final_name: &str, grant_requested: bool) -> AdminOpBody {
    AdminOpBody::EnrollApprove {
        v: ADMIN_OP_SCHEMA_V2,
        request_id: request_id.into(),
        final_name: final_name.into(),
        keep_grants: false,
        display_name: None,
        grant_requested,
    }
}

fn filing(outcome: AccessRequestOutcome) -> AccessRequestFiling {
    match outcome {
        AccessRequestOutcome::File(filing) => filing,
        AccessRequestOutcome::Reply(reply) => panic!("expected a filing, got {reply}"),
    }
}

fn reply(outcome: AccessRequestOutcome) -> Value {
    match outcome {
        AccessRequestOutcome::Reply(reply) => reply,
        AccessRequestOutcome::File(_) => panic!("expected a reply without a filing"),
    }
}

fn error(outcome: AccessRequestOutcome, code: &str, class: &str) {
    assert_eq!(reply(outcome), json!({"error":{"code":code,"class":class}}));
}

fn statement_bytes(filing: &AccessRequestFiling) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(&filing.statement_b64url)
        .unwrap()
}

fn statement(filing: &AccessRequestFiling) -> Value {
    serde_json::from_slice(&statement_bytes(filing)).unwrap()
}

fn request_count(store: &EncryptedStore) -> i64 {
    store
        .with_raw_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM access_requests", [], |row| row.get(0))
        })
        .unwrap()
}

fn enrollment_expiry(store: &EncryptedStore, id: &str) -> (String, i64) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT state, expires_at_ms FROM pending_enrollments WHERE request_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap()
}

#[test]
fn access_request_canonicalizes_op_defaults_and_commits_statement_hold_and_audit_before_filing() {
    let (_root, store) = rig("access-canonical", 165);
    enable_desktop_confirm(&store);
    let pending = propose(&store, "proposed", None);
    let omitted: AdminOpBody = serde_json::from_value(json!({"op":"admin.enroll_approve","v":2,"final_name":"final","request_id":pending,"display_name":"  My Plugin  "})).unwrap();
    let explicit: AdminOpBody = serde_json::from_str(&format!(r#"{{"keep_grants":false,"request_id":"{pending}","v":2,"display_name":"  My Plugin  ","op":"admin.enroll_approve","final_name":"final"}} "#)).unwrap();
    let first = filing(store.request_access(KEY, &omitted, || NOW).unwrap());
    let retry = filing(store.request_access(KEY, &explicit, || NOW + 1).unwrap());
    assert_eq!(retry.approval_required(), first.approval_required());
    assert!(is_lower_hex_32(&first.request_id));
    assert_ne!(first.request_id, pending);
    let expected_op = format!(
        r#"{{"display_name":"  My Plugin  ","final_name":"final","op":"admin.enroll_approve","request_id":"{pending}","v":2}}"#
    );
    let op_digest = sha256_hex(expected_op.as_bytes());
    let request_id = &first.request_id;
    let expires = NOW + 3_600_000;
    let expected_statement = format!(
        r#"{{"display_name":"My Plugin","expires_at_ms":{expires},"final_name":"final","grants":[],"issued_at_ms":{NOW},"kind":"enroll","op_sha256":"{op_digest}","principal":"enrolled:final","proposed_name":"proposed","request_id":"{request_id}","v":"ck-vault-access-statement/v1"}}"#
    );
    assert_eq!(statement_bytes(&first), expected_statement.as_bytes());
    assert_eq!(first.expires_at_ms, expires);
    assert_eq!(
        enrollment_expiry(&store, &pending),
        ("pending".to_owned(), expires + 3_600_000),
        "the plugin's request outlives the card by an hour"
    );
    store.with_raw_conn(|conn| {
        conn.query_row("SELECT state, card_state, elicitation_id, op_bytes, op_sha256, statement_bytes, statement_sha256, enrollment_request_id, requester_actor FROM access_requests WHERE request_key = ?1", [KEY], |row| {
            assert_eq!(row.get::<_, String>(0)?, "pending");
            assert_eq!(row.get::<_, String>(1)?, "unfiled");
            assert!(row.get::<_, Option<String>>(2)?.is_none());
            assert_eq!(row.get::<_, Vec<u8>>(3)?, expected_op.as_bytes());
            assert_eq!(row.get::<_, String>(4)?, op_digest);
            assert_eq!(row.get::<_, Vec<u8>>(5)?, expected_statement.as_bytes());
            assert_eq!(row.get::<_, String>(6)?, sha256_hex(expected_statement.as_bytes()));
            assert_eq!(row.get::<_, String>(7)?, pending);
            assert_eq!(row.get::<_, String>(8)?, "operator_app:alfonso-desktop");
            Ok(())
        })?;
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM enrolled_consumers", [], |row| row.get::<_, i64>(0))?, 0);
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM audit_log WHERE op = 'access_request' AND credential_id = ?1 AND actor = 'operator_app:alfonso-desktop'", [request_id], |row| row.get::<_, i64>(0))?, 1);
        Ok(())
    }).unwrap();
    assert!(store.list_read_grants().unwrap().is_empty());
}

#[test]
fn access_request_role_change_blocks_only_new_and_live_unfiled_calls() {
    let (_root, store) = rig("access-role-replay", 165);
    enable_desktop_confirm(&store);
    set_setting(&store, SELF_MEMBER_SETTING, MEMBER);
    set_setting(&store, "secrets.home_member", "self");
    let op = reserved_grant("apikey:one");
    let first = filing(store.request_access(KEY, &op, || NOW).unwrap());
    assert_eq!(statement(&first)["computer"], MEMBER);
    let replay = first.approval_required();
    set_setting(&store, "secrets.home_member", HOME);
    let role =
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME}});
    assert_eq!(reply(store.request_access(KEY, &op, || NOW).unwrap()), role);
    let unroutable = grant(
        "reserved",
        "agent",
        SelectorKind::Exact,
        "signing:one",
        GrantOperation::Sign,
    );
    assert_eq!(
        reply(
            store
                .request_access(OTHER_KEY, &unroutable, || NOW)
                .unwrap()
        ),
        role
    );
    error(
        store.request_access(KEY, &unroutable, || NOW).unwrap(),
        "request_key_reused",
        "permanent",
    );
    assert_eq!(
        reply(
            store
                .request_access(KEY, &op, || first.expires_at_ms)
                .unwrap()
        ),
        replay
    );

    for card_state in ["open", "withdraw_owed", "closed"] {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE access_requests SET card_state = ?1, elicitation_id = 'card'",
                    [card_state],
                )
            })
            .unwrap();
        assert_eq!(
            reply(store.request_access(KEY, &op, || NOW).unwrap()),
            replay
        );
    }
    store.with_raw_conn(|conn| conn.execute("UPDATE access_requests SET state = 'failed', reply_json = '{\"error\":{\"code\":\"statement_changed\"}}'", [])).unwrap();
    assert_eq!(
        reply(store.request_access(KEY, &op, || NOW).unwrap()),
        replay
    );
    set_setting(&store, "secrets.home_member", MEMBER);
    assert_eq!(
        reply(store.request_access(OTHER_KEY, &op, || NOW).unwrap()),
        json!({"error":{"code":"remote_setup_incomplete","class":"permanent","remedy_member":MEMBER}})
    );
    assert_eq!(request_count(&store), 1);
}

#[test]
fn access_request_filters_shape_before_validation_and_approver_checks() {
    let (_root, store) = rig("access-shape", 165);
    let pending = propose(&store, "proposed", None);
    let keep: AdminOpBody = serde_json::from_value(json!({"op":"admin.enroll_approve","v":2,"final_name":"proposed","request_id":pending,"keep_grants":true})).unwrap();
    let other: AdminOpBody =
        serde_json::from_value(json!({"op":"admin.enroll_deny","v":2,"request_id":pending}))
            .unwrap();
    let sign = grant(
        "reserved",
        "agent",
        SelectorKind::Exact,
        "signing:one",
        GrantOperation::Sign,
    );
    let audience = grant(
        "reserved",
        "agent",
        SelectorKind::Audience,
        "accounts",
        GrantOperation::Read,
    );
    for op in [&keep, &other, &sign, &audience] {
        error(
            store.request_access(KEY, op, || NOW).unwrap(),
            "op_not_requestable",
            "permanent",
        );
    }
    let mut op = reserved_grant("apikey:one");
    if let AdminOpBody::GrantCreateV2 { v, .. } = &mut op {
        *v = 0;
    }
    error(
        store.request_access(KEY, &op, || NOW).unwrap(),
        "op_version_unsupported",
        "permanent",
    );
    let invalid = grant(
        "enrolled",
        "invalid name",
        SelectorKind::Category,
        "invalid category",
        GrantOperation::Read,
    );
    let bus = reserved_grant("signing:bus-leaf:1");
    for (op, code) in [
        (invalid, "invalid_category_name"),
        (bus, "bus_key_reserved"),
    ] {
        error(
            store.request_access(KEY, &op, || NOW).unwrap(),
            code,
            "permanent",
        );
        assert_eq!(
            apply(
                &store,
                op,
                "terminal",
                crate::admin_approval::ApprovalContext::Exempt
            )
            .unwrap_err()
            .wire_code(),
            Some(code)
        );
    }
    assert_eq!(request_count(&store), 0);
    assert!(store.list_read_grants().unwrap().is_empty());
    assert_eq!(
        apply(
            &store,
            sign,
            "terminal",
            crate::admin_approval::ApprovalContext::Exempt
        )
        .unwrap(),
        json!({"grant_created":true})
    );
}

#[test]
fn access_request_enrollment_preflight_uses_final_principal_and_checks_display_name_first() {
    let (_root, store) = rig("access-enroll-preflight", 165);
    let grants: Vec<RequestedGrant> = serde_json::from_value(json!([
        {"selector":{"exact":"apikey:one"},"operation":"read"},
    ]))
    .unwrap();
    let pending = propose(&store, "proposed", Some(&grants));
    let before = store.audit_tip().unwrap();
    store
        .with_raw_conn(|conn| {
            let invalid = preflight_enrollment(
                conn,
                &pending,
                "invalid name",
                Some("   "),
                true,
                NOW,
                |_, _, _, _, _| panic!("validated grants before the display name"),
            )?;
            assert!(matches!(
                invalid,
                Err(AccessPreflightRefusal::Apply(
                    StoreOpError::InvalidDisplayName
                ))
            ));
            let mut calls = 0;
            let result = preflight_enrollment(
                conn,
                &pending,
                "renamed",
                None,
                true,
                NOW,
                |kind, name, selector_kind, selector, operation| {
                    calls += 1;
                    assert_eq!(
                        (kind, name, selector_kind, selector, operation),
                        (
                            "enrolled",
                            "renamed",
                            SelectorKind::Exact,
                            "apikey:one",
                            GrantOperation::Read
                        )
                    );
                    Err(StoreOpError::BusKeyReserved)
                },
            )?;
            assert_eq!(calls, 1);
            assert!(matches!(
                result,
                Err(AccessPreflightRefusal::Apply(StoreOpError::BusKeyReserved))
            ));
            Ok(())
        })
        .unwrap();
    assert_eq!(store.audit_tip().unwrap(), before);
    assert_eq!(
        enrollment_expiry(&store, &pending),
        ("pending".to_owned(), NOW + ENROLLMENT_PENDING_TTL_MS)
    );
}

#[test]
fn access_request_enroll_statement_uses_requested_grants_and_proposed_label_only_as_applicable() {
    let (_root, store) = rig("access-enroll-grants", 165);
    enable_desktop_confirm(&store);
    let grants: Vec<RequestedGrant> = serde_json::from_value(json!([
        {"selector":{"exact":"apikey:one"},"operation":"read"},
        {"selector":{"exact":"apikey:one"},"operation":"list"},
        {"selector":{"category":"llm-provider"},"operation":"read"},
        {"selector":{"category":"llm-provider"},"operation":"list"},
    ]))
    .unwrap();
    let first = propose(&store, "proposed", Some(&grants));
    let all = statement(&filing(
        store
            .request_access(KEY, &enrollment_op(&first, "renamed", true), || NOW)
            .unwrap(),
    ));
    assert_eq!(all["display_name"], "Proposed Label");
    assert_eq!(
        all["grants"],
        json!([
            {"selector_kind":"exact","selector":"apikey:one","operation":"read"},
            {"selector_kind":"exact","selector":"apikey:one","operation":"list"},
            {"selector_kind":"category","selector":"llm-provider","operation":"read"},
            {"selector_kind":"category","selector":"llm-provider","operation":"list"},
        ])
    );
    let skipped = propose(&store, "skipped", Some(&grants));
    let none = statement(&filing(
        store
            .request_access(
                OTHER_KEY,
                &enrollment_op(&skipped, "skipped", false),
                || NOW,
            )
            .unwrap(),
    ));
    assert_eq!(none["grants"], json!([]));
    let malformed = propose(&store, "malformed", Some(&grants));
    store.with_raw_conn(|conn| conn.execute("UPDATE pending_enrollments SET requested_grants_json = 'not-json' WHERE request_id = ?1", [&malformed])).unwrap();
    let key = "desktop-request_3";
    assert!(matches!(
        store.request_access(key, &enrollment_op(&malformed, "malformed", true), || NOW),
        Err(SecretError::StoreError)
    ));
    assert_eq!(request_count(&store), 2);
    let none = statement(&filing(
        store
            .request_access(key, &enrollment_op(&malformed, "malformed", false), || NOW)
            .unwrap(),
    ));
    assert_eq!(none["grants"], json!([]));
}

#[test]
fn access_request_enroll_refuses_live_name_before_existing_grants() {
    let (_root, store) = rig("access-enroll-name", 165);
    let live = store
        .propose_enrollment("live", &sha256_hex(b"live"))
        .unwrap();
    store
        .approve_enrollment(&live.request_id, "live", "terminal")
        .unwrap();
    let pending = propose(&store, "proposed", None);
    for name in ["live", "stale"] {
        apply(
            &store,
            grant(
                "enrolled",
                name,
                SelectorKind::Exact,
                "apikey:one",
                GrantOperation::Read,
            ),
            "terminal",
            crate::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
    }
    let tip = store.audit_tip().unwrap();
    error(
        store
            .request_access(KEY, &enrollment_op(&pending, "live", false), || NOW)
            .unwrap(),
        "enrollment_name_in_use",
        "permanent",
    );
    error(
        store
            .request_access(KEY, &enrollment_op(&pending, "stale", false), || NOW)
            .unwrap(),
        "enrollment_name_has_grants",
        "permanent",
    );
    assert_eq!(request_count(&store), 0);
    assert_eq!(store.audit_tip().unwrap(), tip);
}

#[test]
fn a_plugin_request_outlives_its_card_so_the_desktop_can_ask_again() {
    const HOUR: i64 = 3_600_000;
    let (_root, store) = rig("access-enroll-again", 165);
    enable_desktop_confirm(&store);
    let held = propose(&store, "held", None);
    let unheld = propose(&store, "unheld", None);
    let op = enrollment_op(&held, "held", false);

    // Somebody sees the plugin only at the end of its hour, and then nobody answers.
    let last_moment = NOW + HOUR - 1;
    let first = filing(store.request_access(KEY, &op, || last_moment).unwrap());
    assert_eq!(first.expires_at_ms, last_moment + HOUR);
    assert_eq!(
        enrollment_expiry(&store, &held),
        ("pending".to_owned(), first.expires_at_ms + HOUR)
    );
    error(
        store
            .request_access(OTHER_KEY, &op, || first.expires_at_ms - 1)
            .unwrap(),
        "access_request_pending",
        "permanent",
    );
    let second = filing(
        store
            .request_access(OTHER_KEY, &op, || first.expires_at_ms)
            .unwrap(),
    );
    assert_ne!(second.request_id, first.request_id);
    assert_eq!(
        enrollment_expiry(&store, &held),
        ("pending".to_owned(), second.expires_at_ms + HOUR)
    );

    error(
        store
            .request_access(
                "access-key-unheld",
                &enrollment_op(&unheld, "unheld", false),
                || NOW + HOUR,
            )
            .unwrap(),
        "not_found",
        "permanent",
    );
}

#[test]
fn a_card_about_a_plugin_can_be_filed_just_under_twelve_hours_after_it_asked() {
    let limit = NOW + 12 * 3_600_000;
    assert_eq!(limit, NOW + ENROLLMENT_CARD_LIMIT_MS);
    let (_root, store) = rig("access-enroll-limit", 165);
    enable_desktop_confirm(&store);
    let pending = propose(&store, "held", None);
    let op = enrollment_op(&pending, "held", false);
    // Earlier cards have kept the request open.
    let held_until = limit + 1;
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE pending_enrollments SET expires_at_ms = ?1 WHERE request_id = ?2",
                params![held_until, pending],
            )
        })
        .unwrap();
    error(
        store.request_access(KEY, &op, || limit).unwrap(),
        "enrollment_hold_exhausted",
        "permanent",
    );
    assert_eq!(request_count(&store), 0);
    assert_eq!(
        enrollment_expiry(&store, &pending),
        ("pending".to_owned(), held_until)
    );
    filing(store.request_access(KEY, &op, || limit - 1).unwrap());
}

#[test]
fn access_request_requires_a_live_enrolled_principal_even_if_the_grant_exists() {
    let (_root, store) = rig("access-grant-principal", 165);
    enable_desktop_confirm(&store);
    let op = grant(
        "enrolled",
        "plugin",
        SelectorKind::Exact,
        "apikey:one",
        GrantOperation::Read,
    );
    error(
        store.request_access(KEY, &op, || NOW).unwrap(),
        "principal_not_enrolled",
        "permanent",
    );
    assert_eq!(
        apply(
            &store,
            op.clone(),
            "terminal",
            crate::admin_approval::ApprovalContext::Exempt
        )
        .unwrap(),
        json!({"grant_created":true})
    );
    let tip = store.audit_tip().unwrap();
    error(
        store.request_access(KEY, &op, || NOW).unwrap(),
        "principal_not_enrolled",
        "permanent",
    );
    assert_eq!(request_count(&store), 0);
    assert_eq!(store.audit_tip().unwrap(), tip);
    let pending = store
        .propose_enrollment("plugin", &sha256_hex(b"plugin"))
        .unwrap();
    store
        .approve_enrollment_with_display_name(&pending.request_id, "plugin", true, None, "terminal")
        .unwrap();
    let other = grant(
        "enrolled",
        "plugin",
        SelectorKind::Exact,
        "apikey:two",
        GrantOperation::Read,
    );
    let file = filing(store.request_access(OTHER_KEY, &other, || NOW).unwrap());
    assert_eq!(statement(&file)["principal"], "enrolled:plugin");
    store.with_raw_conn(|conn| {
        let linkage: (String, String) = conn.query_row("SELECT a.principal_enrollment_id, c.enrollment_id FROM access_requests a JOIN enrolled_consumers c ON c.name = 'plugin' WHERE a.request_id = ?1", [&file.request_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        assert_eq!(linkage.0, linkage.1);
        Ok(())
    }).unwrap();
}

#[test]
fn access_request_already_live_grant_stores_full_no_card_result_before_approver_check() {
    let (_root, store) = rig("access-existing-grant", 165);
    let already_declared = grant(
        "reserved",
        "agent",
        SelectorKind::Category,
        "llm-provider",
        GrantOperation::Read,
    );
    let already_plain = reserved_grant("apikey:one");
    let grants = DeclaredGrantSet::from_grants_json(
        "agent",
        r#"[{"selector_kind":"category","selector":"llm-provider","operation":"read"}]"#,
    )
    .unwrap();
    store
        .record_declared_grants_seen("agent", Some("digest"), None, None, &grants, 0)
        .unwrap();
    apply(
        &store,
        already_declared.clone(),
        "terminal",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    apply(
        &store,
        already_plain.clone(),
        "terminal",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let tip = store.audit_tip().unwrap().unwrap().0;
    let declared_result =
        json!({"grant_created":false,"already_granted":true,"declared_covers":true});
    let plain_result = json!({"grant_created":false,"already_granted":true});
    for (key, op, expected) in [
        (KEY, &already_declared, &declared_result),
        (OTHER_KEY, &already_plain, &plain_result),
    ] {
        assert_eq!(
            &reply(store.request_access(key, op, || NOW).unwrap()),
            expected
        );
        store.with_raw_conn(|conn| {
            conn.query_row("SELECT state, card_state, decided_at_ms, statement_bytes, statement_sha256, reply_json FROM access_requests WHERE request_key = ?1", [key], |row| {
                assert_eq!(row.get::<_, String>(0)?, "approved");
                assert_eq!(row.get::<_, String>(1)?, "closed");
                assert_eq!(row.get::<_, i64>(2)?, NOW);
                assert!(row.get::<_, Option<Vec<u8>>>(3)?.is_none());
                assert!(row.get::<_, Option<String>>(4)?.is_none());
                assert_eq!(&serde_json::from_str::<Value>(&row.get::<_, String>(5)?).unwrap(), expected);
                Ok(())
            })
        }).unwrap();
    }
    set_setting(&store, SELF_MEMBER_SETTING, MEMBER);
    set_setting(&store, "secrets.home_member", HOME);
    assert_eq!(
        reply(
            store
                .request_access(KEY, &already_declared, || NOW)
                .unwrap()
        ),
        declared_result
    );
    error(
        store.request_access(KEY, &already_plain, || NOW).unwrap(),
        "request_key_reused",
        "permanent",
    );
    assert_eq!(store.audit_tip().unwrap().unwrap().0, tip + 2);
    assert_eq!(request_count(&store), 2);
    assert_eq!(store.list_read_grants().unwrap().len(), 2);
}

/// Earlier versions could store `secret.dev_desktop_approvals` to accept unsigned desktop
/// approvals. A vault that still holds the row must act as if nobody ever set it.
#[test]
fn a_stored_unsigned_approval_setting_is_not_an_approver() {
    let (_root, store) = rig("access-old-setting", 165);
    set_setting(&store, "secret.dev_desktop_approvals", "true");
    let op = reserved_grant("apikey:one");
    error(
        store.request_access(KEY, &op, || NOW).unwrap(),
        "no_approver",
        "transient",
    );
    assert_eq!(request_count(&store), 0);
}

#[test]
fn access_request_approver_is_required_before_duplicate_target_check() {
    let (_root, store) = rig("access-approver", 165);
    let op = reserved_grant("apikey:one");
    error(
        store.request_access(KEY, &op, || NOW).unwrap(),
        "no_approver",
        "transient",
    );
    assert_eq!(request_count(&store), 0);
    store.with_raw_conn(|conn| conn.execute("INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms) VALUES ('phone','pairing',zeroblob(32),zeroblob(65),0)", [])).unwrap();
    filing(store.request_access(KEY, &op, || NOW).unwrap());
    store
        .with_raw_conn(|conn| conn.execute("DELETE FROM secret_phone_keys", []))
        .unwrap();
    error(
        store.request_access(OTHER_KEY, &op, || NOW).unwrap(),
        "no_approver",
        "transient",
    );
    filing(store.request_access(KEY, &op, || NOW).unwrap());
    enable_desktop_confirm(&store);
    error(
        store.request_access(OTHER_KEY, &op, || NOW).unwrap(),
        "access_request_pending",
        "permanent",
    );
    assert_eq!(request_count(&store), 1);
}

#[test]
fn access_request_key_length_accepts_16_through_64_ascii_bytes() {
    let (_root, store) = rig("access-key-bounds", 165);
    enable_desktop_confirm(&store);
    for (len, accepted) in [(15, false), (16, true), (64, true), (65, false)] {
        let key = format!("Az0_-{}", "x".repeat(len - 5));
        let result = store
            .request_access(&key, &reserved_grant(&format!("apikey:{len}")), || NOW)
            .unwrap();
        if accepted {
            filing(result);
        } else {
            error(result, "invalid_params", "permanent");
        }
    }
    for invalid in [
        "desktop request 3",
        "desktop:request_3",
        "desktop-request_é",
    ] {
        error(
            store
                .request_access(invalid, &reserved_grant("apikey:bad"), || NOW)
                .unwrap(),
            "invalid_params",
            "permanent",
        );
    }
    assert_eq!(request_count(&store), 2);
}

#[test]
fn access_request_expires_at_one_hour_and_frees_its_target() {
    let (_root, store) = rig("access-ttl", 165);
    enable_desktop_confirm(&store);
    let op = reserved_grant("apikey:one");
    let file = filing(store.request_access(KEY, &op, || NOW).unwrap());
    assert_eq!(file.expires_at_ms, NOW + 3_600_000);
    filing(
        store
            .request_access(KEY, &op, || NOW + 3_600_000 - 1)
            .unwrap(),
    );
    error(
        store
            .request_access(OTHER_KEY, &op, || NOW + 3_600_000 - 1)
            .unwrap(),
        "access_request_pending",
        "permanent",
    );
    assert_eq!(
        reply(store.request_access(KEY, &op, || NOW + 3_600_000).unwrap()),
        file.approval_required()
    );
    let next = filing(
        store
            .request_access(OTHER_KEY, &op, || NOW + 3_600_000)
            .unwrap(),
    );
    assert_ne!(file.request_id, next.request_id);
}

#[test]
fn access_request_cap_accepts_sixteenth_and_refuses_seventeenth_under_concurrency() {
    let (_root, store) = rig("access-cap", 165);
    enable_desktop_confirm(&store);
    for i in 0..15 {
        filing(
            store
                .request_access(
                    &format!("desktop-request-{i}"),
                    &reserved_grant(&format!("apikey:{i}")),
                    || NOW,
                )
                .unwrap(),
        );
    }
    let gate = Barrier::new(2);
    let outcomes = std::thread::scope(|scope| {
        let run = |key, selector| {
            gate.wait();
            store
                .request_access(key, &reserved_grant(selector), || NOW)
                .unwrap()
        };
        let one = scope.spawn(move || run(KEY, "apikey:left"));
        let two = scope.spawn(move || run(OTHER_KEY, "apikey:right"));
        [one.join().unwrap(), two.join().unwrap()]
    });
    let stored = match outcomes {
        [AccessRequestOutcome::File(file), denied] | [denied, AccessRequestOutcome::File(file)] => {
            error(denied, "too_many_pending", "transient");
            file
        }
        _ => panic!("expected one filing and one refusal"),
    };
    assert_eq!(request_count(&store), 16);
    let excess = "desktop-request-overflow";
    error(
        store
            .request_access(excess, &reserved_grant("apikey:0"), || NOW)
            .unwrap(),
        "access_request_pending",
        "permanent",
    );
    error(
        store
            .request_access(excess, &reserved_grant("apikey:overflow"), || NOW)
            .unwrap(),
        "too_many_pending",
        "transient",
    );
    filing(
        store
            .request_access(excess, &reserved_grant("apikey:overflow"), || {
                stored.expires_at_ms
            })
            .unwrap(),
    );
    assert_eq!(request_count(&store), 17);
}

#[test]
fn access_request_concurrent_enrollment_keys_share_one_target() {
    let (_root, store) = rig("access-target-race", 165);
    enable_desktop_confirm(&store);
    let pending = propose(&store, "proposed", None);
    let gate = Barrier::new(2);
    let outcomes = std::thread::scope(|scope| {
        let run = |key, final_name| {
            gate.wait();
            store
                .request_access(key, &enrollment_op(&pending, final_name, false), || NOW)
                .unwrap()
        };
        let one = scope.spawn(move || run(KEY, "first"));
        let two = scope.spawn(move || run(OTHER_KEY, "second"));
        [one.join().unwrap(), two.join().unwrap()]
    });
    match outcomes {
        [AccessRequestOutcome::File(_), denied] | [denied, AccessRequestOutcome::File(_)] => {
            error(denied, "access_request_pending", "permanent");
        }
        _ => panic!("expected one filing and one refusal"),
    }
    assert_eq!(request_count(&store), 1);
}

#[test]
fn access_request_audit_fault_rolls_back_the_row_and_enrollment_hold() {
    let (_root, store) = rig("access-audit-fault", 165);
    enable_desktop_confirm(&store);
    let pending = propose(&store, "proposed", None);
    let op = enrollment_op(&pending, "proposed", false);
    let prior = enrollment_expiry(&store, &pending);
    let tip = store.audit_tip().unwrap();
    store.with_raw_conn(|conn| conn.execute_batch("CREATE TEMP TRIGGER refuse_access_request BEFORE INSERT ON audit_log WHEN NEW.op = 'access_request' BEGIN SELECT RAISE(ABORT, 'refuse request audit'); END;")).unwrap();
    assert!(matches!(
        store.request_access(KEY, &op, || NOW),
        Err(SecretError::StoreError)
    ));
    assert_eq!(request_count(&store), 0);
    assert_eq!(enrollment_expiry(&store, &pending), prior);
    assert_eq!(store.audit_tip().unwrap(), tip);
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_access_request"))
        .unwrap();
    let held = NOW + 7_200_000 + 1;
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE pending_enrollments SET expires_at_ms = ?1 WHERE request_id = ?2",
                params![held, pending],
            )
        })
        .unwrap();
    let file = filing(store.request_access(KEY, &op, || NOW).unwrap());
    assert_eq!(file.expires_at_ms, NOW + 3_600_000);
    assert_eq!(
        enrollment_expiry(&store, &pending),
        ("pending".to_owned(), held)
    );
}

#[test]
fn access_request_store_valid_unicode_grant_has_distinct_statement_on_each_memberless_store() {
    let (_one_root, one) = rig("access-unique-one", 165);
    let (_two_root, two) = rig("access-unique-two", 165);
    let op = grant(
        "reserved",
        "módulo:!?",
        SelectorKind::Exact,
        "crédential:雪 !?",
        GrantOperation::List,
    );
    let [first, second] = [&one, &two].map(|store| {
        enable_desktop_confirm(store);
        let file = filing(store.request_access(KEY, &op, || NOW).unwrap());
        assert!(is_lower_hex_32(&file.request_id));
        let value = statement(&file);
        assert_eq!(value["principal"], "reserved:módulo:!?");
        assert_eq!(
            value["grants"],
            json!([{"selector_kind":"exact","selector":"crédential:雪 !?","operation":"list"}])
        );
        assert!(value.get("computer").is_none());
        assert!(value.get("display_name").is_none());
        file
    });
    assert_ne!(first.request_id, second.request_id);
    assert_ne!(
        sha256_hex(&statement_bytes(&first)),
        sha256_hex(&statement_bytes(&second))
    );
}
