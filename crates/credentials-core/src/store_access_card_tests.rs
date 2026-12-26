use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde_json::Value;

use super::*;
use crate::enrollment::ENROLLMENT_PENDING_TTL_MS;
use crate::federation::SELF_MEMBER_SETTING;
use crate::store::taxonomy_tests::rig;
use crate::store::{AccessRequestOutcome, SECRET_HOME_SETTING};
use crate::{AdminOpBody, GrantOperation, SelectorKind, ADMIN_OP_SCHEMA_V2};

const NOW: i64 = 1_000_000;
const KEY: &str = "desktop-request_1";
const OTHER_KEY: &str = "desktop-request_2";
const HOME: &str = "fed-computer:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const MEMBER: &str = "fed-computer:0123456789abcdef0123456789abcdef";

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

fn grant(selector: &str) -> AdminOpBody {
    AdminOpBody::GrantCreateV2 {
        v: ADMIN_OP_SCHEMA_V2,
        principal_kind: "reserved".into(),
        principal_id: "agent".into(),
        selector_kind: SelectorKind::Exact,
        selector: selector.into(),
        operation: GrantOperation::Read,
    }
}

fn request(store: &EncryptedStore, key: &str, op: &AdminOpBody, now: i64) -> AccessRequestFiling {
    match store.request_access(key, op, || now).unwrap() {
        AccessRequestOutcome::File(filing) => filing,
        AccessRequestOutcome::Reply(reply) => panic!("expected a filing, got {reply}"),
    }
}

fn statement(filing: &AccessRequestFiling) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(&filing.statement_b64url)
        .unwrap()
}

fn settled<'a>(
    elicitation_id: &'a str,
    statement_bytes: &'a [u8],
    declined: bool,
) -> AccessAnswer<'a> {
    AccessAnswer::Settled {
        elicitation_id,
        statement_bytes,
        declined,
    }
}

fn card(store: &EncryptedStore, request_id: &str) -> (String, String, Option<String>) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT state, card_state, elicitation_id FROM access_requests WHERE request_id = ?1",
                [request_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
        })
        .unwrap()
}

fn assert_card(
    store: &EncryptedStore,
    request_id: &str,
    state: &str,
    card_state: &str,
    elicitation_id: Option<&str>,
) {
    assert_eq!(
        card(store, request_id),
        (
            state.into(),
            card_state.into(),
            elicitation_id.map(str::to_owned)
        )
    );
}

fn extra(store: &EncryptedStore, request_id: &str, elicitation_id: &str) -> Option<String> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT card_state FROM access_request_extra_cards WHERE request_id = ?1 AND elicitation_id = ?2",
                params![request_id, elicitation_id],
                |row| row.get(0),
            )
            .optional()
        })
        .unwrap()
}

fn assert_replay(store: &EncryptedStore, op: &AdminOpBody, now: i64, expected: Value) {
    match store.request_access(KEY, op, || now).unwrap() {
        AccessRequestOutcome::Reply(reply) => assert_eq!(reply, expected),
        AccessRequestOutcome::File(_) => panic!("replay must not file"),
    }
}

#[test]
fn access_feed_is_needed_for_live_requests_and_unclosed_cards() {
    let (_root, store) = rig("card-feed-needed", 9);
    enable_desktop_confirm(&store);
    assert!(!store.access_feed_needed(|| NOW).unwrap());

    let filing = request(&store, KEY, &grant("test-key"), NOW);
    assert!(store.access_feed_needed(|| filing.expires_at_ms).unwrap());
    let statement = statement(&filing);
    store
        .apply_access_answers_page(0, 1, true, &[settled("settled", &statement, false)], || NOW)
        .unwrap();
    assert!(store.access_feed_needed(|| NOW).unwrap());
    assert!(!store.access_feed_needed(|| filing.expires_at_ms).unwrap());

    store
        .record_access_filing(&filing.request_id, "extra", || NOW)
        .unwrap();
    store
        .sweep_access_requests(|| filing.expires_at_ms)
        .unwrap();
    assert!(store.access_feed_needed(|| filing.expires_at_ms).unwrap());
    store
        .close_access_withdrawal(&filing.request_id, "extra")
        .unwrap();
    assert!(!store.access_feed_needed(|| filing.expires_at_ms).unwrap());
}

#[test]
fn filing_rechecks_liveness_and_role_including_both_remote_roles() {
    for (role_setting, self_member) in [("self", None), (HOME, Some(MEMBER)), (HOME, None)] {
        let (_root, store) = rig("card-filing-role", 9);
        enable_desktop_confirm(&store);
        let filing = request(&store, KEY, &grant("test-key"), NOW);
        let id = &filing.request_id;
        let candidates = store.access_filing_candidates(|| NOW).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].approval_required(),
            filing.approval_required()
        );

        set_setting(&store, SECRET_HOME_SETTING, role_setting);
        if let Some(member) = self_member {
            set_setting(&store, SELF_MEMBER_SETTING, member);
        }
        let approving = role_setting == "self";
        assert_eq!(
            store.access_filing_candidates(|| NOW).unwrap().len(),
            usize::from(approving)
        );
        store.record_access_filing(id, "card-A", || NOW).unwrap();
        assert_card(
            &store,
            id,
            "pending",
            if approving { "open" } else { "withdraw_owed" },
            Some("card-A"),
        );
        assert!(store.access_filing_candidates(|| NOW).unwrap().is_empty());
    }

    let (_root, store) = rig("card-filing-expiry", 10);
    enable_desktop_confirm(&store);
    let filing = request(&store, KEY, &grant("test-key"), NOW);
    let id = &filing.request_id;
    assert!(store
        .access_filing_candidates(|| filing.expires_at_ms)
        .unwrap()
        .is_empty());
    store
        .record_access_filing(id, "card-A", || filing.expires_at_ms)
        .unwrap();
    assert_card(&store, id, "pending", "withdraw_owed", Some("card-A"));
}

#[test]
fn a_failed_role_resolution_leaves_filing_and_feed_unrecorded() {
    let (_root, store) = rig("card-role-fault", 11);
    enable_desktop_confirm(&store);
    let filing = request(&store, KEY, &grant("test-key"), NOW);
    let id = &filing.request_id;
    // A blob in the text-valued role setting makes the SQLite read fail.
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, x'00', 0)",
                [SECRET_HOME_SETTING],
            )
        })
        .unwrap();
    assert_eq!(
        store.record_access_filing(id, "card-A", || NOW),
        Err(SecretError::StoreError)
    );
    let bytes = statement(&filing);
    let records = [settled("card-A", &bytes, true)];
    assert_eq!(
        store.apply_access_answers_page(0, 7, true, &records, || NOW),
        Err(SecretError::StoreError)
    );
    assert_eq!(store.access_answers_cursor(), Ok(0));
    assert_card(&store, id, "pending", "unfiled", None);

    set_setting(&store, SECRET_HOME_SETTING, "self");
    store.record_access_filing(id, "card-A", || NOW).unwrap();
    assert_card(&store, id, "pending", "open", Some("card-A"));
    store
        .apply_access_answers_page(0, 7, true, &records, || NOW)
        .unwrap();
    assert_card(&store, id, "refused", "closed", Some("card-A"));
    assert_eq!(store.access_answers_cursor(), Ok(7));
}

#[test]
fn an_answer_and_a_refile_can_complete_in_either_order() {
    for feed_first in [false, true] {
        let (_root, store) = rig("card-racing-replies", 12);
        enable_desktop_confirm(&store);
        let filing = request(&store, KEY, &grant("test-key"), NOW);
        let id = &filing.request_id;
        let bytes = statement(&filing);
        let feed = || {
            store
                .apply_access_answers_page(0, 5, true, &[settled("card-A", &bytes, false)], || NOW)
                .unwrap()
        };
        let refile = || store.record_access_filing(id, "card-B", || NOW).unwrap();
        if feed_first {
            feed();
            refile();
            assert_card(&store, id, "pending", "closed", Some("card-A"));
            assert_eq!(
                extra(&store, id, "card-B").as_deref(),
                Some("withdraw_owed")
            );
            store
                .apply_access_answers_page(5, 6, true, &[settled("card-B", &bytes, false)], || NOW)
                .unwrap();
            assert_eq!(
                extra(&store, id, "card-B").as_deref(),
                Some("withdraw_owed")
            );
        } else {
            refile();
            feed();
            store.record_access_filing(id, "card-A", || NOW).unwrap();
            store.record_access_filing(id, "card-B", || NOW).unwrap();
            store
                .apply_access_answers_page(5, 6, true, &[settled("card-A", &bytes, false)], || NOW)
                .unwrap();
            assert_card(&store, id, "pending", "open", Some("card-B"));
            assert_eq!(extra(&store, id, "card-A").as_deref(), Some("closed"));
            assert_eq!(extra(&store, id, "card-B"), None);
        }
        assert_eq!(store.access_answers_cursor(), Ok(6));
    }
}

#[test]
fn a_decline_on_an_extra_card_ends_the_request_and_withdrawals_close_only_their_ids() {
    let (_root, store) = rig("card-id-scoped-withdraw", 13);
    enable_desktop_confirm(&store);
    let filing = request(&store, KEY, &grant("test-key"), NOW);
    let id = &filing.request_id;
    store.record_access_filing(id, "card-B", || NOW).unwrap();
    store.record_access_filing(id, "card-C", || NOW).unwrap();
    let bytes = statement(&filing);
    store
        .apply_access_answers_page(0, 7, true, &[settled("card-A", &bytes, true)], || NOW)
        .unwrap();
    assert_card(&store, id, "refused", "withdraw_owed", Some("card-B"));
    assert_eq!(extra(&store, id, "card-A").as_deref(), Some("closed"));
    assert_eq!(
        store.access_withdrawals().unwrap(),
        [
            AccessWithdrawal {
                request_id: id.clone(),
                elicitation_id: "card-B".into()
            },
            AccessWithdrawal {
                request_id: id.clone(),
                elicitation_id: "card-C".into()
            },
        ]
    );

    store.close_access_withdrawal(id, "card-C").unwrap();
    store.close_access_withdrawal(id, "card-C").unwrap();
    assert_card(&store, id, "refused", "withdraw_owed", Some("card-B"));
    assert_eq!(extra(&store, id, "card-C").as_deref(), Some("closed"));
    store.close_access_withdrawal(id, "card-B").unwrap();
    assert_card(&store, id, "refused", "closed", Some("card-B"));
    assert!(store.access_withdrawals().unwrap().is_empty());
}

#[test]
fn sweep_queues_live_open_cards_on_both_remote_roles_without_ending_the_requests() {
    for member in [None, Some(MEMBER)] {
        let (_root, store) = rig("card-remote-sweep", 14);
        enable_desktop_confirm(&store);
        let filing = request(&store, KEY, &grant("test-key"), NOW);
        let id = &filing.request_id;
        store.record_access_filing(id, "card-A", || NOW).unwrap();
        set_setting(&store, SECRET_HOME_SETTING, HOME);
        if let Some(member) = member {
            set_setting(&store, SELF_MEMBER_SETTING, member);
        }
        store.sweep_access_requests(|| NOW + 1).unwrap();
        assert_card(&store, id, "pending", "withdraw_owed", Some("card-A"));
    }
}

#[test]
fn feed_matches_digest_then_tombstones_by_id_and_skips_non_live_decisions() {
    let (_root, store) = rig("card-feed-matching", 15);
    enable_desktop_confirm(&store);
    let live = request(&store, KEY, &grant("test-live"), NOW + 1);
    let expired = request(&store, OTHER_KEY, &grant("test-expired"), NOW);
    store
        .record_access_filing(&live.request_id, "card-A", || NOW + 1)
        .unwrap();
    let bytes = statement(&expired);
    let now = expired.expires_at_ms;
    store
        .apply_access_answers_page(
            0,
            29,
            false,
            &[
                settled("card-A", b"not the filed statement", true),
                settled("card-B", &bytes, true),
            ],
            || now,
        )
        .unwrap();
    assert_eq!(store.access_answers_cursor(), Ok(29));
    assert_card(&store, &live.request_id, "pending", "open", Some("card-A"));
    assert_card(
        &store,
        &expired.request_id,
        "pending",
        "closed",
        Some("card-B"),
    );

    store
        .apply_access_answers_page(
            29,
            47,
            true,
            &[
                AccessAnswer::Tombstone {
                    elicitation_id: "unknown",
                },
                AccessAnswer::Tombstone {
                    elicitation_id: "card-A",
                },
            ],
            || now,
        )
        .unwrap();
    assert_eq!(store.access_answers_cursor(), Ok(47));
    assert_card(
        &store,
        &live.request_id,
        "pending",
        "closed",
        Some("card-A"),
    );
    store.sweep_access_requests(|| now).unwrap();
    assert_card(
        &store,
        &expired.request_id,
        "expired",
        "closed",
        Some("card-B"),
    );
    store
        .apply_access_answers_page(47, 51, true, &[settled("card-C", &bytes, true)], || now)
        .unwrap();
    assert_card(
        &store,
        &expired.request_id,
        "expired",
        "closed",
        Some("card-B"),
    );
    assert_eq!(
        extra(&store, &expired.request_id, "card-C").as_deref(),
        Some("closed")
    );
}

#[test]
fn a_failed_page_cursor_write_rolls_back_outcomes_then_the_same_page_can_commit() {
    let (_root, store) = rig("card-feed-atomic", 16);
    enable_desktop_confirm(&store);
    let first = request(&store, KEY, &grant("test-first"), NOW);
    let second = request(&store, OTHER_KEY, &grant("test-second"), NOW);
    let a = statement(&first);
    let b = statement(&second);
    assert_eq!(store.access_answers_cursor(), Ok(0));
    store
        .apply_access_answers_page(
            0,
            10,
            false,
            &[
                settled("unmatched", b"another owner's statement", true),
                settled("card-A", &a, true),
            ],
            || NOW,
        )
        .unwrap();
    assert_card(
        &store,
        &first.request_id,
        "refused",
        "closed",
        Some("card-A"),
    );
    let since = store.access_answers_cursor().unwrap();
    assert_eq!(since, 10);

    store.with_raw_conn(|conn| conn.execute_batch(
        "CREATE TRIGGER break_cursor BEFORE UPDATE ON settings WHEN OLD.name = 'access.answers_cursor' \
         BEGIN SELECT RAISE(ABORT, 'test cursor write failure'); END;",
    )).unwrap();
    let page = [settled("card-B", &b, true)];
    assert_eq!(
        store.apply_access_answers_page(since, 13, true, &page, || NOW),
        Err(SecretError::StoreError)
    );
    assert_eq!(store.access_answers_cursor(), Ok(since));
    assert_card(&store, &second.request_id, "pending", "unfiled", None);

    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER break_cursor"))
        .unwrap();
    store
        .apply_access_answers_page(since, 13, true, &page, || NOW)
        .unwrap();
    assert_eq!(store.access_answers_cursor(), Ok(13));
    assert_card(
        &store,
        &second.request_id,
        "refused",
        "closed",
        Some("card-B"),
    );
    assert_eq!(
        store.apply_access_answers_page(since, 14, true, &[], || NOW),
        Err(SecretError::StoreError)
    );
    store
        .apply_access_answers_page(13, 19, true, &[], || NOW)
        .unwrap();
    assert_eq!(store.access_answers_cursor(), Ok(19));
    store
        .apply_access_answers_page(19, 19, true, &[], || NOW)
        .unwrap();
    assert_eq!(
        store.apply_access_answers_page(19, 19, false, &[], || NOW),
        Err(SecretError::StoreError)
    );
    assert_eq!(store.access_answers_cursor(), Ok(19));
}

#[test]
fn a_page_behind_the_position_lowers_it_and_answers_read_twice_change_nothing() {
    let (_root, store) = rig("card-feed-earlier-copy", 19);
    enable_desktop_confirm(&store);
    let declined = request(&store, KEY, &grant("test-declined"), NOW);
    let open = request(&store, OTHER_KEY, &grant("test-open"), NOW);
    for (filing, card) in [(&declined, "card-A"), (&open, "card-B")] {
        store
            .record_access_filing(&filing.request_id, card, || NOW)
            .unwrap();
    }
    let bytes = statement(&declined);
    let answer = || [settled("card-A", &bytes, true)];
    store
        .apply_access_answers_page(0, 900, true, &answer(), || NOW)
        .unwrap();
    let ended = card(&store, &declined.request_id);
    assert_eq!(
        ended,
        ("refused".into(), "closed".into(), Some("card-A".into()))
    );

    for (cursor, is_final) in [(500, false), (900, false), (-1, true)] {
        assert_eq!(
            store.apply_access_answers_page(900, cursor, is_final, &[], || NOW),
            Err(SecretError::StoreError)
        );
        assert_eq!(store.access_answers_cursor(), Ok(900));
    }
    // A long feed comes in pages with records, and only the last one may be empty.
    for (since, cursor, is_final, records) in
        [(900, 600, false, &answer()[..]), (600, 500, true, &[][..])]
    {
        store
            .apply_access_answers_page(since, cursor, is_final, records, || NOW)
            .unwrap();
        assert_eq!(store.access_answers_cursor(), Ok(cursor));
        assert_eq!(card(&store, &declined.request_id), ended);
    }

    // The same answer once more, and the first answer after the earlier copy.
    let other = statement(&open);
    store
        .apply_access_answers_page(
            500,
            502,
            true,
            &[
                settled("card-A", &bytes, true),
                settled("card-A", &bytes, false),
                settled("card-B", &other, true),
            ],
            || NOW,
        )
        .unwrap();
    assert_eq!(card(&store, &declined.request_id), ended);
    assert_eq!(extra(&store, &declined.request_id, "card-A"), None);
    assert_card(
        &store,
        &open.request_id,
        "refused",
        "closed",
        Some("card-B"),
    );
    assert_eq!(store.access_answers_cursor(), Ok(502));
}

fn enrollment_request(store: &EncryptedStore) -> (String, AdminOpBody) {
    let enrollment = store
        .propose_enrollment_with_requested_grants_at(
            "plugin",
            &sha256_hex(b"test-request-secret"),
            NOW,
            None,
            None,
        )
        .unwrap();
    let op = AdminOpBody::EnrollApprove {
        v: ADMIN_OP_SCHEMA_V2,
        request_id: enrollment.request_id.clone(),
        final_name: "plugin".into(),
        keep_grants: false,
        display_name: None,
        grant_requested: false,
    };
    (enrollment.request_id, op)
}

fn enrollment_expiry(store: &EncryptedStore, request_id: &str) -> Option<i64> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT expires_at_ms FROM pending_enrollments WHERE request_id = ?1",
                [request_id],
                |row| row.get(0),
            )
            .optional()
        })
        .unwrap()
}

#[test]
fn sweep_expires_open_and_unfiled_requests_without_shortening_the_enrollment_hold() {
    let (_root, store) = rig("card-expiry-sweep", 17);
    enable_desktop_confirm(&store);
    let (enrollment_id, enrollment_op) = enrollment_request(&store);
    let unfiled = request(&store, KEY, &enrollment_op, NOW);
    let open = request(&store, OTHER_KEY, &grant("test-key"), NOW);
    let now = unfiled.expires_at_ms;
    store
        .record_access_filing(&open.request_id, "card-A", || NOW)
        .unwrap();
    store.sweep_access_requests(|| now - 1).unwrap();
    assert_card(&store, &unfiled.request_id, "pending", "unfiled", None);
    assert_card(&store, &open.request_id, "pending", "open", Some("card-A"));

    store.sweep_access_requests(|| now).unwrap();
    assert_card(&store, &unfiled.request_id, "expired", "closed", None);
    assert_card(
        &store,
        &open.request_id,
        "expired",
        "withdraw_owed",
        Some("card-A"),
    );
    assert_eq!(
        enrollment_expiry(&store, &enrollment_id),
        Some(now + ENROLLMENT_PENDING_TTL_MS)
    );
    store
        .record_access_filing(&unfiled.request_id, "card-B", || now)
        .unwrap();
    assert_card(
        &store,
        &unfiled.request_id,
        "expired",
        "withdraw_owed",
        Some("card-B"),
    );
}

#[test]
fn terminal_access_requests_and_extra_cards_are_pruned_at_twenty_four_hours() {
    let (_root, store) = rig("card-retention", 18);
    enable_desktop_confirm(&store);
    let (enrollment_id, op) = enrollment_request(&store);
    let filing = request(&store, KEY, &op, NOW + 1);
    let bytes = statement(&filing);
    let decided_at = NOW + 2;
    let id = &filing.request_id;
    store
        .apply_access_answers_page(0, 5, true, &[settled("card-A", &bytes, true)], || {
            decided_at
        })
        .unwrap();
    assert_eq!(
        enrollment_expiry(&store, &enrollment_id),
        Some(filing.expires_at_ms + ENROLLMENT_PENDING_TTL_MS)
    );
    store
        .record_access_filing(id, "card-B", || decided_at + 1)
        .unwrap();

    let day_ms = 86_400_000;
    let last_kept = decided_at + day_ms - 1;
    store.sweep_pending_enrollments_on_open(last_kept).unwrap();
    assert_eq!(enrollment_expiry(&store, &enrollment_id), None);
    store.sweep_access_requests(|| last_kept).unwrap();
    assert_card(&store, id, "refused", "closed", Some("card-A"));
    assert_eq!(
        extra(&store, id, "card-B").as_deref(),
        Some("withdraw_owed")
    );
    assert_replay(&store, &op, last_kept, filing.approval_required());

    let first_pruned = last_kept + 1;
    store.sweep_access_requests(|| first_pruned).unwrap();
    assert_eq!(
        store.access_request_status(id, || first_pruned),
        Err(SecretError::NotFound)
    );
    assert_eq!(extra(&store, id, "card-B"), None);
    assert!(store.access_withdrawals().unwrap().is_empty());
    let new_filing = request(&store, KEY, &grant("test-key"), first_pruned);
    assert_ne!(new_filing.request_id, *id);
}
