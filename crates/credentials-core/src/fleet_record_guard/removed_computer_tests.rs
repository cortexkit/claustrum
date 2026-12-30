//! A computer that was removed from the person's account: its bots' shared permissions stop
//! counting at once, nothing is deleted, and a removal made in the meantime stays.

use super::*;
use crate::store::grant_revoke::{GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke};
use PolicyTokenError::{GrantNotInEffect, GrantPaused};

fn not_counting(mut row: Value) -> Value {
    row["problem"] = json!({
        "reason": "computer_removed",
        "text": "Doesn't count: it was given for a CortexKit account that this computer \
                 isn't in any more.",
    });
    row
}

fn demo_request() -> PolicyTokenRequest {
    token_request(JOB_LOG, &action(JOB_LOG, "v1"), "example-org/demo")
}

fn removal_request<'a>(
    revoke_id: &'a str,
    reviewed: Option<ReviewedGrantRevoke<'a>>,
) -> GrantRevokeRequest<'a> {
    GrantRevokeRequest {
        account: "box_fixture",
        revoke_id,
        module: crate::MODULE_ID,
        grant_id: ROW_ID,
        granted_at_ms: None,
        requested_at_ms: 30,
        device_checked: false,
        fleet: reviewed,
    }
}

async fn assert_gone(f: &Fixture, now: i64) {
    assert_eq!(f.list(Some(AGENT), now), [] as [Value; 0]);
    assert!(f.effective(now as u64).await.0.is_empty());
    assert_token_refused(f, &demo_request(), now, GrantNotInEffect);
}

#[tokio::test]
async fn a_bots_permission_counts_only_while_the_computer_is_in_the_account() {
    let f = token_fixture();
    f.store
        .record_confirmed_account("fixture-account-alpha")
        .unwrap();
    let key = f.accept(grant_input(1), 20).await;
    let request = demo_request();
    let plan = assert_token_allowed(&f, &request, 21);
    let listed = f.list(Some(AGENT), 21);
    assert_eq!(listed, [applied_row(&key, 20, None)]);
    assert!(f.effective(21).await.0.contains_key(ROW_KEY));
    let held = f.store.fleet_held_record(&key).unwrap();
    let reports = f.reports.sent().clone();

    f.store.record_removal_from_account(true).unwrap();
    assert_token_refused(&f, &request, 22, GrantNotInEffect);
    let minted_before = PolicyTokenCandidate {
        record_key: &plan.record.key,
        expires_at_ms: 1_000,
        repositories: &plan.repositories,
        permissions: &plan.permissions,
    };
    assert_eq!(
        f.store
            .handoff_policy_token("aft", &request, minted_before, || 22)
            .err(),
        Some(PolicyTokenFailure {
            error: GrantNotInEffect,
            mode: Some("grants"),
        })
    );
    assert!(f.effective(22).await.0.is_empty());
    assert_eq!(f.list(Some(AGENT), 22), [not_counting(listed[0].clone())]);
    let own = f.list(None, 22);
    assert_eq!(own.len(), 2);
    assert!(
        own[0].get("problem").is_none(),
        "a permission given on this computer alone goes on: {}",
        own[0]
    );
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
    assert_eq!(
        *f.reports.sent(),
        reports,
        "the signed record's answer stays"
    );

    // If the fleet is paused too, the refusal and the list still give the removal as the
    // reason: the pause ends by itself, and the permission would not count then either.
    f.intent_db()
        .execute(
            "UPDATE fleet_paused_fleets SET paused = 1 WHERE fleet_id = ?1",
            [FLEET],
        )
        .unwrap();
    assert_token_refused(&f, &request, 23, GrantNotInEffect);
    assert_eq!(f.list(Some(AGENT), 23), [not_counting(listed[0].clone())]);
    f.store
        .record_confirmed_account("fixture-account-beta")
        .unwrap();
    f.store.record_removal_from_account(false).unwrap();
    assert_token_refused(&f, &request, 24, GrantPaused);
    assert_eq!(f.list(Some(AGENT), 24), [catching_up(listed[0].clone())]);

    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    assert_token_allowed(&f, &request, 25);
    assert!(f.effective(25).await.0.contains_key(ROW_KEY));
    assert_eq!(f.list(Some(AGENT), 25), listed);
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
}

#[tokio::test]
async fn a_grant_that_arrives_on_a_removed_computer_counts_after_its_return() {
    let f = token_fixture();
    f.store.record_removal_from_account(true).unwrap();
    f.accept(grant_input(1), 20).await;
    assert_token_refused(&f, &demo_request(), 21, GrantNotInEffect);
    f.store.record_removal_from_account(false).unwrap();
    assert_token_refused(&f, &demo_request(), 22, GrantPaused);
    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    assert_token_allowed(&f, &demo_request(), 22);
}

#[tokio::test]
async fn a_bots_permission_taken_away_on_a_removed_computer_stays_away_after_its_return() {
    for way in ["the list", "a signed revoke", "an event"] {
        let f = token_fixture();
        let key = f.accept(grant_input(1), 20).await;
        f.store
            .record_confirmed_account("fixture-account-beta")
            .unwrap();
        f.store.record_removal_from_account(true).unwrap();
        match way {
            "the list" => assert_eq!(
                f.revoke_here(ROW_ID, Some(MACHINE), 31),
                json!({"outcome":"revoked"})
            ),
            "a signed revoke" => {
                let whole = Cancel::Grant {
                    grant_id: key.id,
                    row_key: None,
                    action_id: None,
                };
                assert_eq!(
                    f.deliver(&revoke(2, 31, vec![whole]), None, 31).await,
                    applied()
                );
            }
            _ => {
                let request = removal_request("event", None);
                let GrantRevokeApplication::Confirmed(confirmation) =
                    f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap()
                else {
                    panic!("this removal is confirmed at once")
                };
                let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
                assert_eq!(body["outcome"], "revoked");
            }
        }
        assert_gone(&f, 32).await;
        f.store
            .record_confirmed_account("fixture-account-alpha")
            .unwrap();
        f.store.record_removal_from_account(false).unwrap();
        assert_gone(&f, 33).await;
    }
}

#[tokio::test]
async fn a_reviewed_removal_waits_for_its_signature_until_the_computer_returns() {
    let f = token_fixture();
    let key = f.accept(grant_input(1), 20).await;
    f.store.record_removal_from_account(true).unwrap();
    let request = removal_request(
        "reviewed",
        Some(ReviewedGrantRevoke {
            grant_id: &key.id,
            row_key: ROW_KEY,
            fleet_id: Some(FLEET),
        }),
    );
    assert_eq!(
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap(),
        GrantRevokeApplication::AwaitingProof
    );
    assert_gone(&f, 31).await;
    let queued = f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .expect("the removal is queued for the current group");
    f.store.ensure_fleet_keys(31).unwrap();
    let refusal = sign_record(
        &f.store,
        Some(&f.guard),
        &URL_SAFE_NO_PAD.encode(&queued.record),
        31,
    )
    .unwrap_err();
    assert_eq!(
        (refusal.code, refusal.class),
        ("computer_removed", "permanent")
    );
    f.store.finalize_pending_grant_revokes().unwrap();
    assert_eq!(
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap(),
        GrantRevokeApplication::AwaitingProof,
        "nothing has proved this removal yet"
    );

    f.store.record_removal_from_account(false).unwrap();
    assert_gone(&f, 32).await;
    let record = Record::decode(&queued.record).unwrap();
    let Record::Revoke(Revoke { issued_at_ms, .. }) = &record else {
        panic!("a removal is a revoke")
    };
    let container = f.sign_local_revoke(&record, *issued_at_ms);
    assert_eq!(
        f.deliver_local_revoke(&container, *issued_at_ms)
            .await
            .unwrap(),
        applied()
    );
    f.store.finalize_pending_grant_revokes().unwrap();
    assert!(matches!(
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap(),
        GrantRevokeApplication::Confirmed(_)
    ));
    assert_gone(&f, issued_at_ms.cast_signed() + 1).await;
}

#[tokio::test]
async fn a_recovery_forgets_the_removal_of_the_computer_but_not_that_of_a_permission() {
    let (f, descriptor) = Fixture::with_storage();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let (record, payload) = grant(input, 10, 100);
    assert_eq!(f.deliver(&record, Some(&payload), 20).await, applied());
    let key = record_key(&record);
    f.store.record_removal_from_account(true).unwrap();
    let request = removal_request(
        "reviewed",
        Some(ReviewedGrantRevoke {
            grant_id: &key.id,
            row_key: ROW_KEY,
            fleet_id: Some(FLEET),
        }),
    );
    assert_eq!(
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap(),
        GrantRevokeApplication::AwaitingProof
    );
    let Fixture {
        _dir,
        store,
        secret,
        ..
    } = f;
    let store = super::super::suppression_tests::recover(&_dir, &descriptor, store);
    let f = Fixture {
        _dir,
        store,
        guard: FleetRecordGuard::new(MACHINE.into()),
        reports: Reports::default(),
        secret,
    };
    assert!(!f
        .store
        .with_fleet_record_read(|tx| tx.computer_was_removed())
        .unwrap());
    assert_eq!(f.deliver(&record, Some(&payload), 31).await, applied());
    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    let effective = f.effective(32).await;
    assert_eq!(
        effective.0.keys().map(String::as_str).collect::<Vec<_>>(),
        [SIBLING_KEY]
    );
}
