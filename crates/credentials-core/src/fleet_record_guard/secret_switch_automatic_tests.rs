//! A vault without old permissions moves to `fleet` by itself, once; any other stays.

use super::*;

use crate::fleet_record_guard::AutomaticSwitch;
use crate::store::fleet_records::{AutomaticSwitchHold, AutomaticSwitchState, SecretCatchUpStatus};
use crate::store::{SecretHomeRole, SECRET_HOME_SETTING};

const NOW: u64 = 1_000;
/// `forwarded_rig`'s helpers give temporary permissions and requests this end.
const FAR_END: i64 = 9_999_999_999_999;

/// One change to a vault that is ready to move.
type Change = fn(&EncryptedStore);

/// A forwarding vault that meets every condition the store knows: bot permissions on cards,
/// a named fleet, and a correlated catch-up for it.
fn ready_rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let (dir, descriptor, store) = forwarded_rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    store.fleet_records_caught_up(FLEET, 1).unwrap();
    (dir, descriptor, store)
}

fn attempt_at(store: &EncryptedStore, now: u64) -> AutomaticSwitch {
    FleetRecordGuard::new(MACHINE.into())
        .switch_secrets_automatically(store, || now, |_, _| true)
        .unwrap()
}

fn attempt(store: &EncryptedStore) -> AutomaticSwitch {
    attempt_at(store, NOW)
}

fn held(hold: AutomaticSwitchHold) -> AutomaticSwitch {
    AutomaticSwitch::Held(hold)
}

/// Every row an attempt could change, to show that a refused one changed nothing.
fn everything(store: &EncryptedStore) -> Vec<Vec<TableRow>> {
    [
        "SELECT * FROM secret_permission_state",
        "SELECT * FROM secret_switch_runs",
        "SELECT * FROM secret_grants ORDER BY grant_id",
        "SELECT * FROM secret_flow_grants ORDER BY grant_id",
        "SELECT * FROM flow_entry_grants ORDER BY grant_id",
        "SELECT * FROM secret_pending_requests ORDER BY request_id",
        "SELECT * FROM flow_entry_requests ORDER BY request_id",
        "SELECT * FROM secret_filed_requests ORDER BY request_id",
        "SELECT * FROM audit_log ORDER BY seq",
    ]
    .map(|query| table_rows(store, query))
    .into()
}

/// The subject and actor of each secrets switch in the audit log.
fn switch_audit(store: &EncryptedStore) -> Vec<(String, String)> {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query_rows(
                "SELECT credential_id, actor FROM audit_log
                  WHERE op = 'secret_permission_switch' ORDER BY seq",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

#[test]
fn a_vault_with_nothing_to_lose_moves_once_and_files_no_card() {
    let (_dir, descriptor, store) = ready_rig();
    // None of these is worth waiting for: a connection item stays in use, and an ended
    // permission or request, or an answered one, gives nobody anything.
    saved_key_grants(&store);
    sql(
        &store,
        "DELETE FROM flow_entry_grants WHERE grant_id = 'entry-1'",
        [],
    );
    agent_grant(&store, "ended", "hour", "head", "scope", Some(AGENT), "");
    pending(&store, "r-ended", "approve", false);
    pending(&store, "r-answered", "approve", true);
    for statement in [
        "UPDATE secret_grants SET expires_at_ms = ?1",
        "UPDATE secret_pending_requests SET request_expires_at_ms = ?1 WHERE consumed = 0",
    ] {
        sql(&store, statement, [NOW as i64]);
    }

    let AutomaticSwitch::Switched { run_id } = attempt(&store) else {
        panic!("the vault has nothing to lose");
    };
    assert!(mode_is_fleet(&store));
    assert_eq!(card_body(&store, &run_id), (None, None), "nothing to ask");
    assert_eq!(store.secret_switch_card_status().unwrap(), None);
    assert_eq!(store.secret_switch_card_pending(0).unwrap(), None);
    assert_eq!(
        store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Pending,
        "the receipt from before the move does not count"
    );
    assert_eq!(
        table_rows(&store, "SELECT grant_id FROM flow_entry_grants").len(),
        1,
        "the connection item stays"
    );
    let moved = [(
        format!("secret-permissions|automatic|{run_id}"),
        "vault".to_owned(),
    )];
    assert_eq!(switch_audit(&store), moved);

    // Another start, on the same store or after a restart, finds the vault moved.
    let after = everything(&store);
    assert_eq!(attempt(&store), AutomaticSwitch::AlreadySwitched);
    drop(store);
    let store = reopen(&descriptor);
    assert_eq!(attempt(&store), AutomaticSwitch::AlreadySwitched);
    assert_eq!(everything(&store), after);
    assert_eq!(
        store.automatic_switch_state(NOW as i64).unwrap(),
        AutomaticSwitchState::Switched
    );
}

#[test]
fn one_live_old_permission_of_any_kind_keeps_the_vault_where_it_is() {
    let seeds: [(&str, Change, AutomaticSwitchHold); 5] = [
        (
            "an agent's permission",
            |store| agent_grant(store, "a", "permanent", "head", "scope", Some(AGENT), ""),
            AutomaticSwitchHold::PermissionsHeld { count: 1 },
        ),
        (
            "an agent's permission asked for on another computer",
            |store| {
                agent_grant(
                    store,
                    "a",
                    "permanent",
                    "head",
                    "scope",
                    Some(AGENT),
                    "fed-computer:22222222222222222222222222222222",
                )
            },
            AutomaticSwitchHold::PermissionsHeld { count: 1 },
        ),
        (
            "an agent's temporary permission",
            |store| agent_grant(store, "a", "session", "head", "scope", Some(AGENT), ""),
            AutomaticSwitchHold::PermissionsEnding {
                count: 1,
                ends_at_ms: FAR_END,
            },
        ),
        (
            "an automation's permission for a secret",
            |store| flow_grant(store, "f", "install-flow", Some("[\"GET\"]")),
            AutomaticSwitchHold::PermissionsHeld { count: 1 },
        ),
        (
            "an automation's permission for a saved key",
            saved_key_grants,
            AutomaticSwitchHold::PermissionsHeld { count: 1 },
        ),
    ];
    for (what, seed, hold) in seeds {
        let (_dir, _, store) = ready_rig();
        assert_eq!(
            store.automatic_switch_state(NOW as i64).unwrap(),
            AutomaticSwitchState::Clear,
            "{what}"
        );
        // The permission is approved after the vault was found ready, as it can be while the
        // daemon asks the other modules. The commit's own transaction must see it.
        seed(&store);
        let before = everything(&store);
        assert_eq!(attempt(&store), held(hold), "{what}");
        assert_eq!(everything(&store), before, "{what}");
        assert!(!mode_is_fleet(&store), "{what}");
    }
}

#[test]
fn an_open_request_holds_the_vault_until_its_end() {
    for file in [
        (|store: &EncryptedStore| pending(store, "r", "approve", false)) as Change,
        |store| pending(store, "r", "delete", false),
        |store| pending_connection(store, "r"),
    ] {
        let (_dir, _, store) = ready_rig();
        file(&store);
        let before = everything(&store);
        assert_eq!(
            attempt_at(&store, FAR_END as u64 - 1),
            held(AutomaticSwitchHold::RequestOpen {
                ends_at_ms: FAR_END
            })
        );
        assert_eq!(everything(&store), before);
        // The vault takes no answer from this moment on.
        assert!(matches!(
            attempt_at(&store, FAR_END as u64),
            AutomaticSwitch::Switched { .. }
        ));
    }
}

#[test]
fn a_temporary_permission_holds_the_vault_until_its_last_millisecond() {
    let (_dir, _, store) = ready_rig();
    for id in ["a", "b"] {
        agent_grant(&store, id, "session", "head", "scope", Some(AGENT), "");
    }
    assert_eq!(
        attempt_at(&store, FAR_END as u64 - 1),
        held(AutomaticSwitchHold::PermissionsEnding {
            count: 2,
            ends_at_ms: FAR_END
        })
    );
    assert!(matches!(
        attempt_at(&store, FAR_END as u64),
        AutomaticSwitch::Switched { .. }
    ));
}

#[test]
fn each_missing_condition_of_this_vault_holds_it_and_writes_nothing() {
    let cases: [(Change, AutomaticSwitchHold); 6] = [
        (
            |store| {
                sql(
                    store,
                    "DELETE FROM settings WHERE name = 'fleet.current'",
                    [],
                );
            },
            AutomaticSwitchHold::FleetUnnamed,
        ),
        (
            |store| {
                sql(store, "DELETE FROM fleet_paused_fleets", []);
            },
            AutomaticSwitchHold::NothingDelivered,
        ),
        (
            |store| {
                let book = crate::store::fleet_guard_state::GuardBook::decode(
                    &serde_json::json!({"box_id": MACHINE, "fleet_id": null, "devices": [], "computers": []}),
                    MACHINE,
                ).unwrap();
                store.submit_fleet_guard_book(&book, || Ok(())).unwrap();
            },
            AutomaticSwitchHold::NothingDelivered,
        ),
        (
            |store| {
                store.record_secrets_sync(false).unwrap();
            },
            AutomaticSwitchHold::SecretsSyncOff,
        ),
        (
            |store| {
                sql(
                    store,
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                    [
                        SECRET_HOME_SETTING,
                        "fed-computer:22222222222222222222222222222222",
                    ],
                );
                assert!(matches!(
                    store.secret_home_role(),
                    SecretHomeRole::RemoteSetupIncomplete { .. }
                ));
            },
            AutomaticSwitchHold::SecretHomeUnusable,
        ),
        (
            |store| {
                prepare_switch(&FleetRecordGuard::new(MACHINE.into()), store, 1).unwrap();
            },
            AutomaticSwitchHold::RunInProgress,
        ),
    ];
    for (undo, hold) in cases {
        let (_dir, _, store) = ready_rig();
        undo(&store);
        let before = everything(&store);
        assert_eq!(attempt(&store), held(hold));
        assert_eq!(everything(&store), before, "{hold:?}");
        assert!(!mode_is_fleet(&store), "{hold:?}");
    }
}

#[test]
fn a_receipt_without_a_question_is_not_automatic_switch_readiness() {
    let (_dir, _, store) = forwarded_rig();
    store.set_authorization_mode_for_test("grants").unwrap();
    assert!(!store.record_fleet_caught_up(Some(FLEET), 1, None).unwrap());
    assert_eq!(attempt(&store), held(AutomaticSwitchHold::NothingDelivered));
    assert!(!mode_is_fleet(&store));
}

#[test]
fn the_callers_checks_decide_on_the_transactions_own_state() {
    let (_dir, _, store) = ready_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let before = everything(&store);
    let writes = store.subscribe_writes();
    let refused = guard
        .switch_secrets_automatically(
            &store,
            || NOW,
            |local, sync| {
                assert_eq!(local.catch_up, SecretCatchUpStatus::Forwarded);
                assert_eq!(local.role, SecretHomeRole::Single);
                assert!(local.secrets_sync && local.fleet_records_arrive);
                assert!(sync.peers.is_empty());
                false
            },
        )
        .unwrap();
    assert_eq!(refused, AutomaticSwitch::NotReady);
    // A signal here would wake the task that made the attempt, which would then try again
    // without a pause.
    assert!(!writes.has_changed().unwrap());
    assert_eq!(everything(&store), before);
}

#[test]
fn a_failure_inside_the_commit_leaves_the_vault_as_it_was_and_the_next_try_moves_it() {
    let (_dir, descriptor, store) = ready_rig();
    let before = everything(&store);
    // The audit row is the commit's last write, so everything before it must roll back.
    sql(
        &store,
        "CREATE TRIGGER refuse_switch BEFORE INSERT ON audit_log
          WHEN NEW.op = 'secret_permission_switch' BEGIN SELECT RAISE(ABORT, 'full'); END",
        [],
    );
    assert!(FleetRecordGuard::new(MACHINE.into())
        .switch_secrets_automatically(&store, || NOW, |_, _| true)
        .is_err());
    assert_eq!(everything(&store), before);
    sql(&store, "DROP TRIGGER refuse_switch", []);

    drop(store);
    let store = reopen(&descriptor);
    assert_eq!(attempt(&store), held(AutomaticSwitchHold::NothingDelivered));
    // The failed commit did not invalidate eligibility. The matching book alone restores it.
    assert!(store.test_fleet_catch_up_question(FLEET).is_none());
    assert!(matches!(attempt(&store), AutomaticSwitch::Switched { .. }));
    assert_eq!(switch_audit(&store).len(), 1);
}

#[test]
fn attempts_at_once_and_the_command_move_the_vault_exactly_once() {
    let (_dir, _, store) = ready_rig();
    let together = std::sync::Barrier::new(2);
    let mut outcomes = std::thread::scope(|scope| {
        [(); 2]
            .map(|()| {
                scope.spawn(|| {
                    together.wait();
                    attempt(&store)
                })
            })
            .map(|attempt| attempt.join().unwrap())
    });
    outcomes.sort_by_key(|outcome| *outcome == AutomaticSwitch::AlreadySwitched);
    assert!(matches!(outcomes[0], AutomaticSwitch::Switched { .. }));
    assert_eq!(outcomes[1], AutomaticSwitch::AlreadySwitched);
    assert_eq!(switch_audit(&store).len(), 1);

    // The command prepares and commits in two steps. An attempt between them leaves the
    // command's run alone, so the operator's own commit is the one move.
    let (_dir, _, store) = ready_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let run = prepare_switch(&guard, &store, 1).unwrap();
    assert_eq!(attempt(&store), held(AutomaticSwitchHold::RunInProgress));
    commit(&guard, &store, &run.run_id, 2).unwrap();
    assert_eq!(attempt(&store), AutomaticSwitch::AlreadySwitched);
    assert_eq!(
        switch_audit(&store),
        [(
            format!("secret-permissions|operator|{}", run.run_id),
            "route-admin".to_owned()
        )]
    );

    // The other way round, the command finds the vault moved.
    let (_dir, _, store) = ready_rig();
    assert!(matches!(attempt(&store), AutomaticSwitch::Switched { .. }));
    assert_eq!(
        prepare_switch(&guard, &store, 2),
        Err(SecretSwitchRefusal::AlreadySwitched)
    );
    assert_eq!(switch_audit(&store).len(), 1);
}

#[test]
fn a_removed_computer_stays_where_it_is_until_it_returns() {
    let (_dir, _, store) = ready_rig();
    store.record_removal_from_account(true).unwrap();
    let before = everything(&store);
    assert_eq!(attempt(&store), held(AutomaticSwitchHold::FleetUnnamed));
    assert_eq!(everything(&store), before);
    store.record_removal_from_account(false).unwrap();
    assert_eq!(attempt(&store), held(AutomaticSwitchHold::NothingDelivered));
    store.fleet_records_caught_up(FLEET, 2).unwrap();
    assert!(matches!(attempt(&store), AutomaticSwitch::Switched { .. }));
}
