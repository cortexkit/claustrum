use super::*;
use crate::store::{FleetAgentUseAttempt, FleetCardMode};

#[test]
fn a_pause_seen_during_selection_withholds_the_already_selected_grant() {
    pause_during_selection(false);
}

#[test]
fn a_local_reread_during_a_pause_does_not_put_a_shared_permission_on_hold() {
    pause_during_selection(true);
}

fn pause_during_selection(local_once: bool) {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let (_dir, _, store) = secret_rig();
    let store = Arc::new(store);
    set_scope(&store, ORIGINAL);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: ORIGINAL.into(),
    };
    let accept = |n, scope: &SecretScope| {
        let input = crate::test_support::secret_page::agent_grant_input(
            &id(n),
            MACHINE,
            "sample",
            scope,
            AGENT,
            false,
            None,
        );
        crate::test_support::secret_page::accept_secret_grant(&store, FLEET, input, 1, SECRET_INC)
    };
    let drifted = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: DRIFTED.into(),
    };
    let stale = accept(1, &scope);
    set_scope(&store, DRIFTED);
    let selected = accept(2, &drifted);
    let paused = accept(3, &drifted);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_accepted_grants SET provenance = 'operator'",
                [],
            )
        })
        .unwrap();
    store.grant_revoke_barrier().arm();

    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "release".into(),
        epoch: 1,
    };
    if local_once {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                         scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                         envelope_sha256, agent_id, settlement_destination, covered)
                     VALUES ('here', 'sample', ?1, ?2, ?3, ?4, 'scope', 'once', 100, 1,
                             'digest', ?5, ?6,
                             (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation = ?1))",
                    params![SECRET_INC, asking.owner, asking.kind, asking.scope_ref, AGENT,
                        drifted.use_fields().to_string()],
                )
            })
            .unwrap();
    }
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let call = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    }
    .with_name("sample".into());

    // The first grant no longer matches the secret's location. The second passes shared
    // admission, but the fleet's book watch ends during its local queue check, before
    // shared admission for the third grant.
    let weak = Arc::downgrade(&store);
    let reads = AtomicUsize::new(0);
    store
        .with_raw_writer_mut(|conn| {
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if matches!(
                    context.action,
                    AuthAction::Read {
                        table_name: "fleet_accepted_grants",
                        column_name: "provenance",
                    }
                ) && reads.fetch_add(1, Ordering::Relaxed) == 1
                {
                    weak.upgrade().unwrap().fleet_guard_watch_ended(true);
                }
                Authorization::Allow
            }))
        })
        .unwrap();
    let answer = store.fleet_agent_use_with_card_mode(
        MACHINE,
        stamp,
        &asking,
        &call,
        false,
        FleetCardMode::Old,
        || 3,
    );
    store.clear_writer_authorizer().unwrap();

    if local_once {
        assert!(matches!(
            answer.unwrap(),
            FleetAgentUseAttempt::Done(FleetAgentUse::Released(outcome)) if outcome.reply["location"] == DRIFTED
        ));
    } else {
        assert!(matches!(
            answer.unwrap(),
            FleetAgentUseAttempt::SharedPaused
        ));
    }
    assert_eq!(
        [&stale, &selected, &paused].map(|key| row_state(&store, key)),
        [(false, None); 3],
        "answering a use request during a pause must leave shared permissions untouched"
    );
}

#[tokio::test]
async fn fresh_worker_secret_request_does_not_file_a_local_card_during_a_fleet_pause() {
    let (_dir, _, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                [format!("fed-computer:{MACHINE}")],
            )
        })
        .unwrap();
    let scope = |kind: &str, scope_ref: &str| AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: kind.into(),
        scope_ref: scope_ref.into(),
        epoch: 1,
    };
    let (parent, asking) = (scope("head", "H"), scope("worker", "W"));
    let head = VerifiedAgentStamp::Head {
        scope: &parent,
        agent_id: Some(AGENT),
    };
    let worker = VerifiedAgentStamp::Worker {
        scope: &asking,
        linked_parent: Some(&parent),
        on_behalf_of_agent: Some(AGENT),
    };
    store.record_secret_head_stamp(head).unwrap();
    let call = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: Some(parent.clone()),
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    }
    .with_name("sample".into());
    let guard = FleetRecordGuard::new(MACHINE.into());
    let grant = guard
        .prepare_local_fleet_permission(
            &store,
            1,
            SecretPreparation::Agent {
                name: &call.name,
                stamp: head,
                duration: AgentPermissionDuration::Permanent { workers: true },
                request_id: "card",
                generation: 1,
            },
        )
        .unwrap();
    let (key, _) = apply_prepared(&guard, &store, &grant, Some("card"), 2).await;
    let attempt = |fresh, now| {
        store
            .fleet_agent_use_with_card_mode(
                MACHINE,
                worker,
                &asking,
                &call,
                fresh,
                FleetCardMode::Old,
                || now,
            )
            .unwrap()
    };
    assert!(matches!(
        attempt(false, 3),
        FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
    ));

    hold_shared_use(&store);
    let before = asked_cards(&store);
    // A worker can ask for a local card, so the shared-card check alone does not stop it.
    assert!(
        matches!(attempt(true, 4), FleetAgentUseAttempt::SharedPaused),
        "a fresh request must report the pause instead of falling back to a local card"
    );
    assert_eq!(asked_cards(&store), before);
    assert_eq!(row_state(&store, &key), (false, Some(3)));

    catch_up_shared_use(&store);
    assert!(matches!(
        attempt(true, 11),
        FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired { card: Some(_), .. })
    ));
    assert!(asked_cards(&store) > before);
}
