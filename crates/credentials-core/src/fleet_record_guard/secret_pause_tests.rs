use super::*;
use crate::store::{FleetAgentUseAttempt, FleetCardMode};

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
