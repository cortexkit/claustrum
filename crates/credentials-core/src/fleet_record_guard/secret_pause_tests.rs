use super::*;
use crate::store::{FleetAgentUseAttempt, FleetCardMode};

#[test]
fn a_pause_seen_during_selection_withholds_the_selected_grant_and_asks_locally() {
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
            )?;
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                [format!("fed-computer:{MACHINE}")],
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
        let open = asked(answer.unwrap());
        assert_local_card(&store, &open, 3);
    }
    assert_eq!(
        [&stale, &selected, &paused].map(|key| row_state(&store, key)),
        [(false, None); 3],
        "answering a use request during a pause must leave shared permissions untouched"
    );
}

#[tokio::test]
async fn fresh_worker_asks_locally_during_a_fleet_pause_and_reuses_the_card_afterwards() {
    fresh_worker_during_a_fleet_pause(false).await;
}

#[tokio::test]
async fn an_answer_to_the_local_card_still_counts_when_a_shared_permission_serves_again() {
    fresh_worker_during_a_fleet_pause(true).await;
}

async fn fresh_worker_during_a_fleet_pause(answered: bool) {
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
    let open = asked(attempt(true, 4));
    assert_local_card(&store, &open, 4);
    assert_eq!(asked(attempt(false, 5)), open);
    assert_eq!(asked_cards(&store), before + 2);
    assert_eq!(row_state(&store, &key), (false, Some(3)));

    catch_up_shared_use(&store);
    assert_eq!(asked(attempt(true, 11)), open);
    assert_eq!(asked_cards(&store), before + 2);
    if answered {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE secret_agent_cards SET settled_card_id='answer' WHERE request_id=?1",
                    [&open.request_id],
                )
            })
            .unwrap();
    }
    assert!(matches!(
        attempt(false, 12),
        FleetAgentUseAttempt::Done(FleetAgentUse::Released(_))
    ));
    let withdrawn: &[&str] = if answered { &[] } else { &["local-card"] };
    assert_eq!(store.agent_card_withdrawals(12).unwrap(), withdrawn);
    let active = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT active FROM secret_agent_cards WHERE request_id=?1",
                [&open.request_id],
                |r| r.get::<_, bool>(0),
            )
        })
        .unwrap();
    assert_eq!(active, answered);
}

#[test]
fn a_local_card_is_not_reused_once_the_keys_website_rule_has_changed() {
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
    hold_shared_use(&store);
    let first = match ask_for_sample(&store, 2).unwrap() {
        FleetAgentUse::ApprovalRequired {
            card: Some(card), ..
        } => card,
        _ => panic!("expected a local card"),
    };
    let again = |now| match ask_for_sample(&store, now).unwrap() {
        FleetAgentUse::ApprovalRequired { card, .. } => card,
        _ => panic!("expected a question"),
    };
    assert_eq!(again(3), Some(first.clone()));
    set_scope(&store, DRIFTED);
    assert_ne!(again(4), Some(first));
}

fn asked(answer: FleetAgentUseAttempt) -> crate::store::OpenCard {
    let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = answer
    else {
        panic!("expected a current approval card");
    };
    card
}

fn assert_local_card(store: &EncryptedStore, card: &crate::store::OpenCard, now: i64) {
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
    let body = store
        .claim_agent_card_filing(&card.request_id, now, false, true)
        .unwrap()
        .unwrap()
        .body;
    assert_eq!(body["kind"], "secret_use");
    let statement: Value = serde_json::from_slice(
        &BASE64_URL_SAFE_NO_PAD
            .decode(
                body["secret_use"]["items"][0]["statement_b64url"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["durations"], json!(["once", "session"]));
    store
        .record_agent_card_filing(&card.request_id, Some("local-card"), false, false)
        .unwrap();
    let no_preparations = store.with_fleet_record_transaction(|tx| {
        tx.test_query(
            "SELECT head_agent_id IS NULL AND NOT EXISTS (SELECT 1 FROM secret_prepared_records p
                    WHERE p.request_id=c.request_id) FROM secret_agent_cards c WHERE c.request_id=?1",
            [&card.request_id], |r| r.get::<_, bool>(0),
        )
    }).unwrap();
    assert!(
        no_preparations,
        "local card must not prepare a fleet record"
    );
}

#[test]
fn paused_head_fallback_leaves_open_and_answered_head_cards_and_reuses_its_local_card() {
    for answered in [false, true] {
        let (_dir, _, store) = secret_rig();
        set_scope(&store, ORIGINAL);
        store.with_fleet_record_transaction(|tx| tx.test_execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
            [format!("fed-computer:{MACHINE}")],
        )).unwrap();
        let head = match ask_for_sample(&store, 2).unwrap() {
            FleetAgentUse::ApprovalRequired {
                card: Some(head), ..
            } => head,
            _ => panic!("expected a head card"),
        };
        if answered {
            store
                .with_fleet_record_transaction(|tx| {
                    tx.test_execute(
                "UPDATE secret_agent_cards SET settled_card_id='answer' WHERE request_id=?1",
                [&head.request_id],
            )
                })
                .unwrap();
        }
        let head_state = || {
            store.with_fleet_record_transaction(|tx| tx.test_query(
            "SELECT c.active,c.settled_card_id,(SELECT count(*) FROM secret_prepared_records p
                     WHERE p.request_id=c.request_id AND p.active=1),
                    (SELECT count(*) FROM secret_prepared_records)
               FROM secret_agent_cards c WHERE c.request_id=?1",
            [&head.request_id],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
        )).unwrap()
        };
        let before = head_state();
        assert!(before.0 && before.2 > 0);

        let asking = AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 2,
        };
        let call = website_call(&asking, "x.test");
        let stamp = VerifiedAgentStamp::Head {
            scope: &asking,
            agent_id: Some(AGENT),
        };
        let ask = |now, mode| {
            asked(
                store
                    .fleet_agent_use_with_card_mode(
                        MACHINE,
                        stamp,
                        &asking,
                        &call,
                        false,
                        mode,
                        || now,
                    )
                    .unwrap(),
            )
        };

        hold_shared_use(&store);
        let local = ask(3, FleetCardMode::GrantHour);
        assert_ne!(local, head);
        assert_local_card(&store, &local, 3);
        assert_eq!(ask(4, FleetCardMode::Unknown), local);
        assert_eq!(head_state(), before);

        catch_up_shared_use(&store);
        assert_eq!(ask(5, FleetCardMode::Unknown), local);
        assert_eq!(head_state(), before);
        let normal = ask(local.expires_at_ms, FleetCardMode::GrantHour);
        let attempt = store
            .claim_agent_card_filing(&normal.request_id, local.expires_at_ms, false, false)
            .unwrap()
            .unwrap();
        assert_eq!(attempt.body["kind"], "grant");
    }
}
