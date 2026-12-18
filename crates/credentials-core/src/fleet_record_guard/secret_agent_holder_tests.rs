use super::*;
use crate::agent_secret::{AskingScope, SecretError, SecretSender, SecretUseByTarget};
use crate::store::flow_entries::EntryFlowError;
use serde_json::Value;

const OTHER_AGENT: &str = "agent_example_b";

fn scope(kind: &str, scope_ref: &str, epoch: u64) -> AskingScope {
    AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: kind.into(),
        scope_ref: scope_ref.into(),
        epoch,
    }
}

fn head<'a>(scope: &'a AskingScope, agent_id: Option<&'a str>) -> VerifiedAgentStamp<'a> {
    VerifiedAgentStamp::Head { scope, agent_id }
}

fn worker<'a>(
    scope: &'a AskingScope,
    linked_parent: Option<&'a AskingScope>,
    on_behalf_of_agent: Option<&'a str>,
) -> VerifiedAgentStamp<'a> {
    VerifiedAgentStamp::Worker {
        scope,
        linked_parent,
        on_behalf_of_agent,
    }
}

#[tokio::test]
async fn fleet_agent_matching_requires_original_kind_and_linked_head_at_recorded_epoch() {
    let (_dir, descriptor, mut store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let named = secret_preparation_tests::flow_call();
    let asking_head = scope("head", "H", 4);
    let other_head = scope("head", "other", 4);
    let unseen_head = scope("head", "unseen", 4);
    let older_head = scope("head", "H", 3);
    let asking_worker = scope("worker", "W", 4);
    let older_worker = scope("worker", "W", 3);
    let by_target = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking_worker.clone(),
        worker_parent: Some(asking_head.clone()),
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: named.target,
    };
    store
        .record_secret_head_stamp(head(&other_head, Some(OTHER_AGENT)))
        .unwrap();

    for workers in [false, true] {
        let request_id = if workers { "workers-card" } else { "head-card" };
        let built = guard
            .prepare_secret_permission(
                &store,
                1,
                SecretPreparation::Agent {
                    name: &named.name,
                    stamp: head(&asking_head, Some(AGENT)),
                    duration: AgentPermissionDuration::Permanent { workers },
                    request_id,
                    generation: if workers { 2 } else { 1 },
                },
            )
            .unwrap();
        let record = Record::decode(&built.record_bytes).unwrap();
        let bytes = signed(
            &record,
            Some(&built.payload_bytes),
            &device(&signer),
            &signer,
        );
        pending_answer(&store, request_id, &bytes);
        assert_eq!(
            deliver(&guard, &store, &bytes, 2, &book, &Reports::default()).await,
            applied()
        );
        let key = record_key(&record);
        let holder = if workers { "agent+workers" } else { "agent" };
        let row_key = format!("{holder}:{AGENT}|secret:sample|*");
        let matches = |store: &EncryptedStore, stamp, call: &crate::agent_secret::SecretUse| {
            store
                .with_fleet_record_transaction(|tx| {
                    guard.fleet_agent_secret_use_state(tx, &key, &row_key, 3, stamp, call)
                })
                .unwrap()
                .is_some()
        };
        let mut call = by_target.with_name(named.name.clone());
        call.scope = asking_head.clone();
        call.worker_parent = None;
        assert!(matches(&store, head(&asking_head, Some(AGENT)), &call));
        assert!(!matches(&store, head(&asking_head, None), &call));
        assert!(!matches(&store, VerifiedAgentStamp::Ephemeral, &call));
        call.sender = SecretSender::Cerebellum;
        assert!(!matches(&store, head(&asking_head, Some(AGENT)), &call));

        let call = by_target.with_name(named.name.clone());
        let linked = worker(&asking_worker, Some(&asking_head), Some(AGENT));
        if !workers {
            store
                .record_secret_head_stamp(head(&asking_head, Some(AGENT)))
                .unwrap();
        }
        assert_eq!(matches(&store, linked, &call), workers);
        if !workers {
            continue;
        }
        for refused in [
            worker(&asking_worker, Some(&other_head), Some(OTHER_AGENT)),
            worker(&asking_worker, Some(&other_head), Some(AGENT)),
            worker(&asking_worker, Some(&unseen_head), Some(AGENT)),
            worker(&asking_worker, Some(&asking_head), None),
            worker(&asking_worker, None, Some(AGENT)),
            worker(&asking_worker, Some(&older_head), Some(AGENT)),
            worker(&older_worker, Some(&older_head), Some(AGENT)),
        ] {
            assert!(!matches(&store, refused, &call));
        }

        store = restart(store, &descriptor);
        assert!(matches(&store, linked, &call), "the linked head is durable");
        store
            .record_secret_head_stamp(head(&older_head, Some(OTHER_AGENT)))
            .unwrap();
        assert!(
            matches(&store, linked, &call),
            "a delayed stamp cannot overwrite the map"
        );
        assert!(!matches(
            &store,
            worker(&older_worker, Some(&older_head), Some(AGENT)),
            &call
        ));
        let newer = scope("head", "H", 5);
        store.record_secret_head_stamp(head(&newer, None)).unwrap();
        assert!(
            !matches(&store, linked, &call),
            "an unidentified newer head still advances the epoch"
        );
    }
}

#[test]
fn fleet_agent_preparation_requires_an_identified_head_and_workers_are_permanent() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let requesting_head = scope("head", "H", 2);
    let requesting_worker = scope("worker", "W", 2);
    let prepare = |stamp, duration| {
        guard.prepare_secret_permission(
            &store,
            1,
            SecretPreparation::Agent {
                name: "sample",
                stamp,
                duration,
                request_id: "card",
                generation: 1,
            },
        )
    };
    let permanent = AgentPermissionDuration::Permanent { workers: true };
    for local_only in [
        head(&requesting_head, None),
        VerifiedAgentStamp::Ephemeral,
        worker(&requesting_worker, Some(&requesting_head), Some(AGENT)),
    ] {
        assert_eq!(local_only.preparation_agent_id(), None);
        for duration in [AgentPermissionDuration::Hour, permanent] {
            assert!(matches!(
                prepare(local_only, duration),
                Err(EntryFlowError::Secret(SecretError::InvalidParams))
            ));
        }
    }
    let head = head(&requesting_head, Some(AGENT));
    let hour = prepare(head, AgentPermissionDuration::Hour).unwrap();
    let workers = prepare(head, permanent).unwrap();
    let hour_payload: Value = serde_json::from_slice(&hour.payload_bytes).unwrap();
    let workers_payload: Value = serde_json::from_slice(&workers.payload_bytes).unwrap();
    assert!(hour_payload["expires_at_ms"].is_number());
    assert_eq!(hour_payload["rows"][0]["holder"]["workers"], false);
    assert_eq!(workers_payload.get("expires_at_ms"), Some(&Value::Null));
    assert_eq!(workers_payload["rows"][0]["holder"]["workers"], true);
}
