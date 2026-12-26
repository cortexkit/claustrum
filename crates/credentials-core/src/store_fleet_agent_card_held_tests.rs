//! A person's yes that came in time and still waits for its check, while Fonsos go on asking for
//! secrets after the deadline of its card.

use super::*;
use crate::fleet_record_guard::{FleetReport, Recheck, ReportSink, ResultState};
use crate::store::fleet_records::RecordKey;
use crate::store::FleetAgentUse;
use crate::test_support::fleet_records::sign_filed_grant;
use std::future::ready;

struct IgnoreReports;

impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

/// What agent `agent` gets when it asks for the secret `name` at `now`.
fn ask(
    store: &EncryptedStore,
    agent: &str,
    name: &str,
    now: i64,
) -> Result<FleetAgentUse, agent_secret::SecretError> {
    let mut scope = asking();
    if agent != "agent-A" {
        scope.scope_ref = agent.into();
    }
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(agent),
    };
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    call.agent_id = Some(agent.into());
    call.name = name.into();
    store
        .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &call, || now)
        .map_err(|refusal| refusal.error)
}

/// The card that a call waits for: its request id and its deadline.
fn card(answer: Result<FleetAgentUse, agent_secret::SecretError>) -> (String, i64) {
    match answer {
        Ok(FleetAgentUse::ApprovalRequired {
            card: Some(card), ..
        }) => (card.request_id, card.expires_at_ms),
        _ => panic!("the call waits for a card"),
    }
}

fn is_open(store: &EncryptedStore, request_id: &str) -> bool {
    count(
        store,
        &format!(
            "SELECT COUNT(*) FROM secret_agent_cards WHERE active=1 AND request_id='{request_id}'"
        ),
    ) == 1
}

/// A vault with two secrets. The person allowed `agent-A` to use `key` for good, in time, but the
/// vault can't read the key book. Returns the card's request id and deadline, and the record.
async fn with_a_held_yes(tag: &str) -> (TestTempDir, EncryptedStore, (String, i64), RecordKey) {
    let (root, store) = agent_vault(tag);
    seed_secret(
        &store,
        ("other-key", "00000000000000000000000000000150"),
        (
            "agent_api_key",
            &json!({"host":"api.example.test"}),
            Some("authorization_bearer"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"another-service-key".to_vec(),
        )),
    );
    execute(
        &store,
        "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
             VALUES ('fixture-run', 'single', x'00', 1, 1);",
    );
    let (id, unanswered_until) = card(ask(&store, "agent-A", "key", NOW));
    let body = store
        .claim_agent_card_filing(&id, NOW, false, false)
        .unwrap()
        .unwrap()
        .body;
    store
        .record_agent_card_filing(&id, Some("card-1"), false, false)
        .unwrap();
    let lasting = &body["grant"]["alternatives"][1];
    let record = decoded(&lasting["record_b64url"]);
    let container = sign_filed_grant(&record, &decoded(&lasting["payload_b64url"]), &approver());
    let record_id = serde_json::from_slice::<Value>(&record).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    feed(
        &store,
        json!({"state":"answered", "kind":"grant", "elicitation_id":"card-1",
            "answered_choice_id":format!("grant:{record_id}"),
            "grant_container_b64url":URL_SAFE_NO_PAD.encode(&container)}),
    );
    let answer = FleetRecordGuard::new(SSH_MACHINE.into())
        .deliver(
            &store,
            &container,
            || NOW as u64 + 1,
            ready(None::<FleetKeyBook>),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!(answer.reason.as_deref(), Some("keybook_unavailable"));
    let key = RecordKey {
        id: record_id,
        digest: sha256_hex_of_bytes(&record),
    };
    // The answer moved the deadline to the end of the signed record's delivery window.
    let (same, deadline) = card(ask(&store, "agent-A", "key", unanswered_until));
    assert_eq!((same, deadline), (id.clone(), NOW + 86_400_000));
    (root, store, (id, deadline), key)
}

/// The key book can be read again.
async fn check(store: &EncryptedStore, key: &RecordKey, now: i64) -> (ResultState, Option<String>) {
    FleetRecordGuard::new(SSH_MACHINE.into())
        .recheck(
            store,
            || now as u64,
            Recheck::Retry,
            ready(Some(keys(store, SSH_MACHINE))),
            &IgnoreReports,
        )
        .await
        .unwrap();
    let answer = store.fleet_held_record(key).unwrap().unwrap().answer;
    (answer.state, answer.reason)
}

#[tokio::test]
async fn a_held_yes_survives_requests_for_another_secret_or_by_another_fonso() {
    let (_root, store, (id, deadline), key) = with_a_held_yes("held-yes-unrelated").await;
    let after = deadline + 1;
    for (agent, name) in [("agent-A", "other-key"), ("agent-B", "key")] {
        let (other, until) = card(ask(&store, agent, name, after));
        assert_ne!(other, id);
        assert!(until > after);
        assert!(is_open(&store, &id), "{agent} asks for {name}");
    }
    assert_eq!(
        check(&store, &key, after + 1).await,
        (ResultState::Applied, None)
    );
    assert!(matches!(
        ask(&store, "agent-A", "key", after + 2),
        Ok(FleetAgentUse::Released(_))
    ));
}

#[tokio::test]
async fn the_same_request_after_the_deadline_replaces_the_held_yes() {
    let (_root, store, (id, deadline), key) = with_a_held_yes("held-yes-again").await;
    // Until the deadline the call waits for the same card.
    assert_eq!(
        card(ask(&store, "agent-A", "key", deadline - 1)),
        (id.clone(), deadline)
    );
    let (next, until) = card(ask(&store, "agent-A", "key", deadline));
    assert_ne!(next, id);
    assert!(until > deadline, "never a card that is over");
    assert!(!is_open(&store, &id));
    assert!(is_open(&store, &next));
    assert_eq!(
        check(&store, &key, deadline + 1).await,
        (ResultState::Refused, Some("not_prepared".into()))
    );
    assert_eq!(card(ask(&store, "agent-A", "key", deadline + 2)).0, next);
}

/// A card past its deadline takes no room among the open ones, and the held yes goes only when
/// a new card really takes its place.
#[tokio::test]
async fn a_refused_new_card_leaves_the_held_yes_alone() {
    let (_root, store, (id, deadline), key) = with_a_held_yes("held-yes-limit").await;
    let after = deadline + 1;
    for step in 0..8 {
        let mut call = request_from(0, step);
        call.scope = asking();
        assert_eq!(sign_at(&store, &call, after), Ok(approval_required()));
    }
    assert!(matches!(
        ask(&store, "agent-A", "key", after),
        Err(agent_secret::SecretError::PendingLimit)
    ));
    assert!(is_open(&store, &id));
    assert_eq!(
        check(&store, &key, after + 1).await,
        (ResultState::Applied, None)
    );
}
