//! Answers to fleet agent cards: record-backed choices, local choices, declines and void
//! answers, from the feed through the fleet record guard.

use super::*;
use credentials_core::{
    agent_secret::{ApprovalEnvelope, ApprovalItem},
    fleet_record_guard::{
        FleetKeyBook, FleetRecordGuard, FleetReport, KeyBookSnapshot, Recheck, ReportSink,
        ResultState,
    },
    store::fleet_records::{DeviceObservation, DeviceSnapshot},
    test_support::fleet_records::{sign_as_list, sign_filed_grant},
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

#[path = "connect_flow_v2_samples.rs"]
mod connect_flow_v2_samples;
#[path = "access_cingulate_fleet_local.rs"]
mod fleet_local;
#[path = "access_cingulate_late_answers.rs"]
mod late_answers;
#[path = "access_cingulate_phone_samples.rs"]
mod phone_samples;
#[path = "access_cingulate_reader_samples.rs"]
mod reader_samples;
#[path = "secret_use_fleet_samples.rs"]
mod use_fleet_samples;

struct IgnoreReports;

impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn device_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}

pub(super) fn public_key(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn decoded(value: &Value) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(value.as_str().unwrap())
        .unwrap()
}

/// The record id, record bytes and payload bytes of one filed alternative.
pub(super) fn alternative(body: &Value, index: usize) -> (String, Vec<u8>, Vec<u8>) {
    let entry = &body["grant"]["alternatives"][index];
    let record = decoded(&entry["record_b64url"]);
    let id = serde_json::from_slice::<Value>(&record).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    (id, record, decoded(&entry["payload_b64url"]))
}

pub(super) fn container(body: &Value, index: usize, key: &SigningKey) -> Vec<u8> {
    let (_, record, payload) = alternative(body, index);
    sign_filed_grant(&record, &payload, key)
}

/// Keep the counted signer's fingerprint but replace its signature with another key's.
fn with_wrong_signature(genuine: &[u8], other: &[u8]) -> Vec<u8> {
    let signature = |bytes: &[u8]| {
        serde_json::from_slice::<Value>(bytes).unwrap()["signature"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    std::str::from_utf8(genuine)
        .unwrap()
        .replace(&signature(genuine), &signature(other))
        .into_bytes()
}

pub(super) fn card_id(body: &Value) -> String {
    body["dedup_key"].as_str().unwrap().to_owned()
}

pub(super) fn grant_answer(card: &str, record_id: &str, container: &[u8]) -> Value {
    json!({"kind":"grant", "state":"answered", "elicitation_id":card,
        "answered_choice_id":format!("grant:{record_id}"),
        "grant_container_b64url":BASE64_URL_SAFE_NO_PAD.encode(container)})
}

fn local_answer(card: &str, choice: &str, (envelope, signature): &(Vec<u8>, Vec<u8>)) -> Value {
    json!({"state":"answered", "elicitation_id":card, "answered_choice_id":choice,
        "secret_use_envelope_b64url":BASE64_URL_SAFE_NO_PAD.encode(envelope),
        "secret_use_signature_b64url":BASE64_URL_SAFE_NO_PAD.encode(signature)})
}

/// The statement a card asks the approver to sign: a head card's local statement, or a
/// local-only card's single item.
fn statement(body: &Value) -> Vec<u8> {
    decoded(
        body.pointer("/grant/local_statement_b64url")
            .or_else(|| body.pointer("/secret_use/items/0/statement_b64url"))
            .unwrap(),
    )
}

fn unsigned_envelope(body: &Value, duration: &str, issued: i64, fingerprint: &str) -> Vec<u8> {
    let statement = statement(body);
    let request_id = serde_json::from_slice::<Value>(&statement).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let issued = u64::try_from(issued).unwrap();
    ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id,
            statement_sha256: sha256_hex(&statement),
        }],
        decision: "allow".into(),
        duration: duration.into(),
        grant_expires_at_ms: issued
            + match duration {
                "once" => 600_000,
                "session" => 86_400_000,
                "hour" => 3_600_000,
                _ => panic!("unsupported fixture duration: {duration}"),
            },
        device_fingerprint: fingerprint.into(),
        issued_at_ms: issued,
    }
    .canonical_bytes()
    .unwrap()
}

/// Sign `duration` for the card's own request, naming `fingerprint` as the approving device.
fn envelope(
    body: &Value,
    duration: &str,
    issued: i64,
    fingerprint: &str,
    key: &SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let bytes = unsigned_envelope(body, duration, issued, fingerprint);
    let signature: Signature = key.sign(&bytes);
    (bytes, signature.to_der().as_bytes().to_vec())
}

struct Answers {
    f: Fixture,
    machine: &'static str,
    guard: FleetRecordGuard,
    device: SigningKey,
    now: i64,
    ack: Option<i64>,
    cursor: i64,
}

impl Answers {
    async fn new() -> Self {
        Self::with_machine(MIGRATION_MACHINE).await
    }

    async fn with_machine(machine: &'static str) -> Self {
        Self::with_fixture(Fixture::new().await, machine).await
    }

    async fn with_fixture(f: Fixture, machine: &'static str) -> Self {
        fleet_agent_card_seed(&f);
        // The vault has switched and caught up, so the guard settles secret grants.
        f.rig
            .db()
            .execute(
                "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
                 VALUES ('fixture-run', 'single', x'00', 1, 1)",
                [],
            )
            .unwrap();
        for method in [FILINGS, WITHDRAW] {
            let field = if method == FILINGS {
                "dedup_key"
            } else {
                "elicitation_id"
            };
            f.answer(
                method,
                Reply::Handler(Responder(Arc::new(move |params| {
                    let id = params[field].as_str().unwrap().to_owned();
                    Box::pin(async move { card_reply(&id) })
                }))),
            );
        }
        let answers = Self {
            f,
            machine,
            guard: FleetRecordGuard::new(machine.into()),
            device: device_key(9),
            now: wall_now_ms(),
            ack: Some(0),
            cursor: 0,
        };
        // Count the approving device before any card records its registration generation.
        answers.keys();
        answers
    }

    fn fingerprint(&self) -> String {
        sha256_hex(&public_key(&self.device))
    }

    fn keys(&self) -> FleetKeyBook {
        self.keys_at(Some(1), 20)
    }

    fn keys_at(&self, fleet_since_ms: Option<u64>, observed_at_ms: u64) -> FleetKeyBook {
        KeyBookSnapshot {
            devices: DeviceSnapshot {
                devices: fleet_since_ms
                    .map(|fleet_since_ms| DeviceObservation {
                        device_fingerprint: "00000000000000000000000000000009".into(),
                        pairing_id: "fixture-pairing".into(),
                        approval_key_fingerprint: self.fingerprint(),
                        approval_public_key: Some(public_key(&self.device)),
                        fleet_records: true,
                        fleet_since_ms,
                    })
                    .into_iter()
                    .collect(),
                own_apps: Vec::new(),
                self_app: None,
                removed_from_account: false,
                left_out: Default::default(),
            },
            paired_boxes: Default::default(),
            peer_versions: vec![],
            observed_at_ms,
        }
        .reconcile(&self.f.rig.store, &self.guard)
        .unwrap()
    }

    async fn pass(&mut self) {
        fleet_agent_card_pass(&self.f, &mut self.ack).await;
    }

    /// File the card for one `secret.use` and return the body sent to Approvals.
    async fn file(&mut self, stamp: impl serde::Serialize, coverage: &str, at: i64) -> Value {
        waits_for_card(
            &self.f,
            &self.use_reply(&review_key_params(stamp, coverage), at),
        );
        self.pass().await;
        self.f.requests(FILINGS).last().cloned().unwrap()
    }

    fn use_reply(&self, params: &Value, at: i64) -> Value {
        fleet_use_reply_on_machine(&self.f, self.machine, params, at)
    }

    async fn feed(&mut self, records: Vec<Value>) {
        self.cursor += 1;
        self.f.answer(ANSWERS, page(self.cursor, records));
        self.pass().await;
        self.f.answer(ANSWERS, page(self.cursor, vec![]));
    }

    async fn deliver(&self, bytes: &[u8]) -> (ResultState, Option<String>) {
        let answer = self
            .guard
            .deliver(
                &self.f.rig.store,
                bytes,
                || self.now as u64,
                std::future::ready(Some(self.keys())),
                &IgnoreReports,
            )
            .await
            .unwrap();
        (answer.state, answer.reason)
    }

    async fn recheck(&self) {
        self.guard
            .recheck(
                &self.f.rig.store,
                || self.now as u64,
                Recheck::LocalChange,
                std::future::ready(Some(self.keys())),
                &IgnoreReports,
            )
            .await
            .unwrap();
    }

    /// The guard's phase and answer for a record, as the store keeps them.
    fn held(&self, record_id: &str) -> (String, Value) {
        self.f
            .rig
            .db()
            .query_row(
                "SELECT phase, answer FROM fleet_held_records WHERE record_id = ?1",
                [record_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        serde_json::from_str(&r.get::<_, String>(1)?).unwrap(),
                    ))
                },
            )
            .unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        self.f.rig.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn card_active(&self, card: &str) -> bool {
        self.f
            .rig
            .db()
            .query_row(
                "SELECT active FROM secret_agent_cards WHERE card_id = ?1",
                [card],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn filings(&self) -> usize {
        self.f.requests(FILINGS).len()
    }
}

fn waiting(reason: &str) -> (ResultState, Option<String>) {
    (ResultState::Waiting, Some(reason.into()))
}

fn refused(reason: &str) -> (ResultState, Option<String>) {
    (ResultState::Refused, Some(reason.into()))
}

#[tokio::test]
async fn fleet_card_answer_applies_only_the_chosen_alternative_from_its_exact_container() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "agent_and_workers", t.now).await;
    let card = card_id(&body);
    let ids: Vec<_> = (0..3).map(|index| alternative(&body, index).0).collect();

    // Before the answer every alternative waits without authority.
    let sibling = container(&body, 1, &t.device);
    assert_eq!(t.deliver(&sibling).await, waiting("answer_pending"));
    let chosen = container(&body, 0, &t.device);
    assert_eq!(t.deliver(&chosen).await, waiting("answer_pending"));

    t.feed(vec![grant_answer(&card, &ids[0], &chosen)]).await;
    // The committed answer grants nothing until the guard accepts its record, but the
    // other alternatives can no longer apply.
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 0);
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 1);
    assert_eq!(
        t.count("SELECT count(*) FROM secret_prepared_records WHERE active = 1"),
        1
    );
    assert_eq!(t.held(&ids[0]).0, "held");

    t.recheck().await;
    assert_eq!(t.held(&ids[0]).0, "accepted");
    let (phase, answer) = t.held(&ids[1]);
    assert_eq!(
        (phase.as_str(), answer["reason"].as_str()),
        ("final", Some("not_prepared"))
    );
    assert_eq!(
        t.deliver(&container(&body, 2, &t.device)).await,
        refused("not_prepared")
    );
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 1);
    assert_eq!(
        t.count(&format!(
            "SELECT count(*) FROM fleet_secret_grant_use WHERE grant_id = '{}'",
            ids[0]
        )),
        1
    );
}

/// The chosen record was signed together with something else on the same card. The answer
/// carries the largest container that a reader takes, and the vault gives the guard exactly
/// those bytes. One byte more is no answer.
#[tokio::test]
async fn fleet_card_answer_takes_the_largest_list_container_and_refuses_one_byte_more() {
    for (length, applies) in [(109_910, true), (109_911, false)] {
        let mut t = Answers::new().await;
        let head = fleet_agent_card_head("H", 1);
        let body = t.file(&head, "scope", t.now).await;
        let (id, _, _) = alternative(&body, 0);
        let single = container(&body, 0, &t.device);
        let mut listed =
            sign_as_list(&[&single], &[sha256_hex(b"an envelope")], &t.device).remove(0);
        listed.resize(length, b' ');
        t.feed(vec![grant_answer(&card_id(&body), &id, &listed)])
            .await;
        if applies {
            assert_eq!(
                t.f.rig.store.fleet_card_answer_containers(t.now).unwrap(),
                [listed.clone()]
            );
            assert_eq!(t.deliver(&listed).await, (ResultState::Applied, None));
        } else {
            assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
            assert!(!t.card_active(&card_id(&body)));
        }
        assert_eq!(
            t.count("SELECT count(*) FROM fleet_secret_grant_use"),
            i64::from(applies)
        );
    }
}

#[tokio::test]
async fn fleet_card_answer_whose_container_names_another_alternative_is_void() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    let card = card_id(&body);
    let (chosen, _, _) = alternative(&body, 0);

    // Alternative B's container for a choice of A.
    t.feed(vec![grant_answer(
        &card,
        &chosen,
        &container(&body, 1, &t.device),
    )])
    .await;
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    assert!(!t.card_active(&card));
    assert_eq!(
        t.deliver(&container(&body, 0, &t.device)).await,
        refused("not_prepared")
    );
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 0);

    // The void answer bumps the generation: the next call files a fresh card at once.
    let next = t.file(&head, "scope", t.now + 1).await;
    assert_eq!(t.filings(), 2);
    assert_ne!(next["dedup_key"], body["dedup_key"]);
}

#[tokio::test]
async fn fleet_card_answer_refused_by_the_guard_voids_the_choice_and_refiles() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    let card = card_id(&body);
    let (chosen, _, _) = alternative(&body, 0);
    let genuine = container(&body, 0, &t.device);
    let other = container(&body, 0, &device_key(77));
    let forged = with_wrong_signature(&genuine, &other);

    t.feed(vec![grant_answer(&card, &chosen, &forged)]).await;
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 1);
    let store = &t.f.rig.store;
    assert_eq!(
        store.fleet_card_answer_containers(t.now).unwrap(),
        std::slice::from_ref(&forged)
    );
    assert_eq!(t.deliver(&forged).await, refused("signature_invalid"));
    store.finish_fleet_card_answer_delivery(&forged).unwrap();
    assert!(!t.card_active(&card));
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    assert!(store
        .fleet_card_answer_containers(t.now)
        .unwrap()
        .is_empty());
    // The chosen record became unprepared with its generation.
    assert_eq!(t.deliver(&genuine).await, refused("not_prepared"));

    let next = t.file(&head, "scope", t.now + 1).await;
    assert_eq!(t.filings(), 2);
    assert_ne!(next["dedup_key"], body["dedup_key"]);
}

#[tokio::test]
async fn fleet_card_decline_pauses_60_seconds_and_refuses_late_alternatives() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "agent_and_workers", t.now).await;
    let card = card_id(&body);
    let (held, _, _) = alternative(&body, 1);
    assert_eq!(
        t.deliver(&container(&body, 1, &t.device)).await,
        waiting("answer_pending")
    );

    t.feed(vec![
        json!({"kind":"grant", "state":"answered", "elicitation_id":card,
        "answered_choice_id":"decline"}),
    ])
    .await;
    t.recheck().await;
    let (phase, answer) = t.held(&held);
    assert_eq!(
        (phase.as_str(), answer["reason"].as_str()),
        ("final", Some("not_prepared"))
    );
    assert_eq!(
        t.deliver(&container(&body, 0, &t.device)).await,
        refused("not_prepared")
    );

    // For 60 seconds after the decline an identical call files nothing and says so. The feed
    // pass reads the real clock, so the pause counts from the moment it stored.
    let until = t.count("SELECT until_ms FROM secret_decline_cooldowns");
    assert!((t.now + 60_000..=wall_now_ms() + 60_000).contains(&until));
    for at in [t.now + 1, until - 1] {
        assert_eq!(
            t.use_reply(&review_key_params(&head, "scope"), at),
            json!({"error":{"code":"pending_limit", "class":"transient", "reason":"declined"}})
        );
        t.pass().await;
        assert_eq!(t.filings(), 1);
    }
    let next = t.file(&head, "scope", until).await;
    assert_eq!(t.filings(), 2);
    assert_ne!(next["dedup_key"], body["dedup_key"]);

    // The declined request stays declined: its records can't apply beside the new card.
    assert_eq!(
        t.deliver(&container(&body, 0, &t.device)).await,
        refused("not_prepared")
    );
}

#[tokio::test]
async fn fleet_card_local_answer_settles_once_after_its_consent_key_verifies() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "agent_and_workers", t.now).await;
    let card = card_id(&body);
    let signed = envelope(&body, "session", t.now, &t.fingerprint(), &t.device);
    let answer = local_answer(&card, "session", &signed);

    t.feed(vec![answer.clone()]).await;
    // No local choice is settled before its signature verifies.
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 1);
    assert_eq!(
        t.count("SELECT count(*) FROM secret_prepared_records WHERE active = 1"),
        0
    );
    // The waiting answer keeps the card current, so a repeated call files nothing.
    fleet_agent_card_use(&t.f, &head, "agent_and_workers", t.now + 1);
    t.pass().await;
    assert_eq!(t.filings(), 1);
    assert!(t.f.rig.store.fleet_card_answers_unverified(t.now).unwrap());

    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now)
        .unwrap();
    let grant: (String, String, Option<i64>, Option<String>, String) =
        t.f.rig
            .db()
            .query_row(
                "SELECT duration, coverage, session_epoch, card_ref, scope_ref FROM secret_grants",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
    assert_eq!(
        grant,
        (
            "session".into(),
            "scope".into(),
            Some(1),
            Some(card.clone()),
            "H".into()
        )
    );
    assert_eq!(
        t.count("SELECT count(*) FROM secret_grants WHERE settlement_destination IS NOT NULL"),
        1
    );
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    assert!(!t.f.rig.store.fleet_card_answers_unverified(t.now).unwrap());

    // Reading the same answer again mints nothing more, and no alternative can apply.
    t.feed(vec![answer]).await;
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 1);
    assert_eq!(
        t.deliver(&container(&body, 0, &t.device)).await,
        refused("not_prepared")
    );
    assert_eq!(t.count("SELECT count(*) FROM fleet_secret_grant_use"), 0);
}

#[tokio::test]
async fn fleet_card_local_answer_from_an_unknown_key_is_void_and_refiles() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    let card = card_id(&body);
    // The envelope names the paired device, but another key signed it.
    let forged = envelope(&body, "once", t.now, &t.fingerprint(), &device_key(77));
    t.feed(vec![local_answer(&card, "once", &forged)]).await;
    assert!(t.card_active(&card));
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    assert!(!t.card_active(&card));
    let next = t.file(&head, "scope", t.now + 1).await;
    assert_ne!(next["dedup_key"], body["dedup_key"]);

    // A key the fleet key book does not know is refused the same way.
    let card = card_id(&next);
    let unknown = device_key(78);
    let answer = envelope(
        &next,
        "once",
        t.now + 1,
        &sha256_hex(&public_key(&unknown)),
        &unknown,
    );
    t.feed(vec![local_answer(&card, "once", &answer)]).await;
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now + 1)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    assert!(!t.card_active(&card));
    t.file(&head, "scope", t.now + 2).await;
    assert_eq!(t.filings(), 3);
}

#[tokio::test]
async fn fleet_card_local_answer_that_does_not_match_its_choice_consumes_the_request() {
    use subc_protocol::{
        scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
        Principal,
    };
    let mut t = Answers::new().await;
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let mut attributes = ScopeAttributes::new();
    attributes.on_behalf_of_agent = Some("review-agent".into());
    let worker = ScopeStamp::new(owner.clone(), "W1", 1, ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(owner, "H", 1)))
        .with_parent_state(Some(ParentState::Linked))
        .with_attributes(attributes);
    let body = t.file(&worker, "scope", t.now).await;
    assert_eq!(body["kind"], "secret_use");
    let card = card_id(&body);
    // A validly signed `allow` whose envelope names a statement other than the card's own.
    let mut other: Value = serde_json::from_slice(&statement(&body)).unwrap();
    other["command"] = json!("another command");
    let request_id = other["request_id"].as_str().unwrap().to_owned();
    let bytes = ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id,
            statement_sha256: sha256_hex(&serde_json::to_vec(&other).unwrap()),
        }],
        decision: "allow".into(),
        duration: "once".into(),
        grant_expires_at_ms: u64::try_from(t.now + 600_000).unwrap(),
        device_fingerprint: t.fingerprint(),
        issued_at_ms: u64::try_from(t.now).unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let signature: Signature = t.device.sign(&bytes);
    let signed = (bytes, signature.to_der().as_bytes().to_vec());
    t.feed(vec![local_answer(&card, "allow", &signed)]).await;
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    assert!(!t.card_active(&card));
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    let next = t.file(&worker, "scope", t.now + 1).await;
    assert_ne!(next["dedup_key"], body["dedup_key"]);
    assert_eq!(t.filings(), 2);
}

#[tokio::test]
async fn fleet_card_local_answer_waits_for_the_key_book_until_its_card_deadline() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    let card = card_id(&body);
    let signed = envelope(&body, "session", t.now, &t.fingerprint(), &t.device);
    t.feed(vec![local_answer(&card, "session", &signed)]).await;
    // The feed cursor advanced although nothing could verify the answer yet.
    assert_eq!(t.ack, Some(t.cursor));
    assert!(t.card_active(&card));

    let deadline = t.count("SELECT expires_at_ms FROM secret_agent_cards");
    let store = &t.f.rig.store;
    store.sweep_agent_card_filings(deadline, false).unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    assert!(!t.card_active(&card));
    store
        .settle_fleet_card_answers(&t.keys(), deadline)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    t.file(&head, "scope", deadline + 1).await;
    assert_eq!(t.filings(), 2);
}

#[tokio::test]
async fn fleet_card_local_answer_to_an_older_generation_mints_nothing() {
    let mut t = Answers::new().await;
    let old = t.file(fleet_agent_card_head("H", 1), "scope", t.now).await;
    let current = t
        .file(fleet_agent_card_head("H", 2), "scope", t.now + 1)
        .await;
    assert_eq!(t.filings(), 2);
    let signed = envelope(&old, "once", t.now, &t.fingerprint(), &t.device);
    t.feed(vec![local_answer(&card_id(&old), "once", &signed)])
        .await;
    assert_eq!(t.count("SELECT count(*) FROM secret_pending_answers"), 0);
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now + 1)
        .unwrap();
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
    let current = card_id(&current);
    assert!(t.card_active(&current));
    assert_eq!(
        t.count(&format!(
            "SELECT count(*) FROM secret_agent_cards WHERE card_id = '{current}' AND settled_card_id IS NULL"
        )),
        1
    );
}
