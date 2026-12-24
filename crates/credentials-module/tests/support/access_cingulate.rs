use std::{
    collections::HashMap,
    sync::{atomic::Ordering::SeqCst, Mutex},
};

use super::*;
use crate::{
    operator_op_tests::Rig,
    recovery_passkey_phone::{tests as phone_test, Filing, Refusal, Request, Status},
    tests::federation_fixture_support::{
        self as support, wait_for_signal, wait_until, Held, Ledger, Reply, Responder,
        SharedCallosumStandIn,
    },
    AbortOnDrop,
};
use credentials_core::{
    admin_ops::ADMIN_OP_SCHEMA_V2,
    audit::{AuditCtx, AuditOp},
    recovery::passkey_phone::Statement as PhoneStatement,
    store::{AccessRequestOutcome, SecretHomeRole, MIGRATION_DELIVERY_WINDOW_MS},
};
use tokio::sync::Barrier;

#[path = "access_cingulate_automatic_switch.rs"]
mod automatic_switch;
#[path = "access_cingulate_card_answers.rs"]
mod card_answers;
#[path = "access_cingulate_fleet_ssh.rs"]
mod fleet_ssh;
#[path = "access_cingulate_secret_switch.rs"]
mod secret_switch;
#[path = "access_cingulate_subject_names.rs"]
mod subject_names;
#[path = "access_cingulate_switch_card.rs"]
mod switch_card;

const KEY: &str = "desktop-request_1";
const FILINGS: &str = "consent.request";
const ANSWERS: &str = "consent.answers";
const ACK: &str = "consent.ack";
const WITHDRAW: &str = "consent.withdraw";
const UNAVAILABLE: &str = "card_unavailable";
const HOME: &str = "fed-computer:22222222222222222222222222222222";

fn op(selector: &str) -> Value {
    json!({"op":"admin.grant_create_v2", "v":ADMIN_OP_SCHEMA_V2,
        "principal_kind":"reserved", "principal_id":"fixture",
        "selector_kind":"exact", "selector":selector, "operation":"read"})
}

struct Fixture {
    rig: Arc<Rig>,
    stand: SharedCallosumStandIn,
    _root: credentials_core::test_support::TestTempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_rig(Rig::new(vec![])).await
    }

    /// A fixture whose admin surface knows this computer's fleet machine id.
    async fn on_machine(machine: &str) -> Self {
        Self::with_rig(Rig::on_machine(machine)).await
    }

    async fn with_rig(rig: Rig) -> Self {
        let rig = Arc::new(rig);
        let root = support::temp_root("access-cingulate");
        let stand = SharedCallosumStandIn::start(&root).await;
        let fixture = Self {
            rig,
            stand,
            _root: root,
        };
        fixture.rig.admin.home().attach_outbound(fixture.client());
        fixture
            .rig
            .store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        fixture.rig.bind_desktop().await;
        fixture.answer(ACK, Reply::Ok(json!({"ok":true})));
        fixture
    }

    fn client(&self) -> OutboundClient {
        OutboundClient::for_daemon(
            self.stand.connection_file(),
            "claustrum",
            Some("access-nonce"),
        )
    }

    fn answer(&self, method: &str, reply: Reply) {
        self.stand.answer(support::TARGET_MODULE, method, reply);
    }

    fn requests(&self, method: &str) -> Vec<Value> {
        self.stand
            .ledger()
            .into_iter()
            .filter_map(|event| match event {
                Ledger::Request {
                    target,
                    method: got,
                    params,
                } if got == method => {
                    assert_eq!(target, "cingulate");
                    Some(params)
                }
                _ => None,
            })
            .collect()
    }

    fn desktop_request(&self) -> JoinHandle<Value> {
        let rig = Arc::clone(&self.rig);
        tokio::spawn(async move {
            let reply = rig
                .request(
                    "operator.request",
                    json!({"request_key":KEY,"op":op("api:fixture")}),
                )
                .await;
            serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
        })
    }

    fn seed(&self, key: &str, selector: &str, now: i64) -> AccessRequestFiling {
        let request = self
            .rig
            .store
            .request_access(key, &serde_json::from_value(op(selector)).unwrap(), || now)
            .unwrap();
        let AccessRequestOutcome::File(filing) = request else {
            panic!("expected committed filing")
        };
        filing
    }

    fn card(&self, key: &str) -> (String, String, Option<String>) {
        card(&self.rig, key)
    }

    fn start_task(&self) -> AbortOnDrop {
        AbortOnDrop(spawn(
            Arc::clone(&self.rig.store),
            self.client(),
            Arc::clone(self.rig.routes.phone_requests()),
        ))
    }
}

fn card(rig: &Rig, key: &str) -> (String, String, Option<String>) {
    rig.db()
        .query_row(
            "SELECT state, card_state, elicitation_id FROM access_requests WHERE request_key = ?",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn card_state(state: &str, card: &str, id: Option<&str>) -> (String, String, Option<String>) {
    (state.into(), card.into(), id.map(str::to_owned))
}

fn card_reply(id: &str) -> Reply {
    Reply::Ok(json!({"elicitation_id":id}))
}

fn page(cursor: i64, records: Vec<Value>) -> Reply {
    Reply::Ok(json!({"cursor":cursor,"records":records}))
}

const MIGRATION_MACHINE: &str = "0000000000000000000000000000000a";
const MIGRATION_FLEET: &str = "0000000000000000000000000000000f";
const MIGRATION_MEMBER: &str = "fed-computer:0000000000000000000000000000000a";
const SAMPLE_MACHINE: &str = "0000000000000000000000000000000b";
const SAMPLE_MEMBER: &str = MIGRATION_MEMBER;

fn fleet_agent_catalog(capabilities: &[&str]) -> Vec<Value> {
    vec![json!({"module_id":"cingulate", "capabilities":{"provides":capabilities}})]
}

/// The entry of a module that can wait for a card the vault files itself.
fn waiting_sender(module_id: &str) -> Value {
    json!({"module_id":module_id, "capabilities":{"provides":["secret-use-fleet/v1"]}})
}

/// [`fleet_agent_catalog`] on a computer with the modules `senders` too.
fn switch_catalog(approvals: &[&str], senders: &[Value]) -> Vec<Value> {
    let mut modules = fleet_agent_catalog(approvals);
    modules.extend_from_slice(senders);
    modules
}

const APP_FEATURES: &str = "consent.app_features";

/// Approvals' answer for one app per kind, each with the features it lacks.
fn apps(seen: &[(&str, &[&str])]) -> Reply {
    let apps: Vec<_> = seen
        .iter()
        .map(|(kind, lacks)| json!({"kind":kind, "lacks":lacks}))
        .collect();
    Reply::Ok(json!({"apps":apps}))
}

const FLEET_AGENT_CARD_CAPABILITIES: &[&str] = &[
    "grant-card-alternatives/v1",
    "secret-use-envelope/v1",
    "secret-use-statement-fleet/v1",
];

fn seed_review_key(f: &Fixture) {
    seed_service_key(f, "review-key", None);
}

fn seed_service_key(f: &Fixture, name: &str, port: Option<u16>) {
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    f.rig
        .store
        .secret_put_audited(
            &SecretPut {
                port,
                name: name.into(),
                kind: "agent_api_key".into(),
                host: Some("x.test".into()),
                path_prefix: Some("/repos".into()),
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: BASE64_URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::ApiKey(
                        credentials_core::secret::Secret::new(b"fixture-service-key".to_vec()),
                    ))
                    .expose(),
                ),
            },
            "fixture",
        )
        .unwrap();
}

fn fleet_agent_card_seed(f: &Fixture) {
    seed_review_key(f);
    f.rig
        .store
        .set_federation_self_member_audited(
            MIGRATION_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    f.rig.db().execute_batch(&format!(
        "UPDATE secret_permission_state SET mode='fleet';
         INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current','{MIGRATION_FLEET}',0);"
    )).unwrap();
    f.stand
        .set_catalog_modules(fleet_agent_catalog(FLEET_AGENT_CARD_CAPABILITIES));
    f.answer(ANSWERS, page(0, vec![]));
}

fn fleet_agent_card_head(scope: &str, epoch: u64) -> subc_protocol::scope::ScopeStamp {
    use subc_protocol::{
        scope::{ScopeAttributes, ScopeKind, ScopeStamp},
        Principal,
    };
    ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        scope,
        epoch,
        ScopeKind::Head,
    )
    .with_attributes(ScopeAttributes::new().with_agent_id(Some("review-agent".into())))
}

fn fleet_agent_card_use(f: &Fixture, stamp: impl serde::Serialize, coverage: &str, now: i64) {
    waits_for_card(f, &review_key_use(f, stamp, coverage, now));
}

/// Check that `reply` is a fleet vault's `approval_required`: it names an open card and that
/// card's end, and holds nothing else.
fn waits_for_card(f: &Fixture, reply: &Value) {
    let (active, ends_at_ms): (bool, i64) = f
        .rig
        .db()
        .query_row(
            "SELECT active, COALESCE(answer_until_ms, expires_at_ms) FROM secret_agent_cards
              WHERE request_id = ?1",
            [reply["request_id"]
                .as_str()
                .expect("the reply names a card")],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(active, "the reply names a card that is over");
    assert_eq!(
        *reply,
        json!({"status":"approval_required", "request_id":reply["request_id"],
            "expires_at_ms":ends_at_ms})
    );
}

fn review_key_params(stamp: impl serde::Serialize, coverage: &str) -> Value {
    json!({"name":"review-key","stamp":stamp,"coverage":coverage,
        "target":{"scheme":"https","host":"x.test","path":"/repos/a"}})
}

fn review_key_use(f: &Fixture, stamp: impl serde::Serialize, coverage: &str, now: i64) -> Value {
    fleet_use_reply(f, &review_key_params(stamp, coverage), now)
}

fn fleet_use_reply(f: &Fixture, params: &Value, now: i64) -> Value {
    fleet_use_reply_on_machine(f, MIGRATION_MACHINE, params, now)
}

fn fleet_use_reply_on_machine(f: &Fixture, machine: &str, params: &Value, now: i64) -> Value {
    let answer = crate::secret_use::serve_on_machine(
        &f.rig.store,
        Some(machine),
        Some(&subc_protocol::Principal::Reserved {
            module_id: "aft".into(),
        }),
        params,
        || now,
    );
    let crate::secret_use::UseAnswer::Reply(reply) = answer else {
        panic!("expected a secret.use reply");
    };
    reply
}

fn assert_distinct_computer_ids(statement: &[u8], machine: &Value) {
    let statement: Value = serde_json::from_slice(statement).unwrap();
    let member = statement["member_id"].as_str().unwrap();
    assert_ne!(
        member.strip_prefix("fed-computer:").unwrap(),
        machine.as_str().unwrap(),
        "recorded machine id matches the federation member suffix"
    );
}

fn assert_no_fleet_use_rows(db: &rusqlite::Connection) {
    for table in [
        "secret_agent_cards",
        "secret_prepared_records",
        "secret_filed_requests",
        "secret_pending_requests",
        "secret_head_stamps",
    ] {
        let rows: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0, "unexpected rows in {table}");
    }
}

async fn fleet_agent_card_pass(f: &Fixture, ack: &mut Option<i64>) {
    let outbound = f.client();
    wait_for_signal(run_pass(
        &Cingulate::new(&outbound),
        &f.rig.store,
        f.rig.routes.phone_requests(),
        ack,
    ))
    .await;
}

fn decoded_card_field(value: &Value) -> Value {
    serde_json::from_slice(
        &BASE64_URL_SAFE_NO_PAD
            .decode(value.as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn fleet_agent_card_choices_follow_the_contract_and_gate_on_all_capabilities() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    let now = wall_now_ms();
    let mut ack = Some(0);
    f.answer(FILINGS, card_reply("scope-card"));
    let head = fleet_agent_card_head("H", 1);
    fleet_agent_card_use(&f, &head, "scope", now);
    for missing in FLEET_AGENT_CARD_CAPABILITIES {
        let provides: Vec<_> = FLEET_AGENT_CARD_CAPABILITIES
            .iter()
            .copied()
            .filter(|cap| cap != missing)
            .collect();
        f.stand.set_catalog_modules(fleet_agent_catalog(&provides));
        fleet_agent_card_pass(&f, &mut ack).await;
        assert!(f.requests(FILINGS).is_empty());
    }
    f.stand
        .set_catalog_modules(fleet_agent_catalog(FLEET_AGENT_CARD_CAPABILITIES));
    fleet_agent_card_pass(&f, &mut ack).await;
    fleet_agent_card_use(&f, &head, "scope", now + 1);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS).len(), 1);

    f.answer(WITHDRAW, card_reply("scope-card"));
    f.answer(FILINGS, card_reply("workers-card"));
    fleet_agent_card_use(&f, &head, "agent_and_workers", now + 2);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(
        f.requests(WITHDRAW),
        [json!({"elicitation_id":"scope-card"})]
    );
    let cards = f.requests(FILINGS);
    assert_eq!(cards.len(), 2);
    assert_ne!(cards[0]["dedup_key"], cards[1]["dedup_key"]);
    for (card, count) in cards.iter().zip([2, 3]) {
        assert_eq!(card["kind"], "grant");
        assert!(card.get("expires_in_ms").is_none());
        let grant = &card["grant"];
        assert_eq!(grant["local_choices"], json!(["once", "session"]));
        let statement = decoded_card_field(&grant["local_statement_b64url"]);
        assert_eq!(statement["v"], "ck-secret-use-statement/v4");
        assert_eq!(statement["mode"], "fleet");
        assert_eq!(statement["coverage"], "scope");
        assert_eq!(statement["durations"], json!(["once", "session"]));
        assert_eq!(
            statement["member_id"],
            format!("fed-computer:{MIGRATION_MACHINE}")
        );
        let alternatives = grant["alternatives"].as_array().unwrap();
        assert_eq!(alternatives.len(), count);
        for (index, alternative) in alternatives.iter().enumerate() {
            let record = decoded_card_field(&alternative["record_b64url"]);
            let payload = decoded_card_field(&alternative["payload_b64url"]);
            let issued = record["issued_at_ms"].as_i64().unwrap();
            assert_eq!(record["computers"], json!([MIGRATION_MACHINE]));
            assert_eq!(payload["computers"], record["computers"]);
            assert_eq!(payload["grant_id"], record["id"]);
            assert_eq!(
                payload["expires_at_ms"],
                if index == 0 {
                    json!(issued + 3_600_000)
                } else {
                    Value::Null
                }
            );
            assert_eq!(
                record["deliver_until_ms"],
                issued + if index == 0 { 3_600_000 } else { 86_400_000 }
            );
            assert_eq!(statement["request_expires_at_ms"], issued + 600_000);
            let rows = payload["rows"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0]["holder"],
                json!({"kind":"agent","agent_id":statement["agent_id"],"workers":index==2})
            );
            assert_eq!(rows[0]["subject"]["id"], statement["secret"]["name"]);
            assert_eq!(rows[0]["subject"]["destination"]["use"], statement["use"]);
            assert!(rows[0].get("resource").is_none());
        }
    }
}

fn fleet_agent_card_claim_lost_reply(f: &Fixture, now: i64) -> (String, Value) {
    let candidates = f.rig.store.agent_card_filing_candidates(now).unwrap();
    assert_eq!(candidates.len(), 1);
    let id = candidates[0].clone();
    let claim = f
        .rig
        .store
        .claim_agent_card_filing(&id, now, false)
        .unwrap()
        .unwrap();
    assert!(!claim.retry);
    assert!(f
        .rig
        .store
        .claim_agent_card_filing(&id, now, false)
        .unwrap()
        .is_none());
    (id, claim.body)
}

/// A well-formed record-backed answer: alternative A, with its exact container signed by a
/// fixture device. The vault still grants nothing until the guard accepts that container.
fn fleet_agent_card_answer(body: &Value, id: &str) -> Value {
    let grant = &body["grant"];
    let chosen = decoded_card_field(&grant["alternatives"][0]["record_b64url"]);
    let container = credentials_core::test_support::fleet_records::sign_filed_grant(
        &BASE64_URL_SAFE_NO_PAD
            .decode(grant["alternatives"][0]["record_b64url"].as_str().unwrap())
            .unwrap(),
        &BASE64_URL_SAFE_NO_PAD
            .decode(grant["alternatives"][0]["payload_b64url"].as_str().unwrap())
            .unwrap(),
        &p256::ecdsa::SigningKey::from_bytes((&[9; 32]).into()).unwrap(),
    );
    json!({"kind":"grant","grant":grant,"state":"answered","elicitation_id":id,
        "answered_choice_id":format!("grant:{}",chosen["id"].as_str().unwrap()),
        "grant_container_b64url":BASE64_URL_SAFE_NO_PAD.encode(container)})
}

#[tokio::test]
async fn fleet_agent_card_lost_reply_and_answer_before_delivery_do_not_refile_or_grant() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    let now = wall_now_ms();
    let head = fleet_agent_card_head("H", 1);
    fleet_agent_card_use(&f, &head, "scope", now);
    let (_, body) = fleet_agent_card_claim_lost_reply(&f, now);
    fleet_agent_card_use(&f, &head, "scope", now + 1);
    f.answer(
        ANSWERS,
        page(1, vec![fleet_agent_card_answer(&body, "settled-card")]),
    );
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert!(f.requests(FILINGS).is_empty());
    assert_eq!(ack, Some(1));
    f.answer(ANSWERS, page(1, vec![]));
    fleet_agent_card_use(&f, &head, "scope", now + 2);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert!(f.requests(FILINGS).is_empty());
    let counts = f
        .rig
        .db()
        .query_row(
            "SELECT (SELECT count(*) FROM secret_agent_cards),
                (SELECT count(*) FROM fleet_secret_grant_use),
                (SELECT count(*) FROM secret_grants),
                (SELECT count(*) FROM secret_pending_answers)",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .unwrap();
    // The answer waits for the guard's acceptance of its container; it grants nothing.
    assert_eq!(counts, (1, 0, 0, 1));
}

#[tokio::test]
async fn fleet_agent_card_retry_reads_feed_again_and_withdraws_only_the_unsettled_card() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    let now = wall_now_ms();
    let head = fleet_agent_card_head("H", 1);
    fleet_agent_card_use(&f, &head, "scope", now);
    let (_, old_body) = fleet_agent_card_claim_lost_reply(&f, now);

    let settled = fleet_agent_card_answer(&old_body, "first-card");
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    f.answer(
        ANSWERS,
        Reply::Handler(Responder(Arc::new(move |_| {
            let reply = if first.swap(false, SeqCst) {
                page(0, vec![])
            } else {
                page(1, vec![settled.clone()])
            };
            Box::pin(async move { reply })
        }))),
    );
    f.answer(FILINGS, card_reply("retry-card"));
    f.answer(WITHDRAW, card_reply("retry-card"));
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS), [old_body]);
    assert_eq!(ack, Some(1));
    assert_eq!(
        f.requests(WITHDRAW),
        [json!({"elicitation_id":"retry-card"})]
    );
    let order: Vec<_> = f
        .stand
        .ledger()
        .into_iter()
        .filter_map(|event| match event {
            Ledger::Request { method, .. }
                if [ANSWERS, FILINGS, WITHDRAW].contains(&method.as_str()) =>
            {
                Some(method)
            }
            _ => None,
        })
        .collect();
    assert_eq!(order, [ANSWERS, FILINGS, ANSWERS, WITHDRAW]);
}

#[tokio::test]
async fn fleet_agent_card_lost_old_id_is_recovered_once_on_generation_change() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    let now = wall_now_ms();
    fleet_agent_card_use(&f, fleet_agent_card_head("H", 1), "scope", now);
    let (old_id, old_body) = fleet_agent_card_claim_lost_reply(&f, now);
    fleet_agent_card_use(&f, fleet_agent_card_head("H", 2), "scope", now + 1);

    let old_key = old_body["dedup_key"].clone();
    f.answer(
        FILINGS,
        Reply::Handler(Responder(Arc::new(move |params| {
            let id = if params["dedup_key"] == old_key {
                "old-card"
            } else {
                "new-card"
            };
            Box::pin(async move { card_reply(id) })
        }))),
    );
    f.answer(WITHDRAW, card_reply("old-card"));
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    let filings = f.requests(FILINGS);
    assert_eq!(filings.len(), 2);
    assert_eq!(filings[0], old_body);
    assert_ne!(filings[1]["dedup_key"], old_body["dedup_key"]);
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"old-card"})]);
    let prior = f
        .rig
        .db()
        .query_row(
            "SELECT count(*),sum(active) FROM secret_prepared_records WHERE request_id=?1",
            [&old_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .unwrap();
    assert_eq!(prior, (2, 0));
    f.answer(
        ANSWERS,
        page(1, vec![fleet_agent_card_answer(&old_body, "old-card")]),
    );
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS).len(), 2);
    assert_eq!(f.requests(WITHDRAW).len(), 1);
}

fn seed_sudo(f: &Fixture) {
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    f.rig
        .store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    f.rig
        .store
        .secret_put_audited(
            &SecretPut {
                port: None,
                name: "sudo".into(),
                kind: "local_program".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: None,
                rules: None,
                origins: None,
                program: Some("sudo".into()),
                r#use: Some("sudo_password".into()),
                targets: Some(json!([{"user":"root"}])),
                material_b64url: BASE64_URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::LocalProgram(
                        credentials_core::secret::Secret::new("fixture-password".into()),
                    ))
                    .expose(),
                ),
            },
            "fixture",
        )
        .unwrap();
}

fn sudo_params(stamp: impl serde::Serialize, command: &str) -> Value {
    json!({"name":"sudo","stamp":stamp,"target":{
        "program":"sudo","use":"sudo_password","target":{"user":"root"},
        "command":command,"workdir":"/home/alice","purpose":"fixture",
        "expects":"prompt","undoable":"no"
    }})
}

#[tokio::test]
async fn fleet_agent_card_local_identities_and_destination_revert_stay_independent() {
    use subc_protocol::{
        scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
        Principal,
    };
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    seed_sudo(&f);
    let now = wall_now_ms();
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let head = fleet_agent_card_head("H", 1);
    let child = |scope, kind| {
        let mut attributes = ScopeAttributes::new();
        if kind == ScopeKind::Worker {
            attributes.on_behalf_of_agent = Some("review-agent".into());
        } else {
            attributes.agent_id = Some("review-agent".into());
        }
        ScopeStamp::new(owner.clone(), scope, 1, kind)
            .with_parent(Some(ScopeParent::new(owner.clone(), "H", 1)))
            .with_parent_state(Some(ParentState::Linked))
            .with_attributes(attributes)
    };
    let worker = child("W1", ScopeKind::Worker);
    fleet_agent_card_use(&f, &head, "scope", now);
    fleet_agent_card_use(&f, &worker, "scope", now);
    fleet_agent_card_use(&f, child("W2", ScopeKind::Worker), "scope", now);
    fleet_agent_card_use(&f, child("E", ScopeKind::Ephemeral), "scope", now);
    for command in ["printf first", "printf second"] {
        waits_for_card(&f, &fleet_use_reply(&f, &sudo_params(&head, command), now));
    }
    f.answer(
        FILINGS,
        Reply::Handler(Responder(Arc::new(move |params| {
            let id = params["dedup_key"].as_str().unwrap().to_owned();
            Box::pin(async move { card_reply(&id) })
        }))),
    );
    f.answer(
        WITHDRAW,
        Reply::Handler(Responder(Arc::new(move |params| {
            let id = params["elicitation_id"].as_str().unwrap().to_owned();
            Box::pin(async move { card_reply(&id) })
        }))),
    );
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    let filings = f.requests(FILINGS);
    assert_eq!(filings.len(), 6);
    let ids: std::collections::BTreeSet<_> = filings
        .iter()
        .map(|card| card["dedup_key"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 6);
    let locals: Vec<_> = filings
        .iter()
        .filter(|card| card["kind"] == "secret_use")
        .collect();
    assert_eq!(locals.len(), 5);
    let mut worker_card = None;
    for card in locals {
        let statement = decoded_card_field(&card["secret_use"]["items"][0]["statement_b64url"]);
        match statement["secret"]["name"].as_str().unwrap() {
            "sudo" => {
                assert_eq!(statement["v"], "ck-secret-local-use-statement/v2");
                assert_eq!(statement["durations"], json!(["once"]));
            }
            "review-key" => {
                assert_eq!(statement["v"], "ck-secret-use-statement/v4");
                assert_eq!(statement["durations"], json!(["once", "session"]));
                if statement["scope"]["ref"] == "W1" {
                    worker_card = Some(card);
                }
            }
            _ => panic!("unknown fixture statement"),
        }
    }
    let worker_card = worker_card.unwrap();
    f.answer(ANSWERS, page(1, vec![json!({"kind":"secret_use","secret_use":worker_card["secret_use"],
        "elicitation_id":worker_card["dedup_key"], "state":"answered", "answered_choice_id":"allow"})]));
    fleet_agent_card_pass(&f, &mut ack).await;
    assert!(f.requests(WITHDRAW).is_empty());

    // Both edits occur without a use in between. Comparing only the current destination
    // when an answer arrives would see the original destination and miss the invalidation.
    f.rig
        .db()
        .execute_batch(
            "BEGIN;
        UPDATE agent_secrets SET path_prefix='/elsewhere' WHERE name='review-key';
        UPDATE agent_secrets SET path_prefix='/repos' WHERE name='review-key'; COMMIT;",
        )
        .unwrap();
    let active = |subject| {
        f.rig.db().query_row(
            "SELECT count(*) FROM secret_agent_cards WHERE secret_name=?1 AND active=1",
            [subject],
            |r| r.get::<_, i64>(0),
        )
    };
    assert_eq!(active("review-key").unwrap(), 0);
    assert_eq!(active("sudo").unwrap(), 2);
    f.answer(ANSWERS, page(1, vec![]));
    fleet_agent_card_use(&f, &worker, "scope", now + 1);
    fleet_agent_card_pass(&f, &mut ack).await;
    let withdrawn = f.requests(WITHDRAW);
    assert_eq!(withdrawn.len(), 3);
    assert!(!withdrawn
        .iter()
        .any(|entry| entry["elicitation_id"] == worker_card["dedup_key"]));
    assert_eq!(f.requests(FILINGS).len(), 7);
    assert_eq!(active("review-key").unwrap(), 1);
}

use crate::switch_samples;

#[tokio::test]
async fn migration_grant_filing_pins_cingulate_v23_lifetime_and_refresh() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/grant-card-v2.3/cases.json"
    ))
    .unwrap();
    let find = |name| {
        vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case"] == name)
            .unwrap()
    };
    let first = find("lifetime-omitted");
    let refresh = find("refresh-omitted");
    let too_late = find("refresh-past-delivery");
    let params = &first["file"]["params"];
    let decode = |key| {
        BASE64_URL_SAFE_NO_PAD
            .decode(params["grant"][key].as_str().unwrap())
            .unwrap()
    };
    let record: Value = serde_json::from_slice(&decode("record_b64url")).unwrap();
    let deadline = record["deliver_until_ms"].as_i64().unwrap();
    let card = &first["get"]["reply"]["result"];
    assert_eq!(card["expiresAtMs"], deadline);
    assert_eq!(refresh["get"]["reply"]["result"], *card);
    assert_eq!(too_late["get"]["reply"]["result"], *card);
    assert_eq!(
        too_late["now_ms"].as_i64().unwrap()
            + too_late["file"]["params"]["expires_in_ms"]
                .as_i64()
                .unwrap(),
        deadline + 1
    );
    assert_eq!(
        too_late["file"]["reply"]["error"]["code"],
        "elicitation_invalid_request"
    );

    let fixture = Fixture::new().await;
    let client = fixture.client();
    let cingulate = Cingulate::new(&client);
    for (index, case) in [first, refresh].into_iter().enumerate() {
        fixture.answer(FILINGS, Reply::Ok(case["file"]["reply"]["result"].clone()));
        let previous = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(case["now_ms"].as_i64());
        let result = cingulate
            .file_migration(
                params["dedup_key"].as_str().unwrap(),
                MigrationFiling {
                    record_bytes: decode("record_b64url"),
                    payload_bytes: decode("payload_b64url"),
                    deliver_until_ms: deadline,
                    retry: index != 0,
                },
                None,
            )
            .await;
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(previous);
        assert!(matches!(result, GrantFilingReply::Filed(id) if card["elicitationId"] == id));
        let request = &fixture.requests(FILINGS)[index];
        assert_eq!(*request, case["file"]["params"]);
        assert_ne!(*request, too_late["file"]["params"]);
    }
}

#[tokio::test]
async fn migration_grant_filing_records_producer_params() {
    let fixture = Fixture::new().await;
    let client = fixture.client();
    let vectors: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/grant-card-v2.3/cases.json"
    ))
    .unwrap();
    let grant = &vectors["cases"][0]["file"]["params"]["grant"];
    let decode = |key| {
        BASE64_URL_SAFE_NO_PAD
            .decode(grant[key].as_str().unwrap())
            .unwrap()
    };
    let record_bytes = decode("record_b64url");
    let record: Value = serde_json::from_slice(&record_bytes).unwrap();
    assert_eq!(vectors["cases"][0]["case"], "keep-existing-37-rows");
    fixture.answer(
        FILINGS,
        Reply::Ok(json!({"elicitation_id":"example-migration"})),
    );
    assert!(matches!(
        Cingulate::new(&client)
            .file_migration(
                record["id"].as_str().unwrap(),
                MigrationFiling {
                    record_bytes,
                    payload_bytes: decode("payload_b64url"),
                    deliver_until_ms: record["deliver_until_ms"].as_i64().unwrap(),
                    retry: false,
                },
                None,
            )
            .await,
        GrantFilingReply::Filed(_)
    ));
    let requests = fixture.requests(FILINGS);
    assert_eq!(requests.len(), 1);
    switch_samples::pin("migration-consent-request", &requests[0]);
}

fn seed_migration(f: &Fixture, n: u8, now: i64) -> (String, Value) {
    use credentials_core::test_support::fleet_records::{grant, grant_input};

    let id = format!("{n:032x}");
    let until = now + MIGRATION_DELIVERY_WINDOW_MS;
    let (record, payload) = grant(
        grant_input(id.clone(), MIGRATION_MACHINE),
        MIGRATION_FLEET,
        now as u64,
        until as u64,
    );
    let record = record.canonical_bytes().unwrap();
    f.rig
        .db()
        .execute(
            "INSERT INTO agent_policy_migration
         (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
          payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms)
         VALUES (1, 'frozen', 1, ?1, ?2, ?3, ?4, ?5, 'pending', 'none', ?6)",
            rusqlite::params!["a".repeat(64), id, record, payload, until, now],
        )
        .unwrap();
    (
        id,
        json!({"record_b64url":BASE64_URL_SAFE_NO_PAD.encode(record),
                "payload_b64url":BASE64_URL_SAFE_NO_PAD.encode(payload)}),
    )
}

#[tokio::test(start_paused = true)]
async fn migration_retry_drains_mixed_feed_before_filing_and_restart_reacks_committed_cursor() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let (id, grant) = seed_migration(&f, 1, now);
    f.rig
        .store
        .claim_migration_filing(&id, || now)
        .unwrap()
        .unwrap();
    f.rig
        .store
        .record_migration_filing(&id, MigrationFilingOutcome::Unknown, || now)
        .unwrap();
    let access = f.seed(KEY, "api:tracked", now);
    f.answer(
        ANSWERS,
        page(
            7,
            vec![
                settled("access-card", &access.statement_b64url, "decline"),
                json!({"elicitation_id":"grant-card", "kind":"grant", "state":"answered",
               "answered_choice_id":"decline", "grant":grant}),
            ],
        ),
    );
    let rig = Arc::clone(&f.rig);
    let batch_id = id.clone();
    f.answer(
        ACK,
        Reply::Handler(Responder(Arc::new(move |params| {
            let rig = Arc::clone(&rig);
            let id = batch_id.clone();
            Box::pin(async move {
                assert_eq!(params, json!({"cursor":7}));
                assert_eq!(rig.store.access_answers_cursor().unwrap(), 7);
                assert_eq!(
                    card(&rig, KEY),
                    card_state("refused", "closed", Some("access-card"))
                );
                assert_eq!(
                    rig.store
                        .migration_start_result(&id)
                        .unwrap()
                        .unwrap()
                        .card_state,
                    "declined"
                );
                Reply::RouteRefusal("ack_unavailable".into())
            })
        }))),
    );
    let outbound = f.client();
    let cingulate = Cingulate::new(&outbound);
    let phone = f.rig.routes.phone_requests();
    let error = wait_for_signal(start_batch(
        &f.rig.store,
        &cingulate,
        phone,
        Some(MIGRATION_MACHINE),
        false,
    ))
    .await
    .unwrap_err();
    assert_eq!(error.wire_code(), Some("migration_batch_closed"));
    assert!(f.requests(FILINGS).is_empty());

    f.answer(ACK, Reply::Ok(json!({"ok":true})));
    f.answer(ANSWERS, page(7, Vec::new()));
    let restarted = f.client();
    assert_eq!(
        wait_for_signal(read_feed(
            &Cingulate::new(&restarted),
            &f.rig.store,
            phone,
            &mut Some(0)
        ))
        .await,
        Some(true)
    );
    assert_eq!(f.requests(ACK), vec![json!({"cursor":7}); 3]);
    assert_eq!(
        f.requests(ANSWERS),
        [json!({"since":0}), json!({"since":7})]
    );
    assert_eq!(
        f.rig
            .store
            .migration_start_result(&id)
            .unwrap()
            .unwrap()
            .card_state,
        "declined"
    );
}

#[tokio::test(start_paused = true)]
async fn migration_retry_claim_is_durable_during_cingulate_call_and_cancel_ignores_reply() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    let (id, grant) = seed_migration(&f, 2, now);
    f.rig
        .store
        .claim_migration_filing(&id, || now - 1)
        .unwrap()
        .unwrap();
    f.rig
        .store
        .record_migration_filing(&id, MigrationFilingOutcome::Unknown, || now - 1)
        .unwrap();
    f.answer(ANSWERS, page(0, Vec::new()));
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let rig = Arc::clone(&f.rig);
    let outbound = f.client();
    let start = tokio::spawn(async move {
        start_batch(
            &rig.store,
            &Cingulate::new(&outbound),
            rig.routes.phone_requests(),
            Some(MIGRATION_MACHINE),
            false,
        )
        .await
    });
    wait_for_signal(held.arrived()).await;
    let filed = f.requests(FILINGS);
    assert_eq!(filed.len(), 1);
    assert_eq!(filed[0]["grant"], grant);
    assert_eq!(filed[0]["dedup_key"], id);
    assert_eq!(filed[0]["kind"], "grant");
    assert!(filed[0].get("expires_in_ms").is_none());
    let claimed: i64 = f
        .rig
        .db()
        .query_row(
            "SELECT last_attempt_ms FROM agent_policy_migration",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(claimed >= now);
    assert_eq!(f.rig.store.cancel_policy_migration().unwrap(), id);
    held.release(card_reply("late-card"));
    assert_eq!(
        wait_for_signal(start)
            .await
            .unwrap()
            .unwrap_err()
            .wire_code(),
        Some("migration_batch_closed")
    );
    let debts = f.rig.store.migration_withdrawals(now).unwrap();
    assert_eq!(debts.len(), 1);
    assert_eq!(debts[0].grant_id, id);
    assert!(debts[0].card_id.is_none());
    assert!(f.rig.store.migration_start_result(&id).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn migration_start_retries_only_known_withdrawals_without_refiling_open_batch() {
    let f = Fixture::new().await;
    let now = wall_now_ms();
    for (n, outcome) in [
        (1, MigrationFilingOutcome::Unknown),
        (2, MigrationFilingOutcome::Filed("old-card")),
    ] {
        let (id, _) = seed_migration(&f, n, now);
        f.rig
            .store
            .claim_migration_filing(&id, || now)
            .unwrap()
            .unwrap();
        f.rig
            .store
            .record_migration_filing(&id, outcome, || now)
            .unwrap();
        f.rig.store.cancel_policy_migration().unwrap();
    }
    let (active, grant) = seed_migration(&f, 3, now);
    let outbound = f.client();
    let phone = f.rig.routes.phone_requests();
    f.answer(FILINGS, card_reply("new-card"));
    f.answer(WITHDRAW, Reply::RouteRefusal("withdraw_unavailable".into()));
    let first = wait_for_signal(start_policy_migration(
        &f.rig.store,
        &outbound,
        phone,
        Some(MIGRATION_MACHINE),
        false,
    ))
    .await
    .unwrap();
    assert_eq!(first["filing"], "filed");
    assert_eq!(first["card_state"], "open");
    assert_eq!(
        f.requests(FILINGS),
        [json!({"kind":"grant","grant":grant,"dedup_key":active})]
    );
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"old-card"})]);
    assert_eq!(f.rig.store.migration_withdrawals(now).unwrap().len(), 2);

    f.answer(WITHDRAW, card_reply("old-card"));
    let second = wait_for_signal(start_policy_migration(
        &f.rig.store,
        &outbound,
        phone,
        Some(MIGRATION_MACHINE),
        false,
    ))
    .await
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(
        f.requests(WITHDRAW),
        vec![json!({"elicitation_id":"old-card"}); 2]
    );
    let withdrawals = f.rig.store.migration_withdrawals(now).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].grant_id, format!("{:032x}", 1));
    assert_eq!(withdrawals[0].card_id, None);
}

fn settled(id: &str, statement: &str, choice: &str) -> Value {
    json!({"elicitation_id":id, "kind":"vault_access", "state":"answered",
        "answered_choice_id":choice, "vault_access":{"statement_b64url":statement}})
}

#[tokio::test(start_paused = true)]
async fn policy_migration_status_retries_only_known_cards_and_reports_each_outcome() {
    let f = Fixture::new().await;
    assert!(f
        .rig
        .admin
        .attach_phone_requests(f.rig.routes.phone_requests().clone()));
    let now = wall_now_ms();
    for (n, outcome) in [
        (1, MigrationFilingOutcome::Unknown),
        (2, MigrationFilingOutcome::Filed("old-card")),
    ] {
        let (id, _) = seed_migration(&f, n, now);
        f.rig
            .store
            .claim_migration_filing(&id, || now)
            .unwrap()
            .unwrap();
        f.rig
            .store
            .record_migration_filing(&id, outcome, || now)
            .unwrap();
        f.rig.store.cancel_policy_migration().unwrap();
    }
    let op = json!({"op":"admin.agent_policy_migrate_status","v":2});
    let status = || async {
        let params = f.rig.signed_admin_params(&op).await;
        let response = f.rig.request("admin.op", params).await;
        let body = serde_json::from_slice::<Value>(&response.body).unwrap();
        assert_eq!(
            response.header.ty,
            subc_protocol::FrameType::Response,
            "{body}"
        );
        body["result"].clone()
    };
    let drop_after_ms = now + MIGRATION_DELIVERY_WINDOW_MS;
    let unknown = json!({"grant_id":format!("{:032x}", 1),"card_id":null,"drop_after_ms":drop_after_ms,"retry_result":null});
    f.answer(WITHDRAW, Reply::RouteRefusal("withdraw_unavailable".into()));
    let mut known = json!({"grant_id":format!("{:032x}", 2),"card_id":"old-card","drop_after_ms":drop_after_ms,"retry_result":"retry_failed"});
    let first = wait_for_signal(status()).await;
    assert_eq!(first["phase"], "none");
    assert_eq!(first["withdrawals"], json!([unknown, known]));
    assert_eq!(f.rig.store.migration_withdrawals(now).unwrap().len(), 2);

    f.answer(WITHDRAW, card_reply("old-card"));
    known["retry_result"] = json!("withdrawn");
    assert_eq!(
        wait_for_signal(status()).await["withdrawals"],
        json!([unknown, known])
    );
    assert_eq!(
        wait_for_signal(status()).await["withdrawals"],
        json!([unknown])
    );
    assert_eq!(
        f.requests(WITHDRAW),
        vec![json!({"elicitation_id":"old-card"}); 2]
    );
    assert!(f.requests(FILINGS).is_empty());
}

#[tokio::test(start_paused = true)]
async fn same_key_retries_committed_request_and_dedupes_concurrent_filings() {
    let f = Fixture::new().await;
    f.answer(FILINGS, Reply::RouteRefusal("kind_unavailable".into()));
    for _ in 0..2 {
        assert_eq!(
            wait_for_signal(f.desktop_request()).await.unwrap()["error"]["code"],
            UNAVAILABLE
        );
        assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    }

    let pending = Arc::new(Mutex::new(HashMap::new()));
    let cards = Arc::clone(&pending);
    let gate = Arc::new(Barrier::new(2));
    let rig = Arc::clone(&f.rig);
    f.answer(FILINGS, Reply::Handler(Responder(Arc::new(move |params| {
        let rig = Arc::clone(&rig);
        let gate = Arc::clone(&gate);
        let cards = Arc::clone(&cards);
        Box::pin(async move {
            let statement = params["vault_access"]["statement_b64url"].as_str().unwrap();
            let stored: Vec<u8> = rig.db().query_row("SELECT statement_bytes FROM access_requests WHERE request_key = ?", [KEY], |row| row.get(0)).unwrap();
            assert_eq!(params, json!({"kind":"vault_access", "vault_access":{"statement_b64url":BASE64_URL_SAFE_NO_PAD.encode(stored)}}));
            let id = {
                let mut cards = cards.lock().unwrap();
                let next = format!("card-{}", cards.len());
                cards.entry(statement.to_string()).or_insert(next).clone()
            };
            gate.wait().await;
            card_reply(&id)
        })
    }))));
    let first = f.desktop_request();
    let second = f.desktop_request();
    let reply = wait_for_signal(first).await.unwrap();
    assert_eq!(wait_for_signal(second).await.unwrap(), reply);
    assert!(reply.get("approval_required").is_some());
    assert_eq!(pending.lock().unwrap().len(), 1);
    assert_eq!(f.card(KEY), card_state("pending", "open", Some("card-0")));
    assert_eq!(wait_for_signal(f.desktop_request()).await.unwrap(), reply);
    let sent = f.requests(FILINGS);
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().all(|params| params == &sent[0]));
}

fn remote(f: &Fixture, complete: bool) {
    if complete {
        f.rig
            .store
            .set_federation_self_member_audited(
                "fed-computer:33333333333333333333333333333333",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
    }
    f.rig
        .store
        .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert!(
        matches!(
            f.rig.store.secret_home_role(),
            SecretHomeRole::Remote { .. }
        ) == complete
    );
    assert!(
        matches!(
            f.rig.store.secret_home_role(),
            SecretHomeRole::RemoteSetupIncomplete { .. }
        ) != complete
    );
}

#[tokio::test(start_paused = true)]
async fn role_switch_during_filing_records_debt_and_restarts_failed_withdrawal() {
    let f = Fixture::new().await;
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let request = f.desktop_request();
    held.arrived().await;
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    remote(&f, true);
    held.release(card_reply("card-home"));
    assert!(wait_for_signal(request)
        .await
        .unwrap()
        .get("approval_required")
        .is_some());
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("card-home"))
    );

    let approval = wait_for_signal(
        f.rig
            .request("access.approve", json!({"envelope_b64url":"e30"})),
    )
    .await;
    let reply: Value = serde_json::from_slice(&approval.body).unwrap();
    assert_eq!(reply["result"]["error"]["code"], "secret_home_elsewhere");

    f.answer(ANSWERS, page(5, vec![]));
    f.answer(WITHDRAW, Reply::RouteRefusal("unavailable".into()));
    let client = f.client();
    wait_for_signal(run_pass(
        &Cingulate::new(&client),
        &f.rig.store,
        f.rig.routes.phone_requests(),
        &mut Some(0),
    ))
    .await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("card-home"))
    );
    f.answer(WITHDRAW, card_reply("card-home"));
    let _task = f.start_task();
    wait_until(|| f.card(KEY).1 == "closed").await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "closed", Some("card-home"))
    );
    assert_eq!(
        f.requests(WITHDRAW),
        vec![json!({"elicitation_id":"card-home"}); 2]
    );
}

#[tokio::test(start_paused = true)]
async fn live_open_cards_are_withdrawn_on_both_remote_roles() {
    for complete in [true, false] {
        let f = Fixture::new().await;
        f.answer(FILINGS, card_reply("card-local"));
        assert!(wait_for_signal(f.desktop_request())
            .await
            .unwrap()
            .get("approval_required")
            .is_some());
        assert_eq!(
            f.card(KEY),
            card_state("pending", "open", Some("card-local"))
        );
        remote(&f, complete);
        f.answer(ANSWERS, page(0, vec![]));
        f.answer(WITHDRAW, card_reply("card-local"));
        let client = f.client();
        wait_for_signal(run_pass(
            &Cingulate::new(&client),
            &f.rig.store,
            f.rig.routes.phone_requests(),
            &mut Some(0),
        ))
        .await;
        assert_eq!(
            f.requests(WITHDRAW),
            [json!({"elicitation_id":"card-local"})]
        );
        assert_eq!(
            f.card(KEY),
            card_state("pending", "closed", Some("card-local"))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn lost_filing_reply_then_decline_records_the_id_and_refuses() {
    let f = Fixture::new().await;
    f.answer(FILINGS, Reply::Stall);
    let request = f.desktop_request();
    wait_until(|| f.requests(FILINGS).len() == 1).await;
    let filed = f.requests(FILINGS).pop().unwrap();
    let statement = filed["vault_access"]["statement_b64url"].as_str().unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(
        wait_for_signal(request).await.unwrap()["error"]["code"],
        UNAVAILABLE
    );
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));

    f.answer(
        ANSWERS,
        page(1, vec![settled("lost-card", statement, "decline")]),
    );
    let client = f.client();
    let active = wait_for_signal(run_pass(
        &Cingulate::new(&client),
        &f.rig.store,
        f.rig.routes.phone_requests(),
        &mut Some(0),
    ))
    .await;
    assert!(!active);
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some("lost-card"))
    );
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(f.requests(ACK), [json!({"cursor":1})]);
    assert_eq!(
        f.rig
            .db()
            .query_row("SELECT count(*) FROM read_grants", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

fn extras(f: &Fixture) -> Vec<(String, String)> {
    let db = f.rig.db();
    let mut stmt = db.prepare("SELECT elicitation_id, card_state FROM access_request_extra_cards ORDER BY elicitation_id").unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn allow_feed_and_retry_reply_can_arrive_in_either_order_without_approving() {
    for feed_first in [true, false] {
        let f = Fixture::new().await;
        f.answer(FILINGS, Reply::Stall);
        let first = f.desktop_request();
        wait_until(|| f.requests(FILINGS).len() == 1).await;
        let filed = f.requests(FILINGS).pop().unwrap();
        let statement = filed["vault_access"]["statement_b64url"].as_str().unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(
            wait_for_signal(first).await.unwrap()["error"]["code"],
            UNAVAILABLE
        );

        let held = Held::new();
        f.answer(FILINGS, Reply::Hold(held.clone()));
        let second = f.desktop_request();
        held.arrived().await;
        f.answer(
            ANSWERS,
            page(1, vec![settled("card-a", statement, "allow")]),
        );
        let client = f.client();
        let cingulate = Cingulate::new(&client);
        let mut acked = Some(0);
        let phone = f.rig.routes.phone_requests();
        if feed_first {
            wait_for_signal(read_feed(&cingulate, &f.rig.store, phone, &mut acked))
                .await
                .unwrap();
            assert_eq!(f.card(KEY), card_state("pending", "closed", Some("card-a")));
        }
        held.release(card_reply("card-b"));
        assert!(wait_for_signal(second)
            .await
            .unwrap()
            .get("approval_required")
            .is_some());

        if feed_first {
            assert_eq!(extras(&f), [("card-b".into(), "withdraw_owed".into())]);
            f.answer(ANSWERS, page(1, vec![]));
            f.answer(WITHDRAW, card_reply("card-b"));
            wait_for_signal(run_pass(&cingulate, &f.rig.store, phone, &mut acked)).await;
            assert_eq!(f.card(KEY), card_state("pending", "closed", Some("card-a")));
            assert_eq!(extras(&f), [("card-b".into(), "closed".into())]);
            assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"card-b"})]);
        } else {
            wait_for_signal(run_pass(&cingulate, &f.rig.store, phone, &mut acked)).await;
            assert_eq!(f.card(KEY), card_state("pending", "open", Some("card-b")));
            assert_eq!(extras(&f), [("card-a".into(), "closed".into())]);
            assert!(f.requests(WITHDRAW).is_empty());
        }
        assert_eq!(f.requests(FILINGS), [filed.clone(), filed]);
        assert_eq!(
            f.rig
                .db()
                .query_row("SELECT count(*) FROM read_grants", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[tokio::test(start_paused = true)]
async fn reversed_replies_keep_the_first_recorded_id_and_withdraw_only_the_extra() {
    let f = Fixture::new().await;
    let first = Held::new();
    f.answer(FILINGS, Reply::Hold(first.clone()));
    let first_call = f.desktop_request();
    first.arrived().await;
    // The stand-in can issue a new pending card after the older one settles,
    // even while the older filing reply is still in transit.
    f.answer(FILINGS, card_reply("newer"));
    let newer = wait_for_signal(f.desktop_request()).await.unwrap();
    assert!(newer.get("approval_required").is_some());
    first.release(card_reply("older"));
    assert_eq!(wait_for_signal(first_call).await.unwrap(), newer);
    assert_eq!(f.card(KEY), card_state("pending", "open", Some("newer")));
    assert_eq!(extras(&f), [("older".into(), "withdraw_owed".into())]);

    let held = Held::new();
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(WITHDRAW, Reply::Hold(held.clone()));
    let task = f.start_task();
    held.arrived().await;
    remote(&f, true);
    f.rig.store.sweep_access_requests(wall_now_ms).unwrap();
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("newer"))
    );
    f.answer(WITHDRAW, Reply::RouteRefusal("unavailable".into()));
    held.release(card_reply("older"));
    wait_until(|| extras(&f) == [("older".into(), "closed".into())]).await;
    assert_eq!(
        f.card(KEY),
        card_state("pending", "withdraw_owed", Some("newer"))
    );
    drop(task);
}

#[tokio::test(start_paused = true)]
async fn restart_resumes_continuation_and_retries_ack_only_after_commit() {
    let f = Fixture::new().await;
    let filing = f.seed(KEY, "api:tracked", wall_now_ms());
    let tombstone = f.seed("desktop-request_2", "api:tombstone", wall_now_ms());
    f.rig
        .store
        .record_access_filing(&tombstone.request_id, "known-id", wall_now_ms)
        .unwrap();
    let partial = json!({"cursor":7,"continuation":7,"records":[
        settled("unmatched", "e30", "decline"),
        json!({"elicitation_id":"unknown-id","state":"expired","settled_at":123}),
        json!({"elicitation_id":"known-id","state":"expired","settled_at":124}),
    ]});
    let second = Held::new();
    let held = second.clone();
    f.answer(
        ANSWERS,
        Reply::Handler(Responder(Arc::new(move |params| {
            let partial = partial.clone();
            let held = held.clone();
            Box::pin(async move {
                match params["since"].as_i64() {
                    Some(0) => Reply::Ok(partial),
                    Some(7) => Reply::Hold(held),
                    _ => panic!("unexpected answers cursor: {params}"),
                }
            })
        }))),
    );
    let rig = Arc::clone(&f.rig);
    f.answer(
        ACK,
        Reply::Handler(Responder(Arc::new(move |params| {
            let rig = Arc::clone(&rig);
            Box::pin(async move {
                assert_eq!(params, json!({"cursor":7}));
                assert_eq!(rig.store.access_answers_cursor().unwrap(), 7);
                assert_eq!(
                    card(&rig, "desktop-request_2"),
                    card_state("pending", "closed", Some("known-id"))
                );
                Reply::RouteRefusal("ack_unavailable".into())
            })
        }))),
    );
    let task = f.start_task();
    second.arrived().await;
    assert_eq!(
        f.requests(ANSWERS),
        [json!({"since":0}), json!({"since":7})]
    );
    assert_eq!(f.card(KEY), card_state("pending", "unfiled", None));
    drop(task);

    f.answer(
        ANSWERS,
        page(
            20,
            vec![settled("tracked", &filing.statement_b64url, "decline")],
        ),
    );
    let rig = Arc::clone(&f.rig);
    f.answer(
        ACK,
        Reply::Handler(Responder(Arc::new(move |params| {
            let rig = Arc::clone(&rig);
            Box::pin(async move {
                let cursor = rig.store.access_answers_cursor().unwrap();
                assert_eq!(params, json!({"cursor":cursor}));
                if cursor == 20 {
                    assert_eq!(
                        card(&rig, KEY),
                        card_state("refused", "closed", Some("tracked"))
                    );
                } else {
                    assert_eq!(cursor, 7);
                }
                Reply::Ok(json!({"ok":true}))
            })
        }))),
    );
    let new_client = f.client();
    wait_for_signal(run_pass(
        &Cingulate::new(&new_client),
        &f.rig.store,
        f.rig.routes.phone_requests(),
        &mut Some(0),
    ))
    .await;
    assert_eq!(
        f.requests(ANSWERS),
        [json!({"since":0}), json!({"since":7}), json!({"since":7})]
    );
    assert_eq!(
        f.requests(ACK),
        [
            json!({"cursor":7}),
            json!({"cursor":7}),
            json!({"cursor":20})
        ]
    );
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 20);
    assert_eq!(
        f.card(KEY),
        card_state("refused", "closed", Some("tracked"))
    );
    assert!(f.requests(FILINGS).is_empty());
}

#[tokio::test(start_paused = true)]
async fn answers_timeout_still_sweeps_files_and_withdraws() {
    let f = Fixture::new().await;
    let old = wall_now_ms() - 3_600_001;
    let expired = f.seed(KEY, "api:expired", old);
    f.rig
        .store
        .record_access_filing(&expired.request_id, "card-expired", || old)
        .unwrap();
    f.seed("desktop-request_2", "api:unfiled", wall_now_ms());
    f.answer(ANSWERS, Reply::Stall);
    f.answer(FILINGS, card_reply("card-new"));
    f.answer(WITHDRAW, card_reply("card-expired"));
    let _task = f.start_task();
    wait_until(|| f.requests(ANSWERS).len() == 1).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(f.requests(ANSWERS).len(), 1);
    assert!(f.requests(FILINGS).is_empty());
    tokio::time::advance(Duration::from_secs(10)).await;
    wait_until(|| f.card(KEY).1 == "closed").await;
    assert_eq!(
        f.card(KEY),
        card_state("expired", "closed", Some("card-expired"))
    );
    assert_eq!(
        f.card("desktop-request_2"),
        card_state("pending", "open", Some("card-new"))
    );
    assert_eq!(f.requests(ANSWERS).len(), 1);
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(
        f.requests(WITHDRAW),
        [json!({"elicitation_id":"card-expired"})]
    );
    assert!(f.requests(ACK).is_empty());
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn idle_does_not_poll_and_an_operator_request_restarts_passes() {
    let f = Fixture::new().await;
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(FILINGS, card_reply("card-wake"));
    let (waiting, mut observed) = tokio::sync::watch::channel((0, false));
    let rig = Arc::clone(&f.rig);
    let client = f.client();
    let _task = AbortOnDrop(tokio::spawn(async move {
        let mut passes = 0;
        run(&rig.store, &client, rig.routes.phone_requests(), |active| {
            passes += 1;
            waiting.send_replace((passes, active));
        })
        .await;
    }));
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 1))
            .await
            .unwrap(),
        (1, false)
    );
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(10)).await;
    }
    assert_eq!(f.requests(ANSWERS), [json!({"since":0})]);

    assert!(wait_for_signal(f.desktop_request())
        .await
        .unwrap()
        .get("approval_required")
        .is_some());
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 2))
            .await
            .unwrap(),
        (2, true)
    );
    assert_eq!(f.requests(ANSWERS).len(), 2);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(
        *wait_for_signal(observed.wait_for(|(n, _)| *n == 3))
            .await
            .unwrap(),
        (3, true)
    );
    assert_eq!(f.requests(ANSWERS).len(), 3);
}

fn phone_decline(id: &str, statement: &str) -> Value {
    json!({"elicitation_id":id, "kind":"vault_recovery_passkey", "state":"answered",
        "answered_choice_id":"decline", "vault_recovery_passkey":{"statement_b64url":statement}})
}

fn tombstone(id: &str) -> Value {
    json!({"elicitation_id":id, "state":"expired", "settled_at":1})
}

fn phone_id(filing: &Filing) -> String {
    PhoneStatement::decode_for_any_computer(&filing.statement_b64url)
        .unwrap()
        .request_id
}

impl Fixture {
    async fn file_phone(&self, phone: &Arc<PhoneRequests>, id: &str) -> (Request, String) {
        let filing = phone_test::new_filing(phone);
        let statement = filing.statement_b64url.clone();
        self.answer(FILINGS, card_reply(id));
        let client = self.client();
        let cingulate = Cingulate::new(&client);
        let request = wait_for_signal(cingulate.file_phone(filing, phone_test::deadline()))
            .await
            .unwrap();
        (request, statement)
    }

    fn begin_phone_filing(
        &self,
        filing: Filing,
        deadline: Instant,
    ) -> JoinHandle<Result<Request, Refusal>> {
        let client = self.client();
        tokio::spawn(async move { Cingulate::new(&client).file_phone(filing, deadline).await })
    }

    async fn phone_pass(&self, phone: &Arc<PhoneRequests>) -> bool {
        let client = self.client();
        let mut acked = Some(self.rig.store.access_answers_cursor().unwrap());
        wait_for_signal(run_pass(
            &Cingulate::new(&client),
            &self.rig.store,
            phone,
            &mut acked,
        ))
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn phone_fifth_filing_is_busy_while_four_replies_are_held() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    let barrier = Arc::new(Barrier::new(5));
    let gate = Arc::clone(&barrier);
    f.answer(FILINGS, Reply::Handler(Responder(Arc::new(move |params| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            let statement = params["vault_recovery_passkey"]["statement_b64url"].as_str().unwrap();
            let id = PhoneStatement::decode_for_any_computer(statement).unwrap().request_id;
            assert_eq!(params, json!({"kind":"vault_recovery_passkey", "vault_recovery_passkey":{"statement_b64url":statement}}));
            gate.wait().await;
            card_reply(&id)
        })
    }))));
    let calls = std::array::from_fn::<_, 4, _>(|_| {
        let filing = phone_test::new_filing(&phone);
        (
            phone_id(&filing),
            f.begin_phone_filing(filing, phone_test::deadline()),
        )
    });
    wait_until(|| f.requests(FILINGS).len() == 4).await;
    let computer = "fed-computer:0123456789abcdef0123456789abcdef";
    assert_eq!(
        phone
            .insert(
                "key".into(),
                computer,
                phone_test::ISSUE,
                phone_test::deadline()
            )
            .err(),
        Some(Refusal::Busy)
    );
    for (id, _) in &calls {
        assert_eq!(phone.status(id), Ok(Status::Pending));
    }
    assert!(f.requests(WITHDRAW).is_empty());
    wait_for_signal(barrier.wait()).await;
    for (id, call) in calls {
        assert_eq!(wait_for_signal(call).await.unwrap().unwrap().request_id, id);
        assert_eq!(phone.status(&id), Ok(Status::Pending));
    }
    assert_eq!(f.requests(FILINGS).len(), 4);
}

#[tokio::test(start_paused = true)]
async fn phone_filing_refusal_timeout_and_cancellation_drop_pending_entries() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    for mode in ["refused", "timeout", "cancelled"] {
        let filing = phone_test::new_filing(&phone);
        let (envelope, params) = phone_test::call_for(&filing.statement_b64url);
        let held = Held::new();
        f.answer(FILINGS, Reply::Hold(held.clone()));
        let deadline = Instant::now() + Duration::from_secs(10);
        let call = f.begin_phone_filing(filing, deadline);
        wait_for_signal(held.arrived()).await;
        assert_eq!(phone.status(&envelope.request_id), Ok(Status::Pending));
        match mode {
            "refused" => held.release(Reply::RouteRefusal("kind_unavailable".into())),
            "timeout" => tokio::time::advance(Duration::from_secs(10)).await,
            "cancelled" => call.abort(),
            _ => unreachable!(),
        }
        let result = wait_for_signal(call).await;
        if mode == "cancelled" {
            assert!(result.err().unwrap().is_cancelled());
        } else {
            assert_eq!(result.unwrap().err(), Some(Refusal::CardUnavailable));
        }
        assert_eq!(phone.status(&envelope.request_id), Err(Refusal::Unknown));
        assert_eq!(
            phone.claim(&envelope, params, phone_test::ISSUE).err(),
            Some(Refusal::Unknown)
        );
        if mode != "refused" {
            held.release(card_reply("late-card"));
        }
    }
    f.answer(ANSWERS, page(0, vec![]));
    assert!(!f.phone_pass(&phone).await);
    assert!(f.requests(WITHDRAW).is_empty());
}

#[tokio::test(start_paused = true)]
async fn phone_filing_cancellation_after_claim_keeps_sealing_and_replay_without_withdrawal() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    let filing = phone_test::new_filing(&phone);
    let statement = filing.statement_b64url.clone();
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let call = f.begin_phone_filing(filing, phone_test::deadline());
    wait_for_signal(held.arrived()).await;
    let guard = phone_test::start_claim(&phone, &statement);
    call.abort();
    assert!(wait_for_signal(call).await.err().unwrap().is_cancelled());
    held.release(card_reply("cancelled-card"));
    let (envelope, params) = phone_test::call_for(&statement);
    assert_eq!(phone.status(&envelope.request_id), Ok(Status::Sealing));
    assert_eq!(
        phone.claim(&envelope, params, i64::MAX).err(),
        Some(Refusal::InProgress)
    );
    guard.save(vec![42]);
    let (envelope, params) = phone_test::call_for(&statement);
    assert_eq!(phone.status(&envelope.request_id), Ok(Status::Sealed));
    assert!(
        matches!(phone.claim(&envelope, params, i64::MAX), Ok(recovery_passkey_phone::Claim::Replay(reply)) if reply == [42])
    );
    f.answer(ANSWERS, page(0, vec![]));
    assert!(!f.phone_pass(&phone).await);
    assert!(f.requests(WITHDRAW).is_empty());
}

#[tokio::test(start_paused = true)]
async fn phone_feed_kind_gate_keeps_crossed_statements_pending_and_commits_mixed_page() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    let (request, phone_statement) = f.file_phone(&phone, "phone").await;
    let access = f.seed(KEY, "api:access", wall_now_ms());
    f.rig
        .store
        .record_access_filing(&access.request_id, "access", wall_now_ms)
        .unwrap();
    f.answer(
        ANSWERS,
        page(
            1,
            vec![
                phone_decline("access", &access.statement_b64url),
                settled("phone", &phone_statement, "decline"),
            ],
        ),
    );
    assert!(f.phone_pass(&phone).await);
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 1);
    assert_eq!(f.card(KEY), card_state("pending", "open", Some("access")));
    assert_eq!(phone.status(&request.request_id), Ok(Status::Pending));

    let mut allow_phone = phone_decline("phone", &phone_statement);
    allow_phone["answered_choice_id"] = json!("allow");
    f.answer(ANSWERS, page(2, vec![allow_phone]));
    assert!(f.phone_pass(&phone).await);
    assert_eq!(phone.status(&request.request_id), Ok(Status::Pending));

    f.answer(
        ANSWERS,
        page(
            3,
            vec![
                phone_decline("phone", &phone_statement),
                settled("access", &access.statement_b64url, "decline"),
            ],
        ),
    );
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 3);
    assert_eq!(f.card(KEY), card_state("refused", "closed", Some("access")));
    assert_eq!(phone.status(&request.request_id), Ok(Status::Declined));
    assert!(f.requests(WITHDRAW).is_empty());
}

#[tokio::test(start_paused = true)]
async fn phone_feed_applies_only_valid_pages_before_attempting_cursor_commit() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    let (request, statement) = f.file_phone(&phone, "phone").await;
    let answer = phone_decline("phone", &statement);
    f.answer(
        ANSWERS,
        page(1, vec![answer.clone(), phone_decline("bad", "%not-base64")]),
    );
    let client = f.client();
    let cingulate = Cingulate::new(&client);
    let mut acked = Some(0);
    assert_eq!(
        wait_for_signal(read_feed(&cingulate, &f.rig.store, &phone, &mut acked)).await,
        None
    );
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 0);
    assert_eq!(phone.status(&request.request_id), Ok(Status::Pending));

    let held = Held::new();
    f.answer(ANSWERS, Reply::Hold(held.clone()));
    let feed = read_feed(&cingulate, &f.rig.store, &phone, &mut acked);
    tokio::pin!(feed);
    wait_for_signal(held.arrived_before(&mut feed)).await;
    f.rig
        .store
        .apply_access_answers_page(0, 1, true, &[], wall_now_ms)
        .unwrap();
    held.release(page(2, vec![answer.clone()]));
    assert_eq!(wait_for_signal(feed).await, None);
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 1);
    assert_eq!(phone.status(&request.request_id), Ok(Status::Declined));
    assert!(f.requests(ACK).is_empty());

    f.answer(ANSWERS, page(2, vec![answer]));
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(f.rig.store.access_answers_cursor().unwrap(), 2);
    assert_eq!(phone.status(&request.request_id), Ok(Status::Declined));
    assert!(f.requests(WITHDRAW).is_empty());
}

#[tokio::test(start_paused = true)]
async fn phone_feed_tombstone_matches_only_a_known_id_and_never_overwrites_a_claim() {
    let f = Fixture::new().await;
    let (phone, _) = phone_test::fixture();
    let filing = phone_test::new_filing(&phone);
    let id = phone_id(&filing);
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let call = f.begin_phone_filing(filing, phone_test::deadline());
    wait_for_signal(held.arrived()).await;
    f.answer(ANSWERS, page(1, vec![tombstone("pending")]));
    assert!(f.phone_pass(&phone).await);
    assert_eq!(phone.status(&id), Ok(Status::Pending));
    held.release(card_reply("pending"));
    wait_for_signal(call).await.unwrap().unwrap();

    let (claimed, statement) = f.file_phone(&phone, "claimed").await;
    let guard = phone_test::start_claim(&phone, &statement);
    let mut not_bodiless = tombstone("pending");
    not_bodiless["vault_recovery_passkey"] = json!({"statement_b64url":statement});
    f.answer(
        ANSWERS,
        page(
            2,
            vec![
                not_bodiless,
                phone_decline("claimed", &statement),
                tombstone("claimed"),
            ],
        ),
    );
    f.answer(WITHDRAW, card_reply("claimed"));
    assert!(f.phone_pass(&phone).await);
    assert_eq!(phone.status(&id), Ok(Status::Pending));
    assert_eq!(phone.status(&claimed.request_id), Ok(Status::Sealing));
    guard.save(vec![42]);

    f.answer(
        ANSWERS,
        page(
            3,
            vec![
                tombstone("pending"),
                phone_decline("claimed", &statement),
                tombstone("claimed"),
            ],
        ),
    );
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(phone.status(&id), Ok(Status::Expired));
    assert_eq!(phone.status(&claimed.request_id), Ok(Status::Sealed));
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"claimed"})]);
}

#[tokio::test(start_paused = true)]
async fn phone_pass_sends_and_retries_withdrawals_owed_by_status_deadline_and_eviction() {
    let f = Fixture::new().await;
    let (phone, time) = phone_test::fixture();
    let first = f.file_phone(&phone, "evicted").await.0;
    for id in ["second", "third", "fourth", "fifth"] {
        f.file_phone(&phone, id).await;
    }
    assert_eq!(
        phone.status(&first.request_id),
        Ok(Status::Failed("request_replaced"))
    );
    let sixth = f.file_phone(&phone, "sixth").await.0;
    time.store(600_000, SeqCst);
    assert_eq!(phone.status(&sixth.request_id), Ok(Status::Expired));
    assert!(f.requests(WITHDRAW).is_empty());

    f.answer(ANSWERS, page(0, vec![]));
    f.answer(
        WITHDRAW,
        Reply::Handler(Responder(Arc::new(move |params| {
            Box::pin(async move {
                match params["elicitation_id"].as_str().unwrap() {
                    "sixth" => card_reply("unconfirmed"),
                    id => card_reply(id),
                }
            })
        }))),
    );
    assert!(f.phone_pass(&phone).await);
    let withdrawals = f.requests(WITHDRAW);
    assert_eq!(withdrawals.len(), 6);
    for id in ["evicted", "second", "third", "fourth", "fifth", "sixth"] {
        assert!(withdrawals.contains(&json!({"elicitation_id":id})));
    }
    f.answer(WITHDRAW, card_reply("sixth"));
    assert!(!f.phone_pass(&phone).await);
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(
        &f.requests(WITHDRAW)[withdrawals.len()..],
        [json!({"elicitation_id":"sixth"})]
    );
}

#[tokio::test(start_paused = true)]
async fn phone_pass_withdraws_late_id_even_when_four_newer_finals_exist() {
    let f = Fixture::new().await;
    let (phone, time) = phone_test::fixture();
    let filing = phone_test::new_filing(&phone);
    let id = phone_id(&filing);
    let held = Held::new();
    f.answer(FILINGS, Reply::Hold(held.clone()));
    let call = f.begin_phone_filing(filing, phone_test::deadline());
    wait_for_signal(held.arrived()).await;
    time.store(600_000, SeqCst);
    assert_eq!(phone.status(&id), Ok(Status::Expired));
    f.answer(ANSWERS, page(0, vec![]));
    assert!(!f.phone_pass(&phone).await);
    for n in 1..=4 {
        let card = format!("newer-{n}");
        let (request, statement) = f.file_phone(&phone, &card).await;
        f.answer(ANSWERS, page(n, vec![phone_decline(&card, &statement)]));
        assert!(!f.phone_pass(&phone).await);
        assert_eq!(phone.status(&request.request_id), Ok(Status::Declined));
    }
    assert_eq!(phone.status(&id), Ok(Status::Expired));
    held.release(card_reply("late"));
    wait_for_signal(call).await.unwrap().unwrap();
    assert_eq!(phone.status(&id), Err(Refusal::Unknown));
    assert!(f.requests(WITHDRAW).is_empty());
    f.answer(ANSWERS, page(4, vec![]));
    f.answer(WITHDRAW, card_reply("late"));
    assert!(!f.phone_pass(&phone).await);
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"late"})]);
}

#[tokio::test(start_paused = true)]
async fn phone_pass_applies_deadline_without_a_status_poll() {
    let f = Fixture::new().await;
    let (phone, time) = phone_test::fixture();
    let (request, _) = f.file_phone(&phone, "card").await;
    f.answer(ANSWERS, page(0, vec![]));
    assert!(f.phone_pass(&phone).await);
    time.store(600_000, SeqCst);
    f.answer(WITHDRAW, card_reply("card"));
    assert!(!f.phone_pass(&phone).await);
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"card"})]);
    assert_eq!(phone.status(&request.request_id), Ok(Status::Expired));
}
