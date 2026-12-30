//! Readers-first samples recorded from the daemon's real handlers on a vault that uses fleet
//! permissions, for Approvals, the phone, Desktop and Automations to replay:
//! - `secret.approve` on the phone route: granted and refused `once` and `session` answers,
//!   a signature the vault rejects, and each envelope-wide refusal;
//! - answers read from the Approvals feed that grant or that the vault voids;
//! - every grant removal and secret delete call before and after the switch, with the
//!   revoke records the removals hand to Connected Devices for signing.
//!
//! `tests/fixtures/secret-fleet-readers-v1.1/README.md` describes each file.

use super::*;
use crate::{OP_ADMIN_OP, OP_OPERATOR_OP};
use credentials_core::fleet_record_guard::FleetKeyBook;
use subc_protocol::{
    scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
    FrameType, Principal,
};

/// The approving device's Connected Devices fingerprint, as `Answers::keys_at` lists it. The
/// phone route authenticates this device; the envelope names its consent key.
const ROUTE_FP: &str = "00000000000000000000000000000009";
/// The secret material `seed_review_key` stores. No sample may carry it.
const MATERIAL: &[u8] = b"fixture-service-key";

fn worker_of(head: &str, scope: &str) -> ScopeStamp {
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let mut attributes = ScopeAttributes::new();
    attributes.on_behalf_of_agent = Some("review-agent".into());
    ScopeStamp::new(owner.clone(), scope, 1, ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(owner, head, 1)))
        .with_parent_state(Some(ParentState::Linked))
        .with_attributes(attributes)
}

fn b64(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// A head scope acting for `agent`. A fleet grant follows its agent, and a decline cools
/// down the agent's cards, so cases that must not meet each other use their own agents.
fn head_for(agent: &str) -> ScopeStamp {
    ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        agent,
        1,
        ScopeKind::Head,
    )
    .with_attributes(ScopeAttributes::new().with_agent_id(Some(agent.into())))
}

/// A request this vault filed, as an envelope item names it.
struct Filed {
    request_id: String,
    statement: Vec<u8>,
}

impl Filed {
    fn card(body: &Value) -> Self {
        Self::statement(statement(body))
    }

    /// A forwarded `secret.use` reply carries its statement in `statement_b64url` itself.
    fn reply(reply: &Value) -> Self {
        Self::statement(decoded(&reply["statement_b64url"]))
    }

    fn statement(statement: Vec<u8>) -> Self {
        let request_id = serde_json::from_slice::<Value>(&statement).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        Self {
            request_id,
            statement,
        }
    }
}

/// `secret.approve` params for `filed`, naming `fingerprint` and signed by `key`.
fn approve_params(
    filed: &[&Filed],
    duration: &str,
    issued: i64,
    fingerprint: &str,
    key: &SigningKey,
) -> Value {
    let issued = u64::try_from(issued).unwrap();
    let bytes = ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: filed
            .iter()
            .map(|filed| ApprovalItem {
                request_id: filed.request_id.clone(),
                statement_sha256: sha256_hex(&filed.statement),
            })
            .collect(),
        decision: "allow".into(),
        duration: duration.into(),
        grant_expires_at_ms: issued
            + match duration {
                "once" => 600_000,
                "hour" => 3_600_000,
                _ => 86_400_000,
            },
        device_fingerprint: fingerprint.into(),
        issued_at_ms: issued,
    }
    .canonical_bytes()
    .unwrap();
    let signature: Signature = key.sign(&bytes);
    json!({"envelope_b64url":b64(&bytes), "signature_b64url":b64(signature.to_der().as_bytes())})
}

fn paired_devices() -> Value {
    json!({"devices":[{"class":"phone","fingerprint":ROUTE_FP,"pairing_id":"fixture-pairing"}]})
}

/// `method` on the phone's route, through the handler the route calls, with Connected
/// Devices answering the pairing.
async fn phone(store: &Arc<EncryptedStore>, method: &str, params: &Value) -> Value {
    let answer = crate::secret_phone::serve_with_lookup(
        Arc::clone(store),
        ROUTE_FP,
        Some("production"),
        method,
        params,
        tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
        async { Some(paired_devices()) },
    )
    .await;
    let crate::secret_phone::PhoneAnswer::Reply(reply) = answer else {
        panic!("{method}: expected a phone reply");
    };
    reply
}

/// `method` on the local Desktop's operator route; returns the reply's `result`.
async fn desktop(f: &Fixture, method: &str, params: Value) -> Value {
    let frame = f.rig.request(method, params).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{method}");
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

/// A signed admin op on the local operator's route, as the `ck auth` terminal sends it;
/// returns the reply's `result`. The sample records the op body, not its one-time MAC.
async fn admin(f: &Fixture, op: &Value) -> Value {
    let params = f.rig.signed_admin_params(op).await;
    let frame = f.rig.request(OP_ADMIN_OP, params).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{op}");
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

fn call(method: &str, params: &Value, reply: &Value) -> Value {
    json!({"method":method, "params":params, "reply":reply})
}

fn refused(filed: &[&Filed], code: &str) -> Value {
    let results: Vec<Value> = filed
        .iter()
        .map(|filed| json!({"request_id":filed.request_id, "outcome":"refused", "code":code}))
        .collect();
    json!({ "results": results })
}

fn granted(filed: &[&Filed]) -> Value {
    let results: Vec<Value> = filed
        .iter()
        .map(|filed| json!({"request_id":filed.request_id, "outcome":"granted"}))
        .collect();
    json!({ "results": results })
}

impl Answers {
    /// A key book holding the approving device and `second`, both counting since `since`.
    fn keys_with_second(&self, second: &SigningKey, since: u64, observed: u64) -> FleetKeyBook {
        let device = |fingerprint: &str, pairing: &str, key: &SigningKey| DeviceObservation {
            device_fingerprint: fingerprint.into(),
            pairing_id: pairing.into(),
            approval_key_fingerprint: sha256_hex(&public_key(key)),
            approval_public_key: Some(public_key(key)),
            fleet_records: true,
            fleet_since_ms: since,
        };
        KeyBookSnapshot {
            devices: DeviceSnapshot {
                devices: vec![
                    device(ROUTE_FP, "fixture-pairing", &self.device),
                    device("0000000000000000000000000000000b", "second-pairing", second),
                ],
                own_apps: Vec::new(),
                self_app: None,
                removed_from_account: false,
                left_out: Default::default(),
            },
            paired_boxes: Default::default(),
            peer_versions: vec![],
            observed_at_ms: observed,
        }
        .reconcile(&self.f.rig.store, &self.guard)
        .unwrap()
    }

    async fn approve(&self, params: &Value) -> Value {
        phone(&self.f.rig.store, "secret.approve", params).await
    }

    /// Statements and envelope checks name this vault by its federation member id.
    fn set_self_member(&self) {
        self.f
            .rig
            .store
            .set_federation_self_member_audited(
                SAMPLE_MEMBER,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
    }

    fn sample_review_use(&self, stamp: impl serde::Serialize, at: i64) -> Value {
        self.use_reply(&review_key_params(stamp, "scope"), at)
    }

    /// A `secret.use` reply for a call made before the switch: the vault forwards for
    /// the length of the call, and the statement it issues stays filed afterwards.
    fn forwarded_use(&self, stamp: impl serde::Serialize) -> Value {
        let set_mode = |mode: &str| {
            self.f
                .rig
                .db()
                .execute("UPDATE secret_permission_state SET mode = ?1", [mode])
                .unwrap()
        };
        set_mode("forwarded");
        let reply = self.sample_review_use(stamp, self.now);
        set_mode("fleet");
        assert_eq!(reply["status"], "approval_required", "{reply}");
        reply
    }
}

fn approve_case(case: &str, statements: &[&Filed], params: &Value, reply: &Value) -> Value {
    let statements: Vec<String> = statements
        .iter()
        .map(|filed| b64(&filed.statement))
        .collect();
    json!({"case":case, "statements_b64url":statements,
        "call":call("secret.approve", params, reply)})
}

/// `secret.approve` answers on the phone's route, each answering statements the vault filed
/// through its real `secret.use` handler and card filing pass.
#[tokio::test]
async fn secret_approve_reader_samples_from_real_handlers() {
    let mut t = Answers::with_machine(SAMPLE_MACHINE).await;
    t.set_self_member();
    seed_sudo(&t.f);
    let fp = t.fingerprint();
    let mut cases = Vec::new();

    // A worker's local-only card answered `once`.
    let worker = worker_of("H", "W1");
    let filed = Filed::card(&t.file(&worker, "scope", t.now).await);
    let params = approve_params(&[&filed], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, granted(&[&filed]));
    assert_eq!(t.sample_review_use(&worker, t.now)["status"], "released");
    cases.push(approve_case("once-granted", &[&filed], &params, &reply));

    // A head's card answered with its local choice `session`.
    let head = fleet_agent_card_head("H2", 1);
    let filed = Filed::card(&t.file(&head, "scope", t.now).await);
    let params = approve_params(&[&filed], "session", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, granted(&[&filed]));
    assert_eq!(t.sample_review_use(&head, t.now)["status"], "released");
    cases.push(approve_case("session-granted", &[&filed], &params, &reply));

    // A well-formed signature the vault rejects: the envelope names the paired device, but
    // another key signed it.
    let worker = worker_of("H", "W3");
    let filed = Filed::card(&t.file(&worker, "scope", t.now).await);
    let params = approve_params(&[&filed], "once", t.now, &fp, &device_key(77));
    let reply = t.approve(&params).await;
    assert_eq!(reply["error"]["code"], "approval_invalid", "{reply}");
    assert_eq!(
        t.sample_review_use(&worker, t.now)["status"],
        "approval_required"
    );
    cases.push(approve_case(
        "once-refused-signature",
        &[&filed],
        &params,
        &reply,
    ));

    // A local program is granted only `once`.
    let sudo = sudo_params(fleet_agent_card_head("H4", 1), "printf fixture");
    assert_eq!(t.use_reply(&sudo, t.now)["status"], "approval_required");
    t.pass().await;
    let program = Filed::card(&t.f.requests(FILINGS).pop().unwrap());
    let params = approve_params(&[&program], "session", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&program], "mode_unsupported"));
    cases.push(approve_case(
        "session-refused-local-program",
        &[&program],
        &params,
        &reply,
    ));
    // `hour` exists only as a signed fleet record.
    let filed = Filed::card(&t.file(fleet_agent_card_head("H5", 1), "scope", t.now).await);
    let params = approve_params(&[&filed], "hour", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed], "mode_unsupported"));
    cases.push(approve_case("hour-refused", &[&filed], &params, &reply));

    // An item naming a request this vault never filed.
    let elsewhere = Filed {
        request_id: "01HF7YAT000000000000000009".into(),
        statement: filed.statement.clone(),
    };
    let params = approve_params(&[&elsewhere], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&elsewhere], "wrong_computer"));
    cases.push(approve_case(
        "wrong_computer",
        &[&elsewhere],
        &params,
        &reply,
    ));

    // A mode switch during review: the statement was issued while the vault forwarded and
    // is answered after the switch.
    let forwarded = Filed::reply(&t.forwarded_use(fleet_agent_card_head("H6", 1)));
    let params = approve_params(&[&forwarded], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&forwarded], "mode_changed"));
    cases.push(approve_case("mode_changed", &[&forwarded], &params, &reply));

    // A second device counts, then its removal is read before the next card is filed.
    let second = device_key(79);
    t.keys_with_second(&second, 1, 25);
    t.keys_at(Some(1), 26);

    // Statements of both modes in one envelope.
    let forwarded = Filed::reply(&t.forwarded_use(fleet_agent_card_head("H7", 1)));
    let worker = worker_of("H", "W7");
    let filed = Filed::card(&t.file(&worker, "scope", t.now).await);
    let params = approve_params(&[&filed, &forwarded], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed, &forwarded], "mixed_mode"));
    cases.push(approve_case(
        "mixed_mode",
        &[&filed, &forwarded],
        &params,
        &reply,
    ));

    // A consent key the fleet key book does not know.
    let unknown = device_key(78);
    let params = approve_params(
        &[&filed],
        "once",
        t.now,
        &sha256_hex(&public_key(&unknown)),
        &unknown,
    );
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed], "approval_key_unknown"));
    cases.push(approve_case(
        "approval_key_unknown",
        &[&filed],
        &params,
        &reply,
    ));

    // The removed device counts again after the card was filed, so no generation is on file
    // for it. A device counted for the first time here would be accepted instead.
    t.keys_with_second(&second, 27, 30);
    let params = approve_params(
        &[&filed],
        "once",
        t.now,
        &sha256_hex(&public_key(&second)),
        &second,
    );
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed], "pairing_revoked"));
    cases.push(approve_case(
        "pairing_revoked-no-generation",
        &[&filed],
        &params,
        &reply,
    ));

    // The approving device re-paired under the same fingerprint after the card was filed.
    let worker = worker_of("H", "W8");
    let filed = Filed::card(&t.file(&worker, "scope", t.now).await);
    t.keys_at(Some(31), 31);
    let params = approve_params(&[&filed], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed], "pairing_revoked"));
    cases.push(approve_case(
        "pairing_revoked-re-paired",
        &[&filed],
        &params,
        &reply,
    ));

    // The approving device's pairing was removed after the card was filed.
    let worker = worker_of("H", "W9");
    let filed = Filed::card(&t.file(&worker, "scope", t.now).await);
    t.keys_at(None, 32);
    let params = approve_params(&[&filed], "once", t.now, &fp, &t.device);
    let reply = t.approve(&params).await;
    assert_eq!(reply, refused(&[&filed], "pairing_revoked"));
    cases.push(approve_case(
        "pairing_revoked-removed",
        &[&filed],
        &params,
        &reply,
    ));
    assert_eq!(
        t.sample_review_use(&worker, t.now)["status"],
        "approval_required"
    );

    crate::secret_fleet_samples::pin("approve-envelopes.json", &Value::Array(cases), &[MATERIAL]);
}

fn feed_case(case: &str, card: &Value, answer: &Value, after: Value) -> Value {
    json!({"case":case, "card":card, "answer":answer, "after":after})
}

impl Answers {
    /// What a reader sees after the vault read `answer` from the feed and settled it: the
    /// next `secret.use` status, whether the card is still open, and whether that call
    /// filed a fresh card.
    async fn after_answer(&mut self, stamp: &impl serde::Serialize, card: &str) -> Value {
        self.f
            .rig
            .store
            .settle_fleet_card_answers(&self.keys(), self.now)
            .unwrap();
        let open = self.card_active(card);
        let filed = self.filings();
        let used = self.sample_review_use(stamp, self.now + 1);
        self.pass().await;
        let used = used.get("status").unwrap_or(&used["error"]["code"]);
        json!({"card_open":open, "use":used, "fresh_card":self.filings() > filed})
    }
}

/// Answers read from the Approvals feed: a record-backed choice, the local choices `once`
/// and `session`, a decline, and answers the vault voids.
#[tokio::test]
async fn approvals_feed_answer_reader_samples_from_real_handlers() {
    let mut t = Answers::with_machine(SAMPLE_MACHINE).await;
    t.set_self_member();
    let fp = t.fingerprint();
    let mut cases = Vec::new();

    // A worker's local-only card is answered `allow`; its envelope names `once`.
    let worker = worker_of("H", "W2");
    let body = t.file(&worker, "scope", t.now).await;
    let signed = envelope(&body, "once", t.now, &fp, &t.device);
    let answer = local_answer(&card_id(&body), "allow", &signed);
    t.feed(vec![answer.clone()]).await;
    let after = t.after_answer(&worker, &card_id(&body)).await;
    assert_eq!(after["use"], "released");
    cases.push(feed_case("once-choice", &body, &answer, after));

    let head = fleet_agent_card_head("H3", 1);
    let body = t.file(&head, "scope", t.now).await;
    let (_, record, _) = alternative(&body, 0);
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_distinct_computer_ids(
        &decoded(&body["grant"]["local_statement_b64url"]),
        &record["computers"][0],
    );
    let signed = envelope(&body, "session", t.now, &fp, &t.device);
    let answer = local_answer(&card_id(&body), "session", &signed);
    t.feed(vec![answer.clone()]).await;
    let after = t.after_answer(&head, &card_id(&body)).await;
    assert_eq!(after["use"], "released");
    cases.push(feed_case("session-choice", &body, &answer, after));

    // The vault rejects a well-formed signature: the answer is void and a fresh card is
    // filed, while Approvals keeps the old card answered.
    let head = fleet_agent_card_head("H4", 1);
    let body = t.file(&head, "scope", t.now).await;
    let forged = envelope(&body, "once", t.now, &fp, &device_key(77));
    let answer = local_answer(&card_id(&body), "once", &forged);
    t.feed(vec![answer.clone()]).await;
    let after = t.after_answer(&head, &card_id(&body)).await;
    assert_eq!(
        after,
        json!({"card_open":false, "use":"approval_required", "fresh_card":true})
    );
    cases.push(feed_case("once-refused-signature", &body, &answer, after));

    // A validly signed `once` envelope for a `session` choice grants nothing.
    let head = fleet_agent_card_head("H5", 1);
    let body = t.file(&head, "scope", t.now).await;
    let signed = envelope(&body, "once", t.now, &fp, &t.device);
    let answer = local_answer(&card_id(&body), "session", &signed);
    t.feed(vec![answer.clone()]).await;
    let after = t.after_answer(&head, &card_id(&body)).await;
    assert_eq!(after["use"], "approval_required");
    cases.push(feed_case(
        "session-refused-envelope-mismatch",
        &body,
        &answer,
        after,
    ));

    // A decline signs nothing, and the same call files no card for 60 seconds.
    let head = fleet_agent_card_head("H6", 1);
    let body = t.file(&head, "scope", t.now).await;
    let answer = json!({"kind":"grant", "state":"answered", "elicitation_id":card_id(&body),
        "answered_choice_id":"decline"});
    t.feed(vec![answer.clone()]).await;
    let after = t.after_answer(&head, &card_id(&body)).await;
    assert_eq!(
        after,
        json!({"card_open":false, "use":"pending_limit", "fresh_card":false})
    );
    cases.push(feed_case("decline", &body, &answer, after));

    // A record-backed choice applies once the guard accepts its container.
    let head = head_for("record-agent");
    let body = t.file(&head, "scope", t.now).await;
    let (id, _, _) = alternative(&body, 0);
    let signed = container(&body, 0, &t.device);
    let answer = grant_answer(&card_id(&body), &id, &signed);
    t.feed(vec![answer.clone()]).await;
    assert_eq!(t.deliver(&signed).await, (ResultState::Applied, None));
    let after = t.after_answer(&head, &card_id(&body)).await;
    assert_eq!(after["use"], "released");
    cases.push(feed_case("record-choice", &body, &answer, after));

    crate::secret_fleet_samples::pin("card-answers.json", &Value::Array(cases), &[MATERIAL]);
}

/// The names the delete calls remove, one per call.
const DELETED: [&str; 3] = ["delete-phone", "delete-desktop", "delete-operator"];
/// Local grant ids on the vaults that have not switched, one per removal call.
const LOCAL_GRANTS: [&str; 3] = [
    "01HF7YAT000000000000000001",
    "01HF7YAT000000000000000002",
    "01HF7YAT000000000000000003",
];
/// The phone's per-vault key from `secret.phone_keys_register`, which signs deletes.
fn phone_key() -> SigningKey {
    device_key(21)
}

/// A vault ready for the removal and delete calls: its member id, the secrets each delete
/// names, and the phone's registered key. `home` names another computer as the secrets
/// home; `None` is a single computer.
async fn removal_vault(f: &Fixture, home: Option<&str>) {
    use crate::operator_confirmation::{confirmed, StandIn};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    StandIn::attach(&f.rig.admin, Ok(confirmed()), None);
    f.rig
        .store
        .set_federation_self_member_audited(
            SAMPLE_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    for name in DELETED {
        f.rig
            .store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: name.into(),
                    kind: "agent_api_key".into(),
                    host: Some("x.test".into()),
                    path_prefix: None,
                    location: Some("authorization_bearer".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: b64(deposit_plaintext(&SecretMaterial::ApiKey(
                        credentials_core::secret::Secret::new(MATERIAL.to_vec()),
                    ))
                    .expose()),
                },
                "fixture",
            )
            .unwrap();
    }
    let point = phone_key().verifying_key().to_encoded_point(false);
    let approval_pub: String = point
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let register = json!({"deposit_pub":"10".repeat(32), "approval_pub":approval_pub});
    assert_eq!(
        phone(&f.rig.store, "secret.phone_keys_register", &register).await,
        json!({"status":"stored"})
    );
    // The home setting is written directly: the operator command refuses a vault that still
    // holds secrets, and the secret sync leaves a copy of every secret on every computer.
    if let Some(home) = home {
        f.rig
            .db()
            .execute(
                "INSERT OR REPLACE INTO settings (name,value,updated_at_ms)
                 VALUES ('secrets.home_member',?1,0)",
                [home],
            )
            .unwrap();
    }
}

/// Local permanent grants on `review-key`, as a vault that has not switched keeps them.
fn local_grants(f: &Fixture) {
    for id in LOCAL_GRANTS {
        f.rig
            .db()
            .execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,
                     scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id)
                 SELECT ?1,name,incarnation,'reserved:prefrontal','head',?1,'scope','permanent',0,1,?2,
                        'review-agent'
                 FROM agent_secrets WHERE name='review-key'",
                [id, &"00".repeat(32)],
            )
            .unwrap();
    }
}

/// The first `id` member of a permission row in a `permissions.list` reply.
fn permission_id(listed: &Value) -> Option<String> {
    match listed {
        Value::Object(map) => map
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| map.values().find_map(permission_id)),
        Value::Array(items) => items.iter().find_map(permission_id),
        _ => None,
    }
}

/// A signed or unsigned delete envelope answering a delete statement.
fn delete_envelope(request: &Value, fingerprint: &str) -> Vec<u8> {
    let statement = decoded(&request["statement_b64url"]);
    let issued = u64::try_from(wall_now_ms()).unwrap();
    ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id: request["request_id"].as_str().unwrap().into(),
            statement_sha256: sha256_hex(&statement),
        }],
        decision: "delete".into(),
        duration: "none".into(),
        grant_expires_at_ms: request["expires_at_ms"].as_u64().unwrap(),
        device_fingerprint: fingerprint.into(),
        issued_at_ms: issued,
    }
    .canonical_bytes()
    .unwrap()
}

/// Every grant removal and secret delete call once, on one vault. `grants` names the
/// grant each removal call removes.
async fn removal_calls(f: &Fixture, grants: &[String; 3]) -> Vec<Value> {
    let mut calls = Vec::new();
    let params = json!({"grant_id":grants[0]});
    let reply = phone(&f.rig.store, "secret.revoke_grant", &params).await;
    calls.push(
        json!({"call":"phone-revoke", "steps":[call("secret.revoke_grant", &params, &reply)]}),
    );

    let params = json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":grants[1]});
    let reply = desktop(f, OP_OPERATOR_OP, params.clone()).await;
    calls.push(json!({"call":"admin.secret_revoke_grant", "steps":[call(OP_OPERATOR_OP, &params, &reply)]}));

    // `permissions.revoke` names a permission row as `permissions.list` lists it. The local
    // operator sends both as signed admin ops, as `ck auth permissions` does.
    let list = json!({"op":"permissions.list","v":1});
    let mut listed = admin(f, &list).await;
    crate::test_support::project_legacy_permissions(&mut listed);
    let mut steps = vec![call(OP_ADMIN_OP, &list, &listed)];
    let id = permission_id(&listed).unwrap_or_else(|| grants[2].clone());
    let params = json!({"op":"permissions.revoke","v":1,"id":id});
    let reply = admin(f, &params).await;
    steps.push(call(OP_ADMIN_OP, &params, &reply));
    calls.push(json!({"call":"permissions.revoke", "steps":steps}));

    // The phone's delete: a statement, then the envelope signed with its per-vault key.
    let params = json!({"name":DELETED[0]});
    let request = phone(&f.rig.store, crate::secret_phone::DELETE_OP, &params).await;
    let mut steps = vec![call(crate::secret_phone::DELETE_OP, &params, &request)];
    if request.get("statement_b64url").is_some() {
        let bytes = delete_envelope(&request, ROUTE_FP);
        let signature: Signature = phone_key().sign(&bytes);
        let params = json!({"envelope_b64url":b64(&bytes),
            "signature_b64url":b64(signature.to_der().as_bytes())});
        let reply = phone(&f.rig.store, crate::secret_phone::DELETE_OP, &params).await;
        steps.push(call(crate::secret_phone::DELETE_OP, &params, &reply));
    }
    calls.push(json!({"call":"phone-delete", "steps":steps}));

    // The Desktop's Secrets-page delete: the same statement, committed unsigned by the
    // vault's own trusted Desktop after the person confirms.
    let computer = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
    let params = json!({"name":DELETED[1]});
    let request = desktop(f, crate::secret_phone::DELETE_OP, params.clone()).await;
    let mut steps = vec![call(crate::secret_phone::DELETE_OP, &params, &request)];
    if request.get("statement_b64url").is_some() {
        let params = json!({"envelope_b64url":b64(&delete_envelope(&request, computer))});
        let reply = desktop(f, crate::secret_phone::DELETE_OP, params.clone()).await;
        steps.push(call(crate::secret_phone::DELETE_OP, &params, &reply));
    }
    calls.push(json!({"call":"desktop-delete", "steps":steps}));

    let params = json!({"op":"admin.secret_delete","v":2,"name":DELETED[2]});
    let reply = admin(f, &params).await;
    calls.push(json!({"call":"admin.secret_delete", "steps":[call(OP_ADMIN_OP, &params, &reply)]}));
    calls
}

fn secret_names(f: &Fixture) -> Vec<String> {
    let db = f.rig.db();
    let mut query = db
        .prepare("SELECT name FROM agent_secrets ORDER BY name")
        .unwrap();
    let names = query
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<String>, _>>()
        .unwrap();
    names
}

/// Each grant removal and secret delete call's replies before the switch, on a single
/// computer and on a vault whose secrets home is another computer, and after the switch,
/// with the revoke records the removals queue for Connected Devices to sign.
#[tokio::test]
async fn removal_and_delete_reader_samples_from_real_handlers() {
    let local: [String; 3] = LOCAL_GRANTS.map(str::to_owned);
    let mut vaults = Vec::new();

    let f = Fixture::new().await;
    seed_review_key(&f);
    removal_vault(&f, None).await;
    local_grants(&f);
    let calls = removal_calls(&f, &local).await;
    for removal in &calls[..3] {
        let reply = &removal["steps"].as_array().unwrap().last().unwrap()["reply"];
        assert_eq!(reply, &json!({"outcome":"revoked"}), "{removal}");
    }
    assert_eq!(
        secret_names(&f),
        ["review-key"],
        "{}",
        Value::Array(calls.clone())
    );
    assert_eq!(
        f.rig
            .db()
            .query_row("SELECT count(*) FROM secret_grants", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    vaults.push(json!({"vault":"forwarded-single-computer", "calls":calls}));

    let f = Fixture::new().await;
    seed_review_key(&f);
    removal_vault(&f, Some(HOME)).await;
    local_grants(&f);
    let calls = removal_calls(&f, &local).await;
    for removal in &calls {
        let call = removal["call"].as_str().unwrap();
        let reply = &removal["steps"][0]["reply"];
        if call.starts_with("phone-") || call.starts_with("desktop-") {
            assert_eq!(reply["error"]["code"], "secret_home_elsewhere", "{removal}");
        }
    }
    vaults.push(json!({"vault":"forwarded-not-home", "calls":calls}));

    // After the switch, on a vault that was not the home: three fleet grants applied from
    // record-backed card answers, one per removal call.
    let mut t = Answers::with_machine(SAMPLE_MACHINE).await;
    removal_vault(&t.f, Some(HOME)).await;
    let mut fleet: Vec<String> = Vec::new();
    // A fleet grant follows its agent, so each removal's grant belongs to its own agent.
    for agent in ["agent-one", "agent-two", "agent-three"] {
        let body = t.file(head_for(agent), "scope", t.now).await;
        let (id, _, _) = alternative(&body, 0);
        let signed = container(&body, 0, &t.device);
        t.feed(vec![grant_answer(&card_id(&body), &id, &signed)])
            .await;
        assert_eq!(t.deliver(&signed).await, (ResultState::Applied, None));
        fleet.push(id);
    }
    let grants: [String; 3] = fleet.try_into().unwrap();
    let calls = removal_calls(&t.f, &grants).await;
    for removal in &calls[..3] {
        let reply = &removal["steps"].as_array().unwrap().last().unwrap()["reply"];
        assert_eq!(reply, &json!({"outcome":"revoked"}), "{removal}");
    }
    // The switched vault lists its remaining fleet grant as a `fleet:` row, and the
    // `permissions.revoke` call names that row.
    let revoked_row = calls[2]["steps"][1]["params"]["id"].as_str().unwrap();
    assert!(revoked_row.starts_with("fleet:"), "{}", calls[2]);
    assert_eq!(
        secret_names(&t.f),
        ["review-key"],
        "{}",
        Value::Array(calls.clone())
    );

    // The removals wait as revoke records for Connected Devices to sign and deliver.
    let store = &t.f.rig.store;
    store.prepare_local_fleet_revokes(SAMPLE_MACHINE).unwrap();
    let mut records = Vec::new();
    let mut after = String::new();
    while let Some(pending) = store
        .next_local_fleet_revoke(SAMPLE_MACHINE, &after)
        .unwrap()
    {
        records.push(json!({"record_id":pending.record_id, "record_b64url":b64(&pending.record)}));
        after = pending.record_id;
    }
    assert_eq!(records.len(), 3);
    for record in &records {
        let decoded: Value = serde_json::from_slice(&decoded(&record["record_b64url"])).unwrap();
        assert_eq!(decoded["computers"], json!([SAMPLE_MACHINE]), "{decoded}");
    }
    let revoke: Value = serde_json::from_slice(&decoded(&records[0]["record_b64url"])).unwrap();
    assert_distinct_computer_ids(
        &decoded(&calls[3]["steps"][0]["reply"]["statement_b64url"]),
        &revoke["computers"][0],
    );
    vaults.push(json!({"vault":"fleet-not-home", "calls":calls, "revoke_records":records}));

    crate::secret_fleet_samples::pin("removals.json", &Value::Array(vaults), &[MATERIAL]);
}
