use super::*;
use subc_protocol::{
    scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
    Principal,
};

#[path = "desktop_fleet_local_samples.rs"]
pub(super) mod desktop_samples;

fn worker(scope: &str, epoch: u64) -> ScopeStamp {
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let mut attributes = ScopeAttributes::new();
    attributes.on_behalf_of_agent = Some("review-agent".into());
    ScopeStamp::new(owner.clone(), scope, epoch, ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(owner, "H", 1)))
        .with_parent_state(Some(ParentState::Linked))
        .with_attributes(attributes)
}

fn seed_site_login(f: &Fixture) {
    use credentials_core::{
        agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
        secret::Secret,
    };
    f.rig
        .store
        .secret_put_audited(
            &SecretPut {
                name: "review-login".into(),
                kind: "site_login".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: Some("https://x.test".into()),
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: BASE64_URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::SiteLogin {
                        username: Secret::new("alice".into()),
                        password: Secret::new("fixture-password".into()),
                        otpauth: None,
                    })
                    .expose(),
                ),
            },
            "fixture",
        )
        .unwrap();
}

#[tokio::test]
async fn fleet_secret_use_refuses_agentless_api_key_sudo_and_site_login_without_filing() {
    use credentials_core::agent_secret::SecretError;

    let mut t = Answers::new().await;
    seed_sudo(&t.f);
    seed_site_login(&t.f);
    let head = fleet_agent_card_head("H", 1);
    let worker = worker("W", 1);
    let cases = [
        ("api key", "aft", review_key_params(&worker, "scope")),
        ("sudo", "aft", sudo_params(&head, "printf fixture")),
        (
            "site login",
            "cerebellum",
            json!({"name":"review-login", "stamp":head, "target":{"origin":"https://x.test"}}),
        ),
    ];
    let call = |t: &Answers, caller: &str, params: &Value| {
        let crate::secret_use::UseAnswer::Reply(reply) = crate::secret_use::serve_on_machine(
            &t.f.rig.store,
            Some(MIGRATION_MACHINE),
            Some(&Principal::Reserved {
                module_id: caller.into(),
            }),
            params,
            || t.now,
        ) else {
            panic!("expected a secret.use reply");
        };
        reply
    };

    for (kind, caller, params) in &cases {
        let mut agentless = params.clone();
        agentless["stamp"]["attributes"] = json!({});
        let filings = t.filings();
        let audits = t.count("SELECT count(*) FROM audit_log");
        assert_eq!(
            call(&t, caller, &agentless),
            SecretError::NotFound.body(),
            "{kind}"
        );
        agentless["name"] = json!("absent");
        assert_eq!(
            call(&t, caller, &agentless),
            SecretError::NotFound.body(),
            "absent {kind}"
        );
        assert_eq!(t.count("SELECT count(*) FROM audit_log"), audits, "{kind}");
        assert_no_fleet_use_rows(&t.f.rig.db());
        t.pass().await;
        assert_eq!(t.filings(), filings, "{kind}");
    }

    // The API key worker has only on_behalf_of_agent, not agent_id.
    for (kind, caller, params) in &cases {
        let filings = t.filings();
        assert_eq!(
            call(&t, caller, params),
            json!({"status":"approval_required"}),
            "{kind}"
        );
        t.pass().await;
        assert_eq!(t.filings(), filings + 1, "{kind}");
    }
}

async fn settle_local(t: &mut Answers, body: &Value, duration: &str) -> Vec<u8> {
    let signed = envelope(body, duration, t.now, &t.fingerprint(), &t.device);
    // A local-only card is answered `allow`; its signed envelope names the duration.
    let choice = if body["kind"] == "secret_use" {
        "allow"
    } else {
        duration
    };
    t.feed(vec![local_answer(&card_id(body), choice, &signed)])
        .await;
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), t.now)
        .unwrap();
    signed.0
}

#[tokio::test]
async fn fleet_secret_use_refuses_agentless_aft_flow_stamp_before_diagnostics() {
    use credentials_core::agent_secret::SecretError;

    let mut t = Answers::new().await;
    let mut params = review_key_params(fleet_agent_card_head("H", 1), "scope");
    params["stamp"]["attributes"] = json!({
        "flow_id":"daily-fetch", "flow_version":7, "flow_install_id":"install-A",
        "flow_code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    });
    let events =
        "SELECT count(*) FROM auth_events WHERE kind='secret_use_refusal' AND principal_id='aft'";
    let before = t.count(events);
    let filings = t.filings();
    assert_eq!(
        fleet_use_reply(&t.f, &params, t.now),
        SecretError::NotFound.body()
    );
    assert_eq!(t.count(events), before, "refused before scope mapping");
    assert_no_fleet_use_rows(&t.f.rig.db());
    t.pass().await;
    assert_eq!(t.filings(), filings);
}

#[tokio::test]
async fn session_grant_serves_only_its_request_scope_and_epoch() {
    let mut t = Answers::new().await;
    let old = fleet_agent_card_head("H", 1);
    let body = t.file(&old, "agent_and_workers", t.now).await;
    settle_local(&mut t, &body, "session").await;
    assert_eq!(
        review_key_use(&t.f, &old, "agent_and_workers", t.now)["status"],
        "released"
    );
    let row: (String, i64) =
        t.f.rig
            .db()
            .query_row(
                "SELECT coverage, session_epoch FROM secret_grants WHERE duration='session'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert_eq!(row, ("scope".into(), 1));
    fleet_agent_card_use(&t.f, worker("W", 1), "scope", t.now);

    t.now += 1;
    let new = fleet_agent_card_head("H", 2);
    let next = t.file(&new, "scope", t.now).await;
    assert_ne!(card_id(&body), card_id(&next));
    let (id, _, _) = alternative(&next, 1);
    let signed = container(&next, 1, &t.device);
    t.feed(vec![grant_answer(&card_id(&next), &id, &signed)])
        .await;
    assert_eq!(t.deliver(&signed).await, (ResultState::Applied, None));
    assert_eq!(
        review_key_use(&t.f, fleet_agent_card_head("H", 3), "scope", t.now + 1)["status"],
        "released"
    );
}

#[tokio::test]
async fn fleet_secret_use_refuses_agentless_scope_even_with_a_live_local_grant() {
    use credentials_core::agent_secret::SecretError;

    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let mut agentless = head.clone();
    agentless.attributes.agent_id = None;
    for duration in ["once", "session"] {
        let card = t.file(&head, "scope", t.now).await;
        settle_local(&mut t, &card, duration).await;
        let filings = t.filings();
        let audits = t.count("SELECT count(*) FROM audit_log");
        assert_eq!(
            review_key_use(&t.f, &agentless, "scope", t.now),
            SecretError::NotFound.body()
        );
        assert_eq!(t.count("SELECT count(*) FROM audit_log"), audits);
        t.pass().await;
        assert_eq!(t.filings(), filings);
        assert_eq!(
            review_key_use(&t.f, &head, "scope", t.now)["status"],
            "released"
        );
        t.now += 1;
    }
}

#[tokio::test]
async fn scope_edit_and_revert_without_a_use_ends_session_and_unspent_once() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let session = t.file(&head, "scope", t.now).await;
    settle_local(&mut t, &session, "session").await;
    let worker = worker("W", 1);
    let once = t.file(&worker, "scope", t.now).await;
    settle_local(&mut t, &once, "once").await;
    assert_eq!(
        review_key_use(&t.f, &head, "scope", t.now)["status"],
        "released"
    );
    assert_eq!(
        t.count("SELECT count(*) FROM secret_grants WHERE duration='once' AND first_released=0"),
        1
    );

    // Both edits keep the secret incarnation and the callers' scope identities and epochs. At the end,
    // even the sealed scope bytes agree again, so a read-time comparison alone cannot end the grants.
    t.f.rig
        .db()
        .execute_batch(
            "BEGIN;
         UPDATE agent_secrets SET path_prefix='/repos/a' WHERE name='review-key';
         UPDATE agent_secrets SET path_prefix='/repos' WHERE name='review-key';
         COMMIT;",
        )
        .unwrap();
    for asking in [&head, &worker] {
        assert_eq!(
            review_key_use(&t.f, asking, "scope", t.now + 1)["status"],
            "approval_required"
        );
    }
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
}

#[tokio::test]
async fn fleet_local_session_refuses_a_surviving_row_with_another_destination() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let body = t.file(&head, "scope", t.now).await;
    settle_local(&mut t, &body, "session").await;
    assert_eq!(
        review_key_use(&t.f, &head, "scope", t.now)["status"],
        "released"
    );

    // Normal scope edits delete the grant through the destination trigger. Changing only the
    // grant's settlement destination simulates a surviving grant from an earlier destination.
    // The current secret, its incarnation, and the caller's scope and epoch are unchanged.
    let filed: Value = serde_json::from_slice(&statement(&body)).unwrap();
    let mut stale_destination = filed["use"].clone();
    stale_destination["path_prefix"] = json!("/repos/old");
    assert_eq!(
        t.f.rig
            .db()
            .execute(
                "UPDATE secret_grants SET settlement_destination=?1
          WHERE duration='session' AND settlement_destination=?2",
                [stale_destination.to_string(), filed["use"].to_string()],
            )
            .unwrap(),
        1
    );

    assert_eq!(
        review_key_use(&t.f, &head, "scope", t.now + 1)["status"],
        "approval_required"
    );
    assert_eq!(
        t.count("SELECT count(*) FROM secret_grants WHERE duration='session'"),
        1
    );
}

#[tokio::test]
async fn pairing_period_changes_void_answers_to_already_filed_cards() {
    let mut t = Answers::new().await;
    let head = fleet_agent_card_head("H", 1);
    let initial = t.file(&head, "scope", t.now).await;
    assert_eq!(
        t.count("SELECT registration_generation FROM secret_filed_request_generations"),
        0
    );
    t.keys_at(Some(1), 21);
    assert_eq!(
        t.count("SELECT registration_generation FROM fleet_counted_device_keys"),
        0
    );

    // A newer registration counts even if the vault never saw the key absent.
    let new_keys = t.keys_at(Some(22), 22);
    assert_eq!(
        t.count("SELECT registration_generation FROM fleet_counted_device_keys"),
        1
    );
    let signed = envelope(&initial, "once", t.now, &t.fingerprint(), &t.device);
    t.feed(vec![local_answer(&card_id(&initial), "once", &signed)])
        .await;
    t.f.rig
        .store
        .settle_fleet_card_answers(&new_keys, t.now)
        .unwrap();
    assert!(!t.card_active(&card_id(&initial)));
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);

    let next = t.file(&head, "scope", t.now + 1).await;
    assert_eq!(
        t.count("SELECT MAX(registration_generation) FROM secret_filed_request_generations"),
        1
    );
    t.keys_at(None, 23);
    assert_eq!(
        t.count("SELECT registration_generation FROM fleet_counted_device_keys"),
        2
    );
    let repaired = t.keys_at(Some(24), 24);
    assert_eq!(
        t.count("SELECT registration_generation FROM fleet_counted_device_keys"),
        3
    );
    let signed = envelope(&next, "once", t.now + 1, &t.fingerprint(), &t.device);
    t.feed(vec![local_answer(&card_id(&next), "once", &signed)])
        .await;
    t.f.rig
        .store
        .settle_fleet_card_answers(&repaired, t.now + 1)
        .unwrap();
    assert!(!t.card_active(&card_id(&next)));
    assert_eq!(t.count("SELECT count(*) FROM secret_grants"), 0);
}

async fn forwarded_statement() -> Vec<u8> {
    use credentials_core::{
        federation::{MemberGrantOperation, MemberGrantSelector},
        store::{ReleaseRequest, SealedRelease},
    };
    let f = Fixture::new().await;
    seed_review_key(&f);
    let issuer = format!("fed-computer:{MIGRATION_MACHINE}");
    f.rig
        .db()
        .execute(
            "INSERT INTO settings (name,value,updated_at_ms) VALUES ('federation.self_member',?1,0)
            ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            [&issuer],
        )
        .unwrap();
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    const PAIRING: &str = "fixture-pairing";
    f.rig
        .store
        .create_member_grant_audited(
            ASKER,
            MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None,
            PAIRING,
        )
        .unwrap();
    let params = review_key_params(fleet_agent_card_head("H", 1), "scope");
    let answer = crate::secret_use::serve_forwarded(
        &f.rig.store,
        credentials_core::agent_secret::SecretSender::Aft,
        &params,
        &ReleaseRequest {
            requester: ASKER,
            pairing_id: PAIRING,
            nonce: "0123456789abcdef0123456789abcdef",
            aad: b"fixture",
        },
        |_| -> Result<SealedRelease, ()> { panic!("a grantless request cannot release") },
        wall_now_ms,
    );
    let crate::secret_use::ForwardedUseAnswer::Reply(reply) = answer else {
        panic!("expected a forwarded approval request");
    };
    assert_eq!(reply["status"], "approval_required");
    let bytes = decoded(&reply["statement_b64url"]);
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(data["asking_member_id"], ASKER);
    assert_eq!(data["member_id"], issuer);
    assert_eq!(
        credentials_core::agent_secret::use_statement_mode(&data),
        Some(credentials_core::agent_secret::UseStatementMode::Forwarded)
    );
    bytes
}

fn sample(case: &str, statement: &[u8], envelope: Option<&[u8]>) -> Value {
    let data: Value = serde_json::from_slice(statement).unwrap();
    assert_eq!(serde_json::to_vec(&data).unwrap(), statement);
    if let Some(envelope) = envelope {
        let payload: ApprovalEnvelope = serde_json::from_slice(envelope).unwrap();
        assert_eq!(payload.canonical_bytes().unwrap(), envelope);
        assert_eq!(payload.items[0].statement_sha256, sha256_hex(statement));
        assert_eq!(
            payload.items[0].request_id,
            data["request_id"].as_str().unwrap()
        );
    }
    json!({"case":case, "statement_b64url":BASE64_URL_SAFE_NO_PAD.encode(statement),
        "envelope_b64url":envelope.map(|bytes| BASE64_URL_SAFE_NO_PAD.encode(bytes))})
}

fn sample_contract(sample: &Value) -> Value {
    let statement = decoded(&sample["statement_b64url"]);
    let mut data: Value = serde_json::from_slice(&statement).unwrap();
    data.as_object_mut().unwrap().remove("request_id").unwrap();
    data.as_object_mut()
        .unwrap()
        .remove("request_expires_at_ms")
        .unwrap();
    data["secret"]
        .as_object_mut()
        .unwrap()
        .remove("incarnation")
        .unwrap();
    let choice = sample["envelope_b64url"].as_str().map(|_| {
        let envelope: ApprovalEnvelope =
            serde_json::from_slice(&decoded(&sample["envelope_b64url"])).unwrap();
        assert_eq!(envelope.items[0].statement_sha256, sha256_hex(&statement));
        let duration_ms = envelope.grant_expires_at_ms - envelope.issued_at_ms;
        json!({"v":envelope.v,"duration":envelope.duration,"duration_ms":duration_ms})
    });
    json!([sample["case"], data, choice])
}

#[tokio::test]
async fn fleet_local_statement_samples_from_real_handlers() {
    let mut cases = vec![sample("forwarded-head", &forwarded_statement().await, None)];
    let mut t = Answers::new().await;
    seed_sudo(&t.f);
    let head = fleet_agent_card_head("H", 1);
    let worker = worker("W", 1);
    let bad_worker = crate::secret_use::serve_on_machine(
        &t.f.rig.store,
        Some(MIGRATION_MACHINE),
        Some(&Principal::Reserved {
            module_id: "aft".into(),
        }),
        &review_key_params(&worker, "agent_and_workers"),
        || t.now,
    );
    assert!(matches!(
        bad_worker,
        crate::secret_use::UseAnswer::InvalidParams
    ));
    for (case, call, duration, tag, duration_ms) in [
        (
            "fleet-head-once",
            review_key_params(&head, "scope"),
            "once",
            "ck-secret-use-statement/v4",
            600_000,
        ),
        (
            "fleet-worker-once",
            review_key_params(&worker, "scope"),
            "once",
            "ck-secret-use-statement/v4",
            600_000,
        ),
        (
            "fleet-head-session",
            review_key_params(&head, "agent_and_workers"),
            "session",
            "ck-secret-use-statement/v4",
            86_400_000,
        ),
        (
            "fleet-worker-session",
            review_key_params(&worker, "scope"),
            "session",
            "ck-secret-use-statement/v4",
            86_400_000,
        ),
        (
            "fleet-sudo-once",
            sudo_params(&head, "printf fixture"),
            "once",
            "ck-secret-local-use-statement/v2",
            600_000,
        ),
    ] {
        let filed = t.filings();
        assert_eq!(
            fleet_use_reply(&t.f, &call, t.now),
            json!({"status":"approval_required"})
        );
        t.pass().await;
        assert_eq!(t.filings(), filed + 1);
        let body = t.f.requests(FILINGS).pop().unwrap();
        let bytes = statement(&body);
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["v"], tag);
        assert_eq!(data["mode"], "fleet");
        assert_eq!(
            data["member_id"],
            format!("fed-computer:{MIGRATION_MACHINE}")
        );
        assert!(data.get("asking_member_id").is_none());
        assert_eq!(data["coverage"], "scope");
        if case.contains("worker") {
            assert_eq!(data["scope"]["kind"], "worker");
            assert_eq!(body["kind"], "secret_use");
        }
        let answer = settle_local(&mut t, &body, duration).await;
        let parsed: ApprovalEnvelope = serde_json::from_slice(&answer).unwrap();
        assert_eq!(
            parsed.grant_expires_at_ms,
            parsed.issued_at_ms + duration_ms
        );
        assert_eq!(fleet_use_reply(&t.f, &call, t.now)["status"], "released");
        if duration == "once" {
            assert_eq!(
                t.count("SELECT count(*) FROM secret_grants WHERE duration='once'"),
                0
            );
        }
        cases.push(sample(case, &bytes, Some(&answer)));
    }

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fleet-local-statements-v1.json");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&cases).unwrap() + "\n").unwrap();
    } else {
        let expected: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            cases.iter().map(sample_contract).collect::<Vec<_>>(),
            expected.iter().map(sample_contract).collect::<Vec<_>>()
        );
    }
}
