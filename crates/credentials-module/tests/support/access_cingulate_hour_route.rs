use super::*;
use crate::{
    grant_revoke_wait::Deadline, secret_call_route::serve_secret_call, secret_use::UseAnswer,
};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    Principal,
};

const FEATURE_QUERY: [&str; 5] = [
    "grant-card",
    "grant-card-secrets",
    "grant-card-alternatives",
    "secret-use-envelope",
    "grant-hour",
];

fn provider(state: &str, hour: bool, baseline: bool) -> Value {
    let mut caps = FLEET_AGENT_CARD_CAPABILITIES.to_vec();
    if !baseline {
        caps.pop();
    }
    caps.extend(hour.then_some("grant-hour/v1"));
    let mut entry = fleet_agent_catalog(&caps).remove(0);
    entry["state"] = json!(state);
    entry
}

async fn vault() -> Fixture {
    let f = Fixture::on_machine(MIGRATION_MACHINE).await;
    fleet_agent_card_seed(&f);
    f.stand
        .set_catalog_modules(vec![provider("running", true, true)]);
    f.answer(APP_FEATURES, apps(&[("phone", &[])]));
    f
}

async fn use_secret(f: &Fixture, sender: &str, params: &Value) -> Value {
    use_secret_on(&f.rig, sender, params).await
}

async fn use_secret_on(rig: &Rig, sender: &str, params: &Value) -> Value {
    let answer = Box::pin(serve_secret_call(
        &rig.surface,
        &rig.admin,
        Some(&Principal::Reserved {
            module_id: sender.into(),
        }),
        "secret.use",
        params,
    ))
    .await
    .unwrap();
    let UseAnswer::Reply(reply) = answer else {
        panic!("expected a secret.use reply");
    };
    reply
}

fn key_params(chat: &str) -> Value {
    review_key_params(fleet_agent_card_head(chat, 1), "scope")
}

fn saved_card(f: &Fixture, reply: &Value) -> Value {
    waits_for_card(f, reply);
    let bytes: Vec<u8> = f
        .rig
        .db()
        .query_row(
            "SELECT request_body FROM secret_agent_cards WHERE request_id=?1",
            [reply["request_id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn assert_mode(f: &Fixture, reply: &Value, hour: bool) {
    let grant = saved_card(f, reply)["grant"].clone();
    assert_eq!(grant["hour"].is_object(), hour, "{grant}");
    let alternatives = grant["alternatives"].as_array().unwrap();
    let first = decoded_card_field(&alternatives[0]["record_b64url"]);
    let payload = decoded_card_field(&alternatives[0]["payload_b64url"]);
    let issued = first["issued_at_ms"].as_i64().unwrap();
    if hour {
        assert_eq!(grant["hour"]["from"], first["id"]);
        assert!(payload["expires_at_ms"].is_null());
    } else {
        assert_eq!(payload["expires_at_ms"], issued + 3_600_000);
    }
    let duration = if hour { 86_400_000 } else { 600_000 };
    assert_eq!(reply["expires_at_ms"].as_i64().unwrap() - issued, duration);
    assert_eq!(grant["local_choices"], json!(["once", "session"]));
}

fn assert_asked(f: &Fixture, before: usize, calls: usize) {
    let requests = f.requests(APP_FEATURES);
    assert_eq!(requests.len(), before + calls);
    for request in &requests[before..] {
        assert_eq!(*request, json!({"features": FEATURE_QUERY}));
    }
}

#[tokio::test]
async fn creation_requires_every_reader_and_a_unique_running_provider() {
    let f = vault().await;
    let ready = vec![provider("running", true, true)];
    let good = || apps(&[("phone", &[]), ("desktop", &[])]);
    f.stand.set_catalog_complete(Some(true));
    let cases = [
        ("ready", ready.clone(), good(), true),
        ("zero readers", ready.clone(), apps(&[]), false),
        (
            "one old app",
            ready.clone(),
            apps(&[("phone", &[]), ("desktop", &["grant-hour"])]),
            false,
        ),
        (
            "no feature list",
            ready.clone(),
            apps(&[("phone", &[]), ("desktop", &FEATURE_QUERY)]),
            false,
        ),
        (
            "missing lacks",
            ready.clone(),
            Reply::Ok(json!({"apps":[{"lacks":[]}, {}]})),
            false,
        ),
        (
            "malformed lacks",
            ready.clone(),
            Reply::Ok(json!({"apps":[{"lacks":""}]})),
            false,
        ),
        (
            "non-string lack",
            ready.clone(),
            Reply::Ok(json!({"apps":[{"lacks":[1]}]})),
            false,
        ),
        (
            "malformed apps",
            ready.clone(),
            Reply::Ok(json!({"apps":{}})),
            false,
        ),
        ("missing apps", ready.clone(), Reply::Ok(json!({})), false),
        (
            "refusal",
            ready.clone(),
            Reply::Permanent("unavailable".into()),
            false,
        ),
        (
            "older Approvals",
            vec![provider("running", false, true)],
            good(),
            false,
        ),
        (
            "unreadable capabilities",
            vec![
                json!({"module_id":"cingulate", "state":"running", "capabilities":{"provides":true}}),
            ],
            good(),
            false,
        ),
        (
            "missing baseline",
            vec![provider("running", true, false)],
            good(),
            false,
        ),
        (
            "ambiguous provider",
            [ready.clone(), ready.clone()].concat(),
            good(),
            false,
        ),
        (
            "restarting provider",
            vec![provider("restarting", true, true)],
            good(),
            false,
        ),
        (
            "restart drops capabilities",
            vec![json!({"module_id":"cingulate", "state":"restarting"})],
            good(),
            false,
        ),
    ];
    for (n, (label, catalog, app_reply, hour)) in cases.into_iter().enumerate() {
        f.stand.set_catalog_modules(catalog);
        f.answer(APP_FEATURES, app_reply);
        let before = f.stand.catalog_reads();
        let reply = use_secret(&f, "aft", &key_params(&format!("H{n}"))).await;
        assert_eq!(f.stand.catalog_reads(), before + 1, "{label}");
        assert_asked(&f, n, 1);
        assert_mode(&f, &reply, hour);
    }
    // Older supervisor services sent no completeness marker, but did list capabilities.
    f.stand.set_catalog_complete(None);
    f.stand.set_catalog_modules(ready);
    f.answer(APP_FEATURES, good());
    let reply = use_secret(&f, "aft", &key_params("older-supervisor")).await;
    assert_mode(&f, &reply, true);
}

fn seed_website_choices(f: &Fixture) {
    use credentials_core::{
        agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
        secret::Secret,
    };
    f.rig
        .store
        .set_secret_basic_auth_audited(true, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap();
    for login in [false, true] {
        let material = if login {
            SecretMaterial::SiteLogin {
                username: Secret::new("alice".into()),
                password: Secret::new("sample-password".into()),
                otpauth: None,
            }
        } else {
            SecretMaterial::ApiKey(Secret::new(b"sample-key".to_vec()))
        };
        f.rig
            .store
            .secret_put_audited(
                &SecretPut {
                    name: if login { "route-login" } else { "route-basic" }.into(),
                    kind: if login { "site_login" } else { "agent_api_key" }.into(),
                    host: (!login).then(|| "x.test".into()),
                    path_prefix: (!login).then(|| "/repos".into()),
                    location: (!login).then(|| "authorization_basic:git".into()),
                    origin: login.then(|| "https://x.test".into()),
                    port: None,
                    origins: None,
                    rules: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: BASE64_URL_SAFE_NO_PAD
                        .encode(deposit_plaintext(&material).expose()),
                },
                "fixture",
            )
            .unwrap();
    }
}

fn login_params(chat: &str, coverage: &str) -> Value {
    json!({"name":"route-login", "stamp":fleet_agent_card_head(chat, 1), "coverage":coverage,
        "target":{"origin":"https://x.test"}})
}

#[tokio::test]
async fn eligible_head_uses_check_exactly_the_hour_features() {
    let f = vault().await;
    seed_website_choices(&f);
    let reply = Responder(Arc::new(|params| {
        Box::pin(async move {
            // This app supports the hour but cannot show sign-in when queried for it.
            if params["features"]
                .as_array()
                .unwrap()
                .iter()
                .any(|name| name == "secret-sign-in")
            {
                apps(&[("desktop", &["secret-sign-in"])])
            } else {
                apps(&[("desktop", &[])])
            }
        })
    }));
    f.answer(APP_FEATURES, Reply::Handler(reply));
    for (n, coverage) in ["scope", "agent_and_workers"].into_iter().enumerate() {
        let mut target_only =
            review_key_params(fleet_agent_card_head(&format!("T{n}"), 1), coverage);
        target_only.as_object_mut().unwrap().remove("name");
        for (i, (sender, params)) in [
            (
                "aft",
                review_key_params(fleet_agent_card_head(&format!("A{n}"), 1), coverage),
            ),
            ("aft", target_only),
            ("cerebellum", login_params(&format!("CL{n}"), coverage)),
        ]
        .into_iter()
        .enumerate()
        {
            let reply = use_secret(&f, sender, &params).await;
            assert_mode(&f, &reply, true);
            assert_asked(&f, n * 3 + i, 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn app_timeout_keeps_the_complete_old_question() {
    let f = vault().await;
    let held = Held::new();
    f.answer(APP_FEATURES, Reply::Hold(held.clone()));
    let rig = Arc::clone(&f.rig);
    let mut call = tokio::spawn(async move { use_secret_on(&rig, "aft", &key_params("H")).await });
    held.arrived_before(&mut call).await;
    wait_until(|| f.stand.catalog_reads() == 1).await;
    let reply = support::resolved_after_advance(call, crate::secret_ports::CATALOG_WAIT).await;
    assert_mode(&f, &reply, false);
    assert_asked(&f, 0, 1);
}

fn count(f: &Fixture, table: &str) -> i64 {
    f.rig
        .db()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn readiness_does_not_reserve_a_generation_or_replace_a_racing_card() {
    let f = vault().await;
    let params = key_params("H");
    let held = Held::new();
    f.answer(APP_FEATURES, Reply::Hold(held.clone()));
    let mut first = Box::pin(use_secret(&f, "aft", &params));
    held.arrived_before(&mut first).await;
    assert_eq!(count(&f, "secret_agent_cards"), 0);
    assert_eq!(count(&f, "secret_agent_card_generations"), 0);

    f.answer(APP_FEATURES, apps(&[("desktop", &["grant-hour"])]));
    let second = wait_for_signal(use_secret(&f, "aft", &params)).await;
    assert_mode(&f, &second, false);
    held.release(apps(&[("desktop", &[])]));
    assert_eq!(wait_for_signal(first).await, second);
    assert_eq!(count(&f, "secret_agent_cards"), 1);
    let generation: i64 = f
        .rig
        .db()
        .query_row(
            "SELECT generation FROM secret_agent_card_generations",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(generation, 1);
    assert_eq!(f.stand.catalog_reads(), 2);
    assert_asked(&f, 0, 2);
}

fn give_session(f: &Fixture) {
    let db = f.rig.db();
    review_key_grant(&db, "route-session", Some("review-agent"), "fixture");
    let destination =
        json!({"host":"x.test", "path_prefix":"/repos", "location":"authorization_bearer"});
    let now = chrono::Utc::now().timestamp_millis();
    assert_eq!(db.execute(
        "UPDATE secret_grants SET duration='session', session_epoch=1, provenance='card',
         granted_at_ms=?1, expires_at_ms=?2, settlement_destination=?3 WHERE grant_id='route-session'",
        rusqlite::params![now, now + 60_000, destination.to_string()],
    ).unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn readiness_rechecks_a_new_grant_and_keeps_the_original_revoke_deadline() {
    for gated in [false, true] {
        let f = vault().await;
        let held = Held::new();
        f.answer(APP_FEATURES, Reply::Hold(held.clone()));
        let rig = Arc::clone(&f.rig);
        let budget = Duration::from_millis(100);
        let deadline = Deadline::from_arrival().no_later_than(Instant::now() + budget);
        let mut call = tokio::spawn(async move {
            deadline
                .scope(use_secret_on(&rig, "aft", &key_params("H")))
                .await
        });
        held.arrived_before(&mut call).await;
        wait_until(|| f.stand.catalog_reads() == 1).await;
        assert_eq!(count(&f, "secret_agent_cards"), 0);
        give_session(&f);
        let barrier = f.rig.store.grant_revoke_barrier();
        if gated {
            barrier.arm();
            assert!(barrier.is_closed());
        }
        tokio::time::advance(budget).await;
        held.release(apps(&[("phone", &[])]));
        let reply = wait_for_signal(call).await.unwrap();
        if gated {
            // The original wait is over. Ask afresh without consuming the gated grant or
            // making another readiness request, even though no card was saved on the first pass.
            assert_mode(&f, &reply, true);
            assert!(barrier.is_closed());
        } else {
            assert_eq!(reply["status"], "released");
            assert_eq!(count(&f, "secret_agent_cards"), 0);
            assert_eq!(
                wait_for_signal(use_secret(&f, "aft", &key_params("H"))).await["status"],
                "released"
            );
        }
        assert_eq!(f.stand.catalog_reads(), 1);
        assert_asked(&f, 0, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_readiness_is_not_the_forwarded_callers_own_card_lifetime() {
    let f = vault().await;
    let params = key_params("H");
    let held = Held::new();
    f.answer(APP_FEATURES, Reply::Hold(held.clone()));
    let mut call = Box::pin(use_secret(&f, "aft", &params));
    held.arrived_before(&mut call).await;
    // The calling module has not declared a day-long card, even though the vault's
    // Approvals and all the apps can show the new hour.
    f.rig
        .db()
        .execute("UPDATE secret_permission_state SET mode='forwarded'", [])
        .unwrap();
    held.release(apps(&[("phone", &[])]));
    let reply = wait_for_signal(call).await;
    let statement = decoded_card_field(&reply["statement_b64url"]);
    assert_eq!(reply["status"], "approval_required");
    assert_eq!(reply["expires_at_ms"], statement["request_expires_at_ms"]);
    assert_eq!(
        reply["expires_at_ms"].as_i64().unwrap() - requested_at_ms(&reply),
        600_000
    );
    assert_eq!(count(&f, "secret_agent_cards"), 0);
    assert_eq!(f.stand.catalog_reads(), 2);
    assert_asked(&f, 0, 1);
}

#[tokio::test]
async fn polling_workers_local_programs_and_refusals_do_not_ask_for_readiness() {
    let f = vault().await;
    seed_sudo(&f);
    let params = key_params("H");
    let first = use_secret(&f, "aft", &params).await;
    assert_mode(&f, &first, true);
    f.stand.set_catalog_modules(vec![]);
    f.answer(APP_FEATURES, Reply::Stall);
    assert_eq!(use_secret(&f, "aft", &params).await, first);

    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let mut attributes = ScopeAttributes::new();
    attributes.on_behalf_of_agent = Some("review-agent".into());
    let worker = ScopeStamp::new(owner.clone(), "W", 1, ScopeKind::Worker)
        .with_parent(Some(subc_protocol::scope::ScopeParent::new(owner, "H", 1)))
        .with_parent_state(Some(subc_protocol::scope::ParentState::Linked))
        .with_attributes(attributes);
    let worker = use_secret(&f, "aft", &review_key_params(worker, "scope")).await;
    let sudo = use_secret(
        &f,
        "aft",
        &sudo_params(fleet_agent_card_head("H", 1), "printf fixture"),
    )
    .await;
    for reply in [worker, sudo] {
        assert_eq!(saved_card(&f, &reply)["kind"], "secret_use");
    }
    let mut nameless = params.clone();
    nameless.as_object_mut().unwrap().remove("name");
    let mut target_login = login_params("H", "scope");
    target_login.as_object_mut().unwrap().remove("name");
    let mut absent = params.clone();
    absent["name"] = json!("no-such-key");
    seed_website_choices(&f);
    for (sender, params) in [
        ("cerebellum", nameless),
        ("aft", target_login),
        ("aft", absent),
        ("aft", login_params("H", "scope")),
        ("cerebellum", params),
    ] {
        assert_eq!(
            use_secret(&f, sender, &params).await["error"]["code"],
            "not_found"
        );
    }
    assert_eq!(f.stand.catalog_reads(), 1);
    assert_asked(&f, 0, 1);
}

#[tokio::test]
async fn port_refresh_retries_with_the_same_hour_mode_lookup() {
    use credentials_core::agent_secret::PORT_RULE_CAPABILITY;

    let f = vault().await;
    f.rig.store.set_port_rules_ready(true);
    seed_service_key(&f, "port-key", Some(8443));
    f.rig.store.set_port_rules_ready(false);
    let mut approvals = provider("running", true, true);
    approvals["capabilities"]["provides"]
        .as_array_mut()
        .unwrap()
        .push(json!(PORT_RULE_CAPABILITY));
    f.stand.set_catalog_modules(vec![
        approvals,
        json!({"module_id":"aft", "capabilities":{"provides":[PORT_RULE_CAPABILITY]}}),
    ]);
    let mut params = key_params("H");
    params["name"] = json!("port-key");
    params["target"]["port"] = json!(8443);
    assert_mode(&f, &use_secret(&f, "aft", &params).await, true);
    assert_eq!(f.stand.catalog_reads(), 2);
    assert_asked(&f, 0, 1);
}
