//! Release receipts, holder-scoped flow grants, and role boundaries over the two-vault wire.

use super::*;

use std::time::Duration;

use crate::support::Held;

fn count(rig: &Rig, sql: &str) -> i64 {
    let conn = rusqlite::Connection::open_with_flags(
        rig.vaults.a.store_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn release_state(rig: &Rig) -> (i64, i64, i64, i64) {
    (
        count(rig, "SELECT COUNT(*) FROM secret_grants"),
        count(rig, "SELECT COUNT(*) FROM secret_release_receipts"),
        count(
            rig,
            "SELECT COUNT(*) FROM audit_log WHERE op='secret_first_release'",
        ),
        count(rig, "SELECT COUNT(*) FROM auth_events"),
    )
}

fn retry_call(rig: &Rig, params: &Value) -> RouteCall {
    RouteCall {
        target: management_surface(&fed_provider_module(&rig.home_id())),
        prelude: None,
        request: json!({"method": OP_SECRET_USE, "params": params}),
    }
}

fn last_use_params(callosum: &SharedCallosumStandIn) -> Value {
    callosum
        .ledger()
        .into_iter()
        .rev()
        .find_map(|row| match row {
            Ledger::Request { method, params, .. } if method == OP_SECRET_USE => Some(params),
            _ => None,
        })
        .expect("a forwarded secret.use request")
}

fn secret_hops(callosum: &SharedCallosumStandIn) -> Vec<(String, String)> {
    callosum
        .ledger()
        .into_iter()
        .filter_map(|row| match row {
            Ledger::Request { target, method, .. } if method.starts_with("federation.secret_") => {
                Some((target, method))
            }
            _ => None,
        })
        .collect()
}

async fn retry(rig: &Rig, params: &Value) -> Value {
    rig.vaults
        .b
        .outbound
        .call(
            "secret-receipt-retry",
            retry_call(rig, params),
            Duration::from_secs(5),
        )
        .await
        .expect("the retry route answers")
}

async fn approved_agent(rig: &Rig, duration: &str) -> Value {
    let asked = rig.use_on_b("aft", &golden("use.request.api_key")).await;
    let params = last_use_params(&rig.vaults.callosum);
    rig.grant(&asked, duration);
    params
}

/// Commit the release, hold its reply, then close the transport without delivering it.
async fn drop_committed_reply(rig: &Rig, params: &Value) -> Value {
    let saved = Arc::new(Mutex::new(None));
    let capture = Arc::clone(&saved);
    let held = Held::new();
    let hold = held.clone();
    let home = Arc::downgrade(&rig.home);
    let member = rig.requester();
    let test_runtime = tokio::runtime::Handle::current();
    rig.vaults.callosum.answer(
        TARGET_MODULE,
        OP_SECRET_USE,
        Reply::Handler(Responder(Arc::new(move |params| {
            let capture = Arc::clone(&capture);
            let home = home.upgrade().expect("home is running");
            let member = member.clone();
            let hold = hold.clone();
            let test_runtime = test_runtime.clone();
            Box::pin(async move {
                answer_on_test_runtime(&test_runtime, async move {
                    let HomeAnswer::Reply(body) = home.serve(&member, OP_SECRET_USE, &params).await
                    else {
                        panic!("release params were invalid")
                    };
                    assert_eq!(body["status"], "sealed", "{body}");
                    *capture.lock().unwrap() = Some(body);
                    Reply::Hold(hold)
                })
                .await
            })
        }))),
    );
    let request = async {
        rig.vaults
            .b
            .outbound
            .call(
                "secret-receipt-retry",
                retry_call(rig, params),
                Duration::from_secs(5),
            )
            .await
    };
    let lose_reply = async {
        held.arrived().await;
        rig.vaults.callosum.close_connections(false).await;
        held.release(Reply::Stall);
    };
    let (lost, ()) = tokio::join!(request, lose_reply);
    assert!(lost.is_err(), "the committed reply reached B: {lost:?}");
    let body = saved
        .lock()
        .unwrap()
        .take()
        .expect("committed sealed reply");
    restore_use_route(rig);
    body
}

fn restore_use_route(rig: &Rig) {
    let home = Arc::downgrade(&rig.home);
    let member = rig.requester();
    let test_runtime = tokio::runtime::Handle::current();
    rig.vaults.callosum.answer(
        TARGET_MODULE,
        OP_SECRET_USE,
        Reply::Handler(Responder(Arc::new(move |params| {
            let home = home.upgrade().expect("home is running");
            let member = member.clone();
            let test_runtime = test_runtime.clone();
            Box::pin(async move {
                answer_on_test_runtime(&test_runtime, async move {
                    match home.serve(&member, OP_SECRET_USE, &params).await {
                        HomeAnswer::Reply(body) => Reply::Ok(body),
                        HomeAnswer::InvalidParams(_) => panic!("retry params were invalid"),
                    }
                })
                .await
            })
        }))),
    );
}

async fn restart_home(mut rig: Rig) -> Rig {
    // No release is in flight: the response was held only after serve returned.
    // Weak responder references let the old engine and store lease drop here.
    rig.vaults.callosum.forget_answers();
    let stopped_home = Arc::downgrade(&rig.home);
    let stopped_store = Arc::downgrade(&rig.a.store);
    drop(rig.home);
    drop(rig.a);
    assert!(stopped_home.upgrade().is_none(), "old home still running");
    assert!(stopped_store.upgrade().is_none(), "old store still leased");
    rig.a = HomeStore::open(&rig.vaults.a.data_dir);
    let clock = rig.vaults.a.clock.clone();
    let home = HomeVault::new(Arc::clone(&rig.a.engine))
        .with_secret_clock(Arc::new(move || clock.wall_ms()));
    assert!(home.attach_outbound(rig.vaults.a.outbound.clone()));
    rig.home = Arc::new(home);
    restore_use_route(&rig);
    rig
}

#[tokio::test]
async fn sudo_start_samples_forward_binding_and_explain_an_old_home() {
    let rig = Rig::new("sudo-start-samples").await;
    for store in [&rig.a.store, &rig._b.store] {
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
    }
    put_secret(
        &rig.a.store,
        SecretPut {
            kind: "local_program".into(),
            name: "sudo".into(),
            host: None,
            path_prefix: None,
            location: None,
            program: Some("sudo".into()),
            r#use: Some("sudo_password".into()),
            targets: Some(json!([{"user":"root"}])),
            material_b64url: b64url(
                deposit_plaintext(&SecretMaterial::LocalProgram(Secret::new(
                    "fixture password".into(),
                )))
                .expose(),
            ),
            ..api_key_put()
        },
    );
    let legacy = golden("use.request.local_program");
    let mut first = legacy.clone();
    first["target"]["start_id"] = json!("11111111111111111111111111111111");
    let pending = rig.use_on_b("aft", &first).await;
    assert_eq!(pending["status"], "approval_required");
    let reviewed = statement(&pending);
    assert_eq!(reviewed["asking_member_id"], rig.requester());
    assert!(!reviewed.to_string().contains("start_id"));
    assert!(!reviewed
        .to_string()
        .contains(first["target"]["start_id"].as_str().unwrap()));
    assert_eq!(rig.use_on_b("aft", &first).await, pending);
    rig.grant(&pending, "once");

    let rig = restart_home(rig).await;
    let mut second = first.clone();
    second["target"]["start_id"] = json!("22222222222222222222222222222222");
    let second_pending = rig.use_on_b("aft", &second).await;
    let legacy_pending = rig.use_on_b("aft", &legacy).await;
    for reply in [&second_pending, &legacy_pending] {
        assert_eq!(reply["status"], "approval_required");
        assert_ne!(reply["request_id"], pending["request_id"]);
    }
    assert_ne!(second_pending["request_id"], legacy_pending["request_id"]);
    let released = rig.use_on_b("aft", &first).await;
    assert_eq!(
        released,
        json!({"status":"released","kind":"local_program","use":"sudo_password","value":"fixture password"})
    );
    let repeat = rig.use_on_b("aft", &first).await;
    assert_eq!(repeat["status"], "approval_required");
    assert_ne!(repeat["request_id"], pending["request_id"]);
    assert_eq!(rig.use_on_b("aft", &first).await, repeat);

    let invalid = |call: Value| {
        let reader = &rig.reader;
        async move {
            let principal = Principal::Reserved {
                module_id: "aft".into(),
            };
            let call = claustrum_daemon::test_access::secret_use::sender_call(
                "secret.use",
                Some(&principal),
                &call,
            )
            .unwrap();
            assert!(matches!(
                reader.route_secret_call(call).await,
                SecretRoute::Answer(SecretForwardAnswer::InvalidParams)
            ));
        }
    };
    let mut malformed_id = first.clone();
    malformed_id["target"]["start_id"] = json!("ABC");
    invalid(malformed_id.clone()).await;

    let expected_id = first["target"]["start_id"].clone();
    rig.vaults.callosum.answer(
        TARGET_MODULE,
        OP_SECRET_USE,
        Reply::Handler(Responder(Arc::new(move |params| {
            // An older home's closed target parser sees the extra member and refuses it.
            assert_eq!(params["call"]["target"]["start_id"], expected_id);
            Box::pin(async { Reply::RouteRefusal("invalid_params".into()) })
        }))),
    );
    let mut malformed_command = first.clone();
    malformed_command["target"]["workdir"] = json!("relative");
    invalid(malformed_command).await;
    let update = rig.use_on_b("aft", &first).await;
    assert_eq!(
        update,
        json!({"error":{"code":"vault_update_needed","class":"permanent","remedy_member":rig.home_id()}})
    );
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM secret_grants"), 0);

    let sample = |case, params, response| {
        json!({"case":case, "caller":"reserved:aft",
        "request":{"method":"secret.use","params":params},"response":response})
    };
    let result = |reply| json!({"result":reply});
    let samples = [
        sample(
            "first_start_pending",
            &first,
            result(stable_sudo_pending(pending, 1)),
        ),
        sample("approved_start_used", &first, result(released)),
        sample(
            "same_start_after_use",
            &first,
            result(stable_sudo_pending(repeat, 4)),
        ),
        sample(
            "second_start_while_first_grant_unused",
            &second,
            result(stable_sudo_pending(second_pending, 2)),
        ),
        sample(
            "unbound_with_capability",
            &legacy,
            result(stable_sudo_pending(legacy_pending, 3)),
        ),
        sample(
            "invalid_start_id",
            &malformed_id,
            json!({"code":"invalid_params"}),
        ),
        sample("older_home", &first, result(update)),
    ];
    pin_sudo_start_samples(&json!({"capabilities":["sudo-start/v1"],"cases":samples}));
}

fn stable_sudo_pending(mut reply: Value, sequence: u32) -> Value {
    let mut reviewed = statement(&reply);
    let id = reply["request_id"].as_str().unwrap();
    assert_eq!(reviewed["request_id"], id);
    // Keep the ULID timestamp; replace the random suffix and the test secret's incarnation.
    let stable_id = format!("{}{:016}", &id[..10], sequence);
    reply["request_id"] = json!(stable_id);
    reviewed["request_id"] = reply["request_id"].clone();
    reviewed["secret"]["incarnation"] = json!("00000000000000000000000000000001");
    reply["statement_b64url"] = json!(b64url(&serde_json::to_vec(&reviewed).unwrap()));
    reply
}

fn pin_sudo_start_samples(samples: &Value) {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sudo-start-v1");
    let sample_bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let readme = std::fs::read(path.join("README.md")).unwrap();
    let hashes = format!(
        "{}  README.md\n{}  samples.json\n",
        sha256_hex(&readme),
        sha256_hex(sample_bytes.as_bytes())
    );
    for (name, bytes) in [("samples.json", sample_bytes), ("SHA256SUMS", hashes)] {
        let path = path.join(name);
        if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), bytes, "{name}");
        }
    }
}

#[tokio::test]
async fn a_dropped_once_release_survives_restart_and_two_gated_duplicates() {
    let rig = Rig::new("secret-once-restart").await;
    let params = approved_agent(&rig, "once").await;
    assert_eq!(release_state(&rig), (1, 0, 0, 0));
    let committed = drop_committed_reply(&rig, &params).await;
    assert_eq!(release_state(&rig), (0, 1, 1, 0));
    let audits = count(&rig, "SELECT COUNT(*) FROM audit_log");
    let rig = restart_home(rig).await;

    let arrived = Arc::new(tokio::sync::Barrier::new(3));
    let release = Arc::new(tokio::sync::Notify::new());
    let home = Arc::clone(&rig.home);
    let member = rig.requester();
    let gate = Arc::clone(&arrived);
    let open = Arc::clone(&release);
    let test_runtime = tokio::runtime::Handle::current();
    rig.vaults.callosum.answer(
        TARGET_MODULE,
        OP_SECRET_USE,
        Reply::Handler(Responder(Arc::new(move |params| {
            let home = Arc::clone(&home);
            let member = member.clone();
            let gate = Arc::clone(&gate);
            let open = Arc::clone(&open);
            let test_runtime = test_runtime.clone();
            Box::pin(async move {
                // Register the waiter before announcing arrival so opening the gate
                // cannot miss either duplicate.
                let wait = open.notified();
                tokio::pin!(wait);
                wait.as_mut().enable();
                gate.wait().await;
                wait.await;
                answer_on_test_runtime(&test_runtime, async move {
                    match home.serve(&member, OP_SECRET_USE, &params).await {
                        HomeAnswer::Reply(body) => Reply::Ok(body),
                        HomeAnswer::InvalidParams(_) => panic!("duplicate params were invalid"),
                    }
                })
                .await
            })
        }))),
    );
    let duplicates = async { tokio::join!(retry(&rig, &params), retry(&rig, &params)) };
    let unblock = async {
        arrived.wait().await;
        release.notify_waiters();
    };
    let ((first, second), ()) = tokio::join!(duplicates, unblock);
    assert_eq!(first, committed);
    assert_eq!(second, committed);
    restore_use_route(&rig);
    assert_eq!(retry(&rig, &params).await, committed);
    assert_eq!(release_state(&rig), (0, 1, 1, 0));
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM audit_log"), audits);
    rig.assert_reply_custody(&[]);
}

#[tokio::test]
async fn a_once_receipt_rejects_changed_params_or_aad_bytes() {
    let rig = Rig::new("secret-once-exact-aad").await;
    let params = approved_agent(&rig, "once").await;
    let sealed = retry(&rig, &params).await;
    assert_eq!(sealed["status"], "sealed", "{sealed}");

    let aad = params["aad"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(aad).unwrap();
    let mut reordered = params.clone();
    reordered["aad"] = json!(serde_json::to_string(&parsed).unwrap());
    assert_ne!(
        reordered["aad"], params["aad"],
        "encoder field order differs from sorted JSON"
    );
    let mut respaced = params.clone();
    respaced["aad"] = json!(aad.replacen('{', "{ ", 1));
    let mut other_key = params.clone();
    other_key["aad"] = json!(aad.replace(
        parsed["recipient_key_id"].as_str().unwrap(),
        "ffffffffffffffff",
    ));
    let mut other_call = params.clone();
    other_call["call"]["target"]["path"] = json!("/repos/a/issues/2");
    other_call["aad"] = json!(aad.replace(
        parsed["call_sha256"].as_str().unwrap(),
        &secret_call_sha256("aft", &other_call["call"]).unwrap(),
    ));

    for altered in [other_call, reordered, respaced, other_key] {
        assert_ne!(altered, params);
        let before = release_state(&rig).3;
        assert_eq!(retry(&rig, &altered).await, not_found(), "{altered}");
        assert!(
            release_state(&rig).3 > before,
            "authoritative refusal is recorded"
        );
    }
    assert_eq!(retry(&rig, &params).await, sealed);
    let (grants, receipts, releases, _) = release_state(&rig);
    assert_eq!((grants, receipts, releases), (0, 1, 1));
    rig.assert_reply_custody(&[]);
}

#[tokio::test]
async fn a_transient_pairing_lookup_preserves_the_committed_once_receipt() {
    let rig = Rig::new("secret-receipt-lookup").await;
    let params = approved_agent(&rig, "once").await;
    let committed = drop_committed_reply(&rig, &params).await;
    let state = release_state(&rig);
    let audits = count(&rig, "SELECT COUNT(*) FROM audit_log");
    assert_eq!(state, (0, 1, 1, 0));
    rig.vaults.callosum.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::RetrySafe("fed_not_ready".into()),
    );
    let refused = retry(&rig, &params).await;
    assert_eq!(error_code(&refused), "home_unavailable", "{refused}");
    assert_eq!(refused["error"]["class"], "transient");
    assert_eq!(
        release_state(&rig),
        state,
        "no refusal audit or receipt mutation"
    );
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM audit_log"), audits);
    rig.vaults.callosum.forget_answers();
    restore_use_route(&rig);
    assert_eq!(retry(&rig, &params).await, committed);
    assert_eq!(release_state(&rig), state);
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM audit_log"), audits);
    rig.assert_reply_custody(&[]);
}

#[tokio::test]
async fn a_once_receipt_does_not_outlive_the_member_grant_or_pairing() {
    for re_pair in [false, true] {
        let rig = Rig::new("secret-receipt-member").await;
        let params = approved_agent(&rig, "once").await;
        let _committed = drop_committed_reply(&rig, &params).await;
        assert_eq!(release_state(&rig), (0, 1, 1, 0));
        if re_pair {
            rig.vaults
                .callosum
                .set_pairing(&rig.requester(), Some("pair-b-new"));
        } else {
            rig.a
                .store
                .revoke_member_grant_audited(
                    &rig.requester(),
                    MemberGrantOperation::SecretUse,
                    &MemberGrantSelector::None,
                )
                .unwrap();
        }
        assert_eq!(retry(&rig, &params).await, not_found());
        let (grants, receipts, releases, refusals) = release_state(&rig);
        assert_eq!((grants, receipts, releases), (0, 1, 1));
        assert!(refusals > 0);
        rig.assert_reply_custody(&[]);
    }
}

fn phone(rig: &Rig, op: &PhoneOperation) -> Value {
    let now = rig.vaults.a.clock.wall_ms();
    rig.a
        .store
        .secret_phone_operation(PHONE_FP, Some(PHONE_PAIRING), now, op, || true, || now)
        .expect("phone operation")
}

#[tokio::test]
async fn a_permanent_receipt_ends_when_the_phone_revokes_or_the_secret_is_recreated() {
    for recreate in [false, true] {
        let rig = Rig::new("secret-receipt-revoke").await;
        let params = approved_agent(&rig, "permanent").await;
        assert_eq!(retry(&rig, &params).await["status"], "sealed");
        let grant_id: String = rusqlite::Connection::open_with_flags(
            rig.vaults.a.store_path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
        .query_row("SELECT grant_id FROM secret_grants", [], |row| row.get(0))
        .unwrap();
        if recreate {
            assert_eq!(
                rig.a
                    .store
                    .secret_operator_delete_audited("key", "operator")
                    .unwrap(),
                json!({"status":"deleted"})
            );
            put_secret(&rig.a.store, api_key_put());
        } else {
            assert_eq!(
                phone(&rig, &PhoneOperation::Revoke { grant_id }),
                json!({"outcome":"revoked"})
            );
        }
        assert_eq!(retry(&rig, &params).await, not_found());
        assert_eq!(
            count(
                &rig,
                "SELECT COUNT(*) FROM audit_log WHERE op='secret_first_release'"
            ),
            1
        );
        rig.assert_reply_custody(&[]);
    }
}

#[tokio::test]
async fn a_local_program_target_is_invalid_for_flow_approval_on_either_route() {
    let rig = Rig::new("secret-flow-local-target").await;
    let principal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let mut params = golden("request_flow_approval.request.api_key");
    params["target"] = golden("use.request.local_program")["target"].clone();
    let call = claustrum_daemon::test_access::secret_use::sender_call(
        "secret.request_flow_approval",
        Some(&principal),
        &params,
    )
    .unwrap();
    assert!(matches!(
        rig.reader.route_secret_call(call).await,
        SecretRoute::Answer(SecretForwardAnswer::InvalidParams)
    ));
    assert!(matches!(
        claustrum_daemon::test_access::secret_use::serve_flow_approval(
            &rig.a.store,
            Some(&principal),
            &params,
            || rig.vaults.a.clock.wall_ms()
        ),
        claustrum_daemon::test_access::secret_use::UseAnswer::InvalidParams
    ));
    assert_eq!(
        count(&rig, "SELECT COUNT(*) FROM secret_pending_requests"),
        0
    );
}

#[tokio::test]
async fn reserved_flow_ids_are_grammar_errors_even_at_the_pending_cap() {
    use credentials_core::agent_secret::{
        FLOW_STATEMENT_V2, FLOW_STATEMENT_V3, MAX_FLOW_SECRET_PENDING_TOTAL,
    };
    let rig = Rig::new("secret-flow-reserved-tag").await;
    let principal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let now = rig.vaults.a.clock.wall_ms();
    let mut put = api_key_put();
    put.name = "extended".into();
    put.rules = Some(
        serde_json::from_value(
            json!([{"host":"x.test","path_prefix":"/repos/a"},{"host":"y.test"}]),
        )
        .unwrap(),
    );
    put.host = None;
    put.path_prefix = None;
    rig.a
        .store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    put_secret(&rig.a.store, put);

    let mut params = golden("request_flow_approval.request.api_key");
    let local = |params: &Value| {
        claustrum_daemon::test_access::secret_use::serve_flow_approval(
            &rig.a.store,
            Some(&principal),
            params,
            || now,
        )
    };
    params["flow"]["flow_id"] = json!(FLOW_STATEMENT_V2);
    assert!(
        matches!(local(&params), claustrum_daemon::test_access::secret_use::UseAnswer::Reply(reply) if reply["status"] == "approval_required")
    );
    params["flow"]["flow_id"] = json!(FLOW_STATEMENT_V3);
    assert!(
        matches!(local(&params), claustrum_daemon::test_access::secret_use::UseAnswer::Reply(reply) if reply["status"] == "approval_required")
    );
    let legacy_v3 = claustrum_daemon::test_access::secret_use::sender_call(
        "secret.request_flow_approval",
        Some(&principal),
        &params,
    )
    .unwrap();
    assert!(matches!(
        rig.reader.route_secret_call(legacy_v3).await,
        SecretRoute::Answer(SecretForwardAnswer::Reply(reply)) if reply["status"] == "approval_required"
    ));
    params["name"] = json!("extended");
    params["target"]["host"] = json!("z.test");
    assert!(matches!(
        local(&params),
        claustrum_daemon::test_access::secret_use::UseAnswer::InvalidParams
    ));
    params["target"]["host"] = json!("x.test");

    let mut observations = Vec::new();
    for full in [false, true] {
        if full {
            let conn = rusqlite::Connection::open(rig.vaults.a.store_path()).unwrap();
            conn.execute(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i+1<?1)
                 INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms,flow_id,flow_install_id)
                 SELECT printf('test-%d',i),'approve','key','fixture','fixture',X'','fixture',?2,'fixture','other-install' FROM n",
                rusqlite::params![i64::try_from(MAX_FLOW_SECRET_PENDING_TOTAL).unwrap(), now + 1],
            ).unwrap();
        }
        for (name, tag, is_remote) in [
            ("extended", FLOW_STATEMENT_V3, false),
            ("extended", FLOW_STATEMENT_V3, true),
            ("missing", "ck-secret-use-statement/v1", true),
            ("missing", "ck-secret-flow-statement/v1", true),
            ("missing", FLOW_STATEMENT_V2, true),
        ] {
            params["name"] = json!(name);
            params["flow"]["flow_id"] = json!(tag);
            let invalid = if is_remote {
                let call = claustrum_daemon::test_access::secret_use::sender_call(
                    "secret.request_flow_approval",
                    Some(&principal),
                    &params,
                )
                .unwrap();
                matches!(
                    rig.reader.route_secret_call(call).await,
                    SecretRoute::Answer(SecretForwardAnswer::InvalidParams)
                )
            } else {
                matches!(
                    local(&params),
                    claustrum_daemon::test_access::secret_use::UseAnswer::InvalidParams
                )
            };
            observations.push((full, name, tag, is_remote, invalid));
        }
    }
    assert!(observations.iter().all(|row| row.4), "{observations:?}");
}

#[tokio::test]
async fn a_revoked_member_grant_fences_admitted_flow_writes() {
    use claustrum_daemon::test_access::secret_use::{
        serve_flow_approval_forwarded, serve_revoke_flow_grants_forwarded, UseAnswer,
    };
    let rig = Rig::new("secret-flow-member-fence").await;
    let mut params = golden("request_flow_approval.request.api_key");
    let ask = rig
        .on_b("basal", "secret.request_flow_approval", &params)
        .await;
    rig.grant(&ask, "version");
    let member = rig.requester();
    let now = rig.vaults.a.clock.wall_ms();
    let revoke = json!({"flow_install_id":params["flow"]["install_id"]});

    // Ingress has already admitted this member under the exact pairing used above.
    // Commit revocation before entering either queued route's write transaction.
    rig.a
        .store
        .revoke_member_grant_audited(
            &member,
            MemberGrantOperation::SecretUse,
            &MemberGrantSelector::None,
        )
        .unwrap();
    let snapshot = || {
        (
            count(&rig, "SELECT COUNT(*) FROM secret_pending_requests"),
            count(&rig, "SELECT COUNT(*) FROM secret_flow_grants"),
            count(&rig, "SELECT COUNT(*) FROM audit_log"),
        )
    };
    let before = snapshot();
    assert_eq!(before.1, 1);
    params["flow"]["version"] = json!(8);
    let approval = serve_flow_approval_forwarded(&rig.a.store, &member, PAIRING_B, &params, || now);
    let revoke = serve_revoke_flow_grants_forwarded(&rig.a.store, &member, PAIRING_B, &revoke);
    assert_eq!(snapshot(), before);
    for answer in [approval, revoke] {
        assert!(matches!(answer, UseAnswer::Reply(reply) if reply == not_found()));
    }
}

#[tokio::test]
async fn local_and_forwarded_flow_approvals_enforce_the_flow_id_grammar() {
    let rig = Rig::new("secret-flow-id-grammar").await;
    let principal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let now = rig.vaults.a.clock.wall_ms();
    let mut params = golden("request_flow_approval.request.api_key");
    for id in [
        "x".repeat(257),
        "line\nbreak".into(),
        "control\u{7f}".into(),
        "non-ascii-é".into(),
        String::new(),
    ] {
        params["flow"]["flow_id"] = json!(id);
        assert!(
            matches!(
                claustrum_daemon::test_access::secret_use::serve_flow_approval(
                    &rig.a.store,
                    Some(&principal),
                    &params,
                    || now
                ),
                claustrum_daemon::test_access::secret_use::UseAnswer::InvalidParams
            ),
            "local: {id:?}"
        );
        let call = claustrum_daemon::test_access::secret_use::sender_call(
            "secret.request_flow_approval",
            Some(&principal),
            &params,
        )
        .unwrap();
        assert!(
            matches!(
                rig.reader.route_secret_call(call).await,
                SecretRoute::Answer(SecretForwardAnswer::InvalidParams)
            ),
            "forwarded: {id:?}"
        );
    }
    assert_eq!(
        count(&rig, "SELECT COUNT(*) FROM secret_pending_requests"),
        0
    );
    for id in ["x".into(), "x".repeat(256)] {
        params["flow"]["flow_id"] = json!(id);
        let claustrum_daemon::test_access::secret_use::UseAnswer::Reply(local) =
            claustrum_daemon::test_access::secret_use::serve_flow_approval(
                &rig.a.store,
                Some(&principal),
                &params,
                || now,
            )
        else {
            panic!("valid local flow id: {id:?}")
        };
        assert_eq!(local["status"], "approval_required");
        let forwarded = rig
            .on_b("basal", "secret.request_flow_approval", &params)
            .await;
        assert_eq!(forwarded["status"], "approval_required");
    }
    assert_eq!(
        count(&rig, "SELECT COUNT(*) FROM secret_pending_requests"),
        4
    );
}

#[tokio::test]
async fn named_api_flow_approval_rejects_malformed_destinations_before_filing() {
    let rig = Rig::new("secret-flow-destination-grammar").await;
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let now = rig.vaults.a.clock.wall_ms();
    let valid = golden("request_flow_approval.request.api_key");
    for (field, value) in [
        ("scheme", json!("http")),
        ("host", json!("*.x.test")),
        ("port", json!(8443)),
        ("query", json!("q=demo")),
        ("path", json!("/repos/a/")),
    ] {
        let mut malformed = valid.clone();
        malformed["target"][field] = value;
        assert!(
            matches!(
                claustrum_daemon::test_access::secret_use::serve_flow_approval(
                    &rig.a.store,
                    Some(&basal),
                    &malformed,
                    || now
                ),
                claustrum_daemon::test_access::secret_use::UseAnswer::InvalidParams
            ),
            "{field}"
        );
        let call = claustrum_daemon::test_access::secret_use::sender_call(
            "secret.request_flow_approval",
            Some(&basal),
            &malformed,
        )
        .unwrap();
        assert!(
            matches!(
                rig.reader.route_secret_call(call).await,
                SecretRoute::Answer(SecretForwardAnswer::InvalidParams)
            ),
            "{field}"
        );
    }
    let mut unmatched = valid;
    unmatched["target"]["path"] = json!("/outside");
    assert_eq!(
        rig.on_b("basal", "secret.request_flow_approval", &unmatched)
            .await,
        not_found()
    );
    assert_eq!(
        count(&rig, "SELECT COUNT(*) FROM secret_pending_requests"),
        0
    );
}

#[tokio::test]
async fn a_forwarded_flow_is_approved_and_revoked_only_for_its_asking_computer() {
    let rig = Rig::new("secret-flow-lifecycle").await;
    let c = rig.other_asker().await;
    let c_line = HomeLine {
        home: Arc::downgrade(&rig.home),
        member: c.member.clone(),
        script: Arc::default(),
        home_pem: rig.home_pem.clone(),
        asker_public: Vec::new(),
    };
    route_to_home(&c.callosum, OP_SECRET_REQUEST_FLOW_APPROVAL, &c_line);
    let mut approval = golden("request_flow_approval.request.api_key");
    approval["target"]["path"] = json!("/repos/a/issues");
    let run = golden("use.request.flow.api_key");
    let asked = rig
        .on_b("basal", "secret.request_flow_approval", &approval)
        .await;
    let s = statement(&asked);
    assert_eq!(s["v"], "ck-secret-flow-statement/v2");
    assert_eq!(s["member_id"], rig.home_id());
    assert_eq!(s["asking_member_id"], rig.requester());
    assert_eq!(s["use"]["path_prefix"], "/repos/a/issues");
    assert_eq!(s["use"]["methods"], json!(["GET"]));
    rig.grant(&asked, "version");
    let released = rig.use_on_b("basal", &run).await;
    assert_eq!(released["status"], "released", "{released}");
    assert_eq!(released["key_b64url"], b64url(API_KEY));
    let old_receipt = last_use_params(&rig.vaults.callosum);
    let mut sibling = run.clone();
    sibling["target"]["path"] = json!("/repos/a/issues2");
    assert_eq!(rig.use_on_b("basal", &sibling).await, not_found());
    assert_eq!(
        ask_through(&c.reader, "basal", "secret.use", &run).await,
        not_found()
    );
    assert_eq!(rig.use_on_home("basal", &run), not_found());

    let c_asked = ask_through(
        &c.reader,
        "basal",
        "secret.request_flow_approval",
        &approval,
    )
    .await;
    assert_eq!(statement(&c_asked)["asking_member_id"], c.member);
    rig.grant(&c_asked, "version");
    let principal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let now = rig.vaults.a.clock.wall_ms();
    let claustrum_daemon::test_access::secret_use::UseAnswer::Reply(local_asked) =
        claustrum_daemon::test_access::secret_use::serve_flow_approval(
            &rig.a.store,
            Some(&principal),
            &approval,
            || now,
        )
    else {
        panic!("local flow approval params")
    };
    assert_eq!(statement(&local_asked)["v"], "ck-secret-flow-statement/v1");
    rig.grant(&local_asked, "version");
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM secret_flow_grants"), 3);
    assert_eq!(
        ask_through(&c.reader, "basal", "secret.use", &run).await["status"],
        "released"
    );
    assert_eq!(rig.use_on_home("basal", &run)["status"], "released");

    // A changed target takes back B's open request, not the grants already accepted
    // for B, C or the home. Only the answer to B's new request replaces B's grant.
    approval["target"]["path"] = json!("/repos/a/reports");
    let op = "secret.request_flow_approval";
    let c_pending = ask_through(&c.reader, "basal", op, &approval).await;
    let first = rig.on_b("basal", op, &approval).await;
    approval["methods"] = json!(["POST"]);
    let second = rig.on_b("basal", op, &approval).await;
    assert_ne!(first["request_id"], second["request_id"]);
    assert_eq!(rig.on_b("basal", op, &approval).await, second);
    assert_eq!(rig.use_on_b("basal", &run).await["status"], "released");
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM secret_flow_grants"), 3);
    rig.grant(&second, "version");
    approval["methods"] = json!(["GET"]);
    assert_eq!(
        ask_through(&c.reader, "basal", op, &approval).await,
        c_pending
    );
    assert_eq!(rig.use_on_b("basal", &run).await, not_found());
    assert_eq!(retry(&rig, &old_receipt).await, not_found());
    let mut new_run = run.clone();
    new_run["target"]["path"] = json!("/repos/a/reports/q1");
    new_run["method"] = json!("POST");
    assert_eq!(rig.use_on_b("basal", &new_run).await["status"], "released");
    let receipt_params = last_use_params(&rig.vaults.callosum);

    let revoked = rig
        .on_b(
            "basal",
            "secret.revoke_flow_grants",
            &golden("revoke_flow_grants.request"),
        )
        .await;
    assert_eq!(revoked, json!({"status":"revoked","grants":1}));
    assert_eq!(count(&rig, "SELECT COUNT(*) FROM secret_flow_grants"), 2);
    assert_eq!(retry(&rig, &receipt_params).await, not_found());
    assert_eq!(rig.use_on_b("basal", &run).await, not_found());
    assert_eq!(rig.use_on_b("basal", &new_run).await, not_found());
    assert_eq!(
        ask_through(&c.reader, "basal", "secret.use", &run).await["status"],
        "released"
    );
    assert_eq!(rig.use_on_home("basal", &run)["status"], "released");
    rig.assert_reply_custody(&[&c.callosum]);
}

fn assert_no_secret_rows(fixture: &VaultFixture) {
    let conn = rusqlite::Connection::open_with_flags(
        fixture.store_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    for table in [
        "agent_secrets",
        "secret_grants",
        "secret_flow_grants",
        "secret_pending_requests",
        "secret_phone_keys",
        "secret_release_receipts",
    ] {
        let rows: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            rows, 0,
            "{} acquired rows in {table}",
            fixture.member.member_id
        );
    }
}

#[tokio::test]
async fn a_remote_role_phone_is_sent_home_without_creating_secret_state() {
    use claustrum_daemon::test_access::secret_phone::{serve, PhoneAnswer};
    let rig = Rig::new("secret-remote-phone").await;
    rig.vaults
        .callosum
        .set_pairing(&format!("fed-phone:{PHONE_FP}"), Some(PHONE_PAIRING));
    for (method, id) in [
        ("secret.phone_keys_register", "phone_keys_register.request"),
        ("secret.deposit_keys", "deposit_keys.request"),
        ("secret.deposit", "deposit.request.api_key"),
        ("secret.approve", "approve.request"),
        ("secret.list", "list.request"),
        ("secret.delete", "delete.request.name"),
        ("secret.delete", "delete.request.signed"),
        ("secret.revoke_grant", "revoke_grant.request"),
    ] {
        let PhoneAnswer::Reply(reply) = serve(
            Arc::clone(&rig._b.store),
            Some(&rig.vaults.b.outbound),
            PHONE_FP,
            Some("production"),
            method,
            &golden(id),
        )
        .await
        else {
            panic!("phone op {method} did not answer")
        };
        assert_eq!(
            reply,
            json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":rig.home_id()}}),
            "{method}"
        );
        assert_no_secret_rows(&rig.vaults.b);
    }
    let PhoneAnswer::Reply(home) = serve(
        Arc::clone(&rig._b.store),
        Some(&rig.vaults.b.outbound),
        PHONE_FP,
        None,
        "secret.home",
        &json!({}),
    )
    .await
    else {
        panic!("secret.home did not answer")
    };
    assert_eq!(home, json!({"home":false,"home_member_id":rig.home_id()}));
    assert_no_secret_rows(&rig.vaults.b);
}

#[tokio::test]
async fn a_misconfigured_cycle_stops_after_one_hop_without_writing_secret_state() {
    let root = crate::support::temp_root("secret-home-cycle");
    let vaults = TwoVaults::new(&root).await;
    let a = HomeStore::open(&vaults.a.data_dir);
    let b = HomeStore::open(&vaults.b.data_dir);
    let a_id = vaults.home_member().to_string();
    let b_id = vaults.requester_member().to_string();
    let (_, a_public) = install_transfer_key(&a.store, &a_id);
    let (_, b_public) = install_transfer_key(&b.store, &b_id);
    a.store
        .set_secret_home_audited(Some(&b_id), AuditCtx::admin(SECRET_HOME_SET))
        .unwrap();
    b.store
        .set_secret_home_audited(Some(&a_id), AuditCtx::admin(SECRET_HOME_SET))
        .unwrap();
    vaults.callosum.announce_peer_key(&a_id, &hex(&a_public));
    vaults.callosum.announce_peer_key(&b_id, &hex(&b_public));
    let home = Arc::new(HomeVault::new(Arc::clone(&a.engine)));
    assert!(home.attach_outbound(vaults.a.outbound.clone()));
    let line = HomeLine {
        home: Arc::downgrade(&home),
        member: b_id,
        script: Arc::default(),
        home_pem: String::new(),
        asker_public: Vec::new(),
    };
    for op in [
        OP_SECRET_USE,
        OP_SECRET_REQUEST_FLOW_APPROVAL,
        OP_SECRET_REVOKE_FLOW_GRANTS,
    ] {
        route_to_home(&vaults.callosum, op, &line);
    }
    let reader = reader_over(&b, &vaults.b);
    for (method, params) in [
        ("secret.use", golden("use.request.api_key")),
        (
            "secret.request_flow_approval",
            golden("request_flow_approval.request.api_key"),
        ),
        (
            "secret.revoke_flow_grants",
            golden("revoke_flow_grants.request"),
        ),
    ] {
        let before = secret_hops(&vaults.callosum).len();
        let sender = if method == "secret.use" {
            "aft"
        } else {
            "basal"
        };
        assert_eq!(
            ask_through(&reader, sender, method, &params).await,
            not_found()
        );
        assert_eq!(
            secret_hops(&vaults.callosum).len(),
            before + 1,
            "{method} forwarded more than once"
        );
        assert_eq!(
            secret_hops(&vaults.callosum).last().unwrap().0,
            fed_provider_module(&a_id)
        );
        assert_no_secret_rows(&vaults.a);
        assert_no_secret_rows(&vaults.b);
    }
}

fn assert_v1_statement_bytes(rig: &Rig, reply: &Value, golden_id: &str) {
    let mut expected = golden(golden_id);
    expected["member_id"] = json!(rig.home_id());
    expected["request_id"] = reply["request_id"].clone();
    expected["request_expires_at_ms"] = reply["expires_at_ms"].clone();
    let incarnation: String = rusqlite::Connection::open_with_flags(
        rig.vaults.a.store_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row(
        "SELECT incarnation FROM agent_secrets WHERE name='key'",
        [],
        |row| row.get(0),
    )
    .unwrap();
    expected["secret"]["incarnation"] = json!(incarnation);
    let actual = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().expect("statement bytes"))
        .unwrap();
    assert_eq!(
        actual,
        serde_json::to_vec(&expected).unwrap(),
        "{golden_id}"
    );
}

#[tokio::test]
async fn an_unset_home_keeps_v1_statement_bytes_and_accepts_a_flow_named_for_a_v2_tag() {
    let rig = Rig::new("secret-single-v1").await;
    rig.a
        .store
        .set_secret_home_audited(None, AuditCtx::admin(SECRET_HOME_SET))
        .unwrap();
    let request = rig.use_on_home("aft", &golden("use.request.api_key"));
    assert_v1_statement_bytes(&rig, &request, "statement.use");
    let principal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let now = rig.vaults.a.clock.wall_ms();
    let ask = |params: &Value| {
        let claustrum_daemon::test_access::secret_use::UseAnswer::Reply(reply) =
            claustrum_daemon::test_access::secret_use::serve_flow_approval(
                &rig.a.store,
                Some(&principal),
                params,
                || now,
            )
        else {
            panic!("local flow params")
        };
        reply
    };
    let flow = ask(&golden("request_flow_approval.request.api_key"));
    assert_v1_statement_bytes(&rig, &flow, "statement.flow");
    let mut named = golden("request_flow_approval.request.api_key");
    named["flow"]["flow_id"] = json!("ck-secret-flow-statement/v2");
    let named_request = ask(&named);
    assert_eq!(
        statement(&named_request)["v"],
        "ck-secret-flow-statement/v1"
    );
    rig.grant(&named_request, "version");
    let mut run = golden("use.request.flow.api_key");
    run["stamp"]["attributes"]["flow_id"] = named["flow"]["flow_id"].clone();
    let released = rig.use_on_home("basal", &run);
    assert_eq!(released["status"], "released", "{released}");
    assert_eq!(released["key_b64url"], b64url(API_KEY));
    assert!(
        secret_hops(&rig.vaults.callosum).is_empty(),
        "single-vault use must stay local"
    );
}
