use super::*;
use crate::agent_secret::{
    SecretError, SecretUseByTarget, SecretUseRefusal, MAX_SECRET_PENDING_PER_SCOPE,
};
use crate::fleet_record_guard::VerifiedAgentStamp;
use crate::store::{FleetAgentUse, FleetAgentUseAttempt, OpenCard};
use crate::test_support::fleet_records::sign_filed_grant;
use cortexkit_fleet_records::{self as records, Record, Refusal};
use rusqlite::params;

const TEN_MINUTES: i64 = 600_000;
const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const SEVEN_DAYS: i64 = 604_800_000;

fn head(scope: &AskingScope) -> VerifiedAgentStamp<'_> {
    VerifiedAgentStamp::Head {
        scope,
        agent_id: Some("agent-A"),
    }
}

fn key_call(store: &EncryptedStore) -> SecretUse {
    key_call_with_incarnation(store, "key", AGENT_SECRET_INCARNATION)
}

fn key_call_with_incarnation(store: &EncryptedStore, name: &str, incarnation: &str) -> SecretUse {
    store
        .set_secret_basic_auth_audited(true, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap();
    let target = api_target("/v1/models");
    let UseTarget::ApiKey { host, .. } = &target else {
        unreachable!()
    };
    seed_secret(
        store,
        (name, incarnation),
        (
            "agent_api_key",
            &json!({"host":host}),
            Some("authorization_basic:fixture"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"fixture-key".to_vec(),
        )),
    );
    let mut call = agent_call(asking(), target);
    call.name = name.into();
    call
}

fn login_call(store: &EncryptedStore) -> SecretUse {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/cingulate/grant-hour-v1/login-card-in-its-last-hour.json"
    )).unwrap();
    let statement = local_statement(&fixture["paired-phone"]["file"]["params"]);
    let origin = statement["use"]["origin"].as_str().unwrap();
    seed_secret(
        store,
        ("login", AGENT_SECRET_INCARNATION),
        ("site_login", &json!({"origin":origin}), None),
        agent_secret::SecretMaterial::SiteLogin {
            username: crate::secret::Secret::new("alice".into()),
            password: crate::secret::Secret::new("fixture-password".into()),
            otpauth: None,
        },
    );
    let mut call = agent_call(
        asking(),
        UseTarget::SiteLogin {
            origin: origin.into(),
        },
    );
    call.name = "login".into();
    call
}

fn reopen(root: &TestTempDir, store: EncryptedStore) -> EncryptedStore {
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([71; 32])).unwrap()
}

fn ask(
    store: &EncryptedStore,
    call: &SecretUse,
    mode: FleetCardMode,
    fresh: bool,
    now: i64,
) -> Result<FleetAgentUseAttempt, SecretUseRefusal> {
    store.fleet_agent_use_with_card_mode(
        SSH_MACHINE,
        head(&call.scope),
        &call.scope,
        call,
        fresh,
        mode,
        || now,
    )
}

fn card(attempt: Result<FleetAgentUseAttempt, SecretUseRefusal>) -> OpenCard {
    let Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    })) = attempt
    else {
        panic!("expected a saved card");
    };
    card
}

fn body_bytes(store: &EncryptedStore, card: &OpenCard) -> Vec<u8> {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT request_body FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn local_statement(body: &Value) -> Value {
    serde_json::from_slice(&decoded(&body["grant"]["local_statement_b64url"])).unwrap()
}

fn alternatives(body: &Value) -> &[Value] {
    body["grant"]["alternatives"].as_array().unwrap()
}

fn record_body(entry: &Value) -> Value {
    serde_json::from_slice(&decoded(&entry["record_b64url"])).unwrap()
}

fn assert_choices(
    body: &Value,
    card: &OpenCard,
    mode: FleetCardMode,
    workers: bool,
    sign_in: bool,
    issued: i64,
) {
    let alternatives = alternatives(body);
    let prepared = mode == FleetCardMode::Old;
    assert_eq!(
        alternatives.len(),
        1 + usize::from(workers) + usize::from(prepared)
    );
    assert_eq!(body["grant"]["local_choices"], json!(["once", "session"]));
    assert!(body.get("expires_in_ms").is_none());
    let statement = local_statement(body);
    assert_eq!(statement["v"], "ck-secret-use-statement/v4");
    assert_eq!(statement["request_id"], card.request_id);
    assert_eq!(statement["request_expires_at_ms"], card.expires_at_ms);
    assert_eq!(statement["durations"], json!(["once", "session"]));
    assert_eq!(
        statement.get("sign_in").cloned(),
        sign_in.then_some(Value::Bool(true))
    );
    for (index, entry) in alternatives.iter().enumerate() {
        assert_eq!(entry.as_object().unwrap().len(), 2, "no display projection");
        let payload: Value = serde_json::from_slice(&decoded(&entry["payload_b64url"])).unwrap();
        let row = &payload["rows"][0];
        assert_eq!(row["holder"]["agent_id"], "agent-A");
        assert_eq!(
            row["holder"]["workers"],
            workers && index + 1 == alternatives.len()
        );
        assert_eq!(row["actions"].as_array().unwrap().len(), 1);
        assert_eq!(
            row["actions"][0]["id"],
            if sign_in { "sign_in" } else { "use" }
        );
        let record = record_body(entry);
        assert_eq!(record["id"], payload["grant_id"]);
        assert_eq!(record["computers"], json!([SSH_MACHINE]));
        assert_eq!(record["issued_at_ms"], issued);
        let fixed_hour = prepared && index == 0;
        assert_eq!(
            payload["expires_at_ms"],
            if fixed_hour {
                json!(issued + HOUR)
            } else {
                Value::Null
            }
        );
        let window = if fixed_hour {
            HOUR
        } else if prepared {
            DAY
        } else {
            SEVEN_DAYS
        };
        assert_eq!(record["deliver_until_ms"], issued + window);
    }
    let hour = body["grant"].get("hour");
    if prepared {
        assert!(hour.is_none());
    } else {
        let hour = hour.unwrap();
        assert_eq!(hour.as_object().unwrap().len(), 2);
        assert_eq!(hour["from"], record_body(&alternatives[0])["id"]);
        let reserved = hour["grant_id"].as_str().unwrap();
        assert_eq!(reserved.len(), 32);
        assert!(reserved
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(alternatives
            .iter()
            .all(|entry| record_body(entry)["id"] != reserved));
    }
}

#[test]
fn both_head_formats_keep_their_choices_and_deadline_through_rebuild_restart_and_retry() {
    for mode in [FleetCardMode::Old, FleetCardMode::GrantHour] {
        let length = if mode == FleetCardMode::Old {
            TEN_MINUTES
        } else {
            DAY
        };
        for workers in [false, true] {
            for (login, sign_in) in [(false, false), (true, false), (true, true)] {
                let (root, store) = setup("hour-card-formats", SSH_MACHINE);
                let mut call = if login {
                    login_call(&store)
                } else {
                    key_call(&store)
                };
                if workers {
                    call.coverage = "agent_and_workers".into();
                }
                let filed = card(ask(&store, &call, mode, false, NOW));
                assert_eq!(filed.expires_at_ms, NOW + length);
                let before = body_bytes(&store, &filed);
                let original: Value = serde_json::from_slice(&before).unwrap();
                assert_choices(&original, &filed, mode, workers, false, NOW);
                let dedup = sha256_hex_of_bytes(
                    &serde_json::to_vec(&json!([
                        SSH_MACHINE,
                        "agent-A",
                        call.name,
                        AGENT_SECRET_INCARNATION,
                        1,
                    ]))
                    .unwrap(),
                );
                assert_eq!(original["dedup_key"], dedup);

                let store = reopen(&root, store);
                let claimed_at = NOW + length - 2;
                assert_eq!(
                    card(ask(
                        &store,
                        &call,
                        FleetCardMode::Unknown,
                        false,
                        claimed_at
                    )),
                    filed
                );
                assert_eq!(body_bytes(&store, &filed), before);
                let attempt = store
                    .claim_agent_card_filing(&filed.request_id, claimed_at, false, sign_in)
                    .unwrap()
                    .unwrap();
                assert!(!attempt.retry);
                let body = attempt.body;
                assert_eq!(body["dedup_key"], dedup);
                assert_choices(
                    &body,
                    &filed,
                    mode,
                    workers,
                    sign_in,
                    if sign_in { claimed_at } else { NOW },
                );
                if sign_in && mode == FleetCardMode::GrantHour {
                    assert_eq!(
                        body["grant"]["hour"]["grant_id"],
                        original["grant"]["hour"]["grant_id"]
                    );
                    assert_ne!(
                        body["grant"]["hour"]["from"],
                        original["grant"]["hour"]["from"]
                    );
                }
                let sent = body_bytes(&store, &filed);
                store
                    .record_agent_card_filing(&filed.request_id, None, false, false)
                    .unwrap();

                let store = reopen(&root, store);
                let retry = store
                    .claim_agent_card_filing(&filed.request_id, claimed_at + 1, true, !sign_in)
                    .unwrap()
                    .unwrap();
                assert!(retry.retry);
                assert_eq!(retry.body, body);
                assert_eq!(body_bytes(&store, &filed), sent);
                assert_eq!(
                    card(ask(
                        &store,
                        &call,
                        FleetCardMode::Unknown,
                        false,
                        claimed_at + 1
                    )),
                    filed
                );
                assert_ne!(
                    card(ask(&store, &call, mode, false, filed.expires_at_ms)).request_id,
                    filed.request_id
                );
            }
        }
    }
}

#[test]
fn the_permanent_delivery_window_accepts_exactly_seven_days() {
    let (_root, store) = setup("hour-card-delivery-window", SSH_MACHINE);
    let call = key_call(&store);
    let filed = card(ask(&store, &call, FleetCardMode::GrantHour, false, NOW));
    let body: Value = serde_json::from_slice(&body_bytes(&store, &filed)).unwrap();
    let alternative = &alternatives(&body)[0];
    let record = decoded(&alternative["record_b64url"]);
    let payload = decoded(&alternative["payload_b64url"]);
    let Record::Grant(mut grant) = Record::decode(&record).unwrap() else {
        panic!("a grant");
    };
    let last = (NOW + SEVEN_DAYS) as u64;
    assert_eq!(grant.deliver_until_ms, last);
    let keys = keys(&store, SSH_MACHINE);
    let verify = |record, now_ms| {
        records::verify(
            record,
            &records::Context {
                expected_kinds: &[records::Kind::Grant],
                fleet_id: FLEET,
                machine_id: SSH_MACHINE,
                now_ms,
                keys: &keys,
                first_apply: true,
            },
        )
    };
    let signed = sign_filed_grant(&record, &payload, &approver());
    assert!(verify(&signed, last).is_ok());
    assert!(matches!(verify(&signed, last + 1), Err(Refusal::Expired)));
    grant.deliver_until_ms += 1;
    let overlong = sign_filed_grant(
        &Record::Grant(grant).canonical_bytes().unwrap(),
        &payload,
        &approver(),
    );
    assert!(matches!(
        verify(&overlong, last),
        Err(Refusal::WindowTooLong)
    ));
}

/// A separate read sees both the persisted card state and its exact active preparations.
fn snapshot(store: &EncryptedStore) -> (String, String, i64) {
    store.store.with_conn(|conn| {
        let cards = conn.query_row(
            "SELECT json_group_array(json_array(request_id,active,hex(request_body)))
             FROM (SELECT * FROM secret_agent_cards ORDER BY request_id)", [], |r| r.get(0),
        )?;
        let preparations = conn.query_row(
            "SELECT json_group_array(json_array(record_id,active,generation,hex(record),hex(payload)))
             FROM (SELECT * FROM secret_prepared_records ORDER BY record_id)", [], |r| r.get(0),
        )?;
        let generation = conn.query_row(
            "SELECT COALESCE(SUM(generation),0) FROM secret_agent_card_generations", [], |r| r.get(0),
        )?;
        Ok((cards, preparations, generation))
    }).unwrap()
}

fn add_scope_grant(store: &EncryptedStore, call: &SecretUse, duration: &str) {
    store.fenced_write(|tx| {
        let (destination, covered) = tx.query_row(
            "SELECT f.filing_destination, c.covered FROM secret_filed_requests f JOIN secret_agent_cards c USING(request_id)
               WHERE c.secret_name=?1", [&call.name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?;
        let expiry = NOW + if duration == "once" { TEN_MINUTES } else { DAY };
        tx.execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
              scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, agent_id,
              session_epoch, settlement_destination, covered)
             VALUES ('arrived', ?1, ?2, ?3, ?4, ?5, 'scope', ?6, ?7, ?8, 'digest', ?9, ?10, ?11, ?12)",
            params![call.name, AGENT_SECRET_INCARNATION, call.scope.owner, call.scope.kind,
                 call.scope.scope_ref, duration, expiry, NOW, call.agent_id, sql_i64(call.scope.epoch)?, destination, covered],
        )
    }).unwrap();
}

#[test]
fn a_mode_probe_leaves_the_competing_card_at_the_limit_and_the_retry_checks_latest_grants() {
    for (duration, gate) in [("once", false), ("session", true)] {
        let (_root, store) = setup("hour-card-probe-at-limit", SSH_MACHINE);
        let mut call = key_call(&store);
        let prior = card(ask(&store, &call, FleetCardMode::Old, false, NOW));
        for n in 1..MAX_SECRET_PENDING_PER_SCOPE {
            let mut ssh = request_from(0, n);
            ssh.scope = call.scope.clone();
            assert_eq!(
                sign_at(&store, &ssh, NOW + n as i64),
                Ok(approval_required())
            );
        }
        assert_eq!(open_cards(&store), MAX_SECRET_PENDING_PER_SCOPE as i64);
        let before = snapshot(&store);
        call.coverage = "agent_and_workers".into();
        assert!(matches!(
            ask(&store, &call, FleetCardMode::Unknown, false, NOW + 100),
            Ok(FleetAgentUseAttempt::NeedsCardMode)
        ));
        assert_eq!(
            snapshot(&store),
            before,
            "the competing card still has both preparations and generation 1"
        );
        assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);

        add_scope_grant(&store, &call, duration);
        if gate {
            store.grant_revoke_barrier().arm();
        }
        let retry = ask(&store, &call, FleetCardMode::GrantHour, false, NOW + 101);
        if gate {
            assert_eq!(
                retry.err(),
                Some(SecretError::GrantRevocationsPending.into())
            );
            assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 1);
        } else {
            assert!(matches!(
                retry,
                Ok(FleetAgentUseAttempt::Done(FleetAgentUse::Released(_)))
            ));
            assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
        }
        assert_eq!(
            snapshot(&store),
            before,
            "neither release nor refusal replaces or evicts a card"
        );
        call.coverage = "scope".into();
        // Fresh-card semantics still bypass the grant, but do not file a second card.
        assert_eq!(
            card(ask(&store, &call, FleetCardMode::Unknown, true, NOW + 102)),
            prior
        );
    }
}

#[test]
fn racing_named_and_target_calls_with_different_modes_keep_the_first_card() {
    for (first, second) in [
        (FleetCardMode::Old, FleetCardMode::GrantHour),
        (FleetCardMode::GrantHour, FleetCardMode::Old),
    ] {
        for coverage in ["scope", "agent_and_workers"] {
            let (_root, store) = setup("hour-card-racing-modes", SSH_MACHINE);
            let mut named = key_call(&store);
            named.coverage = coverage.into();
            let target = SecretUseByTarget {
                sender: named.sender,
                scope: named.scope.clone(),
                worker_parent: None,
                coverage: named.coverage.clone(),
                agent_id: named.agent_id.clone(),
                target: named.target.clone(),
            };
            let by_target = |mode, now| {
                store.fleet_agent_use_by_target_with_card_mode(
                    SSH_MACHINE,
                    head(&target.scope),
                    &target.scope,
                    &target,
                    true,
                    mode,
                    || now,
                )
            };
            let empty = snapshot(&store);
            assert!(matches!(
                by_target(FleetCardMode::Unknown, NOW),
                Ok(FleetAgentUseAttempt::NeedsCardMode)
            ));
            assert!(matches!(
                ask(&store, &named, FleetCardMode::Unknown, false, NOW),
                Ok(FleetAgentUseAttempt::NeedsCardMode)
            ));
            assert_eq!(snapshot(&store), empty);

            let (winner, other) = if (first == FleetCardMode::Old) == (coverage == "scope") {
                (
                    card(by_target(first, NOW + 1)),
                    card(ask(&store, &named, second, false, NOW + 2)),
                )
            } else {
                (
                    card(ask(&store, &named, first, false, NOW + 1)),
                    card(by_target(second, NOW + 2)),
                )
            };
            assert_eq!(winner, other);
            assert_eq!(snapshot(&store).2, 1);
            assert_eq!(
                count(&store, "SELECT COUNT(*) FROM secret_filed_requests"),
                1
            );
            let body = serde_json::from_slice(&body_bytes(&store, &winner)).unwrap();
            assert_choices(
                &body,
                &winner,
                first,
                coverage == "agent_and_workers",
                false,
                NOW + 1,
            );
        }
    }
}

#[test]
fn mode_is_not_needed_for_a_worker_a_local_program_a_release_or_forwarding() {
    let (_root, store) = setup("hour-card-not-a-head-question", SSH_MACHINE);
    let mut worker = key_call(&store);
    worker.scope.kind = "worker".into();
    worker.scope.scope_ref = "W".into();
    let worker_stamp = VerifiedAgentStamp::Worker {
        scope: &worker.scope,
        linked_parent: None,
        on_behalf_of_agent: Some("agent-A"),
    };
    let worker_card = card(store.fleet_agent_use_with_card_mode(
        SSH_MACHINE,
        worker_stamp,
        &worker.scope,
        &worker,
        false,
        FleetCardMode::Unknown,
        || NOW,
    ));
    assert_eq!(worker_card.expires_at_ms, NOW + DAY);
    let body: Value = serde_json::from_slice(&body_bytes(&store, &worker_card)).unwrap();
    assert_eq!(body["kind"], "secret_use");

    seed_sudo(&store);
    let sudo = sudo_call();
    let sudo_card = card(ask(&store, &sudo, FleetCardMode::Unknown, false, NOW));
    assert_eq!(sudo_card.expires_at_ms, NOW + TEN_MINUTES);
    let body: Value = serde_json::from_slice(&body_bytes(&store, &sudo_card)).unwrap();
    assert_eq!(body["kind"], "secret_use");

    let named = agent_call(asking(), api_target("/v1/models"));
    let prior = card(ask(&store, &named, FleetCardMode::Old, false, NOW));
    add_scope_grant(&store, &named, "once");
    assert!(matches!(
        ask(&store, &named, FleetCardMode::Unknown, false, NOW + 1),
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::Released(_)))
    ));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
    assert_eq!(
        card(ask(&store, &named, FleetCardMode::Unknown, false, NOW + 2)),
        prior
    );

    execute(
        &store,
        "UPDATE secret_permission_state SET mode='forwarded'",
    );
    let before = snapshot(&store);
    assert!(matches!(
        ask(&store, &named, FleetCardMode::Unknown, false, NOW + 3),
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ForwardedMode))
    ));
    assert_eq!(snapshot(&store), before);
}

#[tokio::test(start_paused = true)]
async fn at_the_scope_limit_a_day_card_gives_way_before_its_deadline() {
    let (_root, store) = setup("hour-card-gives-way", SSH_MACHINE);
    tokio::time::advance(std::time::Duration::from_secs(120)).await;
    let mut cards = Vec::new();
    for n in 0..MAX_SECRET_PENDING_PER_SCOPE {
        let call =
            key_call_with_incarnation(&store, &format!("key-{n}"), &format!("{:032x}", n + 1));
        cards.push((
            card(ask(
                &store,
                &call,
                FleetCardMode::GrantHour,
                false,
                NOW + n as i64,
            )),
            call,
        ));
    }
    let (oldest, first_call) = &cards[0];
    let next = key_call_with_incarnation(&store, "next-key", AGENT_SECRET_INCARNATION);
    let before = snapshot(&store);
    tokio::time::advance(std::time::Duration::from_millis(29_999)).await;
    assert_eq!(
        ask(&store, &next, FleetCardMode::Unknown, false, NOW + 29_999).err(),
        Some(SecretError::PendingLimit.into())
    );
    assert_eq!(
        card(ask(
            &store,
            first_call,
            FleetCardMode::Unknown,
            false,
            NOW + 29_999
        )),
        *oldest
    );
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    let now = NOW + 30_000;
    assert!(matches!(
        ask(&store, &next, FleetCardMode::Unknown, false, now),
        Ok(FleetAgentUseAttempt::NeedsCardMode)
    ));
    assert_eq!(snapshot(&store), before);
    let new = card(ask(&store, &next, FleetCardMode::GrantHour, false, now));
    assert_eq!(new.expires_at_ms, now + DAY);
    let ended = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT request_id FROM secret_agent_cards WHERE active=0",
                [],
                |r| r.get::<_, String>(0),
            )
        })
        .unwrap();
    assert_eq!(ended, cards[1].0.request_id);
    assert_eq!(open_cards(&store), MAX_SECRET_PENDING_PER_SCOPE as i64);
}
