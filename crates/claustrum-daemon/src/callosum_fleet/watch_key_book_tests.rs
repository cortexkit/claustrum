use super::*;
use crate::federation::outbound::SubscriptionEvent;
use credentials_core::{
    agent_secret::{deposit_plaintext, ApprovalEnvelope, ApprovalItem, SecretMaterial, SecretPut},
    test_support::secret_page::switched,
};
use std::sync::atomic::AtomicU64;

#[tokio::test(start_paused = true)]
async fn fleet_watch_resets_reopen_backoff_only_if_the_last_book_was_readable() {
    for readable in [true, false] {
        let rig = ResyncRig::new(Some(FLEET)).await;
        let store = rig.surface.store();
        rig.end_watch(SubscriptionEvent::End).await;
        rig.book(fixture_watch_book(
            &rig.surface,
            &json!({"devices":[]}),
            &json!({"peers":[]}),
        ))
        .await;
        if !readable {
            rig.book(json!({})).await;
        }
        rig.end_watch(SubscriptionEvent::End).await;

        // The first loss started the backoff. Only a still-readable book resets it;
        // otherwise the notice queued for the next stream must wait for the longer retry.
        rig.event(SubscriptionEvent::Error {
            code: "unknown_method".into(),
            message: String::new(),
            detail: None,
        })
        .await;
        let ended = &rig.surface.fleet_carrier.watch_ended;
        let reopened = tokio::time::timeout(Duration::from_millis(1500), ended.notified()).await;
        assert_eq!(store.connected_devices_update_needed(), readable);
        if reopened.is_err() {
            tokio::time::timeout(ResyncRig::RETRY, ended.notified())
                .await
                .unwrap();
        }
        assert!(store.connected_devices_update_needed());
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_phone_approval_is_refused_when_the_startup_key_read_has_not_ended() {
    let (surface, admin, store, _, _root) = scoped_rig_with_db(244);
    let surface = ready_surface(surface);
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    admin.record_bind_at(
        95,
        1,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        &format!("fed-phone:{}", "ab".repeat(16)),
    );
    assert!(matches!(admin.route_caller(95), RouteCaller::Phone(_)));
    let mut keybook = HeldKeybook::attach(&surface);
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();
    let approve = || async {
        let (ty, body) = routed_reply(&surface, &admin, 95, "secret.approve", json!({})).await;
        assert_eq!(ty, FrameType::Response);
        serde_json::from_slice::<Value>(&body).unwrap()["result"]["error"].clone()
    };

    // The carrier task has not been polled, so its first read cannot finish before the
    // request's own deadline. Once it tries and fails, approval can be served normally.
    let mut waiting = std::pin::pin!(approve());
    poll_pending(waiting.as_mut()).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(
        waiting.await,
        json!({"code":"keybook_unavailable","class":"transient"})
    );

    let _task = crate::AbortOnDrop(tokio::spawn(run));
    keybook.read().await.send(None).unwrap();
    let served = approve().await;
    assert!(served["code"].is_string());
    assert_ne!(served["code"], "keybook_unavailable");
}

fn file_local_use(store: &Arc<EncryptedStore>, at: i64) -> Value {
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    store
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
                material_b64url: URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::LocalProgram(
                        credentials_core::secret::Secret::new("fixture-sudo-password".into()),
                    ))
                    .expose(),
                ),
            },
            "fixture",
        )
        .unwrap();
    let stamp = subc_protocol::scope::ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "head-scope",
        1,
        subc_protocol::scope::ScopeKind::Head,
    )
    .with_attributes(
        subc_protocol::scope::ScopeAttributes::new().with_agent_id(Some("agent_example_a".into())),
    );
    let call = json!({"name":"sudo", "stamp":stamp,
        "target":{"program":"sudo", "use":"sudo_password", "target":{"user":"root"},
            "command":"apt upgrade", "workdir":"/home/alice", "purpose":"update packages",
            "expects":"password prompt", "undoable":"no"}});
    assert_eq!(local_use_status(store, &call, at), "approval_required");
    call
}

fn local_use_status(store: &Arc<EncryptedStore>, call: &Value, at: i64) -> Value {
    let aft = Principal::Reserved {
        module_id: "aft".into(),
    };
    let crate::secret_use::UseAnswer::Reply(reply) =
        crate::secret_use::serve_on_machine(store, Some(MACHINE), Some(&aft), call, || at)
    else {
        panic!("expected a local use reply");
    };
    reply["status"].clone()
}

fn feed_local_answer(store: &EncryptedStore, at: i64, phone: &SigningKey) {
    let [request_id]: [String; 1] = store
        .agent_card_filing_candidates(at)
        .unwrap()
        .try_into()
        .unwrap();
    let filed = store
        .claim_agent_card_filing(&request_id, at, false, false)
        .unwrap()
        .unwrap();
    let statement = URL_SAFE_NO_PAD
        .decode(
            filed.body["secret_use"]["items"][0]["statement_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    store
        .record_agent_card_filing(&request_id, Some("sudo-card"), false, false)
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id,
            statement_sha256: fingerprint(&statement),
        }],
        decision: "allow".into(),
        duration: "once".into(),
        grant_expires_at_ms: (at + 600_000) as u64,
        device_fingerprint: fingerprint(phone.verifying_key().to_encoded_point(false).as_bytes()),
        issued_at_ms: at as u64,
    }
    .canonical_bytes()
    .unwrap();
    let signature: Signature = phone.sign(&envelope);
    let answer = json!({"state":"answered", "kind":"secret_use", "elicitation_id":"sudo-card",
        "answered_choice_id":"allow", "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())});
    let cursor = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            cursor,
            cursor + 1,
            true,
            (&[], &[]),
            &[answer],
            || at,
        )
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_watch_settles_a_local_card_answer_without_a_bookkeeping_read() {
    watch_local_card_answer(false).await;
}

#[tokio::test(start_paused = true)]
async fn fleet_watch_own_apps_key_cannot_settle_an_answer_on_wake() {
    watch_local_card_answer(true).await;
}

async fn watch_local_card_answer(records_only: bool) {
    const AT: i64 = 1_700_000_000_000;
    let (surface, _, store, db, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    switched(&store, FLEET, true);
    store
        .set_federation_self_member_audited(
            "fed-computer:0000000000000000000000000000000a",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let phone = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    let device = phone_row(&db, 1, &phone);
    let devices = if records_only {
        json!({"devices": []})
    } else {
        json!({"devices": [device]})
    };
    let snapshot = keybook::decode_devices(&devices).unwrap();
    store.reconcile_fleet_devices(Some(&snapshot), 1).unwrap();
    let call = file_local_use(&store, AT);

    let mut keybook = HeldKeybook::attach(&surface);
    let watch = surface.fleet_carrier.test_watch();
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();
    let clock = Arc::new(AtomicU64::new((AT + 1) as u64));
    let _task = crate::AbortOnDrop(tokio::spawn(TEST_NOW_MS.scope(clock, run)));
    keybook.read().await.send(Some(devices.clone())).unwrap();
    assert!(surface.fleet_carrier.first_attempt_ended().await);
    feed_local_answer(&store, AT, &phone);
    // Keep the other settlement path in the retry loop blocked at its roster read.
    let _read = keybook.read().await;
    assert!(store.fleet_card_answers_unverified(AT + 1).unwrap());
    let mut book = fixture_watch_book(&surface, &devices, &json!({"peers":[]}));
    if records_only {
        let computer = "0000000000000000000000000000000b";
        let roster = json!({
            "devices": [{"class": "computer", "fingerprint": computer, "pairing_id": "pair"}],
            "own_apps": [{"computer": computer, "pairing_id": "pair", "fleet_records": true,
                "fleet_since_ms": 1, "approval_key_form": "p256_sec1",
                "approval_key_fingerprint": device["approval_key_fingerprint"],
                "approval_public_key_b64url": device["approval_public_key_b64url"]}]
        });
        let decoded = keybook::decode_devices(&roster).unwrap();
        store.reconcile_fleet_devices(Some(&decoded), 2).unwrap();
        book["devices"] = json!([{"fingerprint": device["approval_key_fingerprint"],
            "public_key_b64url": device["approval_public_key_b64url"],
            "registered_at_ms": 1, "box_id": computer}]);
    }
    watch.send(SubscriptionEvent::Data(book)).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        surface.fleet_carrier.book_processed.notified(),
    )
    .await
    .unwrap();
    assert!(!store.fleet_card_answers_unverified(AT + 1).unwrap());
    assert_eq!(
        local_use_status(&store, &call, AT + 1),
        if records_only {
            "approval_required"
        } else {
            "released"
        }
    );
}
