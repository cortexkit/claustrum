mod charge_basis_fixture {
    include!(concat!(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"), "/tests/support/charge_basis_samples.rs"));
}

#[tokio::test]
async fn charge_basis_sample_scoped_chain_uses_saved_claims_and_wakes_on_changes() {
    use credentials_core::{admin_approval::ApprovalContext, admin_ops, charge_basis::ChargeBasis};
    use std::{future::ready, sync::atomic::{AtomicU64, Ordering}};

    let mut rig = Rig::new();
    let clock = Arc::new(AtomicU64::new(50));
    let read_clock = Arc::clone(&clock);
    assert!(rig.surface.watches.charge_basis_clock.set(Box::new(move || read_clock.load(Ordering::SeqCst))).is_ok());
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture".to_vec(), None);
    let override_id = "apikey:openai:charge-basis-override";
    let mut ids = Vec::new();
    for (index, service, label, tier) in [
        (1, "openai", "charge-basis-override", Some("plus")),
        (2, "openai", "charge-basis-plan", Some("plus")),
        (3, "openai", "charge-basis-method", None),
        (4, "openai", "charge-basis-missing-plan", Some("absent_plan")),
        (5, "openai", "charge-basis-future", Some("future_plan")),
        (6, "fixture-provider", "charge-basis-unknown", None),
    ] {
        let id = format!("apikey:{service}:{label}");
        rig.store.create(&id, &record).unwrap();
        rig.store.force_credential_incarnation_for_test(&id, &format!("{index:032x}"));
        if let Some(tier) = tier {
            rig.store.set_plan_audited(&id, Some(tier), AuditCtx::admin(AuditOp::SetPlan)).unwrap();
        }
        if index == 2 {
            grant_for(&rig.store, "charge-basis-reader", &id, GrantOperation::Read);
        } else {
            rig.grant("charge-basis-reader", &id);
        }
        ids.push(id);
    }
    // Pin the observation clock used by plan metadata rather than deleting it
    // from the reply (it also participates in the watch view).
    rusqlite::Connection::open(&rig.db_path).unwrap().execute(
        "UPDATE credential_plan_tiers SET observed_at_ms = 25", [],
    ).unwrap();
    admin_ops::apply(&rig.store, admin_ops::AdminOpBody::SetChargeBasis {
        v: admin_ops::ADMIN_OP_SCHEMA_V2,
        credential_id: override_id.into(),
        incarnation: None,
        charge_basis: Some(ChargeBasis::MeteredApi),
        allowance: None,
        items: None,
    }, "fixture", ApprovalContext::Exempt).unwrap();

    rig.bind(1, reserved("charge-basis-reader"));
    rig.bind(2, reserved("charge-basis-reader"));
    let offline = || |method, _params| {
        assert_eq!(method, "catalog.status");
        ready(Err::<serde_json::Value, _>("not running"))
    };
    assert!(crate::catalog_copy::poll_once(&rig.store, offline()).await.is_err());
    rig.open(1, 1, json!({})).await;
    let mut initial_notice = rig.notice(1, 1, 1).await;
    initial_notice["epoch"] = json!("00000000000000000000000000000000");
    rig.dispatch(2, 2, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let offline_reply: serde_json::Value = serde_json::from_slice(&rig.next().await.body).unwrap();
    assert_eq!(offline_reply["result"]["view"], initial_notice["view"]);
    let rows = |reply: &serde_json::Value, id: &str| reply["result"]["credentials"].as_array().unwrap().iter()
        .find(|row| row["id"] == id).unwrap().clone();
    for id in &ids[1..] {
        assert!(rows(&offline_reply, id).get("charge_basis").is_none());
    }

    let source = json!({"ref":"https://example.invalid/billing", "quote":"Fixture billing evidence"});
    let prices = json!({
        "resolved_at_ms": 50, "tier_vocabulary":"exact keys", "unit_policy":"fixture units", "prices": [],
        "charge_basis": [{"provider_id":"openai", "auth_method":"apikey", "basis":"subscription_included", "established_at_ms":25, "source":source}],
        "plan_charge_basis": [
            {"provider_id":"openai", "tier":"plus", "basis":"subscription_included", "established_at_ms":25, "until_ms":100, "source":source},
            {"provider_id":"openai", "tier":"future_plan", "basis":"future_basis", "established_at_ms":25, "source":source}
        ],
    });
    let mut calls = Vec::new();
    crate::catalog_copy::poll_once(&rig.store, |method, params| {
        calls.push((method, params));
        ready(Ok::<_, ()>(if method == "catalog.status" { json!({"rates_version":1}) } else { prices.clone() }))
    }).await.unwrap();
    assert_eq!(calls, [("catalog.status", json!({"polls":0})), ("plan.prices", json!({}))]);
    let mut update_notice = rig.notice(1, 1, 2).await;
    update_notice["epoch"] = initial_notice["epoch"].clone();
    assert_ne!(initial_notice["view"], update_notice["view"]);
    assert_eq!(initial_notice["keys"], update_notice["keys"]);

    crate::catalog_copy::poll_once(&rig.store, |method, _| {
        assert_eq!(method, "catalog.status", "unchanged version must not read prices");
        ready(Ok::<_, ()>(json!({"rates_version":1})))
    }).await.unwrap();
    // A plausible but malformed second body must not change the saved copy.
    let mut malformed = prices.clone();
    malformed["plan_charge_basis"][0]["until_ms"] = json!(24);
    let refused = crate::catalog_copy::poll_once(&rig.store, |method, _| ready(Ok::<_, ()>(
        if method == "catalog.status" { json!({"rates_version":2}) } else { malformed.clone() }
    ))).await;
    assert_eq!(refused, Err("invalid plan.prices reply"));
    assert!(crate::catalog_copy::poll_once(&rig.store, offline()).await.is_err());
    assert_eq!(rig.store.catalog_copy().unwrap().unwrap().rates_version, 1);

    rig.dispatch(2, 3, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let saved_reply: serde_json::Value = serde_json::from_slice(&rig.next().await.body).unwrap();
    assert_eq!(saved_reply["result"]["view"], update_notice["view"]);
    for (id, expected) in ids.iter().zip([Some("override"), Some("plan"), Some("method"), Some("method"), Some("method"), None]) {
        let row = rows(&saved_reply, id);
        assert_eq!(row["charge_basis_source"].as_str(), expected, "{id}");
        assert_eq!(row["charge_basis"].as_str(), expected.map(|source| if source == "override" { "metered_api" } else { "subscription_included" }), "{id}");
    }

    let mut completion = rig.surface.watches.completed.subscribe();
    completion.wait_for(|count| *count >= 2).await.unwrap();
    // Change the clock without a store write. Only the scheduled expiry can wake
    // the watch. The winning basis is unchanged but its source becomes `method`.
    clock.store(100, Ordering::SeqCst);
    let mut expiry_notice = rig.notice(1, 1, 3).await;
    expiry_notice["epoch"] = initial_notice["epoch"].clone();
    assert_ne!(expiry_notice["view"], update_notice["view"]);
    assert_eq!(expiry_notice["keys"], update_notice["keys"]);

    admin_ops::apply(&rig.store, admin_ops::AdminOpBody::SetChargeBasis {
        v: admin_ops::ADMIN_OP_SCHEMA_V2,
        credential_id: override_id.into(),
        incarnation: None,
        charge_basis: None,
        allowance: None,
        items: None,
    }, "fixture", ApprovalContext::Exempt).unwrap();
    let mut cleared_notice = rig.notice(1, 1, 4).await;
    cleared_notice["epoch"] = initial_notice["epoch"].clone();
    assert_ne!(cleared_notice["view"], expiry_notice["view"]);
    assert_eq!(cleared_notice["keys"], expiry_notice["keys"]);

    let cases = json!({
        "no_copy": offline_reply, "saved_copy": saved_reply,
        "watch_before_copy": initial_notice, "watch_after_copy": update_notice,
        "watch_at_expiry": expiry_notice,
        "watch_after_clear": cleared_notice,
    });
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    charge_basis_fixture::pin_charge_basis_sample("scoped.json", &bytes);
    charge_basis_fixture::pin_charge_basis_v1_1_sample("scoped.json", &bytes);
}
