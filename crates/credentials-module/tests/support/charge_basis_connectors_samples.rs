use super::{charge_basis_samples::pin_charge_basis_v1_1_sample, *};
use credentials_core::{
    charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines},
    federation::NewRemoteRecord,
};

const OVERRIDE: &str = "apikey:openai:charge-basis-override";
const PLAN: &str = "apikey:openai:charge-basis-plan";
const METHOD: &str = "apikey:openai:charge-basis-method";
const UNKNOWN: &str = "apikey:fixture-provider:charge-basis-unknown";
const COPY: &str = "oauth:anthropic:charge-basis-copy";

fn seed(rig: &Rig) {
    for id in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    for (index, id) in [OVERRIDE, PLAN, METHOD, UNKNOWN].into_iter().enumerate() {
        rig.store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"fixture".to_vec(),
                    None,
                ),
            )
            .unwrap();
        rig.store
            .force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
    }
    rig.store
        .set_plan_audited(PLAN, Some("plus"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    rig.store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: COPY.into(),
            home_member: "fed-computer:22222222222222222222222222222222".into(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: Some(credentials_core::plan_detection::DetectedPlan {
                tier: Some("pro".into()),
                raw: None,
                observed_at_ms: 25,
            }),
            identity: Default::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    let db = rig.db();
    db.execute("UPDATE credentials SET created_at_ms = 25", [])
        .unwrap();
    db.execute(
        "UPDATE remote_records SET created_at_ms = 25, incarnation = ?1",
        ["00000000000000000000000000000005"],
    )
    .unwrap();
}

fn catalog(rig: &Rig, version: u64, openai_method_basis: &str) {
    let claim = |provider: &str, key: &str, basis: &str| CatalogClaim {
        provider_id: provider.into(),
        key: key.into(),
        basis: basis.into(),
        established_at_ms: 25,
        until_ms: None,
    };
    rig.store
        .save_catalog_copy(&CatalogCopy {
            rates_version: version,
            trust_id: None,
            fetched_at_ms: 25,
            timelines: CatalogTimelines::new(
                vec![
                    CatalogClaim {
                        until_ms: Some(100),
                        ..claim("openai", "plus", "subscription_included")
                    },
                    claim("anthropic", "pro", "subscription_included"),
                ],
                vec![
                    claim("openai", "apikey", openai_method_basis),
                    claim("anthropic", "oauth", "subscription_included"),
                ],
            )
            .unwrap(),
        })
        .unwrap();
}

async fn set(rig: &Rig, value: Value) {
    let frame = rig.request(OP_OPERATOR_OP, json!({"op":"admin.set_charge_basis", "v":2, "credential_id":OVERRIDE, "charge_basis":value})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(reply["result"], json!({"charge_basis":value}));
}

async fn list(rig: &Rig) -> Value {
    let frame = rig.request("connectors.list", json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice(&frame.body).unwrap()
}

fn row<'a>(listing: &'a Value, id: &str) -> &'a Value {
    listing["result"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
}

async fn notice(rx: &mut mpsc::Receiver<Frame>, seq: u64, listing: &Value) {
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("connector watch did not publish the changed charge basis")
        .unwrap();
    assert_eq!(frame.header.ty, FrameType::StreamData);
    let notice: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(notice["seq"], seq);
    assert_eq!(notice["version"], listing["result"]["version"]);
}

#[tokio::test]
async fn charge_basis_sample_connectors_desktop_lists_sources_and_watches_changes() {
    let rig = Rig::new(vec![]);
    let clock = Arc::new(AtomicU64::new(50));
    let watch_clock = Arc::clone(&clock);
    assert!(rig
        .surface
        .watches
        .charge_basis_clock
        .set(Box::new(move || watch_clock.load(Ordering::SeqCst)))
        .is_ok());
    rig.bind_desktop().await;
    seed(&rig);
    catalog(&rig, 1, "metered_api");
    set(&rig, json!("metered_api")).await;

    let initial = list(&rig).await;
    for (id, basis, source) in [
        (OVERRIDE, "metered_api", "override"),
        (PLAN, "subscription_included", "plan"),
        (METHOD, "metered_api", "method"),
    ] {
        let row = row(&initial, id);
        assert_eq!(row["charge_basis"], basis, "{id}");
        assert_eq!(row["charge_basis_source"], source, "{id}");
    }
    assert_eq!(row(&initial, COPY)["plan"]["tier"], "pro");
    assert_eq!(row(&initial, COPY)["fusiform_provider_id"], "anthropic");
    assert!(row(&initial, COPY)["home_computer"].is_string());
    for id in [UNKNOWN, COPY] {
        assert!(row(&initial, id).get("charge_basis").is_none(), "{id}");
        assert!(
            row(&initial, id).get("charge_basis_source").is_none(),
            "{id}"
        );
    }

    let (control, _) = mpsc::channel(1);
    let (route, mut rx) = mpsc::channel(4);
    handle_frame(
        frame("connectors.watch", json!({})),
        &Egress { control, route },
        &rig.surface,
        &rig.admin,
        &rig.routes,
    )
    .await
    .unwrap();
    notice(&mut rx, 1, &initial).await;

    set(&rig, Value::Null).await;
    let cleared = list(&rig).await;
    assert_eq!(row(&cleared, OVERRIDE)["charge_basis"], "metered_api");
    assert_eq!(row(&cleared, OVERRIDE)["charge_basis_source"], "method");
    assert_ne!(cleared["result"]["version"], initial["result"]["version"]);
    notice(&mut rx, 2, &cleared).await;

    catalog(&rig, 2, "subscription_included");
    let updated = list(&rig).await;
    assert_eq!(
        row(&updated, OVERRIDE)["charge_basis"],
        "subscription_included"
    );
    assert_eq!(row(&updated, OVERRIDE)["charge_basis_source"], "method");
    assert_ne!(updated["result"]["version"], cleared["result"]["version"]);
    notice(&mut rx, 3, &updated).await;

    // Let the watch finish the catalog-update snapshot, then expire the plan
    // without committing anything to the vault.
    let mut completed = rig.surface.watches.completed.subscribe();
    completed.wait_for(|count| *count >= 3).await.unwrap();
    clock.store(100, Ordering::SeqCst);
    let expired = list(&rig).await;
    assert_eq!(row(&expired, PLAN)["charge_basis"], "subscription_included");
    assert_eq!(row(&expired, PLAN)["charge_basis_source"], "method");
    assert_ne!(expired["result"]["version"], updated["result"]["version"]);
    notice(&mut rx, 4, &expired).await;

    rig.surface.watches.finish_all().await.unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::StreamEnd);

    let mut bytes = serde_json::to_vec_pretty(&initial).unwrap();
    bytes.push(b'\n');
    pin_charge_basis_v1_1_sample("connectors.json", &bytes);
}
