use super::*;

include!("charge_allowance_samples.rs");

const INCARNATION: &str = "00000000000000000000000000000001";

fn with_allowance(amount: &str, unit: &str) -> Value {
    json!({"op":"admin.set_charge_basis", "v":3, "credential_id":KEY,
        "incarnation":INCARNATION, "charge_basis":"metered_api",
        "allowance":{"amount":amount, "unit":unit}})
}

async fn desktop(rig: &Rig, op: &Value) -> Value {
    sample(
        OP_OPERATOR_OP,
        op,
        rig.request(OP_OPERATOR_OP, op.clone()).await,
    )
}

async fn connector_row(rig: &Rig) -> Value {
    let frame = rig.request("connectors.list", json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    reply["result"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == KEY)
        .unwrap()
        .clone()
}

#[tokio::test]
async fn charge_allowance_sample_admin_and_connectors_record_real_replies() {
    let open = Rig::new(vec![]);
    open.store.create(KEY, &key_record()).unwrap();
    open.store
        .force_credential_incarnation_for_test(KEY, INCARNATION);
    open.db()
        .execute("UPDATE credentials SET created_at_ms = 25", [])
        .unwrap();
    open.bind_desktop().await;
    assert!(connector_row(&open).await.get("charge_allowance").is_none());

    let set = with_allowance("1000", "request");
    let set_reply = desktop(&open, &set).await;
    assert_eq!(
        set_reply["reply"]["result"],
        json!({"charge_basis":"metered_api", "allowance":set["allowance"]})
    );
    let connector = connector_row(&open).await;
    assert_eq!(connector["charge_allowance"], set["allowance"]);
    assert_eq!(connector["charge_basis"], "metered_api");
    assert_eq!(connector["charge_basis_source"], "override");
    let mut cases = json!({"set": set_reply, "connectors_list_row": connector});

    let before = open.store.read_audit(None).unwrap().len();
    let mut subscription = set.clone();
    subscription["charge_basis"] = json!("subscription_included");
    let mut no_basis = set.clone();
    no_basis["charge_basis"] = Value::Null;
    let mut v2 = set.clone();
    v2["v"] = json!(2);
    let mut null = set.clone();
    null["allowance"] = Value::Null;
    for (name, body) in [
        ("with_subscription", subscription.clone()),
        ("with_clear", no_basis),
        ("with_v2", v2),
        ("null_allowance", null),
        ("zero", with_allowance("0", "request")),
        ("usd_precision", with_allowance("0.001", "usd")),
        ("bad_unit", with_allowance("5", "Bad-Unit")),
    ] {
        let refusal = desktop(&open, &body).await;
        let error = &refusal["reply"]["result"]["error"];
        assert_eq!(error["code"], "invalid_params", "{name}");
        assert_eq!(error["class"], "permanent", "{name}");
        assert!(
            error["message"].as_str().unwrap().contains("allowance"),
            "{name}"
        );
        cases[name] = refusal;
    }
    let signed_refusal = signed(&open, &subscription).await;
    assert_eq!(signed_refusal["reply"]["code"], "admin_refused");
    assert!(signed_refusal["reply"]["message"]
        .as_str()
        .unwrap()
        .starts_with("invalid_params/permanent: The allowance"));
    cases["signed_with_subscription"] = signed_refusal;
    assert_eq!(open.store.read_audit(None).unwrap().len(), before);
    assert_eq!(
        connector_row(&open).await["charge_allowance"],
        set["allowance"]
    );

    let mut clear = set.clone();
    clear.as_object_mut().unwrap().remove("allowance");
    clear["charge_basis"] = Value::Null;
    let cleared = desktop(&open, &clear).await;
    assert_eq!(cleared["reply"]["result"], json!({"charge_basis":null}));
    cases["clear"] = cleared;
    assert!(connector_row(&open).await.get("charge_allowance").is_none());

    desktop(&open, &set).await;
    let v2 = set_with_incarnation(INCARNATION, json!("metered_api"));
    assert_eq!(
        desktop(&open, &v2).await["reply"]["result"],
        json!({"charge_basis":"metered_api"})
    );
    assert!(connector_row(&open).await.get("charge_allowance").is_none());

    let targets: Vec<_> = open
        .store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "set_charge_basis")
        .map(|row| row.credential_id.unwrap())
        .collect();
    for transition in [
        "|metered_api:1000:request",
        "metered_api:1000:request|",
        "metered_api:1000:request|metered_api",
    ] {
        assert!(
            targets.contains(&format!("charge_basis:{KEY}|{transition}")),
            "{targets:?}"
        );
    }
    assert_eq!(open.store.verify_audit_chain().unwrap(), None);

    let careful = rig();
    careful
        .store
        .force_credential_incarnation_for_test(KEY, INCARNATION);
    careful.bind_desktop().await;
    let (wake, mut asked) = mpsc::unbounded_channel();
    careful
        .admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(wake)));
    let metered = set_with_incarnation(INCARNATION, json!("metered_api"));
    let change = with_allowance("5.00", "usd");
    desktop_without_prompt(&careful, &mut asked, &metered).await;
    let request = careful.request(OP_OPERATOR_OP, change.clone());
    tokio::pin!(request);
    let (prompt, decide) = tokio::select! {
        biased;
        _ = &mut request => panic!("allowance was set before confirmation"),
        prompt = asked.recv() => prompt.unwrap(),
    };
    let prompt = serde_json::to_value(prompt).unwrap();
    assert_eq!(prompt["op"], "operator.confirm");
    for text in [KEY, "Set monthly free allowance to 5.00 USD"] {
        assert!(
            prompt["summary"].as_str().unwrap().contains(text),
            "{prompt}"
        );
    }
    assert!(careful
        .store
        .charge_basis_inventory()
        .unwrap()
        .allowance_for(KEY, INCARNATION)
        .is_none());
    assert!(decide
        .send(Ok(serde_json::from_value(confirmed()).unwrap()))
        .is_ok());
    let mut confirmation = sample(OP_OPERATOR_OP, &change, request.await);
    assert_eq!(
        confirmation["reply"]["result"]["allowance"],
        change["allowance"]
    );
    confirmation["confirmation"] = prompt;
    cases["careful_confirmation"] = confirmation;
    pin_allowance_sample("admin.json", &cases);
}
