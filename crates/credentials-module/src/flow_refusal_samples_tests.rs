use credentials_core::record::CredentialKind;

#[tokio::test]
async fn flow_refusal_samples_are_generated_by_the_provider_handlers() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let basal = subc_protocol::Principal::Reserved {
        module_id: "basal".into(),
    };
    let channel = 215;
    bind_reserved_route(
        &rig.surface,
        &rig.admin,
        &rig.routes,
        channel,
        1,
        "basal",
        "",
    )
    .await;
    let mut ask = secret_golden("request_flow_approval.request.api_key");
    ask["provider"] = json!(row.key);
    ask["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});

    let missing = rig
        .route(channel, "secret.request_flow_approval", ask.clone())
        .await;
    assert_eq!(
        result(&missing),
        json!({"error":{"code":"needs_connect","class":"permanent","provider":"openai"}})
    );
    let mut wrong_host = ask.clone();
    wrong_host["target"]["port"] = json!(8443);
    let wrong = rig
        .route(channel, "secret.request_flow_approval", wrong_host.clone())
        .await;
    assert_eq!(result(&wrong), permanent("host_not_allowed"));
    let mut unusable = ask.clone();
    let kagi = PROVIDER_CATALOG.api_key_provider("kagi").unwrap();
    unusable["provider"] = json!(kagi.key);
    unusable["target"]["host"] = json!(kagi.hosts[0]);
    let refused = rig
        .route(channel, "secret.request_flow_approval", unusable.clone())
        .await;
    assert_eq!(result(&refused), permanent("provider_not_flow_usable"));

    let labeled = format!("{}:work", row.default_id);
    for id in [row.default_id, &labeled] {
        let record = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "fixture",
            b"fixture-api-key".to_vec(),
            None,
        );
        rig.store.create(id, &record).unwrap();
    }
    let choose = rig
        .route(channel, "secret.request_flow_approval", ask.clone())
        .await;
    assert_eq!(
        result(&choose),
        json!({"error":{"code":"entry_choice_required","class":"permanent",
        "candidates":[{"id":row.default_id,"label":null},{"id":labeled,"label":"work"}]}})
    );

    let mut selected = ask.clone();
    selected.as_object_mut().unwrap().remove("provider");
    selected["credential"] = json!(labeled);
    let asked = sc_use_answer(crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&basal),
        &selected,
        || NOW,
    ));
    assert_eq!(asked["status"], "approval_required");
    let statement = sc_unb64(asked["statement_b64url"].as_str().unwrap());
    let item =
        json!({"request_id":asked["request_id"],"statement_sha256":sc_sha256_hex(&statement)});
    let approved = route(
        &rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "version"),
    )
    .await;
    assert_eq!(result(&approved)["results"][0]["outcome"], "granted");

    let mut different_name = selected;
    different_name["name"] = json!("other-key");
    let conflict = rig
        .route(
            channel,
            "secret.request_flow_approval",
            different_name.clone(),
        )
        .await;
    assert_eq!(result(&conflict), permanent("grant_conflict"));

    let mut use_params = secret_golden("use.request.flow.api_key");
    use_params.as_object_mut().unwrap().remove("name");
    use_params["provider"] = json!(row.key);
    use_params["target"] = ask["target"].clone();
    let mut both_selectors = use_params.clone();
    both_selectors["name"] = json!("key");
    let invalid = rig
        .route(channel, "secret.use", both_selectors.clone())
        .await;
    assert_eq!(result(&invalid), permanent("invalid_request"));

    db(&rig)
        .execute(
            "UPDATE credentials SET state='needs_reauth' WHERE credential_id=?1",
            [&labeled],
        )
        .unwrap();
    let unavailable = rig.route(channel, "secret.use", use_params.clone()).await;
    assert_eq!(
        result(&unavailable),
        json!({"error":{"code":"credential_unavailable","class":"transient"}})
    );
    rig.store
        .remove_audited(&labeled, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let replaced = rig.route(channel, "secret.use", use_params.clone()).await;
    assert_eq!(result(&replaced), permanent("credential_replaced"));

    pin_sample(
        "connect-flow-v1",
        "provider-refusals.json",
        json!({
            "secret.request_flow_approval": {
                "needs_connect": record_sample(&ask, &missing),
                "host_not_allowed": record_sample(&wrong_host, &wrong),
                "provider_not_flow_usable": record_sample(&unusable, &refused),
                "entry_choice_required": record_sample(&ask, &choose),
                "grant_conflict": record_sample(&different_name, &conflict),
            },
            "secret.use": {
                "invalid_request": record_sample(&both_selectors, &invalid),
                "credential_unavailable": record_sample(&use_params, &unavailable),
                "credential_replaced": record_sample(&use_params, &replaced),
            },
        }),
    );
}
