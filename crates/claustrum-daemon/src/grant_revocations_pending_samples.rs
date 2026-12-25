mod grant_revocations_pending_samples {
    use super::{
        reserved, sc_sha256_hex, sc_unb64, scoped_rig, scoped_route_reply_bytes, sf_install,
        sf_run, AuditCtx, AuditOp, CredentialKind, EncryptedStore, VaultRecord, OP_GET_SCOPED,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        admin_approval::ApprovalGuard,
        admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2},
        agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
        catalog::PROVIDER_CATALOG,
        secret::Secret,
        store::{AccessRequestOutcome, DesktopApprovalCheck, DesktopApprovalOp, SetCategoryMode},
    };
    use serde_json::{json, Value};

    const SET: &str = "grant-revocations-pending-v1";
    const NOW: i64 = 1_800_000_000_000;
    const DESKTOP: &str = "44444444444444444444444444444444";
    const MATERIAL: &[u8] = b"fixture-not-a-secret";
    const PROVIDER: &str = "openai";
    const CONNECT_REF: &str = "sample-connection";
    const SCOPED_ID: &str = "apikey:sample-category-key";
    const CATEGORY: &str = "sample-key-category";
    const READER: &str = "sample-reader";

    fn approve(store: &EncryptedStore, op: DesktopApprovalOp, envelope: Value) -> Value {
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let check = store.check_desktop_approval(op, bytes, None, NOW).unwrap();
        let DesktopApprovalCheck::Confirm(plan) = check else {
            panic!("expected a desktop confirmation for {envelope}");
        };
        store.commit_desktop_approval(plan, || NOW).unwrap()
    }

    fn approve_flow(store: &std::sync::Arc<EncryptedStore>, params: &Value) {
        let crate::secret_use::UseAnswer::Reply(reply) =
            crate::secret_use::serve_flow_approval(store, Some(&reserved("basal")), params, || NOW)
        else {
            panic!("expected a flow approval reply");
        };
        assert_eq!(reply["status"], "approval_required", "{reply}");
        let statement = sc_unb64(reply["statement_b64url"].as_str().unwrap());
        let granted = approve(
            store,
            DesktopApprovalOp::Secret,
            json!({
                "v":"ck-secret-use-envelope/v1", "decision":"allow", "duration":"version",
                "grant_expires_at_ms":0, "device_fingerprint":DESKTOP, "issued_at_ms":NOW,
                "items":[{"request_id":reply["request_id"], "statement_sha256":sc_sha256_hex(&statement)}],
            }),
        );
        assert_eq!(granted["results"][0]["outcome"], "granted", "{granted}");
    }

    fn named_key(store: &EncryptedStore, request: &Value) {
        let material = SecretMaterial::ApiKey(Secret::new(MATERIAL.to_vec()));
        let put = SecretPut { port: None,
            kind: "agent_api_key".into(),
            name: request["name"].as_str().unwrap().into(),
            host: Some(request["target"]["host"].as_str().unwrap().into()),
            path_prefix: Some(request["target"]["path"].as_str().unwrap().into()),
            location: Some("authorization_bearer".into()),
            origin: None,
            rules: None,
            origins: None,
            program: None,
            r#use: None,
            targets: None,
            material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
        };
        store.secret_put_audited(&put, "fixture").unwrap();
    }

    fn static_record() -> VaultRecord {
        VaultRecord::new_static(CredentialKind::ApiKey, "fixture", MATERIAL.to_vec(), None)
    }

    fn enable_desktop_approvals(store: &EncryptedStore) {
        store
            .set_federation_self_member_audited(
                &format!("fed-computer:{DESKTOP}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
    }

    fn scoped_category_grant(store: &EncryptedStore) {
        store.create(SCOPED_ID, &static_record()).unwrap();
        store
            .set_categories_audited(
                SCOPED_ID,
                SetCategoryMode::Set,
                &[CATEGORY.into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        let op: AdminOpBody = serde_json::from_value(json!({
            "op":"admin.grant_create_v2", "v":ADMIN_OP_SCHEMA_V2, "principal_kind":"reserved",
            "principal_id":READER, "selector_kind":"category", "selector":CATEGORY, "operation":"read",
        })).unwrap();
        let request_key = "revocations-sample-category";
        EncryptedStore::fix_access_request_id_for_test(request_key, &"ab".repeat(32));
        approve_read_grant(store, &op, request_key);
    }

    fn approve_read_grant(store: &EncryptedStore, op: &AdminOpBody, request_key: &str) {
        let AccessRequestOutcome::File(filing) =
            store.request_access(request_key, op, || NOW).unwrap()
        else {
            panic!("expected an access card for the category grant");
        };
        let granted = approve(
            store,
            DesktopApprovalOp::Access,
            json!({
                "v":"ck-vault-access-envelope/v1", "decision":"allow", "device_fingerprint":DESKTOP,
                "issued_at_ms":NOW, "request_id":filing.request_id,
                "statement_sha256":sc_sha256_hex(&sc_unb64(&filing.statement_b64url)),
            }),
        );
        assert_eq!(granted["state"], "approved", "{granted}");
    }

    #[tokio::test(start_paused = true)]
    async fn grant_revocations_pending_samples_are_pinned() {
        const BASAL_CHANNEL: u16 = 61;
        const READER_CHANNEL: u16 = 62;
        let (surface, admin, store) = scoped_rig(200);
        enable_desktop_approvals(&store);
        admin.record_bind_at(BASAL_CHANNEL, 1, reserved("basal"), "");
        admin.record_bind_at(READER_CHANNEL, 1, reserved(READER), "");

        let named = sf_run(false);
        named_key(&store, &named);
        approve_flow(&store, &sf_install(false));

        let provider = PROVIDER_CATALOG.api_key_provider(PROVIDER).unwrap();
        let mut entry_approval = sf_install(false);
        entry_approval["name"] = json!("sample-connected-key");
        entry_approval["target"]["host"] = json!(provider.hosts[0]);
        entry_approval["provider"] = json!(PROVIDER);
        entry_approval["connect_ref"] = json!(CONNECT_REF);
        approve_flow(&store, &entry_approval);
        store
            .create_login_key_with_connect_ref(
                PROVIDER_CATALOG,
                provider.default_id,
                &static_record(),
                CONNECT_REF,
                "fixture",
                None,
                ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let mut entry = named.clone();
        entry.as_object_mut().unwrap().remove("name");
        entry["target"] = entry_approval["target"].clone();
        entry["provider"] = json!(PROVIDER);

        scoped_category_grant(&store);
        let mut missing = named.clone();
        missing["stamp"]["attributes"]["flow_install_id"] = json!("install-without-grant");

        let requests = [
            (
                "named-flow-key",
                BASAL_CHANNEL,
                "reserved:basal",
                "secret.use",
                named,
            ),
            (
                "connection-entry",
                BASAL_CHANNEL,
                "reserved:basal",
                "secret.use",
                entry,
            ),
            (
                "scoped-category-read",
                READER_CHANNEL,
                "reserved:sample-reader",
                OP_GET_SCOPED,
                json!({"credential_id":SCOPED_ID}),
            ),
        ];
        let send = async |channel, method, params| -> Value {
            let bytes = scoped_route_reply_bytes(&surface, &admin, channel, method, params).await;
            serde_json::from_slice(&bytes).unwrap()
        };

        let barrier = store.grant_revoke_barrier();
        barrier.arm();
        let binding = barrier.bind("box_sample").unwrap();
        assert!(barrier.is_closed());
        let effects = || {
            (
                store.audit_tip().unwrap(),
                store.recent_auth_events(64).unwrap().len(),
                store.secret_permissions_list(None, NOW).unwrap(),
            )
        };
        let before = effects();
        let mut cases = Vec::new();
        for (case, channel, route, method, params) in &requests {
            let pending = send(*channel, method, params.clone()).await;
            assert_eq!(
                pending,
                json!({"result":{"error":{
                    "code":"grant_revocations_pending", "class":"transient",
                }}}),
                "{case}"
            );
            assert_eq!(
                effects(),
                before,
                "{case} must not use the grant or record an event"
            );
            cases.push(
                json!({"case":case, "route":route, "request":{"method":method, "params":params},
                "reply_while_closed":pending}),
            );
        }

        let refused = send(BASAL_CHANNEL, "secret.use", missing.clone()).await;
        assert_eq!(
            refused,
            json!({"result":{"error":{"code":"not_found", "class":"permanent"}}})
        );
        assert_eq!(
            store.recent_auth_events(1).unwrap()[0].detail.as_deref(),
            Some("flow_no_grant")
        );

        barrier.drained(&binding);
        assert!(!barrier.is_closed());
        for ((case, channel, _, method, params), sample) in requests.into_iter().zip(&mut cases) {
            let reply = send(channel, method, params).await;
            if method == OP_GET_SCOPED {
                assert_eq!(reply["result"]["payload"], json!(MATERIAL), "{case}");
            } else {
                assert_eq!(reply["result"]["status"], "released", "{case}");
                assert_eq!(
                    reply["result"]["key_b64url"],
                    URL_SAFE_NO_PAD.encode(MATERIAL),
                    "{case}"
                );
            }
            sample["reply_after_drain"] = reply;
        }
        cases.push(
            json!({"case":"missing-flow-grant", "route":"reserved:basal",
            "request":{"method":"secret.use", "params":missing}, "reply_while_closed":refused}),
        );

        crate::phone_sample_pin::pin(
            SET,
            "CK_EMIT_SECRET_VECTORS",
            &json!({"samples":SET, "cases":cases}),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_without_bus_lets_saved_flow_and_enrolled_plugin_grants_serve() {
        use credentials_core::enrollment::{enrollment_secret_hash, EnrollmentPoll};

        const BASAL_CHANNEL: u16 = 71;
        const PLUGIN_CHANNEL: u16 = 72;
        const PLUGIN: &str = "fixture-plugin";
        let (surface, admin, store) = scoped_rig(201);
        enable_desktop_approvals(&store);
        admin.record_bind_at(BASAL_CHANNEL, 1, reserved("basal"), "");
        let flow = sf_run(false);
        named_key(&store, &flow);
        approve_flow(&store, &sf_install(false));

        let secret = "a1".repeat(32);
        let enrollment = store
            .propose_enrollment(PLUGIN, &enrollment_secret_hash(&secret).unwrap())
            .unwrap();
        store
            .approve_enrollment_with_grants(&enrollment.request_id, PLUGIN, false, "operator")
            .unwrap();
        let EnrollmentPoll::Approved { token, .. } = store
            .poll_enrollment(&enrollment.request_id, &secret)
            .unwrap()
        else {
            panic!("the fixture plugin must be enrolled");
        };
        store.create(SCOPED_ID, &static_record()).unwrap();
        let op = serde_json::from_value(json!({
            "op":"admin.grant_create_v2", "v":ADMIN_OP_SCHEMA_V2,
            "principal_kind":"enrolled", "principal_id":PLUGIN,
            "selector_kind":"exact", "selector":SCOPED_ID, "operation":"read",
        })).unwrap();
        approve_read_grant(&store, &op, "catalog-no-bus-plugin-grant");
        let plugin = json!({"credential_id":SCOPED_ID,"enrollment_token":token});

        let worker = crate::grant_revoke_consumer::Consumer::new(store.clone(), Default::default());
        let mut changes = store.grant_revoke_barrier().subscribe();
        let send = async |channel, method, params| -> Value {
            let bytes = scoped_route_reply_bytes(&surface, &admin, channel, method, params).await;
            serde_json::from_slice(&bytes).unwrap()
        };
        let pending = json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}});
        assert_eq!(send(BASAL_CHANNEL, "secret.use", flow.clone()).await, pending);
        assert_eq!(send(PLUGIN_CHANNEL, OP_GET_SCOPED, plugin.clone()).await, pending);

        let (stop, cancelled) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(worker.run(
            async || Ok(json!({"catalog_complete":true,"modules":[]})),
            async || -> Result<cortexkit_bus_client::BusClient, ()> {
                panic!("a complete catalog without ckbus must not dial the bus")
            },
            || None,
            cancelled,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(10), changes.changed())
            .await.unwrap().unwrap();
        assert_eq!(send(BASAL_CHANNEL, "secret.use", flow).await["result"]["status"], "released");
        assert_eq!(send(PLUGIN_CHANNEL, OP_GET_SCOPED, plugin).await["result"]["payload"], json!(MATERIAL));
        stop.send(()).unwrap();
        task.await.unwrap();
    }
}
