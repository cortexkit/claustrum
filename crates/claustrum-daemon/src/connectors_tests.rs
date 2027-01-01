mod connectors_contract {
    use super::*;
    use credentials_core::{
        federation::NewRemoteRecord, record::RecordIdentity,
        test_support::log_capture::CapturedLogs,
    };
    use sha2::{Digest, Sha256};

    fn declaration(entries: serde_json::Value) -> serde_json::Value {
        use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin};
        serde_json::to_value(
            CallerAttestation::new(
                "declared-test",
                1,
                1,
                CallerClaim::Own,
                true,
                CallerOrigin::Release,
                "approved",
            )
            .unwrap()
            .with_declaration(
                json!({"v":1,"grants":entries}).as_object().unwrap().clone(),
                "digest",
            ),
        )
        .unwrap()
    }

    async fn declared_bind(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        principal: Option<subc_protocol::Principal>,
        harness: &str,
        caller: Option<serde_json::Value>,
    ) {
        let request = ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: 1,
            target: subc_protocol::RouteTarget::ToolProvider {
                module_id: "claustrum".into(),
            },
            identity: subc_protocol::BindIdentity::new(harness, "s"),
            principal,
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let mut body = serde_json::to_value(request).unwrap();
        if let Some(caller) = caller {
            let peer = subc_protocol::peer::RouteBindPeer::new()
                .with_caller(Some(serde_json::from_value(caller).unwrap()));
            body.as_object_mut().unwrap().extend(
                serde_json::to_value(peer)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone(),
            );
        }
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        handle_control_request(
            frame,
            &tx,
            surface,
            admin,
            &Arc::new(RouteEpochs::default()),
        )
        .await
        .unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
    }

    fn declared_set(
        admin: &admin_surface::AdminSurface,
        channel: u16,
    ) -> Arc<credentials_core::store::DeclaredGrantSet> {
        match admin.route_caller(channel) {
            federation::RouteCaller::Principal(caller) => caller.declared,
            _ => Arc::new(credentials_core::store::DeclaredGrantSet::empty()),
        }
    }

    fn declaration_audits(store: &EncryptedStore) -> usize {
        store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "declaration_seen")
            .count()
    }

    async fn settings_bind(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        channel: u16,
        principal: subc_protocol::Principal,
        harness: &str,
        claim: subc_protocol::peer::CallerClaim,
        member: Option<(u64, Vec<String>)>,
    ) {
        use subc_protocol::peer::{CallerAttestation, CallerOrigin, SettingsCredentials};
        let mut caller = CallerAttestation::new(
            "settings-test", 1, 1, claim, false, CallerOrigin::Release, "approved",
        ).unwrap();
        if let Some((generation, refs)) = member {
            let mut settings = SettingsCredentials::new(generation, Vec::<String>::new()).unwrap();
            // Keep raw refs so the bounds test doesn't deduplicate before it hits the vault.
            settings.refs = refs;
            caller = caller.with_settings_credentials(settings);
        }
        declared_bind(surface, admin, channel, Some(principal), harness, Some(serde_json::to_value(caller).unwrap())).await;
    }

    fn settings_api() -> VaultRecord {
        VaultRecord::new_static(CredentialKind::ApiKey, "test", vec![1], None)
    }

    #[tokio::test]
    async fn settings_refs_route_bind_decodes_published_caller_attestation() {
        use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin, SettingsCredentials};
        let (surface, admin, store, _db, _root) = rig(230);
        let id = "apikey:settings-wire";
        store.create(id, &settings_api()).unwrap();
        let attestation = CallerAttestation::new("settings-test", 1, 1, CallerClaim::Own, false, CallerOrigin::Release, "approved").unwrap()
            .with_settings_credentials(SettingsCredentials::new(42, [id]).unwrap());
        let caller = serde_json::to_value(attestation).unwrap();
        assert_eq!(caller["settings_credentials"], json!({"generation":42,"refs":[id]}));
        declared_bind(&surface, &admin, 77, Some(reserved("settings-wire")), "self", Some(caller)).await;
        let inventory = store.list_settings_ref_sets().unwrap();
        assert_eq!(inventory.rows.len(), 1, "the bind must persist the attested member before acknowledging it");
        assert_eq!(inventory.rows[0].set.refs(), [id]);
        let reply = routed_json(&surface, &admin, 77, OP_GET_SCOPED, json!({"credential_id":id})).await;
        assert!(reply["result"].get("payload").is_some());
    }

    fn settings_oauth(adapter: &str) -> VaultRecord {
        VaultRecord::new_oauth("test", adapter, credentials_core::oauth::OAuthCredential {
            access_token: "synthetic".to_owned().into(), refresh_token: "synthetic".to_owned().into(), expires_at_ms: None,
            token_url: String::new(), client_id: None, client_secret: None,
            mcp_token_auth: None, service_resource: None, scopes: vec![],
        }, vec![2])
    }

    #[tokio::test]
    async fn settings_refs_admit_own_non_first_party_and_replace_authority_on_rebind() {
        use subc_protocol::peer::CallerClaim;
        let (surface, admin, store, _db, _root) = rig(225);
        let id = "apikey:settings-test";
        store.create(id, &settings_api()).unwrap();
        let call = |channel| routed_json(&surface, &admin, channel, OP_GET_SCOPED, json!({"credential_id":id}));
        let picked = || Some((1, vec![id.to_owned()]));
        for (channel, principal, harness, claim, member) in [
            (77, reserved("picked-test"), "self", CallerClaim::Own, picked()),
            (78, reserved("picked-test"), "self", CallerClaim::Relay, picked()),
            (79, reserved("picked-test"), "fed-test", CallerClaim::Own, picked()),
            (80, subc_protocol::Principal::Direct, "self", CallerClaim::Own, picked()),
            (81, reserved("picked-test"), "self", CallerClaim::Own, None),
            (82, reserved("callosum"), "fed-phone:22222222222222222222222222222222", CallerClaim::Own, picked()),
        ] {
            settings_bind(&surface, &admin, channel, principal, harness, claim, member).await;
        }
        store.set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet)).unwrap();
        store.set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet)).unwrap();
        assert!(matches!(admin.route_caller(82), federation::RouteCaller::Phone(_)));
        let granted = call(77).await;
        assert!(granted["result"].get("payload").is_some());
        let refused = call(81).await;
        assert_eq!(refused["result"]["error"]["code"], "not_found");
        for channel in 78..=80 {
            assert_eq!(call(channel).await, refused);
        }
        assert_eq!(store.list_settings_ref_sets().unwrap().rows.len(), 1);
        let secret = "ba".repeat(32);
        let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
        let proposed = store.propose_enrollment("picked-test", &hash).unwrap();
        store.approve_enrollment(&proposed.request_id, "picked-test", "operator").unwrap();
        let credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } = store.poll_enrollment(&proposed.request_id, &secret).unwrap() else {
            panic!("expected an approved enrollment");
        };
        assert_eq!(routed_json(&surface, &admin, 77, OP_GET_SCOPED, json!({"credential_id":id,"enrollment_token":token})).await, refused);
        settings_bind(&surface, &admin, 77, reserved("picked-test"), "self", CallerClaim::Own, Some((2, vec![]))).await;
        assert_eq!(call(77).await, refused);
        assert!(store.list_settings_ref_sets().unwrap().rows[0].set.refs().is_empty());
    }

    fn settings_params(op: &str, id: &str, version: u64) -> serde_json::Value {
        match op {
            OP_REPORT_AUTH_FAILURE => json!({"credential_id":id,"record_version":version,"provider_status":401}),
            OP_REPORT_CONDITION => json!({"credential_id":id,"record_version":version,"provider_status":429,"reason":"quota"}),
            OP_CLEAR_CONDITION => json!({"credential_id":id,"record_version":version}),
            OP_USAGE_REPORT_SCOPED => json!({"credential_id":id,"reading":{"observedAtMs":12,"provider":"claude","headers":{}}}),
            _ => json!({"credential_id":id}),
        }
    }

    async fn exercise_settings_read_surface(op: &str) {
        use subc_protocol::peer::CallerClaim;
        let (surface, admin, store, _db, _root) = rig(226);
        let ids = ["oauth:settings-test", "signing:settings-test", "github_app:settings-test", "apikey:settings-test"];
        for (id, record) in ids.into_iter().zip([
            settings_oauth("stub"),
            VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![3], None),
            settings_oauth("github_app"),
            settings_api(),
        ]) {
            store.create(id, &record).unwrap();
        }
        settings_bind(&surface, &admin, 77, reserved("settings-test"), "self", CallerClaim::Own, Some((1, ids.into_iter().map(str::to_owned).collect()))).await;
        let call = |id| routed_reply(&surface, &admin, 77, op, settings_params(op, id, 1));
        let refused = call("uncovered").await;
        let refusal: serde_json::Value = serde_json::from_slice(&refused.1).unwrap();
        if op == OP_STATUS {
            assert_eq!(refusal["result"]["last_error_code"], "not_found");
        } else {
            assert_eq!(refusal["result"]["error"]["code"], "not_found");
        }
        for id in &ids[..3] {
            assert_eq!(call(id).await, refused, "{op} with {id}");
        }
        let pick = call(ids[3]).await;
        let allowed: serde_json::Value = serde_json::from_slice(&pick.1).unwrap();
        match op {
            OP_GET_SCOPED => assert!(allowed["result"].get("payload").is_some()),
            OP_STATUS => assert_eq!(allowed["result"]["ready"], true),
            OP_REPORT_AUTH_FAILURE => {
                assert_eq!(allowed["result"]["accepted"], true);
                let status = routed_json(&surface, &admin, 77, OP_STATUS, settings_params(OP_STATUS, ids[3], 1)).await;
                assert_eq!(status["result"]["last_error_code"], "needs_reauth");
            }
            OP_USAGE_REPORT_SCOPED => assert_eq!(allowed["result"]["accepted"], true),
            OP_REPORT_CONDITION => assert_eq!(allowed["result"]["error"]["code"], "condition_not_admitted"),
            OP_CLEAR_CONDITION => assert_eq!(allowed["result"], json!({"cleared":false})),
            OP_PUBLIC_KEY => assert_eq!(pick, refused),
            _ => unreachable!(),
        }
    }

    macro_rules! settings_read_surface_test {
        ($name:ident, $op:expr) => {
            #[tokio::test]
            async fn $name() { exercise_settings_read_surface($op).await; }
        };
    }

    settings_read_surface_test!(settings_refs_get_requires_api_key, OP_GET_SCOPED);
    settings_read_surface_test!(settings_refs_status_requires_api_key, OP_STATUS);
    settings_read_surface_test!(settings_refs_auth_failure_requires_api_key, OP_REPORT_AUTH_FAILURE);
    settings_read_surface_test!(settings_refs_usage_requires_api_key, OP_USAGE_REPORT_SCOPED);
    settings_read_surface_test!(settings_refs_report_condition_requires_api_key, OP_REPORT_CONDITION);
    settings_read_surface_test!(settings_refs_clear_condition_requires_api_key, OP_CLEAR_CONDITION);
    settings_read_surface_test!(settings_refs_public_key_refuses_all_kinds, OP_PUBLIC_KEY);

    #[tokio::test]
    async fn settings_refs_read_gateway_key_with_its_descriptor() {
        use subc_protocol::peer::CallerClaim;
        let (surface, admin, store, _db, _root) = rig(228);
        let provider = "openai-gw-settings";
        let id = format!("apikey:{provider}");
        let base_url = format!("http://{}:8220/v1", std::net::Ipv4Addr::LOCALHOST);
        store.gateway_create_audited(&id, &settings_api(), &credentials_core::GatewaySettings {
            base_url: base_url.clone(),
            auth: credentials_core::GatewayAuth { header: "authorization".into(), scheme: "bearer".into() },
            headers: vec![],
        }, &[provider.into()], AuditCtx::admin(AuditOp::Put), credentials_core::admin_approval::ApprovalGuard::EXEMPT).unwrap();
        settings_bind(&surface, &admin, 77, reserved("settings-test"), "self", CallerClaim::Own, Some((1, vec![id.clone()]))).await;
        let reply = routed_json(&surface, &admin, 77, OP_GET_SCOPED, json!({"credential_id":id})).await;
        assert!(reply["result"].get("payload").is_some());
        assert_eq!(reply["result"]["base_url"], base_url);
    }

    #[tokio::test]
    async fn settings_refs_malformed_members_leave_the_bind_usable_and_warn_once() {
        use subc_protocol::peer::CallerClaim;
        let (surface, admin, store, _db, _root) = rig(229);
        let id = "apikey:settings-valid";
        store.create(id, &settings_api()).unwrap();
        let logs = CapturedLogs::new();
        let invalid = [vec![id.to_owned(); 33], vec![id.into(), "invalid ref".into()], vec![id.into(), String::new()], vec![id.into(), "a".repeat(257)]];
        logs.follow(async {
            for (offset, refs) in invalid.into_iter().enumerate() {
                for _ in 0..2 {
                    settings_bind(&surface, &admin, 77 + offset as u16, reserved("settings-warn-test"), "self", CallerClaim::Own, Some((1 + offset as u64, refs.clone()))).await;
                }
            }
        }).await;
        let notes = logs.lines_where(|line| line.level == tracing::Level::WARN);
        assert_eq!(notes.len(), 4);
        logs.assert_never_logged("settings credential references ignored", [id]);
        for (offset, line) in notes.into_iter().enumerate() {
            assert_eq!(line.fields.len(), 3);
            assert_eq!(line.field("generation"), (1 + offset).to_string());
            assert_eq!(line.field("module"), "settings-warn-test");
            let channel = 77 + offset as u16;
            assert!(matches!(admin.route_caller(channel), federation::RouteCaller::Principal(_)));
            let reply = routed_json(&surface, &admin, channel, OP_GET_SCOPED, json!({"credential_id":id})).await;
            assert_eq!(reply["result"]["error"]["code"], "not_found");
        }
        assert!(store.list_settings_ref_sets().unwrap().rows.is_empty());
    }

    async fn settings_overwrite_after_kind_check(op: &str) {
        use subc_protocol::peer::CallerClaim;
        let (surface, admin, store, _db, _root) = rig(227);
        let id = "apikey:settings-overwritten";
        store.create(id, &settings_api()).unwrap();
        settings_bind(&surface, &admin, 77, reserved("settings-test"), "self", CallerClaim::Own, Some((1, vec![id.into()]))).await;
        let expected = routed_json(&surface, &admin, 77, op, settings_params(op, "uncovered", 1)).await;
        let write = Arc::clone(&store);
        surface.set_incarnation_hook("admitted", move || {
            write.replace_envelope_for_test(id, settings_oauth("stub"));
        });
        let actual = routed_json(&surface, &admin, 77, op, settings_params(op, id, 2)).await;
        let meta = store.meta(id).unwrap();
        assert_eq!(meta.record_version, 2, "the overwrite hook ran");
        assert_eq!(meta.state, credentials_core::store::RecordState::Active, "{op} changed the replacement");
        assert!(!meta.stale_pending, "{op} marked the replacement stale");
        assert_eq!(actual, expected, "{op}");
    }

    #[tokio::test]
    async fn settings_refs_overwrite_after_kind_check_refuses_get() {
        settings_overwrite_after_kind_check(OP_GET_SCOPED).await;
    }

    #[tokio::test]
    async fn settings_refs_overwrite_after_kind_check_refuses_auth_failure() {
        settings_overwrite_after_kind_check(OP_REPORT_AUTH_FAILURE).await;
    }

    #[tokio::test]
    async fn declared_admission_requires_every_attestation_and_route_condition() {
        let valid = declaration(json!([{"category":"llm-provider","operation":"read"}]));
        for condition in [
            "valid",
            "principal_absent",
            "direct",
            "unverified",
            "caller_absent",
            "first_party",
            "brokered",
            "relay",
            "legacy",
            "unknown_claim",
            "declaration_absent",
            "digest_absent",
            "digest_empty",
            "fed_gate_off",
            "member",
            "phone",
            "refused",
        ] {
            let (surface, admin, store, _db, _root) = rig(224);
            let mut principal = Some(reserved("striatum"));
            let mut caller = Some(valid.clone());
            let mut harness = "self";
            match condition {
                "principal_absent" => principal = None,
                "direct" => principal = Some(subc_protocol::Principal::Direct),
                "unverified" => principal = Some(subc_protocol::Principal::Unverified),
                "caller_absent" => caller = None,
                "first_party" => caller.as_mut().unwrap()["first_party"] = json!(false),
                "brokered" | "relay" | "legacy" => {
                    caller.as_mut().unwrap()["claim"] = json!(condition)
                }
                "unknown_claim" => caller.as_mut().unwrap()["claim"] = json!("new_claim"),
                "declaration_absent" => {
                    caller
                        .as_mut()
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove("declaration");
                }
                "digest_absent" => {
                    caller
                        .as_mut()
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove("declaration_digest");
                }
                "digest_empty" => caller.as_mut().unwrap()["declaration_digest"] = json!(""),
                "fed_gate_off" | "member" | "phone" | "refused" => {
                    principal = Some(reserved("callosum"));
                    harness = match condition {
                        "phone" => "fed-phone:22222222222222222222222222222222",
                        "refused" => "not-self",
                        _ => "fed-computer:22222222222222222222222222222222",
                    };
                    if condition != "fed_gate_off" {
                        store
                            .set_federation_member_mapping_audited(
                                true,
                                AuditCtx::admin(AuditOp::FederationGateSet),
                            )
                            .unwrap();
                        if condition == "phone" {
                            store
                                .set_secret_phone_mapping_audited(
                                    true,
                                    AuditCtx::admin(AuditOp::SecretPhoneGateSet),
                                )
                                .unwrap();
                        }
                    }
                }
                "valid" => {}
                _ => unreachable!(),
            }
            declared_bind(&surface, &admin, 77, principal, harness, caller).await;
            let accepted = condition == "valid";
            assert_eq!(
                declared_set(&admin, 77).grants().len(),
                usize::from(accepted),
                "{condition}"
            );
            assert_eq!(
                store.list_declared_grant_sets().unwrap().rows.len(),
                usize::from(accepted),
                "{condition}"
            );
            assert_eq!(
                declaration_audits(&store),
                usize::from(accepted),
                "{condition}"
            );
            assert!(store.list_read_grants().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn declared_rebind_row_is_inventory_not_live_authority_and_origin_does_not_gate() {
        let (surface, admin, store, _db, _root) = rig(225);
        let valid = declaration(json!([{"category":"llm-provider","operation":"read"}]));
        for origin in ["release", "development", "other"] {
            let mut caller = valid.clone();
            caller["origin"] = json!(origin);
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("striatum")),
                "self",
                Some(caller),
            )
            .await;
            assert_eq!(declared_set(&admin, 77).grants().len(), 1);
        }
        let first = store.list_declared_grant_sets().unwrap().rows.remove(0);
        assert_eq!(first.origin.as_deref(), Some("release"));
        assert_eq!(declaration_audits(&store), 1);
        for key in ["declaration", "declaration_digest", "first_party"] {
            let mut caller = valid.clone();
            if key == "first_party" {
                caller[key] = json!(false);
            } else {
                caller.as_object_mut().unwrap().remove(key);
            }
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("striatum")),
                "self",
                Some(caller),
            )
            .await;
            assert!(declared_set(&admin, 77).grants().is_empty());
            assert_eq!(store.list_declared_grant_sets().unwrap().rows[0], first);
            assert_eq!(declaration_audits(&store), 1);
        }
        let mut absent = valid.clone();
        absent.as_object_mut().unwrap().remove("declaration");
        absent.as_object_mut().unwrap().remove("declaration_digest");
        for expected in [2, 2] {
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("striatum")),
                "self",
                Some(absent.clone()),
            )
            .await;
            assert!(declared_set(&admin, 77).grants().is_empty());
            assert_eq!(declaration_audits(&store), expected);
            assert!(store.list_declared_grant_sets().unwrap().rows[0]
                .grants
                .grants()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn declared_row_read_and_write_failures_bind_without_declared_authority() {
        for fault in ["read", "write"] {
            let (surface, admin, store, db, _root) = rig(226);
            let conn = rusqlite::Connection::open(db).unwrap();
            if fault == "read" {
                conn.execute_batch("DROP TABLE declared_grant_sets")
                    .unwrap();
            } else {
                conn.execute_batch("CREATE TRIGGER refuse_declaration BEFORE INSERT ON declared_grant_sets BEGIN SELECT RAISE(ABORT, 'test write failure'); END").unwrap();
            }
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("striatum")),
                "self",
                Some(declaration(json!([
                    {"category":"llm-provider","operation":"read"}
                ]))),
            )
            .await;
            assert!(declared_set(&admin, 77).grants().is_empty(), "{fault}");
            assert_eq!(declaration_audits(&store), 0, "{fault}");
        }
    }

    fn declared_category(store: &EncryptedStore, id: &str) {
        store
            .set_categories_audited(
                id,
                credentials_core::store::SetCategoryMode::Set,
                &["llm-provider".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
    }

    fn declared_hand_grant(
        store: &EncryptedStore,
        module: &str,
        kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
    ) {
        store
            .create_read_grant_audited(
                "reserved",
                module,
                kind,
                selector,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn declared_policy_token_is_skipped_and_hand_grant_operations_stay_independent() {
        let (surface, admin, store, _db, _root) = rig(233);
        let id = "github_app:sample";
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("aft")),
            "self",
            Some(declaration(json!([
                {"category":"github-app-native","operation":"read"},
                {"category":"github-app-native","operation":"policy_token"},
                {"category":"github-app-native","operation":"list"}
            ]))),
        )
        .await;
        let declared = declared_set(&admin, 77);
        assert_eq!(
            declared
                .grants()
                .iter()
                .map(|grant| (grant.selector.as_str(), grant.operation))
                .collect::<Vec<_>>(),
            [
                ("github-app-native", GrantOperation::List),
                ("github-app-native", GrantOperation::Read),
            ]
        );
        assert!(store.list_read_grants().unwrap().is_empty());
        let covers = |module, op, grants: &credentials_core::store::DeclaredGrantSet| {
            store
                .read_grant_covers("reserved", module, id, op, grants)
                .unwrap()
        };
        assert!(!covers("aft", GrantOperation::PolicyToken, &declared));

        declared_hand_grant(&store, "aft", SelectorKind::Exact, id, GrantOperation::Read);
        assert!(covers("aft", GrantOperation::Read, &declared));
        assert!(!covers("aft", GrantOperation::PolicyToken, &declared));

        declared_hand_grant(
            &store,
            "plexus",
            SelectorKind::Exact,
            id,
            GrantOperation::PolicyToken,
        );
        let empty = credentials_core::store::DeclaredGrantSet::empty();
        assert!(covers("plexus", GrantOperation::PolicyToken, &empty));
        assert!(!covers("plexus", GrantOperation::Read, &empty));
    }

    #[tokio::test]
    async fn declared_scoped_union_matches_hand_grants_in_local_remote_and_audience_paths() {
        let (surface, admin, store, _db, _root) = rig(227);
        store
            .create(
                "apikey:declared",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"declared-value".to_vec(),
                    None,
                ),
            )
            .unwrap();
        declared_category(&store, "apikey:declared");
        store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: "oauth:declared-copy".into(),
                home_member: "fed-computer:22222222222222222222222222222222".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                categories: vec!["llm-provider".into()],
            })
            .unwrap();
        let audience = credentials_core::store::ACCOUNT_TOKEN_AUDIENCES[0];
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(declaration(json!([
                {"category":"llm-provider","operation":"read"},
                {"category":"llm-provider","operation":"list"},
                {"audience":audience,"operation":"account_token"},
                {"audience":"not-an-account-audience","operation":"account_token"}
            ]))),
        )
        .await;
        assert_eq!(declared_set(&admin, 77).grants().len(), 3);
        declared_bind(
            &surface,
            &admin,
            78,
            Some(reserved("hand-reader")),
            "self",
            None,
        )
        .await;
        let empty = routed_json(&surface, &admin, 78, OP_LIST_SCOPED, json!({})).await;
        for op in [GrantOperation::Read, GrantOperation::List] {
            declared_hand_grant(
                &store,
                "hand-reader",
                SelectorKind::Category,
                "llm-provider",
                op,
            );
        }
        declared_hand_grant(
            &store,
            "hand-reader",
            SelectorKind::Audience,
            audience,
            GrantOperation::AccountToken,
        );
        for (op, params) in [
            (OP_GET_SCOPED, json!({"credential_id":"apikey:declared"})),
            (OP_STATUS, json!({"credential_id":"apikey:declared"})),
            (OP_STATUS, json!({"credential_id":"oauth:declared-copy"})),
            (OP_LIST_SCOPED, json!({})),
            (OP_ACCOUNT_TOKEN, json!({"audience":audience})),
            (
                OP_USAGE_REPORT_SCOPED,
                json!({"credential_id":"apikey:declared", "reading":{"observedAtMs":12,"provider":"claude","headers":{}}}),
            ),
            (
                OP_REPORT_AUTH_FAILURE,
                json!({"credential_id":"apikey:declared", "record_version":1, "provider_status":401}),
            ),
        ] {
            let declared = routed_json(&surface, &admin, 77, op, params.clone()).await;
            let hand = routed_json(&surface, &admin, 78, op, params).await;
            assert_eq!(declared, hand, "{op}");
            assert_ne!(
                declared["result"]["error"]["code"],
                json!("not_found"),
                "{op}"
            );
        }
        let list = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
        assert_ne!(list["result"]["view"], empty["result"]["view"]);
        assert_eq!(
            list["result"]["grants"],
            list["result"]["grant_tuples"].as_array().unwrap().len()
        );
        let rows = list["result"]["credentials"].as_array().unwrap();
        assert!(
            rows.iter().any(|r| r["id"] == "oauth:declared-copy"),
            "remote projection must use the union"
        );
        assert!(rows.iter().any(|r| r["id"] == "apikey:declared"));
        assert!(!store
            .list_read_grants()
            .unwrap()
            .iter()
            .any(|g| g.principal_id == "striatum"));
    }

    #[tokio::test]
    async fn declared_deposit_matches_hand_and_duplicate_projection_and_transfer_fence_wins() {
        let (surface, admin, store, _db, _root) = rig(228);
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            None,
        )
        .await;
        deposit_cookie_grant(&store, "striatum", GrantOperation::Deposit);
        let hand = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
        store
            .revoke_read_grant_audited(
                "reserved",
                "striatum",
                SelectorKind::Category,
                "browser-session",
                GrantOperation::Deposit,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(declaration(json!([
                {"category":"browser-session","operation":"deposit"},
                {"category":"llm-provider","operation":"deposit"},
                {"exact":"apikey:declared","operation":"read"}
            ]))),
        )
        .await;
        assert_eq!(declared_set(&admin, 77).grants().len(), 1);
        assert_eq!(
            routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await,
            hand
        );
        let deposited = routed_json(
            &surface,
            &admin,
            77,
            OP_DEPOSIT_COOKIE,
            deposit_cookie_params(),
        )
        .await;
        assert!(deposited["result"]["error"].is_null(), "{deposited}");
        deposit_cookie_grant(&store, "striatum", GrantOperation::Deposit);
        assert_eq!(
            routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await,
            hand
        );
        let transfer = credentials_core::federation::VAULT_TRANSFER_ID;
        store
            .create(
                transfer,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "test",
                    credentials_core::kem::generate_key().unwrap().into_bytes(),
                    None,
                ),
            )
            .unwrap();
        declared_category(&store, transfer);
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(declaration(json!([
                {"category":"llm-provider","operation":"read"}
            ]))),
        )
        .await;
        let refused = routed_json(
            &surface,
            &admin,
            77,
            OP_PUBLIC_KEY,
            json!({"credential_id":transfer}),
        )
        .await;
        assert_eq!(refused["result"]["error"]["code"], "not_found");
        let list = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
        assert!(!list["result"]["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == transfer));
    }

    #[tokio::test]
    async fn declared_read_does_not_authorize_sign_open_or_seal_but_hand_grants_do() {
        use base64::Engine as _;
        let (surface, admin, store, _db, _root) = rig(229);
        store
            .create(
                "signing:declared",
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    test_ed25519_pem().into_bytes(),
                    None,
                ),
            )
            .unwrap();
        let pem = credentials_core::kem::generate_key().unwrap();
        let public = credentials_core::kem::public_half(&pem).unwrap().0;
        store
            .create(
                "kem:declared",
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into_bytes(), None),
            )
            .unwrap();
        for id in ["signing:declared", "kem:declared"] {
            declared_category(&store, id);
        }
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(declaration(json!([
                {"category":"llm-provider","operation":"read"},
                {"category":"llm-provider","operation":"list"},
                {"category":"llm-provider","operation":"sign"},
                {"category":"llm-provider","operation":"open"},
                {"category":"llm-provider","operation":"seal"}
            ]))),
        )
        .await;
        assert_eq!(declared_set(&admin, 77).grants().len(), 2);
        let (enc, ciphertext) =
            credentials_core::kem::seal_base(&public, b"plaintext", b"info", b"aad").unwrap();
        let encode = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let cases = [
            (
                OP_SIGN,
                json!({"credential_id":"signing:declared", "payload_b64":encode(b"payload")}),
                SelectorKind::Category,
                "llm-provider",
                GrantOperation::Sign,
            ),
            (
                OP_OPEN,
                json!({"credential_id":"kem:declared", "enc_b64":encode(&enc), "ciphertext_b64":encode(&ciphertext), "info_b64":encode(b"info"), "aad_b64":encode(b"aad")}),
                SelectorKind::Category,
                "llm-provider",
                GrantOperation::Open,
            ),
            (
                OP_SEAL,
                seal_params("kem:declared", &public, b"plaintext"),
                SelectorKind::Exact,
                "kem:declared",
                GrantOperation::Seal,
            ),
        ];
        let published = routed_json(
            &surface,
            &admin,
            77,
            OP_PUBLIC_KEY,
            json!({"credential_id":"signing:declared"}),
        )
        .await;
        assert!(published["result"]["public_key_hex"].is_string());
        for (op, params, kind, selector, grant_op) in cases {
            let refused = routed_json(&surface, &admin, 77, op, params.clone()).await;
            assert_eq!(refused["result"]["error"]["code"], "not_found", "{op}");
            declared_hand_grant(&store, "striatum", kind, selector, grant_op);
            let allowed = routed_json(&surface, &admin, 77, op, params).await;
            assert!(allowed["result"]["error"].is_null(), "{op}: {allowed}");
        }
    }

    fn declared_request(channel: u16, method: &str, params: serde_json::Value) -> Frame {
        Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            1,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn declared_dispatch_snapshots_the_set_before_same_principal_rebind_and_goodbye_drops_it()
    {
        let (surface, admin, store, _db, _root) = rig(230);
        store
            .create(
                "apikey:declared",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"declared-value".to_vec(),
                    None,
                ),
            )
            .unwrap();
        declared_category(&store, "apikey:declared");
        let original = declaration(json!([{"category":"llm-provider","operation":"read"}]));
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(original.clone()),
        )
        .await;
        let routes = Arc::new(RouteEpochs::default());
        routes.install(77, 1);
        let (control, _controls) = mpsc::channel(1);
        let (route, mut replies) = mpsc::channel(1);
        let egress = Egress { control, route };
        handle_frame(
            declared_request(
                77,
                OP_GET_SCOPED,
                json!({"credential_id":"apikey:declared"}),
            ),
            &egress,
            &surface,
            &admin,
            &routes,
        )
        .await
        .unwrap();
        let mut replacement = declaration(json!([]));
        replacement["declaration_digest"] = json!("replacement");
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(replacement),
        )
        .await;
        assert!(declared_set(&admin, 77).grants().is_empty());
        let reply: serde_json::Value =
            serde_json::from_slice(&replies.recv().await.unwrap().body).unwrap();
        assert_eq!(
            reply["result"]["payload"],
            json!(b"declared-value"),
            "accepted frame lost its captured set: {reply}"
        );
        let refused = routed_json(
            &surface,
            &admin,
            77,
            OP_GET_SCOPED,
            json!({"credential_id":"apikey:declared"}),
        )
        .await;
        assert_eq!(refused["result"]["error"]["code"], "not_found");
        declared_bind(
            &surface,
            &admin,
            78,
            Some(reserved("striatum")),
            "self",
            Some(original),
        )
        .await;
        assert_eq!(declared_set(&admin, 78).grants().len(), 1);
        assert!(
            declared_set(&admin, 77).grants().is_empty(),
            "two live routes must not share authority"
        );
        let without = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
        let with = routed_json(&surface, &admin, 78, OP_LIST_SCOPED, json!({})).await;
        assert_ne!(without["result"]["view"], with["result"]["view"]);
        routes.install(78, 1);
        let goodbye = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Goodbye,
            Flags::new(false, Priority::Interactive, false),
            78,
            1,
            0,
            Vec::new(),
        )
        .unwrap();
        handle_frame(goodbye, &egress, &surface, &admin, &routes)
            .await
            .unwrap();
        assert!(declared_set(&admin, 78).grants().is_empty());
    }

    #[tokio::test]
    async fn declared_watch_captures_union_and_enrollment_tokens_never_see_it() {
        let (surface, admin, store, db, _root) = rig(231);
        for id in ["apikey:declared", "apikey:enrolled-only"] {
            store
                .create(
                    id,
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "test",
                        b"test-value".to_vec(),
                        None,
                    ),
                )
                .unwrap();
        }
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("striatum")),
            "self",
            Some(declaration(json!([
                {"category":"llm-provider","operation":"read"}
            ]))),
        )
        .await;
        let secret = "ad".repeat(32);
        let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
        let proposed = store
            .propose_enrollment("declared-consumer", &hash)
            .unwrap();
        store
            .approve_enrollment(&proposed.request_id, "declared-consumer", "operator")
            .unwrap();
        let token = match store
            .poll_enrollment(&proposed.request_id, &secret)
            .unwrap()
        {
            credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
            other => panic!("expected token: {other:?}"),
        };
        store
            .create_read_grant_audited(
                "enrolled",
                "declared-consumer",
                SelectorKind::Exact,
                "apikey:enrolled-only",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        dispatch_route_request(
            declared_request(77, OP_WATCH_SCOPED, json!({})),
            &tx,
            &surface,
            &admin,
            admin.route_caller(77),
        )
        .await
        .unwrap();
        let first: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        let initial = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
        assert_eq!(first["view"], initial["result"]["view"]);
        declared_category(&store, "apikey:declared");
        let changed: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(changed["seq"], 2);
        assert_ne!(changed["view"], first["view"]);
        surface.watches.close(77);
        let list = routed_json(
            &surface,
            &admin,
            77,
            OP_LIST_SCOPED,
            json!({"enrollment_token":token}),
        )
        .await;
        let rows = list["result"]["credentials"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "apikey:enrolled-only");
        assert_eq!(list["result"]["grant_tuples"].as_array().unwrap().len(), 1);
        assert_eq!(list["result"]["grant_tuples"][0]["selector_kind"], "exact");
        for (id, allowed) in [("apikey:declared", false), ("apikey:enrolled-only", true)] {
            let result = routed_json(
                &surface,
                &admin,
                77,
                OP_GET_SCOPED,
                json!({"credential_id":id, "enrollment_token":token}),
            )
            .await;
            assert_eq!(
                result["result"]["payload"].is_array(),
                allowed,
                "{id}: {result}"
            );
        }
        let observed: String = rusqlite::Connection::open(&db).unwrap().query_row(
            "SELECT principal_kind || ':' || principal_id FROM auth_events WHERE credential_id='apikey:enrolled-only' AND kind='scoped_first_use' LIMIT 1", [], |row| row.get(0),
        ).unwrap();
        assert_eq!(observed, "enrolled:declared-consumer");
        let (tx, mut rx) = mpsc::channel(8);
        let mut completed = surface.watches.completed.subscribe();
        let caller = match admin.route_caller(77) {
            federation::RouteCaller::Principal(caller) => caller,
            _ => unreachable!(),
        };
        let token_params = read_surface::ListScopedParams {
            enrollment_token: Some(token.clone()),
        };
        assert_eq!(
            surface.watch_scoped(&caller, &token_params).unwrap().0,
            list["result"]["view"]
        );
        dispatch_route_request(
            declared_request(77, OP_WATCH_SCOPED, json!({"enrollment_token":token})),
            &tx,
            &surface,
            &admin,
            admin.route_caller(77),
        )
        .await
        .unwrap();
        let subscribed: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(subscribed["view"], list["result"]["view"]);
        completed.changed().await.unwrap();
        store
            .set_categories_audited(
                "apikey:declared",
                credentials_core::store::SetCategoryMode::Set,
                &[],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        completed.changed().await.unwrap();
        assert!(
            rx.try_recv().is_err(),
            "token watch borrowed the bind declaration"
        );
        declared_category(&store, "apikey:enrolled-only");
        let changed: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(changed["seq"], 2);
        surface.watches.close(77);
        for op in [OP_GET_SCOPED, OP_LIST_SCOPED, OP_WATCH_SCOPED] {
            let params = if op == OP_GET_SCOPED {
                json!({"credential_id":"apikey:declared", "enrollment_token":"invalid"})
            } else {
                json!({"enrollment_token":"invalid"})
            };
            if op == OP_WATCH_SCOPED {
                let (tx, mut rx) = mpsc::channel(2);
                dispatch_route_request(
                    declared_request(77, op, params),
                    &tx,
                    &surface,
                    &admin,
                    admin.route_caller(77),
                )
                .await
                .unwrap();
                let refused: serde_json::Value =
                    serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
                assert_eq!(refused["result"]["error"]["code"], "not_found");
            } else {
                assert_eq!(
                    routed_json(&surface, &admin, 77, op, params).await["result"]["error"]["code"],
                    "not_found"
                );
            }
        }
        surface.watches.finish_all().await.unwrap();
    }

    /// A declared operation that no path serves fails only when somebody calls it: tests
    /// that call its handler directly still pass. So each one goes in as a real frame.
    #[tokio::test]
    async fn every_declared_operation_is_served() {
        let (surface, admin, _store) = scoped_rig(241);
        let routes = Arc::new(RouteEpochs::default());
        let (control, _controls) = mpsc::channel(1);
        let (route, mut replies) = mpsc::channel(64);
        let egress = Egress { control, route };
        let manifest = manifest("claustrum", None);
        let declared = manifest.provides.iter().flat_map(|role| match role {
            ProviderRole::ManagementSurface { operations, .. } => operations.as_slice(),
            _ => &[],
        });
        let undeclared = "credential.no_such_call".to_owned();
        let mut called = 0;
        // The first call must be refused as unknown, or this test could never fail.
        for (channel, name) in
            (100u16..).zip(std::iter::once(&undeclared).chain(declared.map(|op| &op.name)))
        {
            routes.install(channel, 1);
            admin.record_bind_at(channel, 1, subc_protocol::Principal::Direct, "");
            handle_frame(
                declared_request(channel, name, json!({})),
                &egress,
                &surface,
                &admin,
                &routes,
            )
            .await
            .unwrap();
            let reply = loop {
                let frame =
                    tokio::time::timeout(std::time::Duration::from_secs(60), replies.recv())
                        .await
                        .unwrap_or_else(|_| panic!("{name} never answered"))
                        .unwrap();
                if frame.header.channel == channel {
                    break String::from_utf8_lossy(&frame.body).into_owned();
                }
            };
            assert_eq!(
                reply.contains("\"unknown_method\""),
                name == &undeclared,
                "{name}: {reply}"
            );
            called += 1;
        }
        assert!(called > 100, "only {called} operations were called");
    }

    #[tokio::test]
    async fn retired_broker_action_operations_are_undeclared_and_unknown() {
        let (surface, admin, _store) = scoped_rig(242);
        admin.record_bind_at(99, 1, subc_protocol::Principal::Direct, "");
        let manifest = manifest("claustrum", None);
        for method in ["policy.request_action", "policy.approve_action"] {
            for role in &manifest.provides {
                if let ProviderRole::ManagementSurface { operations, .. } = role {
                    assert!(!operations.iter().any(|op| op.name == method), "{method}");
                }
            }
            let (kind, body) = routed_reply(&surface, &admin, 99, method, json!({})).await;
            assert_eq!(kind, FrameType::Error, "{method}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"],
                "unknown_method",
                "{method}"
            );
        }
    }

    #[tokio::test]
    async fn former_signed_bot_operations_are_indistinguishable_from_unknown() {
        let (surface, admin, _store) = scoped_rig(244);
        admin.record_bind_at(99, 1, subc_protocol::Principal::Direct, "");
        let manifest = manifest("claustrum", None);
        for method in [
            "policy.active",
            "policy.watch",
            "manifest.watch",
            "manifest.latest",
            "manifest.report_active",
            "manifest.active_status",
            "manifest.propose_binding",
            "manifest.approve",
        ] {
            assert!(!manifest.operation_delivery.contains_key(method), "{method}");
            for role in &manifest.provides {
                if let ProviderRole::ManagementSurface { operations, .. } = role {
                    assert!(!operations.iter().any(|op| op.name == method), "{method}");
                }
            }
            let (kind, body) = routed_reply(&surface, &admin, 99, method, json!({})).await;
            assert_eq!(kind, FrameType::Error, "{method}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                json!({"code":"unknown_method","message":format!("unknown method '{method}'")})
            );
        }
    }

    #[test]
    fn declared_manifest_classifies_every_operation_and_addressing_form() {
        let manifest = manifest("claustrum", None);
        let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
            panic!("management surface")
        };
        let mut scoped = Vec::new();
        for op in operations {
            let classification = match op.name.as_str() {
                OP_GET_SCOPED | OP_USAGE_REPORT_SCOPED => {
                    Some((GrantOperation::Read, "credential_id", true))
                }
                OP_PUBLIC_KEY | OP_STATUS | OP_REPORT_AUTH_FAILURE | OP_REPORT_CONDITION
                | OP_CLEAR_CONDITION => {
                    Some((GrantOperation::Read, "credential_id (not handle)", true))
                }
                OP_LIST_SCOPED | OP_WATCH_SCOPED => Some((GrantOperation::List, "inventory", true)),
                OP_DEPOSIT_COOKIE => {
                    Some((GrantOperation::Deposit, "category browser-session", true))
                }
                OP_ACCOUNT_TOKEN => Some((GrantOperation::AccountToken, "audience", true)),
                OP_ACCOUNT_IDENTITY => {
                    assert!(matches!(op.kind, ManagementOperationKind::Query));
                    Some((GrantOperation::AccountIdentity, "audience cortexkit-account", false))
                }
                crate::copilot_usage::OP => {
                    assert!(matches!(op.kind, ManagementOperationKind::Query));
                    Some((GrantOperation::Read, "local Copilot credential_id for Usage Limits", false))
                }
                crate::own_record_state::OP => {
                    assert!(matches!(op.kind, ManagementOperationKind::Query));
                    Some((GrantOperation::Read, "own opaque credential_id (for available only)", true))
                }
                "credential.policy_token" | "credential.installation_repositories" => {
                    Some((GrantOperation::PolicyToken, "exact identity (not handle)", false))
                }
                "credential.installation_token" => {
                    Some((GrantOperation::InstallationToken, "exact opaque:cortexkit-github", false))
                }
                // An approval is authorized by the approving device's registered key on its
                // route, not by any grant, so it has no grant selector.
                "access.approve" => None,
                crate::recovery_passkey_route::SEAL
                | crate::secret_phone::OP_PASSKEY_SEAL_PHONE
                | crate::recovery_create_route::PREPARE
                | crate::recovery_create_route::CONFIRM
                | crate::recovery_lock_route::CONFIRM
                | crate::recovery_file_route::PASSWORD_FILE_CREATE
                | crate::recovery_import_route::IMPORT
                | crate::transfer_local::CANCEL
                | crate::transfer_local::START
                | crate::recovery_status_route::DISCARD => {
                    assert!(matches!(op.kind, ManagementOperationKind::Mutate));
                    None
                }
                crate::recovery_status_route::STATUS | crate::transfer_local::STATUS => {
                    assert!(matches!(op.kind, ManagementOperationKind::Query));
                    None
                }
                OP_SIGN => Some((GrantOperation::Sign, "credential_id (not handle)", false)),
                OP_OPEN => Some((GrantOperation::Open, "credential_id", false)),
                OP_SEAL => Some((GrantOperation::Seal, "exact credential_id", false)),
                "secret.phone_keys_register"
                | "secret.deposit_keys"
                | "secret.deposit"
                | "key.deposit"
                | "connect.describe"
                | "secret.approve"
                | "secret.approve_batch"
                | "secret.list"
                | crate::secret_copies::CHECK_OP
                | crate::secret_copies::COPIES_OP
                | "secret.delete"
                | "secret.revoke_grant"
                | "secret.home"
                | "secret.use"
                | "secret.cancel"
                | "secret.targets"
                | "secret.ssh_sign"
                | "manifest.propose_bindings"
                | "manifest.propose_groups"
                | "bot_grants.active"
                | "bot_grants.watch"
                | "secret.request_flow_approval"
                | "secret.revoke_flow_grants"
                | "secret.flow_install_status"
                | "permissions.list"
                | "permissions.revoke"
                | "connectors.list"
                | "connectors.watch"
                | crate::secret_watch::OP
                | OP_ADMIN_CHALLENGE
                | OP_ADMIN_OP
                // The trusted desktop is admitted by the daemon's signed-app stamp, not a grant.
                | OP_OPERATOR_OP
                | crate::recovery_passkey_route::PREPARE
                | "gateway.create"
                | "apikey.create"
                | "key.create"
                | "key.take_back"
                // Desktop picks a same-name key version on the trusted operator carrier.
                | "sync.resolve"
                | "operator.request"
                | "operator.request_status"
                // This computer's Alfonso is admitted by the service's mark, not by a grant.
                | "approver.key_status"
                | "approver.key_create"
                | "approver.sign"
                | "approver.transfer_allow"
                | "approver.key_delete"
                | "approver.tap_key_status"
                | "approver.tap_key_create"
                | "approver.tap_sign"
                | "approver.tap_key_delete"
                // Read on the same routes as `connectors.list`: names and states only, no grant.
                | "enrollment.list"
                | "login.providers"
                | "github.installations"
                | "github.installation_repositories"
                | OP_ENROLL_PROPOSE
                | OP_ENROLL_POLL
                | OP_ENROLL_ROTATE
                | OP_GET
                | OP_GET_MANY
                | federation::ingress::OP_REMOTE_TOKEN
                | federation::ingress::OP_REPORT_AUTH_FAILURE
                | federation::ingress::OP_REPORT_CONDITION
                | federation::ingress::OP_CLEAR_CONDITION
                | federation::ingress::OP_TRANSFER_DELIVER
                | federation::ingress::OP_SECRET_USE
                | federation::ingress::OP_SECRET_TARGETS
                | federation::ingress::OP_SECRET_SSH_SIGN
                | federation::ingress::OP_SECRET_REQUEST_FLOW_APPROVAL
                | federation::ingress::OP_SECRET_REVOKE_FLOW_GRANTS
                | federation::ingress::OP_SECRET_GRANT_STATES
                | federation::ingress::OP_LOGIN_MOVE_READY
                | federation::ingress::OP_LOGIN_MOVE_TAKE
                | federation::ingress::OP_LOGIN_MOVE_CANCEL => None,
                federation::ingress::OP_RECOVERY_KEY_REQUEST => {
                    assert!(matches!(op.kind, ManagementOperationKind::Mutate));
                    None
                }
                federation::ingress::OP_RECOVERY_KEY_COLLECT => {
                    assert!(matches!(op.kind, ManagementOperationKind::Query));
                    None
                }
                // Fleet admission uses the attested caller and method, not a grant selector.
                name if crate::fleet_ops::OPS.contains(&name) => None,
                // The fleet record guard and signing operations admit only Connected
                // Devices by its attested identity, never a grant selector.
                crate::callosum_fleet::RECORD_SIGN
                | crate::callosum_fleet::DELIVER
                | crate::callosum_fleet::SHOWN
                | crate::callosum_fleet::HELD
                | crate::callosum_fleet::CAUGHT_UP => None,
                // Owner-only: a module reaches its own space by its attested identity,
                // and no grant selector can reach another module's.
                name if crate::module_secret::is_op(name) => None,
                // Admitted by the phone's route, or by the attested module that sends alerts.
                crate::push_keys::SECRETS_READ => None,
                name if crate::push_keys::is_sender_op(name) => None,
                crate::recovery_route::DERIVED_KEY
                | crate::recovery_lock_route::SYNC
                | crate::restore_key_route::ENTER
                | crate::restore_key_route::SKIP
                | crate::restore_key_route::FETCH
                | crate::managed_restore::STEP => None,
                // Only the Message Bus, with its exact grant for the one key; no request names it.
                OP_BUS_HUB_TLS_ROTATE => None,
                // Service Connections checks local App presence by its attested identity.
                crate::github_app_present::OP => None,
                // A phone's changes are admitted by its pairing and production build and
                // confirmed on the phone, never by a grant selector.
                name if crate::manage_phone::is_op(name) => {
                    assert!(matches!(op.kind, ManagementOperationKind::Mutate));
                    None
                }
                name => panic!("unclassified operation: {name}"),
            };
            if let Some(classification) = classification {
                scoped.push((op.name.as_str(), classification));
            }
        }
        assert_eq!(scoped.len(), 20);
    }

    /// Connected Devices once bound its record route as `callosum-fleet`. Every call was
    /// answered `not_found` and neither side logged why, so an approved grant never arrived.
    #[tokio::test(flavor = "current_thread")]
    async fn a_callosum_route_refused_by_its_name_is_logged_and_callosum_self_delivers() {
        const CHILD: &str = "CK_REFUSED_ROUTE_LOG_CAPTURE_CHILD";
        const TEST: &str = "tests::connectors_contract::a_callosum_route_refused_by_its_name_is_logged_and_callosum_self_delivers";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            // A child process gives the process-wide warning cache a clean start.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed;"));
            return;
        }
        const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef";
        let (surface, admin, store, routes) = granted_scoped_rig(239, "callosum");
        set_member_mapping(&store, true);
        let logs = CapturedLogs::new();
        let _capture = logs.on_this_thread();
        let unknown_device = format!("fed-toaster:{FINGERPRINT}");
        let member = format!("fed-computer:{FINGERPRINT}");
        for (channel, harness) in [
            (60, "callosum-fleet"),
            (61, "callosum-fleet"),
            (62, unknown_device.as_str()),
            (63, FINGERPRINT),
            (64, member.as_str()),
            (65, "callosum-self"),
        ] {
            bind_reserved_route(&surface, &admin, &routes, channel, 1, "callosum", harness).await;
        }
        // The container is unreadable on purpose: an admitted call takes it in and answers
        // `{}`, a refused one never decodes it.
        let params = json!({"container_b64url": "AA"});
        for channel in [60, 62, 63] {
            assert_eq!(
                routed_json(&surface, &admin, channel, "fleet.record_deliver", params.clone()).await,
                uniform_not_found()
            );
        }
        let admitted = routed_json(&surface, &admin, 65, "fleet.record_deliver", params).await;
        assert_ne!(admitted, uniform_not_found());

        const REFUSED: &str = "Callosum route refused by its harness name";
        let refused = logs.lines_where(|line| line.message().contains(REFUSED));
        assert_eq!(refused.len(), 3, "{refused:?}");
        for (line, name) in refused
            .iter()
            .zip(["callosum-fleet", "fed-(other)", "(other)"])
        {
            assert!(line.fields_text().contains(name), "{line}");
        }
        logs.assert_never_logged(REFUSED, [FINGERPRINT]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn declared_bind_warns_once_per_digest_with_safe_indices_and_operation_reasons() {
        const CHILD: &str = "CK_DECLARATION_LOG_CAPTURE_CHILD";
        const TEST: &str = "tests::connectors_contract::declared_bind_warns_once_per_digest_with_safe_indices_and_operation_reasons";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            // A child process gives the process-wide warning cache a clean start.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed;"));
            return;
        }
        let (surface, admin, _store, _db, _root) = rig(232);
        let logs = CapturedLogs::new();
        let _capture = logs.on_this_thread();
        let caller = declaration(json!([
            {"category":"llm-provider","operation":"read"},
            {"category":"llm-provider","operation":"sign"},
            {"category":"llm-provider","operation":"open"},
            {"category":"llm-provider","operation":"seal"},
            {"category":"llm-provider","operation":"read","only":"narrowing-canary"}
        ]));
        for _ in 0..2 {
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("declared-diagnostics")),
                "self",
                Some(caller.clone()),
            )
            .await;
        }
        assert_eq!(declared_set(&admin, 77).grants().len(), 1);
        const SKIPPED: &str = "declaration entries skipped";
        let warnings = logs.lines_where(|line| line.message().contains(SKIPPED));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warning = warnings[0].fields_text();
        assert!(warning.contains("declared-diagnostics") && warning.contains("digest"));
        for index in 1..=3 {
            assert!(
                warning.contains(&format!("index: {index}, reason: \"operation\"")),
                "{warning}"
            );
        }
        logs.assert_never_logged(SKIPPED, ["narrowing-canary"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bind_attestation_logs_each_change_per_module_and_claim_without_the_declaration() {
        use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin};
        const CHILD: &str = "CK_BIND_ATTESTATION_LOG_CAPTURE_CHILD";
        const TEST: &str = "tests::connectors_contract::bind_attestation_logs_each_change_per_module_and_claim_without_the_declaration";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            // A bind is logged only when it differs from the last one that this process saw, so
            // a child process starts without any.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed;"));
            return;
        }
        // `digest` is None for an attestation without a declaration. An empty digest
        // beside a declaration is a partial attestation, which admission refuses even
        // for an own, first-party caller.
        let attestation = |claim: CallerClaim, first_party: bool, digest: Option<&str>| {
            let caller = CallerAttestation::new(
                "attestation-log-test",
                1,
                1,
                claim,
                first_party,
                CallerOrigin::Development,
                "approved",
            )
            .unwrap();
            let caller = match digest {
                Some(digest) => caller.with_declaration(
                    json!({"v":1,"grants":[{"category":"llm-provider","operation":"read"}]})
                        .as_object()
                        .unwrap()
                        .clone(),
                    digest,
                ),
                None => caller,
            };
            serde_json::to_value(caller).unwrap()
        };
        const PRESENT: Option<&str> = Some("digest-canary");
        const PARTIAL: Option<&str> = Some("");
        const ABSENT: Option<&str> = None;
        let (surface, admin, _store, _db, _root) = rig(234);
        let logs = CapturedLogs::new();
        let _capture = logs.on_this_thread();
        let take = || {
            logs.take_lines()
                .iter()
                .filter(|line| line.level == tracing::Level::INFO)
                .map(|line| line.fields_text())
                .filter(|line| line.starts_with("message=bind attestation;"))
                .collect::<Vec<_>>()
        };
        let line = |module: &str, claim: &str, first_party: bool, declaration: &str, admitted: bool| {
            format!(
                "message=bind attestation;module={module};claim={claim};\
                 first_party={first_party};declaration={declaration};\
                 admitted={admitted};origin=development;"
            )
        };
        use CallerClaim::{Brokered, Own};
        // A bind is logged when it differs from the module's previous bind with the same
        // claim, and a repeat is not. Consecutive changes below differ in one logged
        // field where possible, so leaving first_party, declaration or admitted out of
        // the comparison would silence one of them.
        for (module, claim, first_party, digest, expected) in [
            // The first bind.
            ("attested-a", Own, false, PRESENT, Some(line("attested-a", "own", false, "present", false))),
            // The same again logs nothing.
            ("attested-a", Own, false, PRESENT, None),
            // Only first_party changes.
            ("attested-a", Own, true, PARTIAL, Some(line("attested-a", "own", true, "present", false))),
            // Only admitted changes.
            ("attested-a", Own, true, PRESENT, Some(line("attested-a", "own", true, "present", true))),
            // A brokered bind between two own binds is that claim's first, and it
            // does not make the next own bind look like a change.
            ("attested-a", Brokered, false, PRESENT, Some(line("attested-a", "brokered", false, "present", false))),
            ("attested-a", Own, true, PRESENT, None),
            ("attested-a", Brokered, false, PRESENT, None),
            // The module restarts: unmarked first, then marked. Both were seen before,
            // and both are logged again.
            ("attested-a", Own, false, ABSENT, Some(line("attested-a", "own", false, "absent", false))),
            ("attested-a", Own, true, PRESENT, Some(line("attested-a", "own", true, "present", true))),
            // Only declaration changes.
            ("attested-a", Own, false, ABSENT, Some(line("attested-a", "own", false, "absent", false))),
            ("attested-a", Own, false, PRESENT, Some(line("attested-a", "own", false, "present", false))),
            // Another module has its own memory.
            ("attested-b", Own, false, PRESENT, Some(line("attested-b", "own", false, "present", false))),
        ] {
            let admitted = claim == Own && first_party && digest == PRESENT;
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved(module)),
                "self",
                Some(attestation(claim, first_party, digest)),
            )
            .await;
            let logged = take();
            assert_eq!(logged, expected.into_iter().collect::<Vec<_>>());
            for logged in logged {
                assert!(
                    !logged.contains("digest-canary") && !logged.contains("llm-provider"),
                    "{logged}"
                );
            }
            // The log reports what admission decided; it does not change it.
            let grants = declared_set(&admin, 77).grants().len();
            assert_eq!(grants, usize::from(admitted));
        }
    }

    #[tokio::test]
    async fn declared_read_and_list_are_independent_and_a_different_resolved_principal_gets_neither(
    ) {
        for operation in [GrantOperation::Read, GrantOperation::List] {
            let (surface, admin, store, _db, _root) = rig(233);
            store
                .create(
                    "apikey:declared",
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "test",
                        b"test-value".to_vec(),
                        None,
                    ),
                )
                .unwrap();
            declared_category(&store, "apikey:declared");
            declared_bind(
                &surface,
                &admin,
                77,
                Some(reserved("striatum")),
                "self",
                Some(declaration(json!([
                    {"category":"llm-provider","operation":operation.as_str()}
                ]))),
            )
            .await;
            declared_bind(
                &surface,
                &admin,
                78,
                Some(reserved("hand-reader")),
                "self",
                None,
            )
            .await;
            declared_hand_grant(
                &store,
                "hand-reader",
                SelectorKind::Category,
                "llm-provider",
                operation,
            );
            let list = routed_json(&surface, &admin, 77, OP_LIST_SCOPED, json!({})).await;
            assert_eq!(
                list,
                routed_json(&surface, &admin, 78, OP_LIST_SCOPED, json!({})).await
            );
            assert_eq!(
                list["result"]["credentials"][0]["operations"],
                json!([operation.as_str()])
            );
            let get = routed_json(
                &surface,
                &admin,
                77,
                OP_GET_SCOPED,
                json!({"credential_id":"apikey:declared"}),
            )
            .await;
            assert_eq!(
                get["result"]["payload"].is_array(),
                operation == GrantOperation::Read
            );
            let wrong = federation::ingress::ScopedCaller {
                principal: Some(reserved("another-module")),
                attestation: None,
                declared: declared_set(&admin, 77),
                program_scope: None,
            };
            let params = read_surface::ListScopedParams {
                enrollment_token: None,
            };
            let wrong = surface.list_scoped(&wrong, &params).unwrap();
            assert!(wrong.credentials.is_empty() && wrong.grant_tuples.is_empty());
        }
    }

    type Rig = (
        Arc<ReadSurface>,
        Arc<admin_surface::AdminSurface>,
        Arc<EncryptedStore>,
        std::path::PathBuf,
        TestTempDir,
    );

    fn rig(seed: u8) -> Rig {
        rig_with_settings(seed, |_| {})
    }

    fn rig_with_settings(seed: u8, seed_settings: impl FnOnce(&std::path::Path)) -> Rig {
        let (surface, store, db, root) = tmp_surface_with_seeded_store(seed, seed_settings);
        for id in ["apikey:active", "apikey:dead"] {
            store
                .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
        }
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            Vec::new(),
            Arc::new(crate::test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            credentials_core::admin_auth::AdminMacKey::derive(&key),
            credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
            key.key_id(),
        ));
        admin.record_bind_at(77, 1, reserved("cingulate"), "");
        (surface, admin, store, db, root)
    }

    async fn reply(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
    ) -> serde_json::Value {
        let (ty, bytes) = routed_reply(surface, admin, 77, "connectors.list", json!({})).await;
        assert_eq!(ty, FrameType::Response);
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"].clone()
    }

    fn seed(store: &EncryptedStore, db: &std::path::Path) -> Vec<String> {
        let mut payloads = vec!["opaque-access".to_owned(), "opaque-refresh".to_owned()];
        let mut account = oauth_record_with_adapter("anthropic");
        account.identity = RecordIdentity {
            account_id: Some("account-1".into()),
            email: Some("person@example.invalid".into()),
            org_name: Some("Workspace".into()),
            ..Default::default()
        };
        account.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
            tier: Some("pro".into()),
            raw: None,
            observed_at_ms: 1,
        });
        store.create("oauth:anthropic", &account).unwrap();
        for (id, kind, state) in [
            ("apikey:openai", CredentialKind::ApiKey, "needs_reauth"),
            ("cookie:signed-out", CredentialKind::Cookie, "retired"),
            ("cookie:damaged", CredentialKind::Cookie, "corrupt"),
            ("oauth:id-is-not-kind", CredentialKind::Opaque, "active"),
            ("opaque:id-is-not-kind", CredentialKind::ApiKey, "active"),
            ("apikey:runtime", CredentialKind::ApiKey, "active"),
            ("signing:excluded", CredentialKind::SigningKey, "active"),
            ("kem:excluded", CredentialKind::KemKey, "active"),
            ("dsn:excluded", CredentialKind::Dsn, "active"),
        ] {
            let payload = format!("payload-canary-{id}");
            payloads.push(payload.clone());
            store
                .create(
                    id,
                    &VaultRecord::new_static(kind, "test", payload.into_bytes(), None),
                )
                .unwrap();
            rusqlite::Connection::open(db)
                .unwrap()
                .execute(
                    "UPDATE credentials SET state=?2 WHERE credential_id=?1",
                    rusqlite::params![id, state],
                )
                .unwrap();
        }
        let mut no_adapter = oauth_record_with_adapter("anthropic");
        store
            .create(
                "oauth:bot-excluded",
                &oauth_record_with_adapter("github_app"),
            )
            .unwrap();
        no_adapter.refresh_adapter = None;
        store.create("oauth:no-adapter", &no_adapter).unwrap();
        store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: "oauth:anthropic:copy".into(),
                home_member: "fed-computer:22222222222222222222222222222222".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                // This remote copy carries `embedding-provider` so the desktop key
                // picker can tell an embedding key from a chat key.
                categories: vec!["embedding-provider".into(), "llm-provider".into()],
            })
            .unwrap();
        store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: "oauth:runtime-copy".into(),
                home_member: "fed-computer:22222222222222222222222222222222".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                categories: vec!["module-runtime".into()],
            })
            .unwrap();
        store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute("INSERT OR IGNORE INTO credential_categories (credential_id,category) VALUES ('apikey:runtime','module-runtime')", []).unwrap();
        conn.execute("INSERT INTO auth_events (ts_ms,credential_id,kind,detail,applied) VALUES (1,'apikey:openai','needs_reauth','invalid_api_key',1)", []).unwrap();
        conn.execute(
            "UPDATE credentials SET incarnation='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE remote_records SET incarnation='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'",
            [],
        )
        .unwrap();
        payloads
    }

    #[tokio::test]
    async fn connectors_rows_exclude_internal_kinds_and_payloads_and_map_states() {
        let (surface, admin, store, db, _root) = rig(219);
        let payloads = seed(&store, &db);
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute(
            "UPDATE remote_records SET created_at_ms = 100, updated_at_ms = 200
             WHERE credential_id = 'oauth:anthropic:copy'",
            [],
        ).unwrap();
        let body = reply(&surface, &admin).await;
        assert_eq!(
            body["computer"],
            "fed-computer:11111111111111111111111111111111"
        );
        assert_eq!(body["watch"], true);
        let rows = body["rows"].as_array().unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec![
                "apikey:openai",
                "cookie:damaged",
                "cookie:signed-out",
                "oauth:anthropic",
                "oauth:anthropic:copy",
                "opaque:id-is-not-kind"
            ]
        );
        let by_id = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(by_id("oauth:anthropic")["name"], "Claude");
        assert_eq!(by_id("oauth:anthropic")["kind"], "account");
        assert_eq!(
            by_id("oauth:anthropic")["plan"],
            json!({"tier":"pro","source":"detected","name":"Pro"})
        );
        assert_eq!(
            by_id("oauth:anthropic")["identity"],
            "person@example.invalid"
        );
        assert_eq!(by_id("apikey:openai")["kind"], "api_key");
        assert_eq!(by_id("apikey:openai")["name"], "OpenAI");
        assert!(by_id("apikey:openai").get("label").is_none());
        assert_eq!(
            by_id("apikey:openai")["status"],
            json!({"state":"key_refused","reason":"invalid_api_key"})
        );
        assert_eq!(
            by_id("apikey:openai")["setup"],
            json!([{"step":"key","state":"needed","remedy":"replace_key","where":"computer"}])
        );
        assert_eq!(
            by_id("cookie:signed-out")["status"],
            json!({"state":"signed_out"})
        );
        assert_eq!(
            by_id("cookie:damaged")["status"],
            json!({"state":"damaged"})
        );
        assert_eq!(
            by_id("oauth:anthropic")["setup"],
            json!([{"step":"sign_in","state":"done","where":"computer"}])
        );
        assert_eq!(
            by_id("oauth:anthropic:copy")["setup"][1],
            json!({"step":"home","state":"unknown","where":"computer"})
        );
        assert_eq!(by_id("oauth:anthropic:copy")["label"], "copy");
        assert_eq!(by_id("oauth:anthropic:copy")["added_at_ms"], 100);
        assert_eq!(
            by_id("opaque:id-is-not-kind")["name"],
            "opaque:id-is-not-kind"
        );
        for row in rows {
            for absent in [
                "description",
                "can",
                "usedBy",
                "settings",
                "counts",
                "payload",
                "token",
                "handle",
                "resource",
            ] {
                assert!(row.get(absent).is_none(), "{absent}");
            }
        }
        let encoded = serde_json::to_string(&body).unwrap();
        for payload in payloads {
            assert!(!encoded.contains(&payload), "payload leaked");
        }
        assert_eq!(
            body["version"],
            format!("{:x}", Sha256::digest(serde_json::to_vec(rows).unwrap()))
        );
        conn.execute("UPDATE credentials SET envelope=x'010203', state='corrupt' WHERE credential_id='opaque:id-is-not-kind'", []).unwrap();
        assert_eq!(
            reply(&surface, &admin).await["rows"]
                .as_array()
                .unwrap()
                .len(),
            5
        );
    }

    #[tokio::test]
    async fn token_end_is_listed_only_for_current_local_rows_with_list_or_read_visibility() {
        const CURRENT: &str = "oauth:anthropic:current";
        const OLD: &str = "oauth:anthropic:old-version";
        const REFRESHING: &str = "oauth:anthropic:refreshing";
        const REMOTE: &str = "oauth:anthropic:copy";

        fn row<'a>(rows: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
            rows.as_array().unwrap().iter().find(|row| row["id"] == id).unwrap()
        }

        let (surface, admin, store, db, _root) = rig(219);
        let refreshing = oauth_record_with_adapter("anthropic");
        let mut long_lived = oauth_record_with_adapter("anthropic");
        long_lived.expires_at_ms = Some(i64::MAX);
        let oauth = long_lived.oauth.as_mut().unwrap();
        oauth.expires_at_ms = long_lived.expires_at_ms;
        oauth.refresh_token = String::new().into();
        for (id, record) in [(CURRENT, &long_lived), (OLD, &long_lived), (REFRESHING, &refreshing)] {
            store.create(id, record).unwrap();
        }
        rusqlite::Connection::open(db).unwrap().execute(
            "UPDATE credential_token_ends SET record_version = record_version + 1 WHERE credential_id = ?1",
            [OLD],
        ).unwrap();
        store.remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(), credential_id: REMOTE.into(),
            home_member: "fed-computer:22222222222222222222222222222222".into(),
            refresh_adapter: Some("anthropic".into()), detected_plan: None, identity: RecordIdentity::default(),
            home_version: 1, categories: Vec::new(),
        }).unwrap();

        let connectors = reply(&surface, &admin).await;
        let status = credentials_core::admin_ops::status_result(&store.list_meta().unwrap(), &[], 0, false);
        for rows in [&connectors["rows"], &status["credentials"]] {
            assert_eq!(row(rows, CURRENT)["token_ends_at_ms"], i64::MAX);
            for id in [OLD, REFRESHING] {
                assert!(row(rows, id).get("token_ends_at_ms").is_none(), "{id}");
            }
        }
        assert!(row(&connectors["rows"], REMOTE).get("token_ends_at_ms").is_none());

        for (channel, principal, operation) in [
            (78, "date-list", GrantOperation::List),
            (79, "date-read", GrantOperation::Read),
            (80, "date-reduced", GrantOperation::Sign),
        ] {
            admin.record_bind_at(channel, 1, reserved(principal), "");
            for id in [CURRENT, OLD, REFRESHING, REMOTE] {
                grant_for(&store, principal, id, operation);
            }
            let listing = routed_json(&surface, &admin, channel, OP_LIST_SCOPED, json!({})).await;
            let rows = &listing["result"]["credentials"];
            let current = row(rows, CURRENT);
            if operation == GrantOperation::Sign {
                assert!(current.get("token_ends_at_ms").is_none());
            } else {
                assert_eq!(current["token_ends_at_ms"], i64::MAX);
            }
            for id in [OLD, REFRESHING, REMOTE] {
                assert!(row(rows, id).get("token_ends_at_ms").is_none(), "{id}");
            }
        }
    }

    /// A login that can't be renewed is over at its known end by the computer's clock, which
    /// can be wrong. So nothing is stored, and everything that shows the login or sends it to
    /// other computers compares the end with the clock.
    #[tokio::test]
    async fn a_login_that_is_over_by_the_clock_is_shown_so_everywhere_and_stored_nowhere() {
        const OVER: &str = "oauth:devin:over";
        const GOOD: &str = "oauth:devin:good";
        const CLAUDE: &str = "oauth:anthropic:year";
        // The id names Anthropic, and the login is Devin's.
        const MISNAMED: &str = "oauth:anthropic:misnamed";

        fn state<'a>(rows: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
            let rows = rows.as_array().unwrap();
            &rows.iter().find(|row| row["id"] == id).unwrap()["state"]
        }

        let (surface, admin, store, db, _root) = rig(219);
        let past = chrono::Utc::now().timestamp_millis() - 1;
        let login = |adapter: &str, refresh_token: &str, end: i64| {
            let mut record = oauth_record_with_adapter(adapter);
            record.expires_at_ms = Some(end);
            let oauth = record.oauth.as_mut().unwrap();
            oauth.expires_at_ms = Some(end);
            oauth.refresh_token = refresh_token.to_owned().into();
            record
        };
        // Devin repeats its access token where other logins have the one for renewals.
        store.create(OVER, &login("devin", "opaque-access", past)).unwrap();
        store.create(GOOD, &login("devin", "opaque-access", i64::MAX)).unwrap();
        store.create(MISNAMED, &login("devin", "opaque-access", past)).unwrap();
        // The vault serves a one-year Claude token until Anthropic refuses it.
        store.create(CLAUDE, &login("anthropic", "", past)).unwrap();
        admin.record_bind_at(78, 1, reserved("reader"), "");
        for id in [OVER, GOOD, CLAUDE, MISNAMED] {
            grant_for(&store, "reader", id, GrantOperation::Read);
        }

        let expected = [
            (OVER, "needs_reauth"), (GOOD, "active"), (CLAUDE, "active"), (MISNAMED, "needs_reauth"),
        ];
        let status =
            credentials_core::admin_ops::status_result(&store.list_meta().unwrap(), &[], 0, false);
        let listing = routed_json(&surface, &admin, 78, OP_LIST_SCOPED, json!({})).await;
        let connectors = reply(&surface, &admin).await;
        let shared = store.home_watch_candidates().unwrap();
        let mut cache = Default::default();
        // The second scan opens nothing again and still looks at the clock.
        for _ in 0..2 {
            assert_eq!(store.home_watch_candidates_cached(&mut cache).unwrap(), shared);
        }
        for (id, state_now) in expected {
            assert_eq!(state(&status["credentials"], id), state_now, "{id}");
            assert_eq!(state(&listing["result"]["credentials"], id), state_now, "{id}");
            let sent = shared.iter().find(|row| row.credential_id == id).unwrap();
            assert_eq!(sent.state.as_str(), state_now, "{id}");
            let params = json!({"credential_id": id});
            let one = routed_json(&surface, &admin, 78, OP_STATUS, params).await["result"].clone();
            let good = state_now == "active";
            assert_eq!(one["ready"], good, "{id}: {one}");
            assert_eq!(one["last_error_code"] == "needs_reauth", !good, "{id}: {one}");
            assert_eq!(store.meta(id).unwrap().state, RecordState::Active, "{id}");
        }
        let row = |id: &str| {
            let rows = connectors["rows"].as_array().unwrap();
            rows.iter().find(|row| row["id"] == id).unwrap()["status"].clone()
        };
        for id in [OVER, MISNAMED] {
            assert_eq!(row(id), json!({"state":"needs_sign_in", "reason":"token_ended"}), "{id}");
        }
        // With its date, a program would send the person to the provider that the id names.
        for rows in [&status["credentials"], &listing["result"]["credentials"], &connectors["rows"]] {
            for (id, _) in expected {
                let row = rows.as_array().unwrap().iter().find(|row| row["id"] == id).unwrap();
                assert_eq!(row.get("token_ends_at_ms").is_some(), id != MISNAMED, "{row}");
            }
        }
        let health = store.health_snapshot();
        assert_eq!(health.needs_reauth_ids, [MISNAMED, OVER]);
        let report = serde_json::to_value(crate::health_report(&health, None)).unwrap();
        let summary = report["summary"].as_str().unwrap();
        assert!(!summary.contains("--provider anthropic"), "{summary}");
        assert_eq!(row(GOOD), json!({"state":"ok"}));

        // Nobody writes when a login reaches its end. The regular look of the health check
        // tells those who wait for a change, once.
        surface.refresh_health();
        let mut writes = store.subscribe_writes();
        writes.borrow_and_update();
        surface.refresh_health();
        assert!(!writes.has_changed().unwrap());
        rusqlite::Connection::open(db).unwrap().execute(
            "UPDATE credential_token_ends SET ends_at_ms = ?1 WHERE credential_id = ?2",
            rusqlite::params![past, GOOD],
        ).unwrap();
        surface.refresh_health();
        assert!(writes.has_changed().unwrap());
        writes.borrow_and_update();
        surface.refresh_health();
        assert!(!writes.has_changed().unwrap());
    }

    #[tokio::test]
    async fn connectors_fusiform_provider_id_matches_list_scoped() {
        use credentials_core::store::{RegisteredProviderSettings, SetProvidersMode};

        let (surface, admin, store, _db, _root) = rig(219);
        let reader = "baseline-reader";
        admin.record_bind_at(78, 1, reserved(reader), "");
        let key = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "vector",
            b"vector-test-key".to_vec(),
            None,
        );
        let openai = "apikey:openai";
        store.create(openai, &key).unwrap();
        store.force_credential_incarnation_for_test(openai, "00000000000000000000000000000001");
        store
            .set_providers_audited(
                openai,
                SetProvidersMode::Set,
                &["openai".into()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
        for operation in [GrantOperation::Read, GrantOperation::List] {
            grant_for(&store, reader, openai, operation);
        }
        let scoped = || routed_reply(&surface, &admin, 78, "credential.list_scoped", json!({}));
        let (ty, baseline) = scoped().await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(
            baseline,
            include_bytes!("../../credentials-module/tests/vectors/list-scoped-non-gateway-baseline-v1.json")
                .as_slice(),
        );

        store
            .set_registered_provider_settings_audited(
                "customconnector",
                &[],
                &[],
                Some(&RegisteredProviderSettings {
                    fusiform_provider_id: Some("anthropic".into()),
                    ..Default::default()
                }),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        for id in ["apikey:customconnector", "apikey:unmapped"] {
            store.create(id, &key).unwrap();
            grant_for(&store, reader, id, GrantOperation::List);
        }
        for (id, adapter) in [
            ("oauth:anthropic", "anthropic"),
            ("oauth:anthropic:work", "anthropic"),
            ("chatgpt:openai:work", "openai"),
            ("antigravity:google", "antigravity"),
            ("oauth:uncatalogued", "uncatalogued"),
        ] {
            store.create(id, &oauth_record_with_adapter(adapter)).unwrap();
            grant_for(&store, reader, id, GrantOperation::List);
        }
        for id in ["apikey:customconnector:copy", "oauth:anthropic:copy"] {
            store
                .remote_add_audited(&NewRemoteRecord {
                    provider_ids: vec!["openai-platform".into()],
                    credential_id: id.into(),
                    home_member: "fed-computer:22222222222222222222222222222222".into(),
                    refresh_adapter: Some("anthropic".into()),
                    detected_plan: None,
                    identity: RecordIdentity::default(),
                    home_version: 1,
                    categories: Vec::new(),
                })
                .unwrap();
            grant_for(&store, reader, id, GrantOperation::List);
        }

        let (ty, bytes) = scoped().await;
        assert_eq!(ty, FrameType::Response);
        let scoped: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let connectors = reply(&surface, &admin).await;
        for (id, expected) in [
            (openai, Some(json!("openai"))),
            ("apikey:customconnector", Some(json!("anthropic"))),
            ("apikey:customconnector:copy", Some(json!("anthropic"))),
            ("apikey:unmapped", None),
            ("oauth:anthropic:copy", Some(json!("anthropic"))),
            ("oauth:anthropic", Some(json!("anthropic"))),
            ("oauth:anthropic:work", Some(json!("anthropic"))),
            ("chatgpt:openai:work", Some(json!("openai"))),
            ("antigravity:google", Some(json!("google"))),
            ("oauth:uncatalogued", None),
        ] {
            let scoped_row = scoped["result"]["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("missing scoped row for {id}"));
            let connector_row = connectors["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("missing connector row for {id}"));
            assert_eq!(scoped_row.get("fusiform_provider_id"), expected.as_ref(), "{id}");
            assert_eq!(
                connector_row.get("fusiform_provider_id"),
                scoped_row.get("fusiform_provider_id"),
                "{id}",
            );
        }
    }

    include!("../../credentials-module/tests/support/connector_resource.rs");

    #[tokio::test]
    async fn connectors_groups_match_list_scoped_categories() {
        use credentials_core::store::SetCategoryMode;

        let (surface, admin, store, _db, _root) = rig(222);
        let reader = "groups-reader";
        admin.record_bind_at(78, 1, reserved(reader), "");
        let key = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "test",
            b"groups-key".to_vec(),
            None,
        );
        for id in ["apikey:groups-local", "apikey:groups-bare"] {
            store.create(id, &key).unwrap();
        }
        // Unsorted insertion order proves the row sorts ascending.
        store
            .set_categories_audited(
                "apikey:groups-local",
                SetCategoryMode::Set,
                &["web-search".into(), "embedding-provider".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        store
            .set_categories_audited(
                "apikey:groups-bare",
                SetCategoryMode::Set,
                &[],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: "oauth:groups-copy".into(),
                home_member: "fed-computer:22222222222222222222222222222222".into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                categories: vec!["llm-provider".into(), "embedding-provider".into()],
            })
            .unwrap();
        for id in [
            "apikey:groups-local",
            "apikey:groups-bare",
            "oauth:groups-copy",
        ] {
            grant_for(&store, reader, id, GrantOperation::List);
        }
        let (_, bytes) =
            routed_reply(&surface, &admin, 78, "credential.list_scoped", json!({})).await;
        let scoped: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let connectors = reply(&surface, &admin).await;
        for id in [
            "apikey:groups-local",
            "apikey:groups-bare",
            "oauth:groups-copy",
        ] {
            let scoped_row = scoped["result"]["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("missing scoped row for {id}"));
            let connector_row = connectors["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("missing connector row for {id}"));
            // The connector row carries the record's stored categories, the same
            // source `credential.list_scoped` projects as `categories`.
            assert_eq!(
                connector_row.get("groups"),
                scoped_row.get("categories"),
                "{id}",
            );
        }
        let by_id = |id: &str| {
            connectors["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap()
                .clone()
        };
        assert_eq!(
            by_id("apikey:groups-local")["groups"],
            json!(["embedding-provider", "web-search"])
        );
        assert_eq!(
            by_id("oauth:groups-copy")["groups"],
            json!(["embedding-provider", "llm-provider"])
        );
        assert_eq!(by_id("apikey:groups-bare")["groups"], json!([]));
    }

    #[tokio::test]
    async fn connectors_categories_identity_plan_and_permission_ids_match_permission_list() {
        let (surface, admin, store, db, _root) = rig(220);
        const ID: &str = "oauth:google-workspace";
        let mut record = oauth_record_with_adapter("google-workspace");
        let oauth = record.oauth.as_mut().unwrap();
        oauth.client_id = Some("fixture-desktop-client".into());
        oauth.client_secret = Some("fixture-private-workspace-client".to_owned().into());
        oauth.scopes = vec!["openid".into(), "email".into()];
        record.identity = RecordIdentity {
            account_id: Some("account-1".into()),
            email: Some("é".repeat(127)),
            org_name: Some("Org".into()),
            ..Default::default()
        };
        store.create(ID, &record).unwrap();
        let conn = rusqlite::Connection::open(db).unwrap();
        assert_eq!(
            reply(&surface, &admin).await["rows"][0]["category"],
            "connector"
        );
        assert_eq!(
            reply(&surface, &admin).await["rows"][0]["identity"]
                .as_str()
                .unwrap()
                .len(),
            254
        );
        for (groups, expected) in [
            (vec!["cloud-infrastructure"], "infrastructure"),
            (vec!["cloud-infrastructure", "web-search"], "search"),
            (
                vec!["cloud-infrastructure", "web-search", "media-provider"],
                "ai_models",
            ),
            (vec!["embedding-provider"], "embeddings"),
            (
                vec!["cloud-infrastructure", "web-search", "embedding-provider"],
                "embeddings",
            ),
            (
                vec!["embedding-provider", "llm-provider"],
                "ai_models",
            ),
            (vec!["llm-provider"], "ai_models"),
        ] {
            conn.execute(
                "DELETE FROM credential_categories WHERE credential_id=?1",
                [ID],
            )
            .unwrap();
            for group in groups {
                conn.execute("INSERT INTO credential_categories (credential_id,category) VALUES (?1,?2)", [ID, group]).unwrap();
            }
            assert_eq!(
                reply(&surface, &admin).await["rows"][0]["category"],
                expected
            );
        }
        for (selector, kind) in [
            (ID, SelectorKind::Exact),
            ("llm-provider", SelectorKind::Category),
        ] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "plexus",
                    kind,
                    selector,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
        let (_, bytes) = routed_reply(&surface, &admin, 77, "permissions.list", json!({})).await;
        let permission_reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut ids: Vec<_> = permission_reply["result"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].clone())
            .collect();
        ids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        assert_eq!(ids.len(), 2);
        assert_eq!(
            reply(&surface, &admin).await["rows"][0]["permissions"],
            json!(ids)
        );
        record.identity.email = Some("a".repeat(255));
        store.commit_refresh(ID, 1, &store.credential_incarnation(ID).unwrap(), &record, None).unwrap();
        assert!(reply(&surface, &admin).await["rows"][0]
            .get("identity")
            .is_none());
        store.invalidate(ID).unwrap();
        let needed = reply(&surface, &admin).await;
        assert_eq!(needed["rows"][0]["status"]["state"], "needs_sign_in");
        assert_eq!(
            needed["rows"][0]["setup"],
            json!([{"step":"sign_in","state":"needed","remedy":"sign_in_again","where":"computer"}])
        );
    }
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum BindScope {
        Plain,
        Agent,
        Flow,
        Federated,
    }

    impl BindScope {
        fn stamp(self) -> Option<subc_protocol::scope::ScopeStamp> {
            use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
            let attributes = ScopeAttributes::new().with_agent_id(Some("connector-agent".into()));
            match self {
                Self::Plain => None,
                Self::Agent => Some(
                    ScopeStamp::new(reserved("prefrontal-core"), "agent", 1, ScopeKind::Head)
                        .with_attributes(attributes),
                ),
                Self::Flow => Some(
                    ScopeStamp::new(reserved("prefrontal-core"), "flow", 1, ScopeKind::Worker)
                        .with_attributes(attributes.with_flow_id(Some("connector-flow".into()))),
                ),
                Self::Federated => Some(ScopeStamp::new(
                    reserved("callosum"),
                    "phone",
                    1,
                    ScopeKind::Federated,
                )),
            }
        }
    }

    async fn bind(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        principal: Option<subc_protocol::Principal>,
        harness: &str,
        app: Option<&str>,
        scope: BindScope,
    ) {
        let request = ModuleControlRequest::RouteBind {
            route_channel: 77,
            epoch: 1,
            target: subc_protocol::RouteTarget::ToolProvider {
                module_id: credentials_core::contract::MODULE_ID.into(),
            },
            identity: subc_protocol::BindIdentity::new(harness, "s"),
            principal,
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: scope.stamp(),
            call_mode: None,
        };
        let mut body = serde_json::to_value(request).unwrap();
        let peer = subc_protocol::peer::RouteBindPeer::new()
            .with_operator_app(app.map(|app| subc_protocol::peer::OperatorApp::new(app, 1)));
        body.as_object_mut().unwrap().extend(
            serde_json::to_value(peer)
                .unwrap()
                .as_object()
                .unwrap()
                .clone(),
        );
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        handle_control_request(
            frame,
            &tx,
            surface,
            admin,
            &Arc::new(RouteEpochs::default()),
        )
        .await
        .unwrap();
        let reply = rx.recv().await.unwrap();
        if scope == BindScope::Flow {
            assert_eq!(reply.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["code"],
                "flow_scopes_unsupported"
            );
            assert!(
                admin.principal(77).is_none(),
                "refused flow bind installs no caller"
            );
        } else {
            assert_eq!(reply.header.ty, FrameType::Response);
        }
    }

    #[tokio::test]
    async fn connectors_admission_matrix_uses_real_binds_and_route_dispatch() {
        let rows = [
            (
                Some(subc_protocol::Principal::Direct),
                "",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Direct),
                "",
                None,
                BindScope::Agent,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Direct),
                "",
                None,
                BindScope::Flow,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Direct),
                "",
                None,
                BindScope::Federated,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Unverified),
                "",
                Some("alfonso-desktop"),
                BindScope::Plain,
                "desktop-release",
            ),
            (
                Some(subc_protocol::Principal::Unverified),
                "",
                Some("alfonso-desktop"),
                BindScope::Agent,
                "desktop-release",
            ),
            (
                Some(subc_protocol::Principal::Unverified),
                "",
                Some("other-app"),
                BindScope::Plain,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Direct),
                "",
                Some("other-app"),
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("cingulate")),
                "",
                None,
                BindScope::Plain,
                "cingulate",
            ),
            (
                Some(reserved("cingulate")),
                "",
                None,
                BindScope::Agent,
                "cingulate",
            ),
            (
                Some(reserved("callosum")),
                "fed-phone:11111111111111111111111111111111",
                None,
                BindScope::Plain,
                "phone",
            ),
            (
                Some(reserved("callosum")),
                "fed-app:11111111111111111111111111111111",
                None,
                BindScope::Plain,
                "phone",
            ),
            (
                Some(reserved("callosum")),
                "fed-phone:11111111111111111111111111111111",
                None,
                BindScope::Federated,
                "phone-scope-refused",
            ),
            (
                Some(reserved("callosum")),
                "fed-phone:1111111111111111111111111111111A",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("callosum")),
                "fed-phone:short",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("callosum")),
                "fed-sim:11111111111111111111111111111111",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("callosum")),
                "fed-computer:11111111111111111111111111111111",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("callosum")),
                "callosum-self",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("aft")),
                "fed-phone:11111111111111111111111111111111",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(reserved("cerebellum")),
                "",
                None,
                BindScope::Plain,
                "denied",
            ),
            (
                Some(subc_protocol::Principal::Unverified),
                "",
                None,
                BindScope::Plain,
                "denied",
            ),
            (None, "", None, BindScope::Plain, "denied"),
        ];
        let mut cells = 0;
        for member in ["true", "false", "unreadable"] {
            for phone in ["true", "false", "unreadable"] {
                let (surface, admin, _store, _db, _root) = rig_with_settings(221, |db| {
                    let conn = rusqlite::Connection::open(db).unwrap();
                    conn.execute("INSERT OR REPLACE INTO settings (name,value,updated_at_ms) VALUES ('federation.member_mapping',?1,1)",[member]).unwrap();
                    conn.execute("INSERT OR REPLACE INTO settings (name,value,updated_at_ms) VALUES ('secret.phone_mapping',?1,1)",[phone]).unwrap();
                });
                for (principal, harness, app, scope, expected) in rows.iter().cloned() {
                    if scope == BindScope::Flow {
                        admin.drop_bind(77);
                    }
                    bind(&surface, &admin, principal.clone(), harness, app, scope).await;
                    if scope == BindScope::Flow {
                        // The real binder refuses flows before any operation can run.
                        // Seed the same stamp to test the dispatcher's independent fence.
                        let stamp = scope.stamp();
                        admin.record_connector_bind(
                            77,
                            1,
                            principal.clone().unwrap(),
                            harness,
                            app.map(str::to_owned),
                            stamp.as_ref(),
                            None,
                            None,
                        );
                    }
                    for op in ["connectors.list", "connectors.watch"] {
                        let (ty, bytes) = routed_reply(&surface, &admin, 77, op, json!({})).await;
                        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        let at = format!("{expected} {scope:?} {harness} {member}/{phone} {op}");
                        if expected == "phone" && (member != "true" || phone == "unreadable") {
                            assert_eq!(ty, FrameType::Response, "{at}");
                            assert_eq!(body, uniform_not_found(), "{at}");
                        } else if expected == "phone" && phone == "false" {
                            assert_eq!(ty, FrameType::Response, "{at}");
                            assert_eq!(
                                body,
                                wrap_result(
                                    json!({"error":{"code":"phone_access_off","class":"permanent"}})
                                ),
                                "{at}"
                            );
                        } else if expected == "phone-scope-refused" {
                            assert_eq!(ty, FrameType::Error, "{at}");
                            assert_eq!(body["code"], "permissions_operator_required", "{at}");
                        } else if expected == "denied" {
                            assert_eq!(ty, FrameType::Error, "{at}");
                            assert_eq!(body["code"], "operator_carrier_required", "{at}");
                        } else if op == "connectors.watch" {
                            assert_eq!(ty, FrameType::StreamData, "{at}");
                            assert_eq!(body["seq"], 1, "{at}");
                            surface.watches.close(77);
                        } else {
                            assert_eq!(ty, FrameType::Response, "{at}");
                            assert_eq!(body["result"]["rows"], json!([]), "{at}");
                        }
                        cells += 1;
                    }
                }
            }
        }
        assert_eq!(cells, 396);
    }

    #[tokio::test]
    async fn connectors_watch_ignores_token_refresh_then_notices_logout_and_ends_on_drain() {
        let (surface, admin, store, _db, _root) = rig(222);
        let mut record = oauth_record_with_adapter("anthropic");
        store.create("oauth:anthropic", &record).unwrap();
        let before = reply(&surface, &admin).await;
        let mut completed = surface.watches.completed.subscribe();
        let (tx, mut rx) = mpsc::channel(8);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            77,
            1,
            1,
            serde_json::to_vec(&json!({"method":"connectors.watch","params":{}})).unwrap(),
        )
        .unwrap();
        dispatch_route_request(frame, &tx, &surface, &admin, admin.route_caller(77))
            .await
            .unwrap();
        let first: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        completed.changed().await.unwrap();
        assert_eq!(first["seq"], 1);
        assert_eq!(first["version"], before["version"]);
        assert_eq!(first.as_object().unwrap().len(), 4);
        record.payload = b"refreshed-payload-canary".to_vec().into();
        record.oauth.as_mut().unwrap().access_token = "refreshed-token-canary".to_owned().into();
        store.commit_refresh("oauth:anthropic", 1, &store.credential_incarnation("oauth:anthropic").unwrap(), &record, None).unwrap();
        completed.changed().await.unwrap();
        assert!(rx.try_recv().is_err(), "refresh published a notice");
        assert_eq!(reply(&surface, &admin).await["version"], before["version"]);
        store
            .retire_and_revoke_all_audited("oauth:anthropic", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let notice: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(notice["seq"], 2);
        assert_ne!(notice["version"], before["version"]);
        assert_eq!(notice["version"], reply(&surface, &admin).await["version"]);
        assert_eq!(notice["epoch"], first["epoch"]);
        surface.watches.finish_all().await.unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::StreamEnd);
        assert!(rx.try_recv().is_err());
    }
    #[tokio::test]
    async fn connectors_and_plugin_reads_refuse_unstamped_direct_before_params() {
        let (surface, admin, _store, _db, _root) = rig(223);
        for app in [None, Some("alfonso-desktop")] {
            bind(&surface, &admin, Some(subc_protocol::Principal::Direct), "", app, BindScope::Plain).await;
            for method in ["connectors.list", "connectors.watch", "enrollment.list", "login.providers"] {
                for params in [json!({}), json!({"unexpected": true})] {
                    let valid = params == json!({});
                    let (kind, bytes) = routed_reply(&surface, &admin, 77, method, params).await;
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    match (app, valid, method) {
                        (None, _, _) => assert_operator_carrier_required(kind, &bytes, method),
                        (Some(_), false, _) => {
                            assert_eq!(kind, FrameType::Error, "{method}");
                            assert_eq!(body["code"], "invalid_params", "{method}");
                        }
                        (Some(_), true, "connectors.watch") => {
                            assert_eq!(kind, FrameType::StreamData);
                            assert_eq!(body["seq"], 1);
                            surface.watches.close(77);
                        }
                        (Some(_), true, _) => {
                            assert_eq!(kind, FrameType::Response, "{method}");
                            assert!(body["result"].is_object() && body["result"].get("error").is_none(), "{method}: {body}");
                        }
                    }
                }
            }
        }
    }

    fn connector_v1_inventory(body: &mut serde_json::Value) {
        // The v1 recordings show the former catalog label for the OpenAI API key.
        let rows = body["result"]["rows"].as_array_mut().unwrap();
        for row in rows {
            if row["id"] == "apikey:openai" && row["name"] == "OpenAI" {
                row["name"] = json!("OpenAI (API Key)");
            }
        }
        crate::connectors::project_historical_inventory(&mut body["result"]);
    }

    /// Fresh store holding a DeepSeek key and a fal key with the catalog's own
    /// defaults, the way a real `ck auth login --provider deepseek` stores them:
    /// no hand-written category lists, synthetic key material, and fixed
    /// incarnations and deposit instants so the recording is byte-stable.
    fn seed_v2_groups(store: &EncryptedStore, db: &std::path::Path) {
        let key = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "vector",
            b"synthetic-vector-key".to_vec(),
            None,
        );
        let conn = rusqlite::Connection::open(db).unwrap();
        for (index, (id, created_at_ms)) in [
            ("apikey:deepseek", 1_767_657_600_000i64),
            ("apikey:fal", 1_767_744_000_000),
        ]
        .into_iter()
        .enumerate()
        {
            store.create(id, &key).unwrap();
            store.force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
            conn.execute(
                "UPDATE credentials SET created_at_ms = ?2 WHERE credential_id = ?1",
                rusqlite::params![id, created_at_ms],
            )
            .unwrap();
        }
    }

    /// A sign-in here that hides one of the Mac Studio, and three logins that went with an old
    /// desk computer.
    async fn other_computers_sample() -> serde_json::Value {
        const DESK: &str = "fed-computer:33333333333333333333333333333333";
        let (surface, admin, store, db, _root) = rig(235);
        store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .create("oauth:anthropic", &oauth_record_with_adapter("anthropic"))
            .unwrap();
        store.force_credential_incarnation_for_test("oauth:anthropic", &format!("{:032x}", 1));
        rusqlite::Connection::open(db)
            .unwrap()
            .execute(
                "UPDATE credentials SET created_at_ms = 1767571200000 \
                 WHERE credential_id = 'oauth:anthropic'",
                [],
            )
            .unwrap();
        computer_lists(
            &store,
            STUDIO,
            1,
            &[shared_login("oauth:anthropic", "anthropic")],
        );
        computer_lists(
            &store,
            DESK,
            1,
            &[
                shared_login("chatgpt:openai", "openai"),
                shared_login("oauth:cursor", "cursor"),
                shared_login("oauth:mcp:tools", "mcp"),
            ],
        );
        let names = [(STUDIO, "Mac Studio"), (DESK, "Old desk")]
            .map(|(home, name)| (home.to_owned(), name.to_owned()));
        store.record_computer_names(&names.into()).unwrap();
        store.remove_hub_login_home_audited(DESK, None).unwrap();
        let mut body = reply(&surface, &admin).await;
        // The vault's clock decides when they went, so use a fixed sample value.
        for lost in body["lost_logins"].as_array_mut().unwrap() {
            assert!(lost["lost_at_ms"].as_i64().unwrap() > 0);
            lost["lost_at_ms"] = json!(1_767_657_600_000i64);
        }
        body
    }

    fn assert_v2_groups_rows(body: &serde_json::Value) {
        let rows = body["rows"].as_array().unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["apikey:deepseek", "apikey:fal"]
        );
        let by_id = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(by_id("apikey:deepseek")["category"], "ai_models");
        assert_eq!(
            by_id("apikey:deepseek")["groups"],
            json!(["llm-provider", "web-search"])
        );
        assert_eq!(by_id("apikey:fal")["category"], "ai_models");
        assert_eq!(by_id("apikey:fal")["groups"], json!(["media-provider"]));
    }

    #[tokio::test]
    async fn connectors_v2_vectors_are_generated_by_handler_and_pinned_to_sha256sums() {
        use credentials_core::store::SetProvidersMode;

        let (surface, admin, store, db, _root) = rig(232);
        let key = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "vector",
            b"synthetic-vector-key".to_vec(),
            None,
        );
        let rows = [
            ("apikey:openai:personal", &key, 1_767_225_600_000i64),
            ("apikey:openai:studio", &key, 1_767_312_000_000),
            ("apikey:voyage", &key, 1_767_398_400_000),
            ("apikey:muse", &key, 1_767_484_800_000),
        ];
        let conn = rusqlite::Connection::open(db).unwrap();
        for (index, (id, record, created_at_ms)) in rows.into_iter().enumerate() {
            store.create(id, record).unwrap();
            store.force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
            conn.execute(
                "UPDATE credentials SET created_at_ms = ?2 WHERE credential_id = ?1",
                rusqlite::params![id, created_at_ms],
            )
            .unwrap();
        }
        store
            .set_providers_audited(
                "apikey:muse",
                SetProvidersMode::Set,
                &["meta".into()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
        conn.execute("UPDATE credentials SET state = 'retired' WHERE credential_id = 'apikey:muse'", [])
            .unwrap();
        let account = oauth_record_with_adapter("anthropic");
        for (index, (id, tier)) in [
            ("oauth:anthropic:personal", "pro"),
            ("oauth:anthropic:studio", "unlisted"),
        ]
        .into_iter()
        .enumerate()
        {
            store.create(id, &account).unwrap();
            store.force_credential_incarnation_for_test(id, &format!("{:032x}", index + 5));
            store
                .set_plan_audited(id, Some(tier), AuditCtx::admin(AuditOp::SetPlan))
                .unwrap();
            conn.execute(
                "UPDATE credentials SET created_at_ms = 1767571200000 WHERE credential_id = ?1",
                [id],
            )
            .unwrap();
        }
        let body = reply(&surface, &admin).await;
        let by_id = |id: &str| {
            body["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap()
        };
        assert_eq!(by_id("apikey:voyage")["category"], "embeddings");
        assert_eq!(by_id("apikey:voyage")["groups"], json!(["embedding-provider"]));
        for (id, label, date) in [
            ("apikey:openai:personal", "personal", 1_767_225_600_000i64),
            ("apikey:openai:studio", "studio", 1_767_312_000_000),
        ] {
            assert_eq!(by_id(id)["name"], "OpenAI");
            assert_eq!(by_id(id)["label"], label);
            assert_eq!(by_id(id)["added_at_ms"], date);
        }
        assert_eq!(by_id("apikey:muse")["name"], "Meta");
        assert_eq!(by_id("apikey:muse")["status"]["state"], "signed_out");
        assert_eq!(
            by_id("oauth:anthropic:personal")["plan"],
            json!({"tier":"pro","source":"operator","name":"Pro"})
        );
        assert_eq!(
            by_id("oauth:anthropic:studio")["plan"],
            json!({"tier":"unlisted","source":"operator"})
        );
        let (groups_surface, groups_admin, groups_store, groups_db, _groups_root) = rig(234);
        seed_v2_groups(&groups_store, &groups_db);
        let groups_body = reply(&groups_surface, &groups_admin).await;
        assert_v2_groups_rows(&groups_body);
        connector_vectors(
            [
                ("inventory.json", json!({"result":body})),
                ("inventory-groups.json", json!({"result":groups_body})),
                (
                    "other-computers.json",
                    json!({"result":other_computers_sample().await}),
                ),
            ]
            .into(),
            "connectors-v2",
            "CK_EMIT_CONNECTOR_V2_VECTORS",
        );
    }

    #[tokio::test]
    async fn connectors_v2_groups_sample_is_replayed_by_handler_and_pinned() {
        let (surface, admin, store, db, _root) = rig(234);
        seed_v2_groups(&store, &db);
        let body = reply(&surface, &admin).await;
        assert_v2_groups_rows(&body);
        let sample = json!({"result": body});
        let bytes =
            format!("{}\n", serde_json::to_string_pretty(&sample).unwrap()).into_bytes();
        let pinned = std::fs::read(
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
                .join("tests/vectors/connectors-v2/inventory-groups.json"),
        )
        .unwrap();
        assert_eq!(pinned, bytes, "inventory-groups.json");
    }

    #[tokio::test]
    async fn connectors_vectors_are_generated_by_handler_and_pinned_to_sha256sums() {
        let (surface, admin, store, db, _root) = rig(224);
        let mut samples = std::collections::BTreeMap::new();
        let (_, empty) = routed_reply(&surface, &admin, 77, "connectors.list", json!({})).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&empty).unwrap()["result"]["rows"],
            json!([])
        );
        samples.insert(
            "empty.json",
            serde_json::from_slice::<serde_json::Value>(&empty).unwrap(),
        );
        let _ = seed(&store, &db);
        let (_, inventory) = routed_reply(&surface, &admin, 77, "connectors.list", json!({})).await;
        let mut inventory: serde_json::Value = serde_json::from_slice(&inventory).unwrap();
        let (ty, notice) = routed_reply(&surface, &admin, 77, "connectors.watch", json!({})).await;
        assert_eq!(ty, FrameType::StreamData);
        surface.watches.close(77);
        let mut notice: serde_json::Value = serde_json::from_slice(&notice).unwrap();
        assert_eq!(notice["version"], inventory["result"]["version"]);
        connector_v1_inventory(&mut inventory);
        notice["version"] = inventory["result"]["version"].clone();
        samples.insert("inventory.json", inventory);
        // The process epoch is random, so use a fixed sample value.
        assert_eq!(notice["epoch"].as_str().unwrap().len(), 32);
        notice["epoch"] = json!("cccccccccccccccccccccccccccccccc");
        samples.insert("watch.json", notice);
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        store
            .set_secret_phone_mapping_audited(false, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        bind(
            &surface,
            &admin,
            Some(reserved("callosum")),
            "fed-phone:11111111111111111111111111111111",
            None,
            BindScope::Plain,
        )
        .await;
        let (_, off) = routed_reply(&surface, &admin, 77, "connectors.list", json!({})).await;
        samples.insert(
            "phone-access-off.json",
            serde_json::from_slice::<serde_json::Value>(&off).unwrap(),
        );
        bind(&surface, &admin, Some(subc_protocol::Principal::Direct), "", None, BindScope::Plain).await;
        for (method, name) in [
            ("connectors.list", "list.refused.unstamped.json"),
            ("connectors.watch", "watch.refused.unstamped.json"),
            ("enrollment.list", "enrollment-list.refused.unstamped.json"),
            ("login.providers", "login-providers.refused.unstamped.json"),
        ] {
            let (kind, bytes) = routed_reply(&surface, &admin, 77, method, json!({})).await;
            assert_operator_carrier_required(kind, &bytes, method);
            samples.insert(name, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap());
        }
        // Compare a company AI gateway key with an ordinary catalog API key.
        let (gateway_surface, gateway_admin, gateway_store, gateway_db, _gateway_root) =
            rig(231);
        gateway_store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        gateway_store
            .gateway_create_audited(
                "apikey:openai-gw-acme",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"placeholder-gateway-key".to_vec(),
                    None,
                ),
                &credentials_core::GatewaySettings {
                    base_url: "https://gateway.example.com/v1".into(),
                    auth: credentials_core::GatewayAuth {
                        header: "authorization".into(),
                        scheme: "bearer".into(),
                    },
                    headers: vec![credentials_core::GatewayHeader {
                        name: "x-acme-tenant".into(),
                        value: "acme".into(),
                    }],
                },
                &["openai-gw-acme".into()],
                AuditCtx::admin(AuditOp::Put),
                credentials_core::admin_approval::ApprovalGuard::EXEMPT,
            )
            .unwrap();
        gateway_store
            .create(
                "apikey:openai",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "test",
                    b"placeholder-ordinary-key".to_vec(),
                    None,
                ),
            )
            .unwrap();
        for id in ["apikey:openai-gw-acme", "apikey:openai"] {
            gateway_store
                .force_credential_incarnation_for_test(id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        }
        rusqlite::Connection::open(&gateway_db)
            .unwrap()
            .execute(
                "UPDATE credential_gateway_settings SET incarnation = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE credential_id = 'apikey:openai-gw-acme'",
                [],
            )
            .unwrap();
        let (_, gateway) =
            routed_reply(&gateway_surface, &gateway_admin, 77, "connectors.list", json!({}))
                .await;
        let mut gateway: serde_json::Value = serde_json::from_slice(&gateway).unwrap();
        let gateway_row = &gateway["result"]["rows"][1];
        assert_eq!(gateway_row["id"], "apikey:openai-gw-acme");
        assert_eq!(gateway_row["category"], "ai_models");
        assert_eq!(gateway_row["groups"], json!(["llm-gateway"]));
        assert!(gateway_row.get("fusiform_provider_id").is_none());
        assert!(gateway["result"]["rows"][0].get("gateway").is_none());
        assert_eq!(gateway_row["gateway"], json!({
            "name":"acme", "vendor":"openai", "base_url":"https://gateway.example.com/v1",
            "auth":{"header":"authorization","scheme":"bearer"},
            "header_names":["x-acme-tenant"],
        }));
        connector_v1_inventory(&mut gateway);
        // Keep the published recording in its original shape, including its rows hash.
        let mut original = gateway.clone();
        let rows = &mut original["result"]["rows"];
        let row = rows[1].as_object_mut().unwrap();
        row.remove("gateway");
        row.remove("category");
        original["result"]["version"] = json!(format!("{:x}", Sha256::digest(serde_json::to_vec(rows).unwrap())));
        samples.insert("gateway.json", original);
        samples.insert("gateway.metadata.json", gateway);
        connector_vectors(samples, "connectors-v1", "CK_EMIT_CONNECTOR_VECTORS");
    }

    fn connector_vectors(
        samples: std::collections::BTreeMap<&str, serde_json::Value>,
        version: &str,
        emit_var: &str,
    ) {
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
            .join("tests/vectors")
            .join(version);
        let emit = std::env::var_os(emit_var).is_some();
        if emit {
            std::fs::create_dir_all(&dir).unwrap();
        }
        let mut sums = String::new();
        for (name, value) in samples {
            let bytes = format!("{}\n", serde_json::to_string_pretty(&value).unwrap()).into_bytes();
            sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(&bytes)));
            let path = dir.join(name);
            let pinned = std::fs::read(&path).unwrap_or_default();
            if emit && pinned != bytes {
                std::fs::write(path, &bytes).unwrap();
            } else {
                assert_eq!(pinned, bytes, "{name}");
            }
        }
        if emit {
            std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
                sums
            );
        }
    }
    #[tokio::test]
    async fn connectors_name_accepts_80_chars_and_caps_81() {
        let (surface, admin, store, _db, _root) = rig(225);
        for len in [80, 81] {
            let id = format!("opaque:{}", "a".repeat(len - 7));
            store
                .create(
                    &id,
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "test",
                        b"name-test-canary".to_vec(),
                        None,
                    ),
                )
                .unwrap();
        }
        let body = reply(&surface, &admin).await;
        for row in body["rows"].as_array().unwrap() {
            assert_eq!(row["name"].as_str().unwrap().chars().count(), 80);
            assert!(row.get("category").is_none());
        }
        for login in credentials_core::LOGIN_PROVIDERS {
            let (name, _) = credentials_core::catalog::connector_metadata(login.default_id);
            assert!(
                name.is_some_and(|name| name != login.default_id && name.chars().count() <= 80),
                "{}",
                login.key
            );
        }
    }
    #[tokio::test]
    async fn connectors_copies_map_home_states_fetch_outcomes_and_recheck_phone_gate() {
        let (surface, admin, store, db, _root) = rig(226);
        let _ = seed(&store, &db);
        let conn = rusqlite::Connection::open(db).unwrap();
        for (state, status, outcome, home) in [
            ("active", "ok", Some("ok"), "done"),
            (
                "needs_reauth",
                "needs_sign_in",
                Some("home_unpaired"),
                "needed",
            ),
            ("active", "ok", None, "unknown"),
            ("corrupt", "damaged", Some("store_error"), "needed"),
        ] {
            conn.execute("UPDATE remote_records SET last_home_state=?1,last_fetch_outcome=?2 WHERE credential_id='oauth:anthropic:copy'",rusqlite::params![state,outcome]).unwrap();
            let body = reply(&surface, &admin).await;
            let row = body["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == "oauth:anthropic:copy")
                .unwrap();
            assert_eq!(row["status"]["state"], status);
            assert_eq!(row["setup"][1]["state"], home);
            assert_eq!(
                row["home_computer"],
                "fed-computer:22222222222222222222222222222222"
            );
            let local: Vec<_> = body["rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["setup"].as_array().unwrap().len() == 1)
                .collect();
            assert!(!local.is_empty());
            for local in local {
                assert!(local.get("home_computer").is_none(), "{local}");
            }
        }
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        bind(
            &surface,
            &admin,
            Some(reserved("callosum")),
            "fed-phone:11111111111111111111111111111111",
            None,
            BindScope::Plain,
        )
        .await;
        let (tx, mut rx) = mpsc::channel(4);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            77,
            1,
            1,
            serde_json::to_vec(&json!({"method":"connectors.watch","params":{}})).unwrap(),
        )
        .unwrap();
        dispatch_route_request(frame, &tx, &surface, &admin, admin.route_caller(77))
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::StreamData);
        store
            .set_secret_phone_mapping_audited(false, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        let refusal = rx.recv().await.unwrap();
        assert_eq!(refusal.header.ty, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refusal.body).unwrap(),
            wrap_result(json!({"error":{"code":"phone_access_off","class":"permanent"}}))
        );
    }

    const STUDIO: &str = "fed-computer:22222222222222222222222222222222";

    fn shared_login(id: &str, adapter: &str) -> credentials_core::federation::RemoteWatchRow {
        credentials_core::federation::RemoteWatchRow {
            credential_id: id.into(),
            state: credentials_core::federation::RemoteHomeState::Active,
            refresh_adapter: Some(adapter.into()),
            identity: RecordIdentity::default(),
            categories: Vec::new(),
            provider_ids: None,
            detected_plan: None,
            home_version: 1,
            condition: None,
            resource: (adapter == "mcp").then(|| "https://tools.example.test/mcp".into()),
        }
    }

    /// Take the login list of the computer `home` as the vault takes it from the hub.
    fn computer_lists(
        store: &EncryptedStore,
        home: &str,
        generation: i64,
        rows: &[credentials_core::federation::RemoteWatchRow],
    ) {
        use credentials_core::{
            federation::VAULT_TRANSFER_ID,
            hub_counters::HubGeneration,
            store::{HubLoginApply, HubLoginApplyMode},
        };

        if store.meta(VAULT_TRANSFER_ID).is_err() {
            let key = VaultRecord::new_static(
                CredentialKind::KemKey,
                "operator",
                credentials_core::kem::generate_key().unwrap().into_bytes(),
                None,
            );
            store
                .create_audited(VAULT_TRANSFER_ID, &key, AuditCtx::admin(AuditOp::Put))
                .unwrap();
        }
        let key = store.meta(VAULT_TRANSFER_ID).unwrap();
        let here = store.federation_self_member().unwrap().unwrap();
        let (moved_from_here, earlier_homes) = Default::default();
        let apply = HubLoginApply {
            home_member: home,
            recipient_member: &here,
            pairing_id: "pair",
            generation: HubGeneration::new(generation).unwrap(),
            recipient_key_incarnation: key.incarnation.as_deref().unwrap(),
            recipient_key_record_version: key.record_version,
            moved_from_here: &moved_from_here,
            earlier_homes: &earlier_homes,
        };
        let mode = HubLoginApplyMode::NewSnapshot {
            rows,
            retained_ids: &[],
        };
        store
            .apply_hub_login_audited(&apply, mode, || true)
            .unwrap()
            .expect("the list is taken");
    }

    fn name_the_studio(store: &EncryptedStore) {
        let names = [(STUDIO.to_owned(), "Mac Studio".to_owned())].into();
        store.record_computer_names(&names).unwrap();
    }

    /// The person signed in to one account on each computer, under the same name.
    #[tokio::test]
    async fn connectors_name_a_login_that_one_of_the_same_name_hides() {
        let (surface, admin, store, db, _root) = rig(233);
        let _ = seed(&store, &db);
        let before = reply(&surface, &admin).await;
        assert!(before.get("hidden_logins").is_none(), "{before}");

        let mut other = shared_login("oauth:anthropic", "anthropic");
        other.identity.account_id = Some("account-2".into());
        computer_lists(&store, STUDIO, 1, std::slice::from_ref(&other));
        let hidden = reply(&surface, &admin).await;
        assert_eq!(
            hidden["hidden_logins"],
            json!([{"id":"oauth:anthropic", "home_computer":STUDIO}])
        );
        // The rows are what they were, so no watcher is woken.
        assert_eq!(hidden["rows"], before["rows"]);
        assert_eq!(hidden["version"], before["version"]);
        name_the_studio(&store);
        assert_eq!(
            reply(&surface, &admin).await["hidden_logins"],
            json!([{"id":"oauth:anthropic", "home_computer":STUDIO, "home_computer_name":"Mac Studio"}])
        );

        // The same account on both: nothing is missing while the login here works.
        other.identity.account_id = Some("account-1".into());
        computer_lists(&store, STUDIO, 2, &[other]);
        assert!(reply(&surface, &admin).await.get("hidden_logins").is_none());
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "UPDATE credentials SET state='needs_reauth' WHERE credential_id='oauth:anthropic'",
                [],
            )
            .unwrap();
        assert_eq!(
            reply(&surface, &admin).await["hidden_logins"][0]["id"],
            "oauth:anthropic"
        );
    }

    #[tokio::test]
    async fn connectors_name_the_logins_that_went_with_a_removed_computer() {
        let (surface, admin, store, _db, _root) = rig(234);
        store
            .set_federation_self_member_audited(
                "fed-computer:11111111111111111111111111111111",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        // What `login.start` needs for each, or nothing if an app can't start the sign-in.
        let logins = [
            (
                "oauth:anthropic:work",
                "anthropic",
                json!({"provider":"anthropic"}),
            ),
            ("oauth:cursor", "cursor", json!(null)),
            (
                "oauth:google",
                "google",
                if credentials_core::catalog::new_sign_in_offered("oauth:google") {
                    json!({"provider":"google"})
                } else {
                    json!(null)
                },
            ),
            // The vault knows the address of a hosted server, and `login.start` takes none.
            (
                "oauth:linear",
                "hosted-mcp",
                json!({"provider":"linear"}),
            ),
            (
                "oauth:mcp:tools",
                "mcp",
                json!({"provider":"mcp", "resource":"https://tools.example.test/mcp"}),
            ),
        ];
        let rows: Vec<_> = logins
            .iter()
            .map(|(id, adapter, _)| shared_login(id, adapter))
            .collect();
        computer_lists(&store, STUDIO, 1, &rows);
        name_the_studio(&store);
        let shared = reply(&surface, &admin).await;
        assert_eq!(shared["rows"].as_array().unwrap().len(), logins.len());
        assert!(shared.get("lost_logins").is_none(), "{shared}");

        store.remove_hub_login_home_audited(STUDIO, None).unwrap();
        let gone = reply(&surface, &admin).await;
        assert_eq!(gone["rows"], json!([]));
        // The copies left the rows at the same moment, which wakes the watchers.
        assert_ne!(gone["version"], shared["version"]);
        let lost_at_ms = gone["lost_logins"][0]["lost_at_ms"].clone();
        assert!(lost_at_ms.as_i64().unwrap() > 0);
        let expected: Vec<_> = logins
            .iter()
            .map(|(id, _, sign_in)| {
                let mut row = json!({
                    "id":id, "home_computer":STUDIO, "home_computer_name":"Mac Studio",
                    "lost_at_ms":lost_at_ms,
                });
                if !sign_in.is_null() {
                    row["sign_in"] = sign_in.clone();
                }
                row
            })
            .collect();
        assert_eq!(gone["lost_logins"], json!(expected));

        // One line goes as soon as a login of that id is here again.
        store
            .create(
                "oauth:anthropic:work",
                &oauth_record_with_adapter("anthropic"),
            )
            .unwrap();
        let back = reply(&surface, &admin).await;
        assert_eq!(back["lost_logins"], json!(expected[1..]));
    }

    /// A sign-in is offered for a lost login exactly when the sign-in list has its provider.
    #[test]
    fn a_lost_login_offers_the_sign_ins_that_the_list_offers() {
        let listed: std::collections::BTreeSet<_> = crate::login_daemon::providers()["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| matches!(row["mode"].as_str(), Some("browser" | "device")))
            .map(|row| {
                (
                    row["id"].as_str().unwrap().to_owned(),
                    row["provider"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let offered: std::collections::BTreeSet<_> = credentials_core::LOGIN_PROVIDERS
            .iter()
            .filter_map(|login| {
                let provider =
                    crate::login_daemon::provider_to_start(login.default_id, login.adapter_name)?;
                Some((login.default_id.to_owned(), provider.to_owned()))
            })
            .collect();
        assert!(offered.len() > 3, "{offered:?}");
        assert_eq!(offered, listed);
        assert_eq!(
            crate::login_daemon::provider_to_start("oauth:anthropic:two words", "anthropic"),
            None
        );
    }

    /// A phone's `manage.*` change names `computer`, a row's `incarnation`, a grant id
    /// from `permissions` and a copy's `home_computer`; its own `connectors.list` reply
    /// carries all four.
    #[tokio::test]
    async fn a_phone_connectors_list_carries_the_fields_its_changes_name() {
        let (surface, admin, store, db, _root) = rig(229);
        let _ = seed(&store, &db);
        store
            .create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Exact,
                "apikey:openai",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        bind(
            &surface,
            &admin,
            Some(reserved("callosum")),
            "fed-phone:11111111111111111111111111111111",
            None,
            BindScope::Plain,
        )
        .await;
        let (ty, bytes) = routed_reply(&surface, &admin, 77, "connectors.list", json!({})).await;
        assert_eq!(ty, FrameType::Response);
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let result = &body["result"];
        assert_eq!(
            result["computer"],
            "fed-computer:11111111111111111111111111111111"
        );
        let rows = result["rows"].as_array().unwrap();
        for row in rows {
            assert_eq!(row["incarnation"].as_str().map(str::len), Some(32), "{row}");
        }
        let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
        let granted = row("apikey:openai")["permissions"].as_array().unwrap();
        assert_eq!(granted.len(), 1);
        assert!(granted[0].as_str().unwrap().starts_with("cg_"));
        assert_eq!(
            row("oauth:anthropic:copy")["home_computer"],
            "fed-computer:22222222222222222222222222222222"
        );
        assert!(row("apikey:openai").get("home_computer").is_none());
    }
    #[tokio::test]
    async fn connectors_watch_registers_before_following_cancel_and_route_close() {
        let (surface, admin, _store, _db, _root) = rig(227);
        let routes = Arc::new(RouteEpochs::default());
        routes.install(77, 1);
        let (control, _control_rx) = mpsc::channel(4);
        let (route, mut rx) = mpsc::channel(4);
        let egress = Egress { control, route };
        let mut exited = surface.watches.exited.subscribe();
        for (corr, ending) in [(1, FrameType::Cancel), (2, FrameType::Goodbye)] {
            let open = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                77,
                1,
                corr,
                serde_json::to_vec(&json!({"method":"connectors.watch","params":{}})).unwrap(),
            )
            .unwrap();
            handle_frame(open, &egress, &surface, &admin, &routes)
                .await
                .unwrap();
            assert!(
                surface.watches.contains(77),
                "watch registration was deferred past the next ingress frame"
            );
            let end = Frame::build_with_version(
                PROTOCOL_VERSION,
                ending,
                Flags::new(false, Priority::Interactive, false),
                77,
                1,
                corr,
                Vec::new(),
            )
            .unwrap();
            handle_frame(end, &egress, &surface, &admin, &routes)
                .await
                .unwrap();
            assert!(!surface.watches.contains(77));
            exited.wait_for(|count| *count == corr).await.unwrap();
            if ending == FrameType::Cancel {
                assert_cancelled_watch(&rx.try_recv().expect("CANCEL terminal"), 77, 1, corr);
            }
            assert!(rx.try_recv().is_err());
        }
    }

    /// AN ENROLLED CONSUMER MUST NOT REACH A FENCED KEY.
    ///
    /// The transfer-key fence names the ACCESS, not the grant: the store admits a
    /// category grant over a category that holds the transfer key, and the read
    /// surface is the half that refuses it. The enrolled path has its own fence
    /// arm, and this test is what says that arm is not optional.
    #[tokio::test]
    async fn an_enrollment_token_does_not_reach_a_fenced_key() {
        use credentials_core::federation::VAULT_TRANSFER_ID;
        let (surface, admin, store, _db, _root) = rig(233);
        let pem = credentials_core::kem::generate_key().expect("transfer key");
        store
            .create_audited(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("transfer init");
        store
            .set_categories_audited(
                VAULT_TRANSFER_ID,
                credentials_core::store::SetCategoryMode::Set,
                &["federation-keys".to_string()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .expect("the store lets the key into a category");
        // The same category holds an ordinary key, so the enrolled grant covers
        // something the fence must NOT refuse. Without that control read a route
        // that dropped the token would fall to the reserved branch and answer
        // not_found for the same reason the fence answers it.
        let ordinary = "apikey:fence-probe";
        store
            .create_audited(
                ordinary,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", vec![1], None),
                AuditCtx::admin(AuditOp::Put),
            )
            .expect("ordinary key");
        store
            .set_categories_audited(
                ordinary,
                credentials_core::store::SetCategoryMode::Set,
                &["federation-keys".to_string()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .expect("the store lets the key into a category");
        store
            .create_read_grant_audited(
                "enrolled",
                "fence-probe",
                credentials_core::store::SelectorKind::Category,
                "federation-keys",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .expect("grant");
        let secret = "07".repeat(32);
        let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
        let proposed = store.propose_enrollment("fence-probe", &hash).unwrap();
        store
            .approve_enrollment_with_grants(&proposed.request_id, "fence-probe", true, "operator")
            .unwrap();
        let credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } =
            store.poll_enrollment(&proposed.request_id, &secret).unwrap() else {
                panic!("expected an approved enrollment");
            };
        declared_bind(
            &surface,
            &admin,
            77,
            Some(reserved("fence-probe")),
            "self",
            None,
        )
        .await;
        // CONTROL: the same token serves the ordinary key in the same category.
        let control = routed_json(
            &surface,
            &admin,
            77,
            OP_GET_SCOPED,
            json!({"credential_id": ordinary, "enrollment_token": token}),
        )
        .await;
        assert!(
            control["result"].get("payload").is_some(),
            "the enrollment token must serve the ordinary key it covers: {control}"
        );
        let reply = routed_json(
            &surface,
            &admin,
            77,
            OP_GET_SCOPED,
            json!({"credential_id": VAULT_TRANSFER_ID, "enrollment_token": token}),
        )
        .await;
        assert_eq!(
            reply["result"]["error"]["code"], "not_found",
            "an enrollment token must not reach a fenced key: {reply}"
        );
    }
}
