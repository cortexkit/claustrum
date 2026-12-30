use serde_json::Value;

fn list_vector_case(label: &str, method: &str, frame: Frame) -> serde_json::Value {
    use base64::Engine as _;
    let mut reply: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    // The boot nonce identifies a process, not a wire variant. All row identities
    // are fixed in storage below; normalize only this process-local watch nonce.
    if frame.header.ty == FrameType::StreamData {
        reply["epoch"] = json!("00000000000000000000000000000000");
    }
    let bytes = serde_json::to_vec(&reply).unwrap();
    json!({
        "case": label,
        "request": {"method": method, "params": {}},
        "frame_type": format!("{:?}", frame.header.ty),
        "reply": reply,
        "reply_b64url": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
        "reply_sha256": hex_digest(&bytes),
    })
}

fn hex_digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

include!("../../credentials-module/tests/support/gateway_vector_pin.rs");

#[tokio::test]
async fn gateway_scoped_vectors_are_producer_generated_and_pinned() {
    use credentials_core::{GatewayAuth, GatewayHeader, GatewaySettings};

    let (surface, store, db, root) = tmp_surface_with_store(149);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let key = MasterKey::from_bytes([149; MASTER_KEY_LEN]);
    let admin = Arc::new(admin_surface::AdminSurface::new(
        engine,
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
        key.key_id(),
    ));
    let (control, control_rx) = mpsc::channel(8);
    let (route, rx) = mpsc::channel(16);
    let mut rig = Rig {
        surface,
        admin,
        store,
        db_path: db,
        _root: root,
        routes: Arc::new(RouteEpochs::default()),
        egress: Egress { control, route },
        rx,
        _control: control_rx,
    };
    rig.bind(1, reserved("gateway-vector-reader"));
    for operation in [GrantOperation::Read, GrantOperation::List] {
        rig.store.create_read_grant_audited(
            "reserved", "gateway-vector-reader", SelectorKind::Category,
            "llm-gateway", operation, AuditCtx::admin(AuditOp::GrantCreate),
        ).unwrap();
    }
    let mut produced = Vec::new();
    let settings = GatewaySettings {
        base_url: "http://[::1]:4000/v1".into(),
        auth: GatewayAuth { header: "authorization".into(), scheme: "bearer".into() },
        headers: vec![
            GatewayHeader { name: "x-a".into(), value: "a\"b\\c".into() },
            GatewayHeader { name: "x-z".into(), value: "engineering".into() },
        ],
    };
    for (index, (id, filename, with_headers)) in [
        ("apikey:anthropic-gw-acme", "gateway-get-scoped-v1.json", true),
        ("apikey:anthropic-gw-acme:empty", "gateway-get-scoped-empty-headers-v1.json", false),
    ].into_iter().enumerate() {
        let mut input = settings.clone();
        if !with_headers { input.headers.clear(); }
        rig.store.gateway_create_audited(
            id,
            &VaultRecord::new_static(CredentialKind::ApiKey, "vector", b"vector-test-key".to_vec(), None),
            &input, &["anthropic-gw-acme".into()], AuditCtx::admin(AuditOp::Put),
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        ).unwrap();
        let incarnation = format!("{:032x}", index + 1);
        rig.store.force_credential_incarnation_for_test(id, &incarnation);
        // Both rows describe one incarnation; fix both identities before producing bytes.
        rusqlite::Connection::open(&rig.db_path).unwrap().execute(
            "UPDATE credential_gateway_settings SET incarnation = ?1 WHERE credential_id = ?2",
            [&incarnation, id],
        ).unwrap();
        rig.dispatch(1, 1 + index as u64, FrameType::Request, OP_GET_SCOPED, json!({"credential_id": id})).await;
        let frame = rig.next().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        let result = &reply["result"];
        assert_eq!(result["credential_id"], id);
        assert_eq!(result["payload"], json!(b"vector-test-key".to_vec()));
        assert_eq!(result["base_url"], input.base_url);
        assert_eq!(result["auth"], json!({"header":"authorization","scheme":"bearer"}));
        assert_eq!(result["hosts"], json!(["[::1]"]));
        assert_eq!(result.get("invalid_key"), Some(&serde_json::Value::Null));
        assert_eq!(result["headers"], if with_headers {
            json!({"x-a":"a\"b\\c", "x-z":"engineering"})
        } else { json!({}) });
        produced.push((filename, frame.body));
    }
    rig.dispatch(1, 3, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let frame = rig.next().await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    let rows = reply["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["auth_method"], "gateway");
        assert_eq!(row["categories"], json!(["llm-gateway"]));
        assert_eq!(row["provider_ids"], json!(["anthropic-gw-acme"]));
        assert_eq!(row["serves"], json!(["anthropic"]));
        assert_eq!(row["hosts"], json!(["[::1]"]));
        assert!(row.get("fusiform_provider_id").is_none());
    }
    produced.push(("gateway-list-scoped-v1.json", frame.body));
    let digest = credentials_core::gateway::gateway_settings_digest(&settings);
    let compact = r#"{"base_url":"http://[::1]:4000/v1","auth":{"header":"authorization","scheme":"bearer"},"headers":{"x-a":"a\"b\\c","x-z":"engineering"}}"#;
    assert_eq!(digest, hex_digest(compact.as_bytes()));
    produced.push(("gateway-settings-digest-v1.json", serde_json::to_vec_pretty(&json!({
        "settings": settings, "digest_input_utf8": compact, "sha256": digest,
    })).unwrap()));
    for (name, bytes) in non_gateway_scoped_baseline_vectors().await {
        // Emission must not bless a changed ordinary reply as a new baseline.
        assert_eq!(bytes, std::fs::read(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors").join(name)).unwrap(), "non-gateway baseline changed: {name}");
        produced.push((name, bytes));
    }
    pin_gateway_vectors(&produced);
}

async fn non_gateway_scoped_baseline_vectors() -> [(&'static str, Vec<u8>); 2] {
    let mut rig = Rig::new();
    let id = "apikey:openai";
    let record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "vector",
        b"vector-test-key".to_vec(),
        None,
    );
    rig.store.create(id, &record).unwrap();
    rig.store
        .force_credential_incarnation_for_test(id, "00000000000000000000000000000001");
    rig.store
        .set_providers_audited(
            id,
            SetProvidersMode::Set,
            &["openai".into()],
            AuditCtx::admin(AuditOp::SetProviders),
        )
        .unwrap();
    rig.bind(1, reserved("baseline-reader"));
    for operation in [GrantOperation::Read, GrantOperation::List] {
        grant_for(&rig.store, "baseline-reader", id, operation);
    }

    rig.dispatch(
        1,
        1,
        FrameType::Request,
        OP_GET_SCOPED,
        json!({"credential_id": id}),
    )
    .await;
    let get = rig.next().await;
    assert_eq!(get.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&get.body).unwrap();
    let result = &reply["result"];
    assert_eq!(result["credential_id"], id);
    assert_eq!(result["payload"], json!(b"vector-test-key".to_vec()));
    assert_eq!(result["record_version"], 1);
    assert_eq!(result["auth"]["header"], "authorization");
    assert_eq!(result["auth"]["scheme"], "bearer");
    assert_eq!(result["hosts"], json!(["api.openai.com"]));
    for field in ["base_url", "headers"] {
        assert!(result.get(field).is_none(), "non-gateway must omit {field}");
    }

    rig.dispatch(1, 2, FrameType::Request, OP_LIST_SCOPED, json!({}))
        .await;
    let list = rig.next().await;
    assert_eq!(list.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
    let rows = reply["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], id);
    assert_eq!(rows[0]["auth_method"], "apikey");
    assert_eq!(rows[0]["provider_ids"], json!(["openai"]));
    assert_eq!(rows[0]["hosts"], json!(["api.openai.com"]));

    // Preserve the dispatched bytes, including field order and whitespace. A JSON
    // round-trip would hide serialization changes from the non-gateway baseline.
    [
        ("get-scoped-non-gateway-baseline-v1.json", get.body),
        ("list-scoped-non-gateway-baseline-v1.json", list.body),
    ]
}

#[tokio::test]
async fn list_scoped_v2_vectors_are_emitted_by_real_handlers_and_pinned() {
    let mut rig = Rig::new();
    let secret = "a1".repeat(32);
    let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
    let request = rig
        .store
        .propose_enrollment("catalog-watcher", &hash)
        .unwrap();
    rig.store
        .approve_enrollment(&request.request_id, "catalog-watcher", "test")
        .unwrap();
    let credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } = rig
        .store
        .poll_enrollment(&request.request_id, &secret)
        .unwrap()
    else {
        panic!("approved");
    };
    for (index, id) in [
        "apikey:exa",
        "apikey:kimi-for-coding",
        "apikey:brave",
        "apikey:tavily",
        "apikey:hidden",
    ]
    .iter()
    .enumerate()
    {
        let mut record = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "vector",
            b"vector-test-key".to_vec(),
            None,
        );
        if *id == "apikey:kimi-for-coding" {
            record.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
                tier: Some("pro".into()),
                raw: Some("pro".into()),
                observed_at_ms: 1_700_000_000_000,
            });
        }
        rig.store.create(id, &record).unwrap();
        rig.store
            .force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
    }
    rig.store
        .set_categories_audited(
            "apikey:hidden",
            SetCategoryMode::Set,
            &["private-key".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    rig.store.invalidate("apikey:brave").unwrap();
    rig.store
        .retire_and_revoke_all_audited("apikey:tavily", AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    rig.store
        .create_read_grant_audited(
            "enrolled",
            "catalog-watcher",
            SelectorKind::Category,
            "web-search",
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    rig.bind(1, reserved("ambient"));
    let params = json!({"enrollment_token": token});
    rig.dispatch(1, 10, FrameType::Request, OP_LIST_SCOPED, params.clone())
        .await;
    let listing = rig.next().await;
    assert_eq!(listing.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&listing.body).unwrap();
    let rows = reply["result"]["credentials"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "apikey:brave",
            "apikey:exa",
            "apikey:kimi-for-coding",
            "apikey:tavily"
        ]
    );
    assert_eq!(rows[0]["state"], "needs_reauth");
    assert_eq!(rows[1]["provider"], "exa");
    assert_eq!(rows[1]["incarnation"], "00000000000000000000000000000001");
    assert_eq!(rows[2]["provider"], "kimi-for-coding");
    assert_eq!(rows[2]["categories"], json!(["llm-provider", "web-search"]));
    assert_eq!(rows[2]["plan_tier_observed_at_ms"], 1_700_000_000_000_i64);
    assert_eq!(rows[3]["state"], "retired");
    assert_eq!(rows[1]["hosts"], json!(["api.exa.ai"]));
    assert!(rows.iter().all(|row| row.get("hosts").is_some()));
    assert_eq!(rows[2]["fusiform_provider_id"], "kimi-code-plan-global");
    for (index, expected) in [(0, "brave"), (1, "exa"), (3, "tavily")] {
        assert_eq!(rows[index]["fusiform_provider_id"], expected);
    }
    let mut cases = vec![list_vector_case(
        "catalog_and_lifecycle",
        OP_LIST_SCOPED,
        listing,
    )];
    rig.open(1, 11, params.clone()).await;
    let opening = rig.next().await;
    let opening_json: serde_json::Value = serde_json::from_slice(&opening.body).unwrap();
    assert_eq!(opening_json["seq"], 1);
    cases.push(list_vector_case("watch_opening", OP_WATCH_SCOPED, opening));
    rig.store
        .set_categories_audited(
            "apikey:exa",
            SetCategoryMode::Add,
            &["search-vector".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    let changed = rig.next().await;
    let changed_json: serde_json::Value = serde_json::from_slice(&changed.body).unwrap();
    assert_eq!(changed_json["seq"], 2);
    assert_ne!(changed_json["view"], opening_json["view"]);
    cases.push(list_vector_case(
        "watch_category_changed",
        OP_WATCH_SCOPED,
        changed,
    ));
    rig.store
        .revoke_enrollment("catalog-watcher", "test")
        .unwrap();
    let terminal = rig.next().await;
    assert_eq!(terminal.header.ty, FrameType::Response);
    assert_scoped_not_found(&serde_json::from_slice(&terminal.body).unwrap());
    cases.push(list_vector_case("watch_revoked", OP_WATCH_SCOPED, terminal));
    rig.dispatch(
        1,
        12,
        FrameType::Request,
        "auth.watch_scoped.unsupported",
        json!({}),
    )
    .await;
    let unknown = rig.next().await;
    assert_eq!(unknown.header.ty, FrameType::Error);
    let error: serde_json::Value = serde_json::from_slice(&unknown.body).unwrap();
    assert_eq!(error["code"], "unknown_method");
    cases.push(list_vector_case(
        "older_vault_unknown_method",
        "auth.watch_scoped.unsupported",
        unknown,
    ));

    rig.bind(2, reserved("descriptor-reader"));
    let mut get_cases = Vec::new();
    for (index, (label, id)) in [
        ("catalog_with_evidence", "apikey:openai"),
        ("catalog_without_evidence", "apikey:nanogpt"),
        ("oauth_hosts_only", "oauth:anthropic"),
    ].iter().enumerate() {
        let record = if *id == "oauth:anthropic" {
            VaultRecord::new_oauth(
                "vector",
                "anthropic",
                credentials_core::oauth::OAuthCredential {
                    access_token: "vector-test-access".to_owned().into(),
                    refresh_token: "vector-test-refresh".to_owned().into(),
                    expires_at_ms: None,
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: Vec::new(),
                },
                b"vector-test-key".to_vec(),
            )
        } else {
            VaultRecord::new_static(CredentialKind::ApiKey, "vector", b"vector-test-key".to_vec(), None)
        };
        rig.store.create(id, &record).unwrap();
        rig.store.force_credential_incarnation_for_test(id, &format!("{:032x}", index + 101));
        rig.store.create_read_grant_audited(
            "reserved", "descriptor-reader", SelectorKind::Exact, id,
            GrantOperation::Read, AuditCtx::admin(AuditOp::GrantCreate),
        ).unwrap();
        let params = json!({"credential_id": id});
        rig.dispatch(2, 20 + index as u64, FrameType::Request, OP_GET_SCOPED, params.clone()).await;
        let frame = rig.next().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let mut case = list_vector_case(label, OP_GET_SCOPED, frame);
        case["request"]["params"] = params;
        let reply = &case["reply"]["result"];
        assert_eq!(reply["credential_id"], *id);
        match *label {
            "catalog_with_evidence" => {
                assert_eq!(reply["invalid_key"]["status"], 401);
                assert_eq!(reply["invalid_key"]["error_code"], "invalid_api_key");
            }
            "catalog_without_evidence" => {
                assert!(reply.get("auth").is_some());
                assert_eq!(reply.get("invalid_key"), Some(&serde_json::Value::Null));
            }
            _ => {
                assert_eq!(reply["hosts"], json!(["api.anthropic.com"]));
                for field in ["auth", "invalid_key"] {
                    assert!(reply.get(field).is_none(), "OAuth must omit {field}");
                }
            }
        }
        get_cases.push(case);
    }
    rig.dispatch(2, 30, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let listing = rig.next().await;
    assert_eq!(listing.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&listing.body).unwrap();
    let rows = reply["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["hosts"], json!(["api.nano-gpt.com", "nano-gpt.com"]));
    assert_eq!(rows[1]["hosts"], json!(["api.openai.com"]));
    assert_eq!(rows[0]["fusiform_provider_id"], "nano-gpt");
    assert_eq!(rows[1]["fusiform_provider_id"], "openai");
    assert_eq!(rows[2]["hosts"], json!(["api.anthropic.com"]));
    assert_eq!(rows[2]["fusiform_provider_id"], "anthropic");
    cases.push(list_vector_case("descriptor_presence", OP_LIST_SCOPED, listing));
    cases.push(github_app_identity_listing_vector().await);
    cases.push(github_app_attestation_listing_vector().await);
    cases.push(learned_org_listing_vector().await);
    cases.push(shared_copy_listing_vector().await);
    let emitted =
        serde_json::to_vec_pretty(&json!({"v":"ck-list-scoped-vectors/v2", "cases":cases}))
            .unwrap();
    let get_emitted =
        serde_json::to_vec_pretty(&json!({"v":"ck-get-scoped-vectors/v1", "cases":get_cases}))
            .unwrap();
    let baselines = non_gateway_scoped_baseline_vectors().await;
    let (combined, _) = claude_account_reply_bytes(false).await;
    let (claude_list, claude_get) = claude_account_reply_bytes(true).await;
    let claude_get = claude_get.unwrap();
    let claude_identity = [
        ("list-scoped-claude-org-identity-v1.json", claude_list.as_slice()),
        ("get-scoped-claude-org-identity-v1.json", claude_get.as_slice()),
    ];
    let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors");
    // SHA256SUMS lists every vector file in the directory, one line each. This test
    // owns only the lines for the files it produces (the two vector files, the
    // non-gateway baselines, and the Claude identity examples), so other
    // files' entries must not affect it.
    let mut produced: Vec<(&str, &[u8])> = vec![
        ("get-scoped-v1.json", get_emitted.as_slice()),
        ("list-scoped-v2.json", emitted.as_slice()),
        (
            "list-scoped-claude-combined-account-v1.json",
            combined.as_slice(),
        ),
    ];
    for (name, bytes) in &baselines {
        produced.push((*name, bytes.as_slice()));
    }
    produced.extend(claude_identity);
    produced.sort_by(|a, b| a.0.cmp(b.0));
    let owned_by_us = |entry: &str| {
        produced
            .iter()
            .any(|(name, _)| entry.ends_with(&format!("  {name}")))
    };
    let lines: Vec<String> = produced
        .iter()
        .map(|(name, bytes)| format!("{}  {name}", hex_digest(bytes)))
        .collect();
    let ours = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|entry| owned_by_us(entry))
            .map(str::to_owned)
            .collect()
    };
    let sums_path = directory.join("SHA256SUMS");
    let sums = std::fs::read_to_string(&sums_path).expect("pinned vector hash");
    if std::env::var("CK_EMIT_LIST_SCOPED_VECTORS").as_deref() == Ok("1")
        || std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1")
    {
        std::fs::write(directory.join("list-scoped-v2.json"), &emitted).unwrap();
        std::fs::write(directory.join("get-scoped-v1.json"), &get_emitted).unwrap();
        std::fs::write(
            directory.join("list-scoped-claude-combined-account-v1.json"),
            &combined,
        )
        .unwrap();
        for (name, bytes) in &baselines {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
        for (name, bytes) in claude_identity {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
        let mut all: Vec<String> = sums
            .lines()
            .filter(|entry| !owned_by_us(entry))
            .map(str::to_owned)
            .chain(lines.iter().cloned())
            .collect();
        all.sort_by(|a, b| a.split_once("  ").unwrap().1.cmp(b.split_once("  ").unwrap().1));
        std::fs::write(&sums_path, format!("{}\n", all.join("\n"))).unwrap();
        println!(
            "emitted {} list-scoped v2 cases, three get-scoped v1 cases, two non-gateway baselines, Claude identity examples and their SHA256SUMS lines",
            cases.len(),
        );
    } else {
        assert_eq!(
            emitted,
            std::fs::read(directory.join("list-scoped-v2.json"))
                .expect("pinned list-scoped vectors")
        );
        assert_eq!(
            get_emitted,
            std::fs::read(directory.join("get-scoped-v1.json"))
                .expect("pinned get-scoped vectors")
        );
        for (name, bytes) in &baselines {
            assert_eq!(
                bytes,
                &std::fs::read(directory.join(name)).expect("pinned non-gateway baseline"),
                "non-gateway wire bytes changed: {name}",
            );
        }
        assert_eq!(
            combined,
            std::fs::read(directory.join("list-scoped-claude-combined-account-v1.json"))
                .expect("pinned Claude combined-account listing"),
            "Claude combined-account wire bytes changed",
        );
        for (name, bytes) in claude_identity {
            assert_eq!(bytes, std::fs::read(directory.join(name)).unwrap(), "changed vector: {name}");
        }
        assert_eq!(
            ours(&sums),
            lines,
            "SHA256SUMS must list each file this test produces once, with these hashes"
        );
    }
}

async fn learned_org_listing_vector() -> serde_json::Value {
    let mut rig = Rig::new();
    let id = "apikey:anthropic:work";
    let other = "apikey:openai";
    for (index, id) in [id, other].into_iter().enumerate() {
        rig.store.create(id, &VaultRecord::new_static(
            CredentialKind::ApiKey, "vector", b"vector-test-key".to_vec(), None,
        )).unwrap();
        rig.store.force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
    }
    rig.store.set_providers_audited(
        id, SetProvidersMode::Set, &["anthropic-platform".into()], AuditCtx::admin(AuditOp::SetProviders),
    ).unwrap();
    rig.bind(1, reserved("org-reader"));
    rig.bind(2, reserved("other-reader"));
    grant_for(&rig.store, "org-reader", id, GrantOperation::List);
    grant_for(&rig.store, "other-reader", other, GrantOperation::List);

    rig.open(1, 1, json!({})).await;
    let before = rig.notice(1, 1, 1).await;
    rig.open(2, 2, json!({})).await;
    let other_before = rig.notice(2, 2, 1).await;
    let target = rig.store.org_probe_targets().unwrap().into_iter()
        .find(|target| target.credential_id == id).unwrap();
    let org_id = "c57dea1d-dfac-4ad7-9dee-123456789abc";
    assert!(rig.store.learn_org(&target, org_id, 123).unwrap());
    let notice = rig.notice(1, 1, 2).await;
    assert_ne!(notice["view"], before["view"]);

    rig.dispatch(1, 3, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let frame = rig.next().await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let case = list_vector_case("learned_org", OP_LIST_SCOPED, frame);
    let listing = &case["reply"]["result"];
    assert_eq!(listing["view"], notice["view"]);
    assert_eq!(listing["credentials"][0]["org_id"], org_id);
    assert_eq!(listing["credentials"][0]["record_version"], target.record_version);
    assert!(listing["credentials"][0].get("account_id").is_none());

    rig.dispatch(2, 4, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let other_listing = rig.next().await;
    assert_eq!(other_listing.header.ty, FrameType::Response);
    let other_listing: serde_json::Value = serde_json::from_slice(&other_listing.body).unwrap();
    assert_eq!(other_listing["result"]["view"], other_before["view"]);
    // The next visible edit is exactly notice 2 for the other reader. Learning
    // the hidden org did not publish an intervening notice on that channel.
    rig.store.set_providers_audited(
        other, SetProvidersMode::Set, &["openai".into()], AuditCtx::admin(AuditOp::SetProviders),
    ).unwrap();
    let other_after = rig.notice(2, 2, 2).await;
    assert_ne!(other_after["view"], other_before["view"]);
    case
}

/// One account twice: a copy under the default name, and a sign-in of this computer under
/// another one. Only `shared_copy` tells a program which of the two still works while the
/// other computer is off.
async fn shared_copy_listing_vector() -> serde_json::Value {
    const COPY: &str = "oauth:anthropic";
    const OWN: &str = "oauth:anthropic:laptop";
    const STUDIO: &str = "fed-computer:0123456789abcdef0123456789abcdef";
    let mut rig = Rig::new();
    let mut own = roster_oauth_record();
    own.identity = credentials_core::record::RecordIdentity {
        account_id: Some("example-account".into()),
        ..Default::default()
    };
    // An import stores the login without the time of a sign-in, which would differ each time.
    rig.store.create_audited(OWN, &own, AuditCtx::admin(AuditOp::Import)).unwrap();
    rig.store.force_credential_incarnation_for_test(OWN, &format!("{:032x}", 1));
    rig.store.remote_watch_apply_audited(
        STUDIO,
        "pair",
        &[credentials_core::federation::RemoteWatchRow {
            credential_id: COPY.into(),
            state: credentials_core::federation::RemoteHomeState::Active,
            refresh_adapter: Some("anthropic".into()),
            identity: own.identity.clone(),
            categories: vec!["anthropic-native".into(), "llm-provider".into()],
            provider_ids: Some(Vec::new()),
            detected_plan: None,
            home_version: 4,
            condition: None,
            resource: None,
        }],
        credentials_core::federation::RemoteWatchApplyMode::Full,
        &[],
    ).unwrap();
    rig.store.force_remote_incarnation_for_test(COPY, &format!("{:032x}", 2));
    rig.bind(1, reserved("copy-reader"));
    // With no more than the right to list, the row still says that it is a copy.
    for id in [COPY, OWN] {
        grant_for(&rig.store, "copy-reader", id, GrantOperation::List);
    }
    rig.dispatch(1, 1, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let mut frame = rig.next().await;
    assert_eq!(frame.header.ty, FrameType::Response);
    project_historical_listing(&rig, "copy-reader", &mut frame);
    let case = list_vector_case("shared_copy", OP_LIST_SCOPED, frame);
    let rows = case["reply"]["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], COPY);
    assert_eq!(rows[0]["shared_copy"], true);
    assert_eq!(rows[1]["id"], OWN);
    assert!(rows[1].get("shared_copy").is_none(), "never `false`: {}", rows[1]);
    // Which computer it is, is none of a program's business.
    assert!(!case["reply"].to_string().contains("fed-computer"));
    case
}

// Published samples predate shared-item references. Check the live reply first,
// then re-frame it without that one field to keep pinning the historic bytes.
fn project_historical_listing(rig: &Rig, reader: &str, frame: &mut Frame) -> (String, String) {
    use crate::federation::ingress::ScopedCaller;
    use crate::read_surface::{list_scoped_view, ListScopedParams};

    let mut listing = rig.surface.list_scoped(
        &ScopedCaller::hand_only(Some(reserved(reader))),
        &ListScopedParams { enrollment_token: None },
    ).expect("historic fixture reader can list");
    let mut reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(reply["result"], json!(listing));
    let current_view = listing.view.clone();
    let mut had_reference = false;
    for row in &mut listing.credentials {
        had_reference |= row.same_key.take().is_some();
    }
    assert!(had_reference);
    listing.view = list_scoped_view(&listing.credentials, &listing.grant_tuples);
    assert_ne!(listing.view, current_view);
    reply["result"] = json!(listing);
    frame.body = serde_json::to_vec(&reply).unwrap();
    (current_view, listing.view)
}

async fn github_app_identity_listing_vector() -> serde_json::Value {
    use credentials_core::refresh_adapters::github_app::GithubAppIdentity;

    const ID: &str = "github_app:listing-vector";
    let mut rig = Rig::new();
    rig.store.set_federation_self_member_audited(
        "fed-computer:0123456789abcdef0123456789abcdef",
        AuditCtx::admin(AuditOp::FederationSelfSet),
    ).unwrap();
    let mut record = roster_oauth_record();
    record.refresh_adapter = Some("github_app".into());
    rig.store.create(ID, &record).unwrap();
    let incarnation = "0123456789abcdef0123456789abcdef";
    rig.store.force_credential_incarnation_for_test(ID, incarnation);
    rig.grant("app-list", ID);
    grant_for(&rig.store, "app-read", ID, GrantOperation::Read);
    grant_for(&rig.store, "app-policy", ID, GrantOperation::PolicyToken);
    rig.bind(1, reserved("app-list"));
    rig.bind(2, reserved("app-read"));
    rig.bind(3, reserved("app-policy"));

    let list = |caller: &str| {
        rig.surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only(Some(reserved(caller))),
                &ListScopedParams { enrollment_token: None },
            )
            .unwrap()
    };
    for caller in ["app-list", "app-read", "app-policy"] {
        let listing = list(caller);
        assert_eq!(listing.credentials.len(), 1);
        assert!(listing.credentials[0].github_app.is_none());
        assert!(listing.credentials[0].same_key.is_none());
    }
    let policy_only_before = list("app-policy").view;
    let mut completed = rig.surface.watches.completed.subscribe();
    rig.open(1, 41, json!({})).await;
    let before = rig.notice(1, 41, 1).await;
    completed.changed().await.unwrap();

    let app = GithubAppIdentity { app_id: "9007199254740993".into(), slug: "listing-vector".into() };
    rig.store.commit_refresh(ID, 1, incarnation, &record, Some(&app)).unwrap();
    let changed = rig.notice(1, 41, 2).await;
    completed.changed().await.unwrap();
    assert_ne!(before["view"], changed["view"]);
    assert_eq!(before["keys"], changed["keys"]);

    let pinned = rig.surface.list_scoped(
        &crate::federation::ingress::ScopedCaller::hand_only(Some(reserved("app-policy"))),
        &ListScopedParams { enrollment_token: None },
    ).unwrap();
    assert_eq!(pinned.view, policy_only_before);
    assert!(pinned.credentials[0].github_app.is_none());
    let expected_member = json!({"app_id": "9007199254740993", "slug": "listing-vector"});
    rig.dispatch(2, 42, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let read = rig.next().await;
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&read.body).unwrap()["result"]["credentials"][0]["github_app"], expected_member);
    rig.dispatch(1, 43, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let listing = rig.next().await;
    let golden = list_vector_case("github_app_identity", OP_LIST_SCOPED, listing);
    assert_eq!(golden["reply"]["result"]["view"], changed["view"]);
    assert_eq!(golden["reply"]["result"]["credentials"][0]["github_app"], expected_member);
    assert!(golden["reply"]["result"]["credentials"][0].get("same_key").is_none());

    rig.store.commit_refresh(ID, 2, incarnation, &record, Some(&app)).unwrap();
    completed.changed().await.unwrap();
    assert!(rig.rx.try_recv().is_err(), "same App identity published a notice");
    golden
}

async fn github_app_attestation_listing_vector() -> serde_json::Value {
    use credentials_core::store::GitHubAppCreation;

    const ID: &str = "github_app:attested-vector";
    const COMPANION: &str = "opaque:github-app-webhook:attested-vector";
    const AGENT: &str = "agent_0123456789abcdef";
    let mut rig = Rig::new();
    rig.grant("app-list", ID);
    grant_for(&rig.store, "app-policy", "github_app:policy-baseline", GrantOperation::PolicyToken);
    rig.store.create("github_app:policy-baseline", &roster_oauth_record()).unwrap();
    // A grant that predates the reservation must not expose the companion in either
    // the grant list or the row set, even when it could otherwise resolve by exact id.
    {
        let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
        for caller in ["app-list", "app-policy"] {
            conn.execute(
                "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) \
                 VALUES ('reserved', ?1, 'exact', ?2, 'read', 0)",
                [caller, COMPANION],
            ).unwrap();
        }
    }
    rig.bind(1, reserved("app-list"));
    rig.bind(2, reserved("app-policy"));
    let policy = |rig: &Rig| {
        let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(reserved("app-policy")));
        rig.surface.list_scoped(&caller, &ListScopedParams { enrollment_token: None }).unwrap()
    };
    let policy_before = serde_json::to_value(policy(&rig)).unwrap();
    assert_eq!(policy_before["credentials"].as_array().unwrap().len(), 1);
    assert!(policy_before["credentials"][0].get("github_app").is_none());
    let mut completed = rig.surface.watches.completed.subscribe();
    let initial_count = *completed.borrow();
    rig.open(1, 51, json!({})).await;
    let before = rig.notice(1, 51, 1).await;
    rig.open(2, 52, json!({})).await;
    let policy_initial = rig.notice(2, 52, 1).await;
    assert_eq!(policy_initial["view"], policy_before["view"]);
    tokio::time::timeout(Duration::from_secs(3), completed.wait_for(|count| *count >= initial_count + 2))
        .await.expect("both initial snapshots finish").unwrap();

    rig.store.create_visible_github_app_for_test(GitHubAppCreation {
        slug: "attested-vector",
        app_id: 9007199254740993,
        agent: AGENT,
        pem: &"test-pem".to_owned().into(),
        client_id: "test-client",
        relay: Some(("test-slot", &"test-webhook-secret".to_owned().into())),
    }, "test").unwrap();
    let changed = rig.notice(1, 51, 2).await;
    tokio::time::timeout(Duration::from_secs(3), completed.wait_for(|count| *count >= initial_count + 4))
        .await.expect("both watches recompute after create").unwrap();
    assert_ne!(before["view"], changed["view"]);
    assert_eq!(before["keys"], changed["keys"]);
    assert_eq!(serde_json::to_value(policy(&rig)).unwrap(), policy_before);
    assert!(rig.rx.try_recv().is_err(), "PolicyToken-only watch changed at create");

    rig.dispatch(1, 51, FrameType::Cancel, "", json!({})).await;
    rig.dispatch(2, 52, FrameType::Cancel, "", json!({})).await;
    let mut endings = [rig.next().await, rig.next().await];
    endings.sort_by_key(|frame| frame.header.corr);
    assert_cancelled_watch(&endings[0], 1, 1, 51);
    assert_cancelled_watch(&endings[1], 2, 1, 52);
    const CREATED_AT: i64 = 1_700_000_000_000;
    rusqlite::Connection::open(&rig.db_path).unwrap().execute(
        "UPDATE credentials SET github_app_created_at_ms=?1 WHERE credential_id=?2",
        rusqlite::params![CREATED_AT, ID],
    ).unwrap();
    let read_pinned_metadata = rig.surface.list_scoped(
        &crate::federation::ingress::ScopedCaller::hand_only(Some(reserved("app-list"))),
        &ListScopedParams { enrollment_token: None },
    ).unwrap();
    assert_eq!(read_pinned_metadata.credentials.len(), 1);
    assert_eq!(read_pinned_metadata.credentials[0].id, ID);
    assert_ne!(json!(read_pinned_metadata.view), changed["view"]);
    rig.store.force_credential_incarnation_for_test(ID, "0123456789abcdef0123456789abcdef");
    rig.dispatch(1, 53, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let listing = rig.next().await;
    let golden = list_vector_case("github_app_attestation", OP_LIST_SCOPED, listing);
    let result = &golden["reply"]["result"];
    assert_eq!(result["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(result["credentials"][0]["id"], ID);
    assert_eq!(result["grants"], 1);
    assert_eq!(result["grant_tuples"][0]["selector"], ID);
    assert_eq!(result["credentials"][0]["github_app"], json!({
        "app_id": "9007199254740993", "slug": "attested-vector", "created_by": "vault",
        "created_at_ms": CREATED_AT, "agent": AGENT,
    }));
    golden
}

/// Record the public replies for a Claude login before and after the component
/// UUIDs are stored. The listing caller holds only a `list` grant in both cases.
async fn claude_account_reply_bytes(stamped: bool) -> (Vec<u8>, Option<Vec<u8>>) {
    const ID: &str = "oauth:anthropic:example";
    const ACCOUNT_ID: &str =
        "11111111-2222-4333-8444-555555555555:66666666-7777-4888-9999-000000000000";
    const EMAIL: &str = "combined@example.invalid";
    const ORG: &str = "Combined Example Org";
    const PERSON_ID: &str = "11111111-2222-4333-8444-555555555555";
    const ORG_ID: &str = "66666666-7777-4888-9999-000000000000";
    let mut rig = Rig::new();
    let record = VaultRecord::new_oauth(
        "vector",
        "anthropic",
        credentials_core::oauth::OAuthCredential {
            access_token: "vector-test-access".to_owned().into(),
            refresh_token: "vector-test-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"vector-test-key".to_vec(),
    );
    rig.store.create(ID, &record).unwrap();
    // Keep both samples at the same version so the only differences in the
    // listing are the component fields and the view that commits to them.
    rig.store
        .set_identity_audited(
            ID,
            credentials_core::record::RecordIdentity {
                account_id: Some(ACCOUNT_ID.into()),
                email: Some(EMAIL.into()),
                org_name: Some(ORG.into()),
                person_id: stamped.then(|| PERSON_ID.into()),
                org_id: stamped.then(|| ORG_ID.into()),
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
        .unwrap();
    rig.store
        .force_credential_incarnation_for_test(ID, "0123456789abcdef0123456789abcdef");
    rig.grant("combined-reader", ID);
    rig.bind(1, reserved("combined-reader"));
    rig.dispatch(1, 1, FrameType::Request, OP_LIST_SCOPED, json!({}))
        .await;
    let frame = rig.next().await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    let rows = reply["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["id"], ID);
    assert_eq!(row["account_id"], ACCOUNT_ID);
    assert_eq!(row["email"], EMAIL);
    assert_eq!(row["org_name"], ORG);
    assert_eq!(row["refresh_adapter"], "anthropic");
    assert_eq!(row["operations"], json!(["list"]));
    assert_eq!(row["record_version"], 2);
    assert_eq!(row["incarnation"], "0123456789abcdef0123456789abcdef");
    assert_eq!(row["hosts"], json!(["api.anthropic.com"]));
    if !stamped {
        assert!(row.get("person_id").is_none());
        assert!(row.get("org_id").is_none());
        return (frame.body, None);
    }
    assert_eq!(row["person_id"], PERSON_ID);
    assert_eq!(row["org_id"], ORG_ID);
    rig.store.create_read_grant_audited(
        "reserved", "combined-fetcher", SelectorKind::Exact, ID, GrantOperation::Read,
        AuditCtx::admin(AuditOp::GrantCreate),
    ).unwrap();
    rig.bind(2, reserved("combined-fetcher"));
    rig.dispatch(2, 2, FrameType::Request, OP_GET_SCOPED, json!({"credential_id": ID})).await;
    let get = rig.next().await;
    assert_eq!(get.header.ty, FrameType::Response);
    let reply: serde_json::Value = serde_json::from_slice(&get.body).unwrap();
    let result = &reply["result"];
    assert_eq!(result["credential_id"], ID);
    assert_eq!(result["account_id"], ACCOUNT_ID);
    assert_eq!(result["person_id"], PERSON_ID);
    assert_eq!(result["org_id"], ORG_ID);
    (frame.body, Some(get.body))
}

#[tokio::test]
async fn claude_org_identity_v2_vectors_are_emitted_by_real_handlers_and_pinned() {
    const ID: &str = "oauth:anthropic:example";
    const ACCOUNT_ID: &str =
        "11111111-2222-4333-8444-555555555555:66666666-7777-4888-9999-000000000000";
    const PERSON_ID: &str = "11111111-2222-4333-8444-555555555555";
    const ORG_ID: &str = "66666666-7777-4888-9999-000000000000";
    const EMAIL: &str = "combined@example.invalid";
    const ORG: &str = "Combined Example Org";
    const CATEGORY: &str = "anthropic-native";
    const READER: &str = "claude-vector-reader";
    // January 1, 2100 UTC, so readers replaying with a wall clock see a fresh token.
    const EXPIRY_MS: i64 = 4_102_444_800_000;

    let mut rig = Rig::new();
    let record = VaultRecord::new_oauth(
        "vector",
        "anthropic",
        credentials_core::oauth::OAuthCredential {
            access_token: "vector-test-access".to_owned().into(),
            refresh_token: "vector-test-refresh".to_owned().into(),
            expires_at_ms: Some(EXPIRY_MS),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"vector-test-key".to_vec(),
    );
    rig.store.create(ID, &record).unwrap();
    rig.store
        .set_identity_audited(
            ID,
            credentials_core::record::RecordIdentity {
                account_id: Some(ACCOUNT_ID.into()),
                email: Some(EMAIL.into()),
                org_name: Some(ORG.into()),
                person_id: Some(PERSON_ID.into()),
                org_id: Some(ORG_ID.into()),
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
        .unwrap();
    rig.store
        .force_credential_incarnation_for_test(ID, "0123456789abcdef0123456789abcdef");
    for operation in [GrantOperation::List, GrantOperation::Read] {
        rig.store
            .create_read_grant_audited(
                "reserved",
                READER,
                SelectorKind::Category,
                CATEGORY,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    rig.bind(1, reserved(READER));

    rig.dispatch(1, 1, FrameType::Request, OP_LIST_SCOPED, json!({}))
        .await;
    let list = rig.next().await;
    assert_eq!(list.header.ty, FrameType::Response);
    let list_reply: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
    let listing = &list_reply["result"];
    assert_eq!(listing["grants"], 2);
    assert_eq!(
        listing["grant_tuples"],
        json!([
            {"operation": "list", "selector": CATEGORY, "selector_kind": "category"},
            {"operation": "read", "selector": CATEGORY, "selector_kind": "category"},
        ])
    );
    let rows = listing["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["id"], ID);
    assert_eq!(row["operations"], json!(["read", "list"]));

    rig.dispatch(
        1,
        2,
        FrameType::Request,
        OP_GET_SCOPED,
        json!({"credential_id": ID}),
    )
    .await;
    let get = rig.next().await;
    assert_eq!(get.header.ty, FrameType::Response);
    let get_reply: serde_json::Value = serde_json::from_slice(&get.body).unwrap();
    let served = &get_reply["result"];
    assert_eq!(served["credential_id"], ID);
    assert_eq!(served["expires_at_ms"], EXPIRY_MS);
    for result in [row, served] {
        assert_eq!(result["account_id"], ACCOUNT_ID);
        assert_eq!(result["person_id"], PERSON_ID);
        assert_eq!(result["org_id"], ORG_ID);
        assert_eq!(result["email"], EMAIL);
        assert_eq!(result["org_name"], ORG);
    }

    pin_claude_org_identity_v2_vectors(&[
        ("get-scoped-claude-org-identity-v2.json", &get.body),
        ("list-scoped-claude-org-identity-v2.json", &list.body),
    ]);
}

fn pin_claude_org_identity_v2_vectors(produced: &[(&str, &[u8])]) {
    let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors");
    let sums_path = directory.join("SHA256SUMS");
    let sums = std::fs::read_to_string(&sums_path).expect("pinned vector hashes");
    let owned = |entry: &str| {
        entry
            .split_once("  ")
            .is_some_and(|(_, name)| produced.iter().any(|(file, _)| *file == name))
    };
    let lines: Vec<_> = produced
        .iter()
        .map(|(name, bytes)| format!("{}  {name}", hex_digest(bytes)))
        .collect();
    if std::env::var("CK_EMIT_LIST_SCOPED_VECTORS").as_deref() == Ok("1")
        || std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1")
    {
        for (name, bytes) in produced {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
        let mut all: Vec<_> = sums
            .lines()
            .filter(|entry| !owned(entry))
            .chain(lines.iter().map(String::as_str))
            .collect();
        all.sort_by_key(|entry| entry.split_once("  ").unwrap().1);
        std::fs::write(&sums_path, format!("{}\n", all.join("\n"))).unwrap();
    } else {
        for (name, bytes) in produced {
            assert_eq!(
                *bytes,
                std::fs::read(directory.join(name)).unwrap(),
                "changed vector: {name}"
            );
        }
        assert_eq!(
            sums.lines().filter(|entry| owned(entry)).collect::<Vec<_>>(),
            lines,
            "SHA256SUMS must list each Claude org identity v2 vector once, with its hash"
        );
    }
}

fn chatgpt_person_record(person: Option<&str>) -> VaultRecord {
    const ACCOUNT: &str = "workspace-synthetic-shared";
    let mut auth = json!({"chatgpt_account_id": ACCOUNT});
    if let Some(person) = person {
        auth["chatgpt_user_id"] = json!(person);
        auth["user_id"] = json!(person);
        auth["chatgpt_account_user_id"] = json!(format!("{person}__{ACCOUNT}"));
    }
    let claims = json!({
        "sub": "synthetic-top-level-subject-not-a-person",
        "https://api.openai.com/auth": auth,
        "exp": 4_102_444_800_i64,
    });
    use base64::Engine as _;
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(claims.to_string().as_bytes());
    let access = format!("e30.{body}.sig");
    VaultRecord::new_oauth(
        "vector",
        "openai",
        credentials_core::oauth::OAuthCredential {
            access_token: access.clone().into(),
            refresh_token: "synthetic-chatgpt-refresh".to_owned().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: credentials_core::refresh_adapters::openai::TOKEN_URL.into(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        access.into_bytes(),
    )
    .with_identity(credentials_core::record::RecordIdentity {
        account_id: Some(ACCOUNT.into()),
        ..Default::default()
    })
}

fn chatgpt_wire_sample(label: &str, method: &str, params: Value, frame: Frame) -> Value {
    use base64::Engine as _;
    assert!(
        matches!(frame.header.ty, FrameType::Response | FrameType::StreamData),
        "ChatGPT sample {label} was refused"
    );
    let mut reply: Value = serde_json::from_slice(&frame.body).unwrap();
    if frame.header.ty == FrameType::StreamData {
        reply["epoch"] = json!("00000000000000000000000000000000");
    }
    let bytes = serde_json::to_vec(&reply).unwrap();
    json!({
        "case": label,
        "request": {"method": method, "params": params},
        "frame_type": format!("{:?}", frame.header.ty),
        "reply": reply,
        "reply_b64url": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
        "reply_sha256": hex_digest(&bytes),
    })
}

async fn chatgpt_list_sample(rig: &mut Rig, label: &str, corr: u64) -> Value {
    rig.dispatch(1, corr, FrameType::Request, OP_LIST_SCOPED, json!({}))
        .await;
    chatgpt_wire_sample(label, OP_LIST_SCOPED, json!({}), rig.next().await)
}

async fn chatgpt_get_sample(rig: &mut Rig, label: &str, id: &str, corr: u64) -> Value {
    let params = json!({"credential_id": id});
    rig.dispatch(1, corr, FrameType::Request, OP_GET_SCOPED, params.clone())
        .await;
    chatgpt_wire_sample(label, OP_GET_SCOPED, params, rig.next().await)
}

fn chatgpt_watch_sample(label: &str, frame: Frame, seq: u64) -> Value {
    let sample = chatgpt_wire_sample(label, OP_WATCH_SCOPED, json!({}), frame);
    assert_eq!(sample["reply"]["kind"], "changed");
    assert_eq!(sample["reply"]["seq"], seq);
    sample
}

fn chatgpt_list_row<'a>(sample: &'a Value, id: &str) -> &'a Value {
    sample["reply"]["result"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
}

#[tokio::test]
async fn chatgpt_person_identity_v1_samples() {
    const ID: &str = "chatgpt:openai";
    const SECOND: &str = "chatgpt:openai:second-seat";
    const ACCOUNT: &str = "workspace-synthetic-shared";
    const PERSON: &str = "person-synthetic-first";
    const SECOND_PERSON: &str = "person-synthetic-second";
    const RELOGIN_PERSON: &str = "person-synthetic-relogin";
    const INCARNATION: &str = "10000000000000000000000000000001";
    const SECOND_INCARNATION: &str = "20000000000000000000000000000002";
    const READER: &str = "chatgpt-person-reader";
    // This set was published before rows carried `signed_in_at_ms`. An import stores the
    // same record without that time, which keeps the rows and their digests.
    let without_sign_in_time = AuditCtx::admin(AuditOp::Import);

    let mut rig = Rig::new();
    rig.store.create(ID, &chatgpt_person_record(None)).unwrap();
    rig.store.force_credential_incarnation_for_test(ID, INCARNATION);
    for id in [ID, SECOND] {
        for operation in [GrantOperation::List, GrantOperation::Read] {
            grant_for(&rig.store, READER, id, operation);
        }
    }
    rig.bind(1, reserved(READER));
    let mut cases = Vec::new();

    rig.open(1, 3, json!({})).await;
    let before_watch = chatgpt_watch_sample("before_watch_scoped", rig.next().await, 1);
    let before_view = before_watch["reply"]["view"].clone();
    cases.push(before_watch);
    let before_list = chatgpt_list_sample(&mut rig, "before_list_scoped", 1).await;
    let before_get = chatgpt_get_sample(&mut rig, "before_get_scoped", ID, 2).await;
    assert_eq!(chatgpt_list_row(&before_list, ID)["account_id"], ACCOUNT);
    assert!(chatgpt_list_row(&before_list, ID).get("person_id").is_none());
    assert_eq!(before_get["reply"]["result"]["account_id"], ACCOUNT);
    assert!(before_get["reply"]["result"].get("person_id").is_none());
    cases.push(before_list);
    cases.push(before_get);

    rig.store
        .overwrite_unconditional_audited(
            ID,
            &chatgpt_person_record(Some(PERSON)),
            without_sign_in_time,
        )
        .unwrap();
    let established_watch = chatgpt_watch_sample("established_watch_scoped", rig.next().await, 2);
    assert_ne!(established_watch["reply"]["view"], before_view);
    cases.push(established_watch);
    let established_list = chatgpt_list_sample(&mut rig, "established_list_scoped", 4).await;
    let established_get = chatgpt_get_sample(&mut rig, "established_get_scoped", ID, 5).await;
    for identity in [
        chatgpt_list_row(&established_list, ID),
        &established_get["reply"]["result"],
    ] {
        assert_eq!(identity["account_id"], ACCOUNT);
        assert_eq!(identity["person_id"], PERSON);
    }
    assert_eq!(chatgpt_list_row(&established_list, ID)["record_version"], 2);
    assert_eq!(chatgpt_list_row(&established_list, ID)["incarnation"], INCARNATION);
    cases.push(established_list);
    cases.push(established_get);

    rig.store
        .create(SECOND, &chatgpt_person_record(Some(SECOND_PERSON)))
        .unwrap();
    rig.store
        .force_credential_incarnation_for_test(SECOND, SECOND_INCARNATION);
    let seats_watch = chatgpt_watch_sample("workspace_seats_watch_scoped", rig.next().await, 3);
    cases.push(seats_watch);
    let seats_list = chatgpt_list_sample(&mut rig, "workspace_seats_list_scoped", 6).await;
    let first = chatgpt_list_row(&seats_list, ID);
    let second = chatgpt_list_row(&seats_list, SECOND);
    assert_eq!(first["account_id"], ACCOUNT);
    assert_eq!(second["account_id"], ACCOUNT);
    assert_eq!(first["person_id"], PERSON);
    assert_eq!(second["person_id"], SECOND_PERSON);
    assert_ne!(first["person_id"], second["person_id"]);
    let second_get = chatgpt_get_sample(&mut rig, "workspace_seats_get_scoped", SECOND, 7).await;
    assert_eq!(second_get["reply"]["result"]["person_id"], SECOND_PERSON);
    cases.push(seats_list);
    cases.push(second_get);

    rig.store
        .overwrite_unconditional_audited(
            ID,
            &chatgpt_person_record(Some(RELOGIN_PERSON)),
            without_sign_in_time,
        )
        .unwrap();
    let relogin_watch = chatgpt_watch_sample("relogin_watch_scoped", rig.next().await, 4);
    cases.push(relogin_watch);
    let relogin_list = chatgpt_list_sample(&mut rig, "relogin_list_scoped", 8).await;
    let relogin_get = chatgpt_get_sample(&mut rig, "relogin_get_scoped", ID, 9).await;
    let moved = chatgpt_list_row(&relogin_list, ID);
    assert_eq!(moved["account_id"], ACCOUNT);
    assert_eq!(moved["person_id"], RELOGIN_PERSON);
    assert_eq!(moved["record_version"], 3);
    assert_eq!(moved["incarnation"], INCARNATION);
    assert_eq!(relogin_get["reply"]["result"]["person_id"], RELOGIN_PERSON);
    cases.push(relogin_list);
    cases.push(relogin_get);

    // Shared login copies: logins whose home is another computer, held here as the
    // home's shared-login list described them. One home sent the person id, the other
    // (like an older home, or a seat whose token names no person yet) sent none.
    const COPY: &str = "chatgpt:openai:shared-copy";
    const COPY_UNKNOWN: &str = "chatgpt:openai:shared-copy-unknown";
    const COPY_PERSON: &str = "person-synthetic-shared-copy";
    const COPY_HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
    let mut copies = Rig::new();
    for id in [COPY, COPY_UNKNOWN] {
        for operation in [GrantOperation::List, GrantOperation::Read] {
            grant_for(&copies.store, READER, id, operation);
        }
    }
    let copy_row = |id: &str, person: Option<&str>| credentials_core::federation::RemoteWatchRow {
        credential_id: id.into(),
        state: credentials_core::federation::RemoteHomeState::Active,
        refresh_adapter: Some("openai".into()),
        identity: credentials_core::record::RecordIdentity {
            account_id: Some(ACCOUNT.into()),
            person_id: person.map(str::to_owned),
            ..Default::default()
        },
        categories: Vec::new(),
        provider_ids: Some(Vec::new()),
        detected_plan: None,
        home_version: 4,
        condition: None,
        resource: None,
    };
    copies
        .store
        .remote_watch_apply_audited(
            COPY_HOME,
            "pair",
            &[copy_row(COPY, Some(COPY_PERSON)), copy_row(COPY_UNKNOWN, None)],
            credentials_core::federation::RemoteWatchApplyMode::Full,
            &[],
        )
        .unwrap();
    copies
        .store
        .force_remote_incarnation_for_test(COPY, "30000000000000000000000000000003");
    copies
        .store
        .force_remote_incarnation_for_test(COPY_UNKNOWN, "40000000000000000000000000000004");
    copies.bind(1, reserved(READER));
    copies.open(1, 3, json!({})).await;
    let mut watch_frame = copies.next().await;
    copies.dispatch(1, 1, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let mut listed = copies.next().await;
    let (current_view, historic_view) = project_historical_listing(&copies, READER, &mut listed);
    let mut watch: Value = serde_json::from_slice(&watch_frame.body).unwrap();
    assert_eq!(watch["view"], current_view);
    watch["view"] = json!(historic_view);
    watch_frame.body = serde_json::to_vec(&watch).unwrap();
    cases.push(chatgpt_watch_sample("shared_copies_watch_scoped", watch_frame, 1));
    // This set was published before rows carried `shared_copy`, so it is taken out again. The
    // newer `shared_copy` case of `list-scoped-v2.json` shows it.
    let mut reply: Value = serde_json::from_slice(&listed.body).unwrap();
    for row in reply["result"]["credentials"].as_array_mut().unwrap() {
        let mark = row.as_object_mut().unwrap().remove("shared_copy");
        assert_eq!(mark, Some(json!(true)));
    }
    listed.body = serde_json::to_vec(&reply).unwrap();
    let copies_list =
        chatgpt_wire_sample("shared_copies_list_scoped", OP_LIST_SCOPED, json!({}), listed);
    let sent = chatgpt_list_row(&copies_list, COPY);
    let unsent = chatgpt_list_row(&copies_list, COPY_UNKNOWN);
    assert_eq!(sent["account_id"], ACCOUNT);
    assert_eq!(sent["person_id"], COPY_PERSON);
    assert_eq!(unsent["account_id"], ACCOUNT);
    assert!(unsent.get("person_id").is_none());
    cases.push(copies_list);

    for (index, case) in cases.iter().enumerate() {
        if case["request"]["method"] == OP_LIST_SCOPED {
            let watch_view = cases[..=index]
                .iter()
                .rev()
                .find(|case| case["request"]["method"] == OP_WATCH_SCOPED)
                .map(|case| case["reply"]["view"].clone())
                .unwrap();
            assert_eq!(case["reply"]["result"]["view"], watch_view);
        }
    }
    let bytes = serde_json::to_string_pretty(&json!({
        "v": "ck-chatgpt-person-identity/v1",
        "cases": cases,
    }))
    .unwrap()
        + "\n";
    pin_chatgpt_person_identity_v1(&[
        (
            "README.md",
            include_bytes!("../../credentials-module/tests/fixtures/chatgpt-person-identity-v1/README.md"),
        ),
        ("samples.json", bytes.as_bytes()),
    ]);
}

fn pin_chatgpt_person_identity_v1(produced: &[(&str, &[u8])]) {
    let directory = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join("tests/fixtures/chatgpt-person-identity-v1");
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    if emit {
        std::fs::create_dir_all(&directory).unwrap();
    }
    let sums = produced
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", hex_digest(bytes)))
        .collect::<String>();
    for (name, bytes) in produced {
        let path = directory.join(name);
        if emit {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(*bytes, std::fs::read(path).unwrap(), "changed ChatGPT sample: {name}");
        }
    }
    if emit {
        std::fs::write(directory.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap(), sums);
    }
}

// Rows whose stored person id is the empty string. Write-time validation refuses an
// empty person, so each record here is sealed underneath it, as a record stored before
// that validation existed could be. Consumers refuse a row whose `person_id` is not a
// valid provider id and drop it from their roster, so the member must be absent.

const EMPTY_PERSON_READER: &str = "empty-person-reader";

fn grant_list_and_read(store: &EncryptedStore, id: &str) {
    for operation in [GrantOperation::List, GrantOperation::Read] {
        grant_for(store, EMPTY_PERSON_READER, id, operation);
    }
}

/// Seed a ChatGPT login whose access token names no person, sealed with an empty stored
/// person, so every read falls back to that stored value.
fn seed_empty_person_chatgpt(store: &EncryptedStore, id: &str) {
    store.create(id, &chatgpt_person_record(None)).unwrap();
    let mut sealed = chatgpt_person_record(None);
    sealed.identity.person_id = Some(String::new());
    store.replace_envelope_for_test(id, sealed);
}

/// Seed a Claude login sealed with an empty person. A Claude person id is the stored
/// `person_id`, accepted only when the account id is exactly `<person>:<organization>`;
/// here both the stored person and the account id's person half are empty. Returns the
/// stored account id.
fn seed_empty_person_claude(store: &EncryptedStore, id: &str) -> String {
    const ORG_ID: &str = "66666666-7777-4888-9999-000000000000";
    let account_id = format!(":{ORG_ID}");
    let record = VaultRecord::new_oauth(
        "vector",
        "anthropic",
        credentials_core::oauth::OAuthCredential {
            access_token: "vector-test-access".to_owned().into(),
            refresh_token: "vector-test-refresh".to_owned().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"vector-test-key".to_vec(),
    );
    store.create(id, &record).unwrap();
    let mut sealed = record;
    sealed.identity = credentials_core::record::RecordIdentity {
        account_id: Some(account_id.clone()),
        person_id: Some(String::new()),
        org_id: Some(ORG_ID.into()),
        ..Default::default()
    };
    store.replace_envelope_for_test(id, sealed);
    account_id
}

#[tokio::test]
async fn a_chatgpt_row_with_an_empty_stored_person_omits_person_id() {
    const ID: &str = "chatgpt:openai";
    let mut rig = Rig::new();
    seed_empty_person_chatgpt(&rig.store, ID);
    grant_list_and_read(&rig.store, ID);
    rig.bind(1, reserved(EMPTY_PERSON_READER));

    let list = chatgpt_list_sample(&mut rig, "empty_person_list_scoped", 1).await;
    let row = chatgpt_list_row(&list, ID);
    assert_eq!(row["account_id"], "workspace-synthetic-shared");
    assert!(row.get("person_id").is_none(), "listed {row}");
    let get = chatgpt_get_sample(&mut rig, "empty_person_get_scoped", ID, 2).await;
    let served = &get["reply"]["result"];
    assert_eq!(served["account_id"], "workspace-synthetic-shared");
    assert!(served.get("person_id").is_none(), "served {served}");
}

#[tokio::test]
async fn a_claude_row_with_an_empty_stored_person_omits_person_id() {
    const ID: &str = "oauth:anthropic:empty-person";
    let mut rig = Rig::new();
    let account_id = seed_empty_person_claude(&rig.store, ID);
    grant_list_and_read(&rig.store, ID);
    rig.bind(1, reserved(EMPTY_PERSON_READER));

    let list = chatgpt_list_sample(&mut rig, "empty_claude_person_list_scoped", 1).await;
    let row = chatgpt_list_row(&list, ID);
    assert_eq!(row["account_id"], account_id);
    assert!(row.get("person_id").is_none(), "listed {row}");
    let get = chatgpt_get_sample(&mut rig, "empty_claude_person_get_scoped", ID, 2).await;
    let served = &get["reply"]["result"];
    assert_eq!(served["account_id"], account_id);
    assert!(served.get("person_id").is_none(), "served {served}");
}

/// The capability-handle read (`credential.get`) builds its reply separately from the
/// principal-scoped one, so it is checked on its own: a minted handle for each login
/// serves a reply with no `person_id` member.
#[tokio::test]
async fn a_handle_read_of_an_empty_stored_person_omits_person_id() {
    const CHATGPT: &str = "chatgpt:openai";
    const CLAUDE: &str = "oauth:anthropic:empty-person";
    let rig = Rig::new();
    seed_empty_person_chatgpt(&rig.store, CHATGPT);
    let claude_account_id = seed_empty_person_claude(&rig.store, CLAUDE);
    for (id, account_id) in [
        (CHATGPT, "workspace-synthetic-shared".to_owned()),
        (CLAUDE, claude_account_id),
    ] {
        let handle = credentials_core::store::mint_handle().unwrap();
        rig.store
            .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
            .unwrap();
        let outcome = rig
            .surface
            .get(
                1,
                &crate::read_surface::GetParams {
                    handle: handle.raw.clone(),
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let crate::read_surface::GetOutcome::Ok(result) = outcome else {
            panic!("the handle read of {id} was refused");
        };
        let reply = crate::wrap_result(result);
        let served = &reply["result"];
        assert_eq!(served["account_id"], account_id, "{id}");
        assert!(served.get("person_id").is_none(), "{id} served {served}");
    }
}

#[tokio::test]
async fn a_shared_copy_with_an_empty_stored_person_omits_person_id() {
    const COPY: &str = "chatgpt:openai:shared-copy";
    const ACCOUNT: &str = "workspace-synthetic-shared";
    let mut rig = Rig::new();
    grant_list_and_read(&rig.store, COPY);
    rig.store
        .remote_watch_apply_audited(
            "fed-computer:0123456789abcdef0123456789abcdef",
            "pair",
            &[credentials_core::federation::RemoteWatchRow {
                credential_id: COPY.into(),
                state: credentials_core::federation::RemoteHomeState::Active,
                refresh_adapter: Some("openai".into()),
                identity: credentials_core::record::RecordIdentity {
                    account_id: Some(ACCOUNT.into()),
                    ..Default::default()
                },
                categories: Vec::new(),
                provider_ids: Some(Vec::new()),
                detected_plan: None,
                home_version: 1,
                condition: None,
                resource: None,
            }],
            credentials_core::federation::RemoteWatchApplyMode::Full,
            &[],
        )
        .unwrap();
    rig.store.force_remote_person_id_for_test(COPY, "");
    rig.bind(1, reserved(EMPTY_PERSON_READER));

    let list = chatgpt_list_sample(&mut rig, "empty_copy_person_list_scoped", 1).await;
    let row = chatgpt_list_row(&list, COPY);
    assert_eq!(row["account_id"], ACCOUNT);
    assert!(row.get("person_id").is_none(), "listed {row}");
}
