/// One sign-in seen twice: as the local login on the computer that holds it, and as the
/// shared copy on a paired computer. The two vaults run the production tasks that seal,
/// send, open and store the shared login list, over an in-process hub.
mod shared_login_copies {
    use super::federation_fixture_support as support;
    use super::*;
    use crate::federation::{
        hub::stand_in::StandIn, hub_binding::HubBindings, hub_home_writer, hub_member_watcher,
        sharing::decode_snapshot,
    };
    use claustrum_daemon::test_access::federation::{HomeAnswer, HomeVault};
    use credentials_core::{
        federation::{MemberGrantOperation, MemberGrantSelector, RemoteRecord, VAULT_TRANSFER_ID},
        plan_detection::DetectedPlan,
        record::RecordIdentity,
        store::{SetCategoryMode, SetProvidersMode},
    };
    use std::collections::{BTreeMap, BTreeSet};
    use support::{HomeStore, Reply, Responder, TwoVaults};

    const HOME_BOX: &str = "11111111111111111111111111111111";
    const MEMBER_BOX: &str = "22222222222222222222222222222222";
    const PAIR: &str = "shared-copy-pair";
    const READER: &str = "plexus";
    const SIGNER: &str = "signer";
    const READER_CHANNEL: u16 = 100;
    const SIGNER_CHANNEL: u16 = 101;
    const CONNECTORS_CHANNEL: u16 = 102;

    struct Side {
        store: Arc<EncryptedStore>,
        surface: Arc<ReadSurface>,
        admin: Arc<admin_surface::AdminSurface>,
    }

    impl Side {
        fn new(vault: &HomeStore, fixture: &support::VaultFixture) -> Self {
            let surface = Arc::new(
                ReadSurface::new(Arc::clone(&vault.engine), FetchLimiter::new(Caps::default()))
                    .with_refresh_adapter_names(
                        ["mcp", "hosted-mcp", "openai", "anthropic", "antigravity"].map(str::to_owned),
                    ),
            );
            assert!(surface
                .remote()
                .attach_outbound(crate::federation::OutboundClient::for_daemon(
                    fixture.connection_file.clone(),
                    "claustrum",
                    Some("harness-launch-nonce"),
                )));
            let key = MasterKey::from_bytes([42; MASTER_KEY_LEN]);
            let admin = Arc::new(admin_surface::AdminSurface::new(
                Arc::clone(&vault.engine),
                credentials_core::admin_auth::AdminMacKey::derive(&key),
                credentials_core::vault_id_for(&fixture.data_dir).unwrap(),
                key.key_id(),
            ));
            for (channel, module) in [
                (READER_CHANNEL, READER),
                (SIGNER_CHANNEL, SIGNER),
                (CONNECTORS_CHANNEL, "cingulate"),
            ] {
                admin.record_bind_at(channel, 1, reserved(module), "");
            }
            Self {
                store: Arc::clone(&vault.store),
                surface,
                admin,
            }
        }

        async fn call(&self, channel: u16, method: &str, params: serde_json::Value) -> serde_json::Value {
            let reply = routed_json(&self.surface, &self.admin, channel, method, params).await;
            assert!(reply["result"].get("error").is_none(), "{method}: {reply}");
            reply["result"].clone()
        }

        async fn list(&self, channel: u16) -> serde_json::Value {
            self.call(channel, OP_LIST_SCOPED, json!({})).await
        }

        async fn token(&self, id: &str) -> serde_json::Value {
            self.call(READER_CHANNEL, OP_GET_SCOPED, json!({"credential_id": id}))
                .await
        }

        fn grant_read_and_list(&self, id: &str) {
            for operation in [GrantOperation::Read, GrantOperation::List] {
                grant_for(&self.store, READER, id, operation);
            }
        }
    }

    struct Pair {
        home: Side,
        member: Side,
        member_id: String,
        _tasks: [crate::hub_tasks::AbortOnDrop; 2],
        vaults: TwoVaults,
        _root: TestTempDir,
    }

    impl Pair {
        async fn new(name: &str) -> Self {
            let root = support::temp_root(name);
            let vaults = TwoVaults::new(&root).await;
            let opened = [&vaults.a, &vaults.b].map(|vault| HomeStore::open(&vault.data_dir));
            let ids = [vaults.home_member(), vaults.requester_member()].map(str::to_owned);
            let mut public = Vec::new();
            for ((vault, id), scalar) in opened.iter().zip(&ids).zip([1, 2]) {
                let pem = credentials_core::kem::pem_from_scalar(&[scalar; 32]);
                let hex: String = credentials_core::kem::public_half(&pem)
                    .unwrap()
                    .0
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                vaults.callosum.announce_peer_key(id, &hex);
                vaults.callosum.set_pairing(id, Some(PAIR));
                public.push(hex);
                vault
                    .store
                    .create(
                        VAULT_TRANSFER_ID,
                        &VaultRecord::new_static(
                            CredentialKind::KemKey,
                            "test",
                            pem.into_bytes(),
                            None,
                        ),
                    )
                    .unwrap();
                vault
                    .store
                    .set_federation_self_member_audited(
                        id,
                        AuditCtx::admin(AuditOp::FederationSelfSet),
                    )
                    .unwrap();
                vault
                    .store
                    .set_federation_member_mapping_audited(
                        true,
                        AuditCtx::admin(AuditOp::FederationGateSet),
                    )
                    .unwrap();
                vault.store.set_login_sharing_audited(true, "test").unwrap();
            }

            let home_vault = Arc::new(HomeVault::new(Arc::clone(&opened[0].engine)));
            assert!(home_vault.attach_outbound(vaults.a.outbound.clone()));
            let requester = ids[1].clone();
            let method = crate::federation::ingress::OP_REMOTE_TOKEN;
            vaults.callosum.answer(
                support::TARGET_MODULE,
                method,
                Reply::Handler(Responder(Arc::new(move |params| {
                    let home_vault = Arc::clone(&home_vault);
                    let requester = requester.clone();
                    Box::pin(async move {
                        match home_vault.serve(&requester, method, &params).await {
                            HomeAnswer::Reply(body) => Reply::Ok(body),
                            HomeAnswer::InvalidParams(detail) => {
                                panic!("unexpected invalid_params: {detail}")
                            }
                        }
                    })
                }))),
            );

            let roster = |peer: &str| {
                decode_snapshot(&json!({
                    "self": {"static_public_key_hex": "00".repeat(32)},
                    "devices": [{"fingerprint": fingerprint(peer), "pairing_id": PAIR,
                        "class": "computer", "shares": []}],
                }))
                .unwrap()
            };
            let bindings = |own_box: &str, peer: &str, peer_box: &str, key: &str| {
                HubBindings::join(
                    own_box,
                    &roster(peer),
                    &json!({"peers": [{"fingerprint": fingerprint(peer), "pairing_id": PAIR,
                        "class": "computer", "machine_id": peer_box,
                        "key_record": {"keys": {"vault_transfer_x25519": {"pub": key}}}}]}),
                )
                .unwrap()
            };
            let hub = StandIn::new();
            let home_task = hub_home_writer::run(
                Arc::clone(&opened[0].store),
                Arc::new(hub.client(HOME_BOX)),
                watched(Some(bindings(HOME_BOX, &ids[1], MEMBER_BOX, &public[1]))),
            );
            let member_task = hub_member_watcher::run(
                Arc::clone(&opened[1].store),
                Arc::new(hub.client(MEMBER_BOX)),
                watched(Some(bindings(MEMBER_BOX, &ids[0], HOME_BOX, &public[0]))),
                watched(Some(Arc::new(roster(&ids[0])))),
            );
            Self {
                home: Side::new(&opened[0], &vaults.a),
                member: Side::new(&opened[1], &vaults.b),
                member_id: ids[1].clone(),
                _tasks: [
                    crate::hub_tasks::AbortOnDrop(tokio::spawn(home_task)),
                    crate::hub_tasks::AbortOnDrop(tokio::spawn(member_task)),
                ],
                vaults,
                _root: root,
            }
        }

        /// Store `record` on the home and share it with the member.
        fn share(&self, id: &str, record: &VaultRecord) {
            self.home.store.create(id, record).unwrap();
            self.home
                .store
                .create_member_grant_audited(
                    &self.member_id,
                    MemberGrantOperation::RemoteRead,
                    &MemberGrantSelector::Exact(id.into()),
                    PAIR,
                )
                .unwrap();
        }

        async fn copy(&self, id: &str, ready: impl Fn(&RemoteRecord) -> bool) -> RemoteRecord {
            // Subscribe before the first read so a commit in between is not missed.
            let mut writes = self.member.store.subscribe_writes();
            support::wait_for_signal(async {
                loop {
                    let copy = self.member.store.remote_record(id).unwrap();
                    if let Some(copy) = copy.filter(|copy| ready(copy)) {
                        return copy;
                    }
                    writes.changed().await.unwrap();
                }
            })
            .await
        }
    }

    /// A view that never changes. The sender is dropped only when the test ends, because
    /// the tasks stop when a view they follow closes.
    fn watched<T: Send + Sync + 'static>(value: T) -> tokio::sync::watch::Receiver<T> {
        let (sender, receiver) = tokio::sync::watch::channel(value);
        tokio::spawn(async move {
            sender.closed().await;
        });
        receiver
    }

    fn fingerprint(member: &str) -> &str {
        member.strip_prefix("fed-computer:").unwrap()
    }

    fn mcp_login(address: &str, token: &str) -> VaultRecord {
        let mut record = oauth_record_with_adapter("mcp");
        record.resource = Some(address.into());
        record.payload = token.as_bytes().to_vec().into();
        record.oauth.as_mut().unwrap().access_token = token.to_owned().into();
        record
    }

    /// A ChatGPT sign-in whose access token names its workspace and person.
    fn chatgpt_login() -> VaultRecord {
        use base64::Engine as _;
        let claims = json!({"https://api.openai.com/auth": {
            "chatgpt_account_id": "workspace-synthetic", "chatgpt_user_id": "person-synthetic",
            "user_id": "person-synthetic"}, "exp": 4_102_444_800_i64});
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string());
        let access = format!("e30.{body}.sig");
        let mut record = oauth_record_with_adapter("openai");
        record.payload = access.clone().into_bytes().into();
        record.oauth.as_mut().unwrap().access_token = access.into();
        record.identity = RecordIdentity {
            account_id: Some("workspace-synthetic".into()),
            email: Some("chatgpt@example.invalid".into()),
            org_name: Some("Shared Workspace".into()),
            ..Default::default()
        };
        record
    }

    fn row(rows: &serde_json::Value, id: &str) -> serde_json::Value {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("no row for {id} in {rows}"))
            .clone()
    }

    /// The path of every member that is not identical in both rows. Nested objects and
    /// arrays are compared member by member, so a listed difference in one part of a
    /// value can't hide a new one beside it.
    fn differing_members(
        path: &str,
        local: Option<&serde_json::Value>,
        copy: Option<&serde_json::Value>,
        out: &mut BTreeSet<String>,
    ) {
        use serde_json::Value;
        match (local, copy) {
            (Some(Value::Object(local)), Some(Value::Object(copy))) => {
                for key in local.keys().chain(copy.keys()).collect::<BTreeSet<_>>() {
                    let path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    differing_members(&path, local.get(key), copy.get(key), out);
                }
            }
            (Some(Value::Array(local)), Some(Value::Array(copy))) => {
                for index in 0..local.len().max(copy.len()) {
                    let path = format!("{path}[{index}]");
                    differing_members(&path, local.get(index), copy.get(index), out);
                }
            }
            (local, copy) if local == copy => {}
            _ => {
                out.insert(path.to_owned());
            }
        }
    }

    const GENERIC_MCP: &str = "oauth:mcp:parity";
    const HOSTED_MCP: &str = "oauth:notion";
    const CHATGPT: &str = "chatgpt:openai";
    const CLAUDE: &str = "oauth:anthropic";
    const ANTIGRAVITY: &str = "oauth:antigravity";
    const WORKSPACE: &str = "oauth:google-workspace";
    const ALL: &[&str] = &[
        GENERIC_MCP,
        HOSTED_MCP,
        CHATGPT,
        CLAUDE,
        ANTIGRAVITY,
        WORKSPACE,
    ];

    const CLAUDE_UUIDS: &str = "Claude's separate account and organization UUIDs stay on the \
        home; the copy carries the combined account_id";
    const SCOPES: &str = "granted scopes are listed only on the computer that holds the \
        sign-in, because only it can ask for more";
    const OPERATOR_PLAN: &str = "a plan set by hand is a statement by that computer's \
        operator and is not sent to other computers";

    /// `(operation, member, rows, why a copy may differ from the original)`.
    const ALLOWED_DIFFERENCES: &[(&str, &str, &[&str], &str)] = &[
        (
            "list_scoped",
            "incarnation",
            ALL,
            "each vault names its own row; the copy's changes when the copy is made again",
        ),
        (
            "list_scoped",
            "shared_copy",
            ALL,
            "only a copy says that another computer renews it",
        ),
        ("list_scoped", "person_id", &[CLAUDE], CLAUDE_UUIDS),
        ("list_scoped", "org_id", &[CLAUDE], CLAUDE_UUIDS),
        ("list_scoped", "scopes", &[WORKSPACE], SCOPES),
        ("list_scoped", "plan_tier", &[ANTIGRAVITY], OPERATOR_PLAN),
        ("list_scoped", "plan_tier_source", &[ANTIGRAVITY], OPERATOR_PLAN),
        ("list_scoped", "plan_tier_since_ms", &[ANTIGRAVITY], OPERATOR_PLAN),
        (
            "list_scoped",
            "plan_tier_observed_at_ms",
            &[ANTIGRAVITY],
            OPERATOR_PLAN,
        ),
        (
            "connectors",
            "incarnation",
            ALL,
            "each vault names its own row; the copy's changes when the copy is made again",
        ),
        (
            "connectors",
            "added_at_ms",
            ALL,
            "a copy shows when it was added to this computer, not when the sign-in was made",
        ),
        (
            "connectors",
            "home_computer",
            ALL,
            "only a copy names another computer as the place to sign in again",
        ),
        (
            "connectors",
            "setup[1]",
            ALL,
            "only a copy has the extra step that reports whether its home answers",
        ),
        ("connectors", "scopes", &[WORKSPACE], SCOPES),
        ("connectors", "plan", &[ANTIGRAVITY], OPERATOR_PLAN),
    ];

    /// A detail that only the home knows reaches a copy only if the shared login list
    /// sends it, and nothing fails when one is forgotten: the copy still lists as active.
    /// This compares the whole row of each kind of login on both computers instead of
    /// checking the members someone remembered.
    #[tokio::test]
    async fn a_shared_copy_lists_the_same_details_as_the_login_on_its_home() {
        let pair = Pair::new("shared-copy-parity").await;
        let mut claude = oauth_record_with_adapter("anthropic");
        let person = "11111111-1111-4111-8111-111111111111";
        let org = "22222222-2222-4222-8222-222222222222";
        claude.identity = RecordIdentity {
            account_id: Some(format!("{person}:{org}")),
            person_id: Some(person.into()),
            org_id: Some(org.into()),
            email: Some("claude@example.invalid".into()),
            org_name: Some("Shared Organization".into()),
        };
        let mut chatgpt = chatgpt_login();
        for (record, tier) in [(&mut claude, "max_20x"), (&mut chatgpt, "pro")] {
            record.detected_plan = Some(DetectedPlan {
                tier: Some(tier.into()),
                raw: Some(tier.into()),
                observed_at_ms: 1_755_000_000_000,
            });
        }
        let mut workspace = oauth_record_with_adapter("google-workspace");
        let oauth = workspace.oauth.as_mut().unwrap();
        oauth.client_secret = Some("synthetic-client-secret".to_owned().into());
        oauth.scopes = vec!["openid".into(), "email".into()];
        workspace.identity = RecordIdentity {
            account_id: Some("workspace-account".into()),
            email: Some("workspace@example.invalid".into()),
            ..Default::default()
        };
        for (id, record) in [
            (
                GENERIC_MCP,
                mcp_login(
                    "https://MCP.example.test:443/team%2fmcp?view=1",
                    "parity-token",
                ),
            ),
            (HOSTED_MCP, oauth_record_with_adapter("hosted-mcp")),
            (CHATGPT, chatgpt),
            (CLAUDE, claude),
            (ANTIGRAVITY, oauth_record_with_adapter("antigravity")),
            (WORKSPACE, workspace),
        ] {
            pair.share(id, &record);
            pair.home
                .store
                .set_categories_audited(
                    id,
                    SetCategoryMode::Set,
                    &["connector".into(), "llm-provider".into()],
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
            pair.home
                .store
                .set_providers_audited(
                    id,
                    SetProvidersMode::Set,
                    &["parity-provider".into()],
                    AuditCtx::admin(AuditOp::SetProviders),
                )
                .unwrap();
        }
        pair.home
            .store
            .set_plan_since_audited(
                ANTIGRAVITY,
                Some("pro"),
                Some(1_755_000_000_000),
                AuditCtx::admin(AuditOp::SetPlan),
            )
            .unwrap();
        // A copy arrives within the same millisecond on a fast machine, so date the
        // originals earlier than any copy.
        rusqlite::Connection::open(pair.vaults.a.store_path())
            .unwrap()
            .execute("UPDATE credentials SET created_at_ms = 1755000000000", [])
            .unwrap();
        // Report last: replacing a login's metadata must not be what clears a condition.
        assert!(pair
            .home
            .store
            .report_condition_in_incarnation(
                ANTIGRAVITY,
                1,
                &pair.home.store.credential_incarnation(ANTIGRAVITY).unwrap(),
                credentials_core::store::ConditionReport {
                    reason: "provider_verification_required",
                    provider_status: 403,
                    action_url: None,
                },
                AuditCtx::route_admin(AuditOp::ReportCondition, "parity"),
                credentials_core::store::AuthEventPrincipal::Reserved("parity"),
            )
            .unwrap());
        for id in ALL {
            pair.home.grant_read_and_list(id);
            pair.copy(id, |copy| {
                let inventory = pair.member.store.remote_inventory().unwrap();
                let row = inventory.iter().find(|row| row.record == *copy);
                row.is_some_and(|row| row.categories.len() == 2 && row.provider_ids.len() == 1)
            })
            .await;
            pair.member.grant_read_and_list(id);
        }
        let incarnation = pair.copy(ANTIGRAVITY, |_| true).await.incarnation;
        support::wait_until(|| {
            pair.member
                .store
                .remote_record_condition(ANTIGRAVITY, &incarnation)
                .unwrap()
                .is_some()
        })
        .await;

        let mut actual = BTreeMap::new();
        for (operation, channel, method, rows) in [
            ("list_scoped", READER_CHANNEL, OP_LIST_SCOPED, "credentials"),
            ("connectors", CONNECTORS_CHANNEL, "connectors.list", "rows"),
        ] {
            let local = pair.home.call(channel, method, json!({})).await;
            let copies = pair.member.call(channel, method, json!({})).await;
            for id in ALL {
                let (local, copy) = (row(&local[rows], id), row(&copies[rows], id));
                let mut members = BTreeSet::new();
                differing_members("", Some(&local), Some(&copy), &mut members);
                for member in members {
                    let values = (local.pointer(&pointer(&member)), copy.pointer(&pointer(&member)));
                    actual.insert(
                        (operation, *id, member),
                        format!("local {:?}, copy {:?}", values.0, values.1),
                    );
                }
            }
        }
        let allowed: BTreeSet<_> = ALLOWED_DIFFERENCES
            .iter()
            .flat_map(|(operation, member, rows, reason)| {
                assert!(!reason.is_empty(), "{operation} {member} needs a reason");
                rows.iter()
                    .map(|id| (*operation, *id, (*member).to_owned()))
            })
            .collect();
        let unlisted: Vec<_> = actual
            .iter()
            .filter(|(difference, _)| !allowed.contains(difference))
            .collect();
        let outdated: Vec<_> = allowed
            .iter()
            .filter(|difference| !actual.contains_key(difference))
            .collect();
        assert!(
            unlisted.is_empty() && outdated.is_empty(),
            "a shared copy differs from its original in unlisted members: {unlisted:#?}\n\
             listed differences that no longer occur: {outdated:#?}"
        );
    }

    /// The JSON pointer of a `a.b[0]` member path.
    fn pointer(member: &str) -> String {
        format!("/{}", member.replace('[', "/").replace(']', "").replace('.', "/"))
    }

    fn found_by_address<'a>(listing: &'a serde_json::Value, address: &str) -> Vec<&'a serde_json::Value> {
        listing["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["resource"] == address)
            .collect()
    }

    /// An app finds the login for a server by the server's exact address, never by the
    /// credential id: these ids name neither path.
    #[tokio::test]
    async fn two_servers_on_one_host_stay_distinct_copies_found_by_exact_address() {
        let pair = Pair::new("shared-copy-address").await;
        let logins = [
            ("oauth:mcp:one", "https://server.example.test/team-a/mcp", "token-a"),
            ("oauth:mcp:two", "https://server.example.test/team-b/mcp", "token-b"),
        ];
        for (id, address, token) in logins {
            pair.share(id, &mcp_login(address, token));
            pair.home.grant_read_and_list(id);
            pair.copy(id, |_| true).await;
            pair.member.grant_read_and_list(id);
            grant_for(&pair.member.store, SIGNER, id, GrantOperation::Sign);
        }
        let listing = pair.member.list(READER_CHANNEL).await;
        for (id, address, token) in logins {
            let found = found_by_address(&listing, address);
            assert_eq!(found.len(), 1, "{address} in {listing}");
            assert_eq!(found[0]["id"], id);
            assert_eq!(found[0]["hosts"], json!(["server.example.test"]));
            let served = pair.member.token(id).await;
            let payload: Vec<u8> = serde_json::from_value(served["payload"].clone()).unwrap();
            assert_eq!(payload, token.as_bytes());
            assert_eq!(served["hosts"], json!(["server.example.test"]));
            assert_eq!(served["hosts"], pair.home.token(id).await["hosts"]);
        }
        assert!(found_by_address(&listing, "https://server.example.test/mcp").is_empty());

        // A caller that may only sign sees the row but nothing that describes the login.
        let reduced = pair.member.list(SIGNER_CHANNEL).await;
        for (id, ..) in logins {
            let row = row(&reduced["credentials"], id);
            assert_eq!(row["operations"], json!(["sign"]));
            assert!(row.get("resource").is_none() && row.get("hosts").is_none(), "{row}");
        }

        let (id, before, token) = logins[0];
        let after = "https://other.example.test/team-a/mcp";
        let incarnation = pair.copy(id, |_| true).await.incarnation;
        pair.home
            .store
            .overwrite_unconditional_audited(
                id,
                &mcp_login(after, token),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        let moved = pair
            .copy(id, |copy| copy.resource.as_deref() == Some(after))
            .await;
        assert_eq!(moved.incarnation, incarnation, "the copy is updated, not replaced");
        let changed = pair.member.list(READER_CHANNEL).await;
        assert_ne!(changed["view"], listing["view"]);
        assert!(found_by_address(&changed, before).is_empty());
        assert_eq!(found_by_address(&changed, after)[0]["id"], id);
        assert_eq!(
            found_by_address(&changed, after)[0]["hosts"],
            json!(["other.example.test"])
        );
        let connectors = pair
            .member
            .call(CONNECTORS_CHANNEL, "connectors.list", json!({}))
            .await;
        assert_eq!(row(&connectors["rows"], id)["resource"], after);
    }
}
