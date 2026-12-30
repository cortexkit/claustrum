mod long_lived_remote_token {
    use super::federation_fixture_support as support;
    use base64::Engine as _;
    use crate::federation::{
        ingress::{OP_REMOTE_TOKEN, OP_REPORT_AUTH_FAILURE, REMOTE_TOKEN_INFO},
        HomeAnswer, HomeVault, RemoteAnswer, RemoteReader,
    };
    use credentials_core::{
        audit::{AuditCtx, AuditOp},
        federation::{MemberGrantOperation, MemberGrantSelector, NewRemoteRecord, VAULT_TRANSFER_ID},
        kem,
        record::{CredentialKind, RecordIdentity, RecordState, VaultRecord},
        OAuthCredential,
    };
    use serde_json::{json, Value};
    use std::sync::Arc;
    use support::{wait_for_signal, FakeClock, HomeStore, Ledger, Reply, Responder, TwoVaults};

    #[tokio::test(start_paused = true)]
    async fn long_lived_token_is_not_served_from_cache_after_five_minutes() {
        const REFUSED: &str = "oauth:anthropic:latched";
        const UNREACHABLE: &str = "oauth:anthropic:partitioned";
        const REMAINING_MS: i64 = 20_000_000_000;
        const PAIRING: &str = "long-lived-pair";

        let root = support::temp_root("long-lived-token-residence");
        let vaults = TwoVaults::new(&root).await;
        let clock = FakeClock::at(1_800_000_000_000);
        let wall = {
            let clock = clock.clone();
            Arc::new(move || clock.wall_ms())
        };
        let home = HomeStore::open_with_engine_clock(&vaults.a.data_dir, wall.clone());
        let member = HomeStore::open(&vaults.b.data_dir);
        let home_id = vaults.home_member();
        let member_id = vaults.requester_member();
        let mut keys = Vec::new();
        for (vault, id) in [(&home, home_id), (&member, member_id)] {
            let pem = kem::generate_key().unwrap();
            let (public, _) = kem::public_half(&pem).unwrap();
            let hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
            vaults.callosum.announce_peer_key(id, &hex);
            vault.store.create_audited(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", pem.as_bytes().to_vec(), None),
                AuditCtx::admin(AuditOp::Put),
            ).unwrap();
            vault.store.set_federation_self_member_audited(
                id, AuditCtx::admin(AuditOp::FederationSelfSet),
            ).unwrap();
            keys.push((pem, public));
        }
        let (_, home_public) = keys.remove(0);
        let (member_pem, _) = keys.remove(0);
        vaults.callosum.set_pairing(member_id, Some(PAIRING));

        let home_vault = Arc::new(HomeVault::new(home.engine.clone()).with_cooldown_clock(wall.clone()));
        assert!(home_vault.attach_outbound(vaults.a.outbound.clone()));
        let responder = {
            let home_vault = home_vault.clone();
            let member_id = member_id.to_owned();
            Responder(Arc::new(move |params| {
                let home_vault = home_vault.clone();
                let member_id = member_id.clone();
                let member_pem = member_pem.clone();
                let home_public = home_public.clone();
                Box::pin(async move {
                    let HomeAnswer::Reply(body) = home_vault.serve(&member_id, OP_REMOTE_TOKEN, &params).await else {
                        panic!("expected a home reply");
                    };
                    if let Some(enc) = body["enc"].as_str() {
                        let b64 = base64::engine::general_purpose::STANDARD;
                        let plaintext = kem::open_auth(
                            &member_pem, &home_public, &b64.decode(enc).unwrap(),
                            &b64.decode(body["ciphertext"].as_str().unwrap()).unwrap(),
                            REMOTE_TOKEN_INFO, params["aad"].as_str().unwrap().as_bytes(),
                        ).unwrap();
                        let reply: Value = serde_json::from_slice(&plaintext).unwrap();
                        assert_eq!(reply["expires_in_ms"], REMAINING_MS);
                        assert!(reply.get("recheck_in_ms").is_none());
                    }
                    Reply::Ok(body)
                })
            }))
        };
        vaults.callosum.answer(support::TARGET_MODULE, OP_REMOTE_TOKEN, Reply::Handler(responder));

        let mono = clock.clone();
        let reader = Arc::new(RemoteReader::new(member.store.clone(), ["anthropic".into()])
            .with_clocks(wall, Arc::new(move || mono.mono_ms())));
        assert!(reader.attach_outbound(vaults.b.outbound.clone()));
        let mut rows = Vec::new();
        for id in [REFUSED, UNREACHABLE] {
            let record = VaultRecord::new_oauth("test", "anthropic", OAuthCredential {
                access_token: "synthetic-long-lived-access".to_owned().into(),
                refresh_token: String::new().into(),
                expires_at_ms: Some(clock.wall_ms() + REMAINING_MS),
                token_url: String::new(), client_id: None, client_secret: None,
                mcp_token_auth: None, service_resource: None, scopes: vec![],
            }, b"synthetic-long-lived-access".to_vec());
            home.store.create(id, &record).unwrap();
            home.store.create_member_grant_audited(member_id, MemberGrantOperation::RemoteRead,
                &MemberGrantSelector::Exact(id.into()), PAIRING).unwrap();
            let row = member.store.remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(), credential_id: id.into(), home_member: home_id.into(),
                refresh_adapter: Some("anthropic".into()), detected_plan: None, identity: RecordIdentity::default(),
                home_version: 1, categories: Vec::new(),
            }).unwrap();
            let RemoteAnswer::Served(served) = wait_for_signal(reader.get(&row, None)).await else {
                panic!("expected a token at t0");
            };
            assert_eq!(served.payload, b"synthetic-long-lived-access");
            rows.push(row);
        }

        // Report at the home so the member does not evict its cached token itself.
        for id in [REFUSED, UNREACHABLE] {
            let HomeAnswer::Reply(report) = wait_for_signal(home_vault.serve(
                member_id, OP_REPORT_AUTH_FAILURE,
                &json!({"credential_id": id, "record_version": 1, "provider_status": 401}),
            )).await else { panic!("expected a report reply") };
            assert_eq!(report["accepted"], true);
            assert!(home.engine.get(id, None, false).await.is_err());
            assert_eq!(home.store.meta(id).unwrap().state, RecordState::NeedsReauth);
        }

        let fetches = || vaults.callosum.ledger().into_iter().filter(|row| matches!(
            row, Ledger::Request { method, .. } if method == OP_REMOTE_TOKEN
        )).count();
        clock.advance(299_999);
        for row in &rows {
            assert!(matches!(wait_for_signal(reader.get(row, None)).await, RemoteAnswer::Served(_)));
        }
        assert_eq!(fetches(), 2, "both tokens are still cached just before the boundary");

        clock.advance(1);
        let RemoteAnswer::Refused(refusal) = wait_for_signal(reader.get(&rows[0], None)).await else {
            panic!("served a cached token at the five-minute boundary after the home latched it");
        };
        assert_eq!(refusal.code, "needs_reauth");
        assert_eq!(fetches(), 3, "the refusal came from a new home fetch");

        vaults.callosum.answer(support::TARGET_MODULE, OP_REMOTE_TOKEN, Reply::RouteRefusal("fed_partition".into()));
        let RemoteAnswer::Refused(refusal) = wait_for_signal(reader.get(&rows[1], None)).await else {
            panic!("served a cached token at the five-minute boundary through a partition");
        };
        assert_eq!(refusal.code, "home_unreachable");
        assert_eq!(fetches(), 4, "the member also attempted a new fetch through the partition");
        assert_eq!(home.upstream_calls(), 0);
    }
}
