use super::*;
use crate::agent_secret::{
    self, AskingScope, SecretError, SecretFlowUse, SecretMaterial, SecretScope, SecretSender,
    SecretUseByTarget, SecretUseRefusal, UseRefusalReason, UseTarget,
};
use crate::catalog::{AuthDescriptor, AuthScheme, ProviderCatalog, PROVIDER_CATALOG};
use crate::secret::SecretBytes;
use crate::store::flow_entries::EntryFlowError;
use crate::store::{EntryFlowUse, EntryFlowUseSelector, FleetAgentUse};
use secret_preparation_tests::flow_call;

#[path = "secret_pause_tests.rs"]
mod secret_pause_tests;

const ORIGINAL: &str = "authorization_basic:user-x";
const DRIFTED: &str = "authorization_basic:user-y";

pub(super) fn set_scope(store: &EncryptedStore, location: &str) {
    seed_secret(store);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: location.into(),
    };
    let envelope = agent_secret::seal(
        &MasterKey::from_bytes([61; 32]),
        SECRET_INC,
        "sample",
        &scope,
        &SecretMaterial::ApiKey(SecretBytes::new(b"fixture".to_vec())),
    )
    .unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE agent_secrets SET location=?1, envelope=?2 WHERE name='sample'",
                params![location, envelope],
            )
        })
        .unwrap();
}

async fn apply_prepared(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    built: &BuiltSecretPermission,
    request: Option<&str>,
    now: u64,
) -> (RecordKey, Vec<u8>) {
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let record = Record::decode(&built.record_bytes).unwrap();
    let bytes = signed(
        &record,
        Some(&built.payload_bytes),
        &device(&signer),
        &signer,
    );
    if let Some(request) = request {
        pending_answer(store, request, &bytes);
    }
    assert_eq!(
        deliver(guard, store, &bytes, now, &book, &Reports::default()).await,
        applied()
    );
    (record_key(&record), bytes)
}

fn row_state(store: &EncryptedStore, key: &RecordKey) -> (bool, Option<i64>) {
    store.with_fleet_record_transaction(|tx| {
        tx.test_query("SELECT destination_changed, last_use_ms FROM fleet_secret_grant_use WHERE grant_id = ?1", [&key.id], |r| Ok((r.get(0)?, r.get(1)?)))
    }).unwrap()
}

fn website_asking_scope() -> AskingScope {
    AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "website-review".into(),
        epoch: 1,
    }
}

fn website_call(asking: &AskingScope, host: &str) -> agent_secret::SecretUse {
    SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: host.into(),
            port: 443,
            path: "/repos/a".into(),
        },
    }
    .with_name("sample".into())
}

fn edit_sample_websites(store: &EncryptedStore, revision: u64, two: bool) {
    use crate::store::{SecretEdit, SecretEditOutcome};
    let scope = if two {
        json!({"rules":[{"host":"api.test"},{"host":"x.test","path_prefix":"/repos/a"}]})
    } else {
        json!({"host":"x.test","path_prefix":"/repos/a"})
    };
    let id = format!("01HF7YAT00{revision:016}");
    let edit = SecretEdit {
        edit_id: &id,
        name: "sample",
        incarnation: SECRET_INC,
        revision,
        scope: Some(&scope),
        material_b64url: None,
        items: None,
    };
    let admit = |_: &rusqlite::Connection| Ok(());
    let SecretEditOutcome::Confirm(review) =
        store.review_secret_edit(&edit, "fixture", &admit).unwrap()
    else {
        panic!("a changed website scope needs confirmation");
    };
    let reply = store
        .commit_secret_edit(&edit, "fixture", &review, &admit)
        .unwrap();
    assert_eq!(reply.incarnation, SECRET_INC);
    assert_eq!(reply.revision, revision + 1);
}

fn enable_several_websites(store: &EncryptedStore) {
    use crate::audit::{AuditCtx, AuditOp};
    store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
}

#[tokio::test]
async fn a_shared_permission_does_not_release_to_a_removed_and_readded_website() {
    let (_dir, _, store) = secret_rig();
    set_scope(&store, "header:X-Api-Key");
    enable_several_websites(&store);
    edit_sample_websites(&store, 1, true);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let asking = website_asking_scope();
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let grant = guard
        .prepare_local_fleet_permission(
            &store,
            2,
            SecretPreparation::Agent {
                name: "sample",
                stamp,
                duration: AgentPermissionDuration::Permanent { workers: false },
                request_id: "website-review",
                generation: 1,
            },
        )
        .unwrap();
    let (key, _) = apply_prepared(&guard, &store, &grant, Some("website-review"), 3).await;
    let run = |host, now| {
        store
            .fleet_agent_use(Some(MACHINE), stamp, &website_call(&asking, host), || now)
            .unwrap()
    };
    assert!(matches!(run("api.test", 4), FleetAgentUse::Released(_)));

    edit_sample_websites(&store, 2, false);
    edit_sample_websites(&store, 3, true);
    assert!(matches!(
        run("api.test", 5),
        FleetAgentUse::ApprovalRequired { .. }
    ));
    assert_eq!(row_state(&store, &key), (false, Some(4)));
    assert!(matches!(run("x.test", 6), FleetAgentUse::Released(_)));
}

#[test]
fn an_open_card_for_another_website_is_not_reused() {
    use crate::audit::{AuditCtx, AuditOp};
    let (_dir, _, store) = secret_rig();
    set_scope(&store, "header:X-Api-Key");
    enable_several_websites(&store);
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{MACHINE}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let asking = website_asking_scope();
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let ask = |host, now| {
        let call = website_call(&asking, host);
        let FleetAgentUse::ApprovalRequired {
            card: Some(card), ..
        } = store
            .fleet_agent_use_for_card(MACHINE, stamp, &asking, &call, || now)
            .unwrap()
        else {
            panic!("expected a website approval card");
        };
        card.request_id
    };
    let original = ask("x.test", 3);
    edit_sample_websites(&store, 1, true);
    assert_eq!(ask("x.test", 4), original);
    let new = ask("api.test", 5);
    assert_ne!(new, original);
    assert_eq!(ask("api.test", 6), new);
}

fn hold_shared_use(store: &EncryptedStore) {
    submit_test_book(
        store,
        json!({"fleet_id": FLEET, "membership": "test", "hold": "use-held"}),
    );
    assert_eq!(
        store.fleet_guard_hold_ack().unwrap().unwrap().hold,
        "use-held"
    );
}

fn catch_up_shared_use(store: &EncryptedStore) {
    assert!(!store.test_answer_fleet_catch_up(FLEET, 10).unwrap());
}

#[tokio::test]
async fn fleet_agent_release_is_local_and_destination_hold_never_resumes() {
    let (_dir, descriptor, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "release".into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let target = flow_call().target;
    let by_target = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target,
    };
    let named = by_target.with_name("sample".into());
    let prepare = |store: &EncryptedStore, request_id, generation, now| {
        guard
            .prepare_local_fleet_permission(
                store,
                now,
                SecretPreparation::Agent {
                    name: &named.name,
                    stamp,
                    duration: AgentPermissionDuration::Permanent { workers: false },
                    request_id,
                    generation,
                },
            )
            .unwrap()
    };
    let first = prepare(&store, "first", 1, 1);
    let (old, bytes) = apply_prepared(&guard, &store, &first, Some("first"), 2).await;
    let run = |store: &EncryptedStore, machine, now| {
        store
            .fleet_agent_use(Some(machine), stamp, &named, || now)
            .unwrap()
    };
    let assert_miss = |answer| {
        assert!(
            matches!(answer, FleetAgentUse::ApprovalRequired { name, incarnation, card: None } if name == "sample" && incarnation == SECRET_INC)
        )
    };

    assert_miss(run(&store, OTHER, 3));
    assert!(matches!(
        store.fleet_agent_use(
            Some(OTHER),
            stamp,
            &by_target.with_name("absent".into()),
            || 3
        ),
        Err(SecretUseRefusal {
            error: SecretError::NotFound,
            reason: Some(UseRefusalReason::UnknownName)
        })
    ));
    assert_eq!(row_state(&store, &old), (false, None));
    assert!(
        matches!(store.fleet_agent_use_by_target(Some(MACHINE), stamp, &by_target, || 3).unwrap(), FleetAgentUse::Released(outcome) if outcome.reply["location"] == ORIGINAL)
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("UPDATE secret_permission_state SET mode='forwarded'", [])
        })
        .unwrap();
    assert!(matches!(
        run(&store, MACHINE, 4),
        FleetAgentUse::ForwardedMode
    ));
    assert_eq!(row_state(&store, &old), (false, Some(3)));
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("UPDATE secret_permission_state SET mode='fleet'", [])
        })
        .unwrap();

    set_scope(&store, DRIFTED);
    let mut invalid = by_target.with_name("sample".into());
    let UseTarget::ApiKey { path, .. } = &mut invalid.target else {
        unreachable!()
    };
    *path = "/outside".into();
    assert!(matches!(
        store.fleet_agent_use(Some(MACHINE), stamp, &invalid, || 5),
        Err(SecretUseRefusal {
            error: SecretError::NotFound,
            reason: Some(UseRefusalReason::OtherDestination)
        })
    ));
    assert_eq!(row_state(&store, &old), (false, Some(3)));
    assert_miss(run(&store, MACHINE, 5));
    assert_eq!(row_state(&store, &old), (true, Some(3)));
    let store = restart(store, &descriptor);
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    set_scope(&store, ORIGINAL);
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    assert_eq!(
        deliver(&guard, &store, &bytes, 6, &book, &Reports::default()).await,
        applied()
    );
    assert_miss(run(&store, MACHINE, 7));
    let next = prepare(&store, "replacement", 2, 8);
    assert_ne!(old.id, next.record_id);
    assert_miss(run(&store, MACHINE, 8));
    apply_prepared(&guard, &store, &next, Some("replacement"), 9).await;
    assert!(matches!(
        run(&store, MACHINE, 10),
        FleetAgentUse::Released(_)
    ));
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.test_query("SELECT count(*) FROM secret_pending_requests", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn fleet_named_flow_checks_destination_and_methods_and_waits_for_queued_removals() {
    let (_dir, descriptor, store) = secret_rig();
    set_scope(&store, "header:X-Api-Key");
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut approval = flow_call();
    let path = |target: &mut UseTarget, value: &str| {
        let UseTarget::ApiKey { path, .. } = target else {
            unreachable!()
        };
        *path = value.into();
    };
    path(&mut approval.target, "/repos/a/reports");
    let first = guard
        .prepare_local_fleet_permission(&store, 1, SecretPreparation::FlowSecret(&approval))
        .unwrap();
    let (old, _) = apply_prepared(&guard, &store, &first, None, 2).await;
    let mut call = SecretFlowUse {
        name: approval.name.clone(),
        flow: approval.flow.clone(),
        target: approval.target.clone(),
        method: Some("POST".into()),
    };
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DELETE FROM secret_pending_requests", [])
        })
        .unwrap();
    let store = restart(store, &descriptor);
    let run = |call: &SecretFlowUse, now| {
        store
            .secret_flow_use_on_machine(call, Some(MACHINE), || now)
            .map(|result| result.reply)
    };
    assert_eq!(run(&call, 3), Err(SecretError::NotFound));
    assert_eq!(row_state(&store, &old), (false, None));
    call.method = Some("GET".into());
    path(&mut call.target, "/repos/a/reports/q1");
    assert_eq!(run(&call, 4), Err(SecretError::GrantRevocationsPending));
    assert_eq!(row_state(&store, &old), (false, None));
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    path(&mut call.target, "/repos/a/reports2");
    assert_eq!(run(&call, 3), Err(SecretError::NotFound));
    assert_eq!(row_state(&store, &old), (false, None));
    path(&mut call.target, "/repos/a/reports/q1");
    store.grant_revoke_barrier().arm();
    assert_eq!(
        run(&call, 4),
        Err(SecretError::GrantRevocationsPending),
        "a flow cannot read its secret until the vault has checked for queued removals"
    );
    assert_eq!(row_state(&store, &old), (false, None));
    store.grant_revoke_barrier().open_without_bus();
    assert_eq!(run(&call, 4).unwrap()["status"], "released");

    set_scope(&store, "header:X-Changed");
    hold_shared_use(&store);
    assert_eq!(run(&call, 5), Err(SecretError::GrantRevocationsPending));
    assert_eq!(row_state(&store, &old), (false, Some(4)));
    catch_up_shared_use(&store);
    assert_eq!(run(&call, 5), Err(SecretError::NotFound));
    assert_eq!(row_state(&store, &old), (true, Some(4)));
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.test_query("SELECT count(*) FROM secret_pending_requests", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .unwrap();
    let next = guard
        .prepare_local_fleet_permission(&store, 6, SecretPreparation::FlowSecret(&approval))
        .unwrap();
    assert_ne!(next.record_id, old.id);
    apply_prepared(&guard, &store, &next, None, 7).await;
    assert_eq!(run(&call, 8).unwrap()["location"], "header:X-Changed");
}

fn entry_call(
    approval: &crate::agent_secret::SecretFlowApproval,
    selector: EntryFlowUseSelector,
) -> EntryFlowUse {
    let UseTarget::ApiKey {
        scheme,
        port,
        host,
        path,
        ..
    } = &approval.target
    else {
        unreachable!()
    };
    EntryFlowUse {
        selector,
        flow: approval.flow.clone(),
        scheme: scheme.clone(),
        host: host.clone(),
        port: *port,
        path: path.clone(),
        query: None,
        method: "GET".into(),
    }
}

#[tokio::test]
async fn fleet_entry_target_checks_precede_drift_and_the_hold_survives_reversion() {
    let (_dir, descriptor, store) = secret_rig();
    let mut provider = *PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let host = provider.hosts[0];
    provider.hosts = Box::leak(vec![host, "x.test"].into_boxed_slice());
    let catalog = ProviderCatalog {
        api_keys: Box::leak(Box::new([provider])),
        logins: &[],
        token_keys: &[],
    };
    let mut guard = FleetRecordGuard::new(MACHINE.into());
    guard.secret_catalog_override = Some(catalog);
    store
        .create(
            provider.default_id,
            &crate::VaultRecord::new_static(
                crate::CredentialKind::ApiKey,
                "fixture",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    let mut approval = flow_call();
    let UseTarget::ApiKey {
        host: signed_host, ..
    } = &mut approval.target
    else {
        unreachable!()
    };
    *signed_host = host.into();
    let built = guard
        .prepare_local_fleet_permission(
            &store,
            1,
            SecretPreparation::FlowCredential {
                call: &approval,
                credential_id: provider.default_id,
                provider: provider.key,
            },
        )
        .unwrap();
    assert_eq!(built.destination.r#use["host"], host);
    assert_eq!(built.destination.r#use["path_prefix"], "/repos/a");
    assert!(built.destination.r#use.get("hosts").is_none());
    let (key, _) = apply_prepared(&guard, &store, &built, None, 2).await;
    let a_call = || {
        entry_call(
            &approval,
            EntryFlowUseSelector::Provider(provider.key.into()),
        )
    };
    let duplicate = crate::agent_secret::SecretFlowApproval {
        name: "other-binding".into(),
        flow: approval.flow.clone(),
        target: approval.target.clone(),
        methods: approval.methods.clone(),
    };
    // Preparation refuses a second binding for one flow and provider, but two applied
    // bindings can still meet at use (for example records accepted before that check), so
    // this one is saved without the preparation-time check.
    let second = store
        .with_fleet_record_transaction(|tx| {
            use crate::store::flow_entries::FlowProvider;
            let flow_provider = FlowProvider::by_key(catalog, provider.key).unwrap();
            let built = guard
                .build_secret_permission(
                    FLEET,
                    2,
                    vec![],
                    crate::fleet_record_guard::SecretPermissionInput::FlowCredential {
                        credential_id: provider.default_id,
                        flow: &duplicate.flow,
                        methods: &["GET".to_owned()],
                        destination: crate::fleet_record_guard::CredentialPermissionDestination {
                            host,
                            path_prefix: "/repos/a",
                            location: &flow_provider.location().unwrap(),
                        },
                    },
                )
                .unwrap();
            let pin = tx
                .current_credential_pin(provider.default_id, flow_provider, catalog, true)?
                .unwrap();
            tx.save_secret_preparation(
                &built,
                &crate::store::fleet_records::secrets::SecretPin::Credential(pin),
                &duplicate.name,
                Some(provider.key),
                Some(&duplicate.flow),
                None,
            )?;
            Ok(built)
        })
        .unwrap();
    let (other, _) = apply_prepared(&guard, &store, &second, None, 2).await;
    let by_credential = entry_call(
        &approval,
        EntryFlowUseSelector::Credential(provider.default_id.into()),
    );
    for candidate in [a_call(), by_credential] {
        assert_eq!(
            store
                .use_flow_entry_on_machine(&candidate, catalog, Some(MACHINE), || 3)
                .await,
            Err(EntryFlowError::Secret(SecretError::NotFound))
        );
    }
    let revoke = Record::Revoke(Revoke {
        id: id(93),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: Computers::Listed(vec![MACHINE.into()]),
        issued_at_ms: 3,
        cancels: vec![Cancel::Grant {
            grant_id: other.id,
            row_key: None,
            action_id: None,
        }],
    });
    let signer = self::key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let container = signed(&revoke, None, &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &container, 3, &book, &Reports::default()).await,
        applied()
    );

    let mut invalid = [a_call(), a_call(), a_call(), a_call(), a_call()];
    invalid[0].scheme = "http".into();
    invalid[1].port = 444;
    invalid[2].path.push('b');
    invalid[3].method = "POST".into();
    invalid[4].host = "x.test".into();
    for call in &invalid {
        assert_eq!(
            store
                .use_flow_entry_on_machine(call, catalog, Some(MACHINE), || 3)
                .await,
            Err(EntryFlowError::Secret(SecretError::NotFound))
        );
    }
    let mut drifted = provider;
    drifted.auth = Some(AuthDescriptor {
        header: "X-Api-Key",
        scheme: AuthScheme::Raw,
    });
    let drifted_catalog = ProviderCatalog {
        api_keys: &[drifted],
        ..catalog
    };
    assert_eq!(
        store
            .use_flow_entry_on_machine(&invalid[2], drifted_catalog, Some(MACHINE), || 3)
            .await,
        Err(EntryFlowError::Secret(SecretError::NotFound))
    );
    let absent_catalog = ProviderCatalog {
        api_keys: &[],
        ..catalog
    };
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), absent_catalog, Some(MACHINE), || 3)
            .await,
        Err(EntryFlowError::ProviderNotFlowUsable)
    );
    let unassociated = ProviderCatalog {
        api_keys: &[crate::catalog::ApiKeyProvider {
            default_id: "api:other",
            ..drifted
        }],
        ..catalog
    };
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), unassociated, Some(MACHINE), || 3)
            .await,
        Err(EntryFlowError::ProviderNotFlowUsable)
    );
    let test_update = |sql| {
        assert_eq!(
            store
                .with_fleet_record_transaction(|tx| tx.test_execute(sql, [provider.default_id]))
                .unwrap(),
            1
        );
    };
    test_update("UPDATE credentials SET state='needs_reauth' WHERE credential_id=?1");
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), drifted_catalog, Some(MACHINE), || 3)
            .await,
        Err(EntryFlowError::CredentialUnavailable)
    );
    test_update("UPDATE credentials SET state='active' WHERE credential_id=?1");
    let incarnation: String = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT incarnation FROM credentials WHERE credential_id=?1",
                [provider.default_id],
                |r| r.get(0),
            )
        })
        .unwrap();
    test_update("UPDATE credentials SET incarnation='ffffffffffffffffffffffffffffffff' WHERE credential_id=?1");
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), drifted_catalog, Some(MACHINE), || 3)
            .await,
        Err(EntryFlowError::CredentialReplaced)
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE credentials SET incarnation=?2 WHERE credential_id=?1",
                params![provider.default_id, incarnation],
            )
        })
        .unwrap();
    assert_eq!(row_state(&store, &key), (false, None));
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), catalog, Some(MACHINE), || 4)
            .await
            .unwrap()["status"],
        "released"
    );
    assert_eq!(
        store
            .use_flow_entry_on_machine(&a_call(), drifted_catalog, Some(MACHINE), || 5)
            .await,
        Err(EntryFlowError::ProviderNotFlowUsable)
    );
    assert_eq!(row_state(&store, &key), (true, Some(4)));
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer,
        applied()
    );
    let store = restart(store, &descriptor);
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    let by_credential = entry_call(
        &approval,
        EntryFlowUseSelector::Credential(provider.default_id.into()),
    );
    assert_eq!(
        store
            .use_flow_entry_on_machine(&by_credential, catalog, Some(MACHINE), || 6)
            .await,
        Err(EntryFlowError::Secret(SecretError::NotFound))
    );
}

#[tokio::test]
async fn fleet_token_release_rechecks_hold_after_mint_before_commit() {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use std::sync::Arc;

    const NOW: i64 = 1_700_000_000_000;
    let (_dir, _, store) = secret_rig();
    let store = Arc::new(store);
    let provider = PROVIDER_CATALOG
        .token_key_provider("appstoreconnect")
        .unwrap();
    let pem = p256::ecdsa::SigningKey::from_slice(&[42; 32])
        .unwrap()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap();
    let fields = serde_json::to_vec(&json!({"issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":"FIXTURE001", "private_key": pem.as_str()})).unwrap();
    store
        .store_token_key_audited(
            provider.default_id,
            fields,
            &[],
            &[],
            crate::store::TokenKeyWriteMode::Create { media: None },
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();

    let mut approval = flow_call();
    let UseTarget::ApiKey { host, path, .. } = &mut approval.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    *path = "/v1/apps".into();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let built = guard
        .prepare_local_fleet_permission(
            &store,
            NOW,
            SecretPreparation::FlowCredential {
                call: &approval,
                credential_id: provider.default_id,
                provider: provider.key,
            },
        )
        .unwrap();
    let (key, _) = apply_prepared(&guard, &store, &built, None, NOW as u64 + 1).await;
    let mut call = entry_call(
        &approval,
        EntryFlowUseSelector::Credential(provider.default_id.into()),
    );
    let cached = store
        .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 2)
        .await
        .unwrap();
    assert_eq!(cached["status"], "released");

    // A different scope mints instead of taking the warm token. Publish the hold
    // after signing and before the release transaction can record a use.
    call.query = Some(crate::secret::SecretString::new("page=2".into()));
    let during_mint = Arc::clone(&store);
    store.before_token_commit(move || hold_shared_use(&during_mint));
    assert_eq!(
        store
            .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 3)
            .await,
        Err(EntryFlowError::GrantRevocationsPending)
    );
    assert_eq!(row_state(&store, &key), (false, Some(NOW + 2)));
    call.query = None;
    assert_eq!(
        store
            .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 3)
            .await,
        Err(EntryFlowError::GrantRevocationsPending)
    );
    catch_up_shared_use(&store);
    assert_eq!(
        store
            .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 4)
            .await
            .unwrap(),
        cached
    );
    call.query = Some(crate::secret::SecretString::new("page=2".into()));
    assert_eq!(
        store
            .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 4)
            .await
            .unwrap()["status"],
        "released"
    );

    call.query = Some(crate::secret::SecretString::new("page=3".into()));
    let during_mint = Arc::clone(&store);
    let held = key.id.clone();
    store.before_token_commit(move || during_mint.with_fleet_record_transaction(|tx| {
        assert_eq!(tx.test_execute("UPDATE fleet_secret_grant_use SET destination_changed = 1 WHERE grant_id = ?1", [&held])?, 1);
        Ok(())
    }).unwrap());
    assert_eq!(
        store
            .use_flow_entry_on_machine(&call, PROVIDER_CATALOG, Some(MACHINE), || NOW + 5)
            .await,
        Err(EntryFlowError::CredentialReplaced)
    );
    assert_eq!(row_state(&store, &key), (true, Some(NOW + 4)));
}

fn asked_cards(store: &EncryptedStore) -> i64 {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT (SELECT count(*) FROM secret_agent_cards)
                      + (SELECT count(*) FROM secret_filed_requests)
                      + (SELECT count(*) FROM secret_pending_requests)",
                [],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[tokio::test]
async fn a_removed_computer_releases_no_shared_secret_and_asks_for_none() {
    let (_dir, _, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                [format!("fed-computer:{MACHINE}")],
            )
        })
        .unwrap();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let scope = |kind: &str, scope_ref: &str| AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: kind.into(),
        scope_ref: scope_ref.into(),
        epoch: 1,
    };
    let (asking, working) = (scope("head", "H"), scope("worker", "W"));
    let head = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let worker = VerifiedAgentStamp::Worker {
        scope: &working,
        linked_parent: Some(&asking),
        on_behalf_of_agent: Some(AGENT),
    };
    store.record_secret_head_stamp(head).unwrap();
    let by_target = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    };
    let named = by_target.with_name("sample".into());
    let mut from_worker = by_target.with_name("sample".into());
    from_worker.scope = working.clone();
    from_worker.worker_parent = Some(asking.clone());
    let built = guard
        .prepare_local_fleet_permission(
            &store,
            1,
            SecretPreparation::Agent {
                name: "sample",
                stamp: head,
                duration: AgentPermissionDuration::Permanent { workers: true },
                request_id: "card",
                generation: 1,
            },
        )
        .unwrap();
    apply_prepared(&guard, &store, &built, Some("card"), 2).await;
    let before = asked_cards(&store);

    // The vault may be asked for a card (`Some`) or only for an answer (`None`).
    let uses = |now: i64| {
        [
            store.fleet_agent_use_for_card(MACHINE, head, &asking, &named, || now),
            store.fleet_agent_use_by_target_for_card(MACHINE, head, &asking, &by_target, || now),
            store.fleet_agent_use_for_card(MACHINE, worker, &working, &from_worker, || now),
            store.fleet_agent_use(Some(MACHINE), head, &named, || now),
        ]
    };
    let assert_released = |now| {
        for answer in uses(now) {
            assert!(matches!(answer, Ok(FleetAgentUse::Released(_))));
        }
    };
    let assert_removed = |answer: Result<FleetAgentUse, SecretUseRefusal>| {
        assert_eq!(
            answer.err(),
            Some(SecretUseRefusal::not_found(
                UseRefusalReason::ComputerRemoved
            ))
        );
    };
    assert_released(3);
    store.record_removal_from_account(true).unwrap();
    for answer in uses(4) {
        assert_removed(answer);
    }
    assert_removed(store.fleet_agent_use_fresh_card(MACHINE, head, &asking, &named, || 4));
    hold_shared_use(&store);
    for answer in uses(4) {
        assert_removed(answer);
    }
    assert_eq!(asked_cards(&store), before, "nobody is asked");

    store.record_removal_from_account(false).unwrap();
    assert!(uses(5)
        .into_iter()
        .all(|answer| !matches!(answer, Ok(FleetAgentUse::Released(_)))));
    catch_up_shared_use(&store);
    assert_released(5);
}

/// The person gives these at a card for this computer alone. They wait, too, while the
/// computer isn't in the account.
#[test]
fn a_removed_computer_uses_no_permission_for_a_day_or_one_use_until_it_returns() {
    let (dir, _, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let call = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    }
    .with_name("sample".into());
    let ask = |now| store.fleet_agent_use_for_card(MACHINE, stamp, &asking, &call, || now);
    let granted = || {
        rusqlite::Connection::open(dir.join("store.db"))
            .unwrap()
            .query_row("SELECT count(*) FROM secret_grants", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let listing = |now| store.secret_desktop_list(|| now).unwrap();
    let permission = |now| store.secret_permissions_list(Some(AGENT), now).unwrap();
    for (duration, left) in [("session", 1), ("once", 0)] {
        store
            .record_confirmed_account("fixture-account-alpha")
            .unwrap();
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute("DELETE FROM secret_grants", [])?;
                tx.test_execute(
                    "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                         scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                         envelope_sha256, agent_id, session_epoch, settlement_destination, covered)
                     VALUES ('here', 'sample', ?1, 'reserved:prefrontal', 'head', 'H', 'scope',
                             ?4, 100, 1, 'digest', ?2, 1, ?3,
                             (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation = ?1))",
                    params![
                        SECRET_INC,
                        AGENT,
                        SecretScope::ApiKey {
                            host: "x.test".into(),
                            path_prefix: Some("/repos/a".into()),
                            location: ORIGINAL.into(),
                        }
                        .use_fields()
                        .to_string(),
                        duration,
                    ],
                )
            })
            .unwrap();
        if duration == "session" {
            assert!(matches!(ask(40), Ok(FleetAgentUse::Released(_))));
            hold_shared_use(&store);
            assert!(matches!(ask(41), Ok(FleetAgentUse::Released(_))));
            catch_up_shared_use(&store);
        }
        store.record_removal_from_account(true).unwrap();
        assert_eq!(
            ask(50).err(),
            Some(SecretUseRefusal::not_found(
                UseRefusalReason::ComputerRemoved
            )),
            "{duration}"
        );
        assert_eq!(granted(), 1, "{duration}: nothing is deleted or used up");
        assert_eq!(
            listing(50)["secrets"][0]["fleet_grants"][0]["state"],
            "held"
        );
        assert_eq!(
            permission(50)["grants"][0]["problem"]["reason"],
            "computer_removed"
        );
        assert!(!store.fleet_adopt(FLEET).unwrap().adopted);
        store
            .record_confirmed_account("fixture-account-beta")
            .unwrap();
        store.record_removal_from_account(false).unwrap();
        assert_eq!(
            listing(59)["secrets"][0]["fleet_grants"][0]["state"],
            "live"
        );
        assert!(permission(59)["grants"][0].get("problem").is_none());
        assert!(
            matches!(ask(60), Ok(FleetAgentUse::Released(_))),
            "{duration}"
        );
        assert_eq!(granted(), left, "{duration}");
        if duration == "session" {
            store.record_removal_from_account(true).unwrap();
            assert_eq!(permission(99)["grants"][0]["expires_at_ms"], 100);
            assert_eq!(permission(100)["grants"], json!([]));
            store.record_removal_from_account(false).unwrap();
            assert_eq!(listing(101)["secrets"][0]["fleet_grants"], json!([]));
            assert_eq!(granted(), 0, "removal did not extend the approval");
        }
    }
}

pub(super) fn ask_for_sample(
    store: &EncryptedStore,
    now: i64,
) -> Result<FleetAgentUse, SecretUseRefusal> {
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let call = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    }
    .with_name("sample".into());
    store.fleet_agent_use_for_card(MACHINE, stamp, &asking, &call, || now)
}

#[test]
fn a_card_saved_before_the_removal_is_sent_only_after_the_return() {
    let (_dir, _, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                [format!("fed-computer:{MACHINE}")],
            )
        })
        .unwrap();
    let ask = |now| ask_for_sample(&store, now);
    let Ok(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = ask(3)
    else {
        panic!("expected a card")
    };
    let claim = |now, feed_read| {
        store
            .claim_agent_card_filing(&card.request_id, now, feed_read, false)
            .unwrap()
    };
    store.record_removal_from_account(true).unwrap();
    assert!(claim(4, true).is_none());
    assert_eq!(
        ask(4).err(),
        Some(SecretUseRefusal::not_found(
            UseRefusalReason::ComputerRemoved
        )),
        "the open card would not help either"
    );
    store.record_removal_from_account(false).unwrap();
    assert!(claim(5, false).is_some_and(|attempt| !attempt.retry));
    // Approvals may already show a card whose filing reply was lost, so it is followed.
    store.record_removal_from_account(true).unwrap();
    assert!(claim(6, true).is_some_and(|attempt| attempt.retry));
}

#[tokio::test]
async fn waiting_fleet_card_does_not_release_or_get_replaced_during_a_hold() {
    use crate::store::{FleetAgentUseAttempt, FleetCardMode};

    let (_dir, _, store) = secret_rig();
    set_scope(&store, ORIGINAL);
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                [format!("fed-computer:{MACHINE}")],
            )
        })
        .unwrap();
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(AGENT),
    };
    let call = SecretUseByTarget {
        sender: SecretSender::Aft,
        scope: asking.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: flow_call().target,
    }
    .with_name("sample".into());
    let Ok(FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = ask_for_sample(&store, 1)
    else {
        panic!("expected a card before the hold");
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    let built = guard
        .prepare_local_fleet_permission(
            &store,
            2,
            SecretPreparation::Agent {
                name: &call.name,
                stamp,
                duration: AgentPermissionDuration::Permanent { workers: false },
                request_id: &card.request_id,
                generation: 1,
            },
        )
        .unwrap();

    let before = asked_cards(&store);
    hold_shared_use(&store);
    let paused = Some(SecretError::GrantRevocationsPending.into());
    let assert_same_card = |r| {
        assert!(matches!(r,
            Ok(FleetAgentUse::ApprovalRequired {card: Some(candidate), ..}) if candidate == card
        ))
    };
    assert_same_card(ask_for_sample(&store, 3));
    assert_same_card(store.fleet_agent_use_fresh_card(MACHINE, stamp, &asking, &call, || 3));
    assert_eq!(asked_cards(&store), before);

    let (key, _) = apply_prepared(&guard, &store, &built, Some(&card.request_id), 4).await;
    // The head question has been answered, but its shared permission still cannot serve.
    let Ok(FleetAgentUse::ApprovalRequired {
        card: Some(local), ..
    }) = ask_for_sample(&store, 5)
    else {
        panic!("expected a local question after the head's answer was applied");
    };
    assert_ne!(local.request_id, card.request_id);
    assert!(
        store
            .with_fleet_record_transaction(|tx| tx.test_query(
                "SELECT active FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| r.get::<_, bool>(0),
            ))
            .unwrap(),
        "asking locally does not close the head card"
    );
    let attempt = |fresh, now| {
        store.fleet_agent_use_with_card_mode(
            MACHINE,
            stamp,
            &asking,
            &call,
            fresh,
            FleetCardMode::Old,
            || now,
        )
    };
    assert!(matches!(
        attempt(false, 5),
        Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired { card: Some(found), .. }))
            if found == local
    ));
    assert_eq!(row_state(&store, &key), (false, None));
    assert_eq!(asked_cards(&store), before + 2);
    catch_up_shared_use(&store);
    assert!(matches!(
        ask_for_sample(&store, 6),
        Ok(FleetAgentUse::Released(_))
    ));
    assert_eq!(row_state(&store, &key), (false, Some(6)));
    store.grant_revoke_barrier().arm();
    assert_eq!(attempt(false, 7).err(), paused);
    assert!(matches!(
        attempt(true, 7),
        Ok(FleetAgentUseAttempt::Done(
            FleetAgentUse::ApprovalRequired { .. }
        ))
    ));
}

#[tokio::test]
async fn a_removed_computer_gives_an_automation_neither_a_secret_nor_a_saved_key() {
    let (_dir, _, store) = secret_rig();
    set_scope(&store, "header:X-Api-Key");
    let guard = FleetRecordGuard::new(MACHINE.into());
    let named = flow_call();
    let provider = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    store
        .create(
            provider.default_id,
            &crate::VaultRecord::new_static(
                crate::CredentialKind::ApiKey,
                "fixture",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    let mut saved = flow_call();
    saved.name = "saved-key".into();
    let UseTarget::ApiKey { host, .. } = &mut saved.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    let prepare_both = |now| {
        [
            guard.prepare_local_fleet_permission(
                &store,
                now,
                SecretPreparation::FlowSecret(&named),
            ),
            guard.prepare_local_fleet_permission(
                &store,
                now,
                SecretPreparation::FlowCredential {
                    call: &saved,
                    credential_id: provider.default_id,
                    provider: provider.key,
                },
            ),
        ]
    };
    store.record_removal_from_account(true).unwrap();
    for refused in prepare_both(1) {
        assert_eq!(
            refused.err(),
            Some(EntryFlowError::Secret(SecretError::InvalidParams))
        );
    }
    store.record_removal_from_account(false).unwrap();
    for built in prepare_both(1) {
        apply_prepared(&guard, &store, &built.unwrap(), None, 2).await;
    }

    let secret_use = SecretFlowUse {
        name: named.name.clone(),
        flow: named.flow.clone(),
        target: named.target.clone(),
        method: Some("GET".into()),
    };
    let entry_use = entry_call(&saved, EntryFlowUseSelector::Provider(provider.key.into()));
    let assert_waits = async |now| {
        assert_eq!(
            store
                .secret_flow_use_on_machine(&secret_use, Some(MACHINE), || now)
                .err(),
            Some(SecretError::GrantRevocationsPending),
        );
        assert_eq!(
            store
                .use_flow_entry_on_machine(&entry_use, PROVIDER_CATALOG, Some(MACHINE), || now)
                .await,
            Err(EntryFlowError::GrantRevocationsPending),
        );
    };
    assert_waits(3).await;
    catch_up_shared_use(&store);
    for (removed, now) in [(false, 3), (true, 4), (false, 5)] {
        store.record_removal_from_account(removed).unwrap();
        if now == 5 {
            assert_waits(now).await;
            catch_up_shared_use(&store);
        }
        let secret = store
            .secret_flow_use_on_machine(&secret_use, Some(MACHINE), || now)
            .map(|outcome| outcome.reply["status"].clone());
        let entry = store
            .use_flow_entry_on_machine(&entry_use, PROVIDER_CATALOG, Some(MACHINE), || now)
            .await
            .map(|reply| reply["status"].clone());
        if removed {
            assert_eq!(secret, Err(SecretError::NotFound));
            assert_eq!(entry, Err(EntryFlowError::Secret(SecretError::NotFound)));
        } else {
            assert_eq!(secret, Ok(json!("released")), "secret use at {now}");
            assert_eq!(entry, Ok(json!("released")), "saved-key use at {now}");
        }
    }

    hold_shared_use(&store);
    assert_waits(6).await;
    catch_up_shared_use(&store);
    assert_eq!(
        store
            .secret_flow_use_on_machine(&secret_use, Some(MACHINE), || 7)
            .unwrap()
            .reply["status"],
        "released"
    );
    assert_eq!(
        store
            .use_flow_entry_on_machine(&entry_use, PROVIDER_CATALOG, Some(MACHINE), || 7)
            .await
            .unwrap()["status"],
        "released"
    );
}
