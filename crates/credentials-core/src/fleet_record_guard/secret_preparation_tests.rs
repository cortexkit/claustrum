use super::*;
use crate::agent_secret::{AskingScope, FlowIdentity, SecretError, SecretFlowApproval, UseTarget};
use crate::store::flow_entries::EntryFlowError;

fn head_scope() -> AskingScope {
    AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "head-scope".into(),
        epoch: 1,
    }
}

#[test]
fn direct_fleet_preparation_refuses_a_query_destination() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut call = flow_call();
    let UseTarget::ApiKey { query, .. } = &mut call.target else {
        unreachable!()
    };
    *query = Some("view=latest".to_owned().into());
    assert!(matches!(
        guard.prepare_flow_install_grant(&store, 1, SecretPreparation::FlowSecret(&call)),
        Err(EntryFlowError::Secret(SecretError::InvalidParams))
    ));
    store
        .with_fleet_record_transaction(|tx| {
            assert!(tx
                .previous_flow_preparation(&call.flow.install_id, &call.name)?
                .is_none());
            Ok(())
        })
        .unwrap();

    assert!(guard
        .prepare_flow_install_grant(&store, 1, SecretPreparation::FlowSecret(&flow_call()))
        .is_ok());
}

pub(super) fn flow_call() -> SecretFlowApproval {
    let subject = secret_input(1).rows.remove(0).subject;
    let destination = subject.destination.unwrap().r#use;
    SecretFlowApproval {
        name: subject.id,
        flow: FlowIdentity {
            flow_id: "release-flow".into(),
            install_id: "install-one".into(),
            version: 1,
            code_hash: "f".repeat(64),
        },
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            port: 443,
            query: None,
            host: destination["host"].as_str().unwrap().into(),
            path: destination["path_prefix"].as_str().unwrap().into(),
        },
        methods: Some(vec!["GET".into()]),
    }
}

pub(super) fn saved_key_call() -> (SecretFlowApproval, crate::catalog::ApiKeyProvider) {
    let provider = *crate::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap();
    let mut call = flow_call();
    let UseTarget::ApiKey { host, .. } = &mut call.target else {
        unreachable!()
    };
    *host = provider.hosts[0].into();
    (call, provider)
}

pub(super) fn saved_key(bytes: &[u8]) -> crate::VaultRecord {
    crate::VaultRecord::new_static(
        crate::CredentialKind::ApiKey,
        "operator",
        bytes.to_vec(),
        None,
    )
}

pub(super) fn signed_preparation(
    built: &BuiltSecretPermission,
    signer: &SigningKey,
) -> (RecordKey, Vec<u8>) {
    let record = Record::decode(&built.record_bytes).unwrap();
    (
        record_key(&record),
        signed(&record, Some(&built.payload_bytes), &device(signer), signer),
    )
}

pub(super) fn assert_preparation_state(
    store: &EncryptedStore,
    built: &BuiltSecretPermission,
    flow: Option<&SecretFlowApproval>,
    now: u64,
    active: bool,
) {
    let key = RecordKey {
        id: built.record_id.clone(),
        digest: built.record_digest.clone(),
    };
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.test_preparation_active(&key.id)?,
                active,
                "persisted preparation active bit"
            );
            assert_eq!(
                tx.prepared_secret(
                    &key,
                    &built.record_bytes,
                    &built.payload_digest,
                    &built.payload_bytes,
                    now,
                    false
                )?
                .is_some(),
                active,
                "exact preparation lookup"
            );
            if let Some(call) = flow {
                let previous = tx.previous_flow_preparation(&call.flow.install_id, &call.name)?;
                assert_eq!(
                    previous.map(|(_, record)| record.record_id),
                    active.then(|| key.id.clone()),
                    "flow repeat-request lookup"
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn flow_install_status_ends_a_pending_preparation_when_its_key_is_quarantined() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let call = flow_call();
    let prepared = guard
        .prepare_secret_permission(&store, 1, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let status = || {
        let flow = &call.flow;
        store
            .flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || 2)
            .unwrap()
    };
    assert_eq!(status()["items"][0]["state"], "pending");

    // A failed read can quarantine the key without cancelling a preparation for it.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE agent_secrets SET state='corrupt' WHERE name=?1",
                [&call.name],
            )?;
            assert!(tx.test_preparation_active(&prepared.record_id)?);
            Ok(())
        })
        .unwrap();
    let ended = status();
    assert_eq!(ended["items"][0]["record_id"], prepared.record_id);
    assert_eq!(ended["items"][0]["state"], "ended");
}

#[tokio::test]
async fn flow_preparation_survives_restart_replaces_only_its_binding_and_can_be_cancelled() {
    let (dir, descriptor, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut call = flow_call();
    let first = guard
        .prepare_secret_permission(&store, 1, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let store = restart(store, &descriptor);
    let repeated = guard
        .prepare_secret_permission(&store, 2, SecretPreparation::FlowSecret(&call))
        .unwrap();
    assert_eq!(first.record_bytes, repeated.record_bytes);
    assert_eq!(first.payload_bytes, repeated.payload_bytes);
    let (first_key, bytes) = signed_preparation(&first, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
    let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let install = || {
        db.query_row(
        "SELECT issued_at_ms, accepted_at_ms, provenance FROM fleet_accepted_grants WHERE grant_id = ?1",
        [&first_key.id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
    ).unwrap()
    };
    assert_eq!(install(), (1, 2, "card".into()));
    assert_eq!(
        deliver(&guard, &store, &bytes, 3, &book, &reports).await,
        applied()
    );
    assert_eq!(install(), (1, 2, "card".into()));

    call.flow.version = 2;
    let second = guard
        .prepare_secret_permission(&store, 3, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&second.payload_bytes).unwrap();
    assert_eq!(payload["replaces"], json!([first_key.id]));
    let (second_key, bytes) = signed_preparation(&second, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 4, &book, &reports).await,
        applied()
    );
    assert_eq!(
        store
            .fleet_held_record(&first_key)
            .unwrap()
            .unwrap()
            .answer
            .state,
        ResultState::Superseded
    );

    call.flow.version = 3;
    let third = guard
        .prepare_secret_permission(&store, 5, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let (third_key, bytes) = signed_preparation(&third, &signer);
    let empty = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    assert_answer(
        deliver(&guard, &store, &bytes, 6, &empty, &reports).await,
        ResultState::Waiting,
        "signer_unknown",
    );
    store
        .revoke_flow_grants(&call.flow.install_id, Some(3))
        .unwrap();
    let store = restart(store, &descriptor);
    recheck(&guard, &store, 7, vec![]).await;
    assert_answer(
        store.fleet_held_record(&third_key).unwrap().unwrap().answer,
        ResultState::Waiting,
        "signer_unknown",
    );
    recheck(&guard, &store, 8, book.keys.clone()).await;
    assert_answer(
        store.fleet_held_record(&third_key).unwrap().unwrap().answer,
        ResultState::Refused,
        "not_prepared",
    );
    assert_eq!(
        store
            .fleet_held_record(&second_key)
            .unwrap()
            .unwrap()
            .answer,
        applied()
    );
}

#[tokio::test]
async fn prepared_and_accepted_incarnations_do_not_follow_delete_and_recreate() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut call = flow_call();
    let original = guard
        .prepare_secret_permission(&store, 1, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let (key, bytes) = signed_preparation(&original, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
    let row_key = store
        .with_fleet_record_transaction(|tx| {
            Ok(tx.accepted_grants(FLEET)?[0].rows[0].row_key.clone())
        })
        .unwrap();
    assert!(store
        .with_fleet_record_transaction(|tx| guard.fleet_secret_use_state(tx, &key, &row_key, 2))
        .unwrap()
        .is_some());

    call.flow.version += 1;
    let outstanding = guard
        .prepare_secret_permission(&store, 3, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let agent = guard
        .prepare_secret_permission(
            &store,
            3,
            SecretPreparation::Agent {
                name: &call.name,
                stamp: VerifiedAgentStamp::Head {
                    scope: &head_scope(),
                    agent_id: Some(AGENT),
                },
                duration: AgentPermissionDuration::Hour,
                request_id: "old-incarnation",
                generation: 1,
            },
        )
        .unwrap();
    assert_preparation_state(&store, &outstanding, Some(&call), 3, true);
    assert_preparation_state(&store, &agent, None, 3, true);
    let (_, bytes) = signed_preparation(&outstanding, &signer);
    store
        .secret_operator_delete_audited(&call.name, "operator")
        .unwrap();
    crate::test_support::secret_page::agent_secret(
        &store,
        &call.name,
        "00000000000000000000000000000002",
        &crate::agent_secret::SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some("/repos/a".into()),
            location: "header:X-Api-Key".into(),
        },
    );
    assert_preparation_state(&store, &outstanding, Some(&call), 4, false);
    assert_preparation_state(&store, &agent, None, 4, false);
    let repeated = guard
        .prepare_secret_permission(&store, 4, SecretPreparation::FlowSecret(&call))
        .unwrap();
    assert_ne!(repeated.record_id, outstanding.record_id);
    assert_preparation_state(&store, &repeated, Some(&call), 4, true);
    assert_answer(
        deliver(&guard, &store, &bytes, 4, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert!(store
        .with_fleet_record_transaction(|tx| guard.fleet_secret_use_state(tx, &key, &row_key, 4))
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn recheck_remembers_destination_drift_after_it_reverts() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut call = flow_call();
    let original = guard
        .prepare_secret_permission(&store, 1, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let (old_key, bytes) = signed_preparation(&original, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
    let row_key = store
        .with_fleet_record_transaction(|tx| {
            Ok(tx.accepted_grants(FLEET)?[0].rows[0].row_key.clone())
        })
        .unwrap();

    call.flow.version += 1;
    let held = guard
        .prepare_secret_permission(&store, 3, SecretPreparation::FlowSecret(&call))
        .unwrap();
    let (held_key, held_bytes) = signed_preparation(&held, &signer);
    let empty = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    assert_answer(
        deliver(&guard, &store, &held_bytes, 4, &empty, &reports).await,
        ResultState::Waiting,
        "signer_unknown",
    );
    let location = |location| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE agent_secrets SET location = ?1 WHERE name = ?2",
                    params![location, call.name],
                )
            })
            .unwrap()
    };
    location("header:X-Other-Key");
    recheck(&guard, &store, 5, vec![]).await;
    assert_answer(
        store.fleet_held_record(&held_key).unwrap().unwrap().answer,
        ResultState::Waiting,
        "signer_unknown",
    );
    location("header:X-Api-Key");
    assert_answer(
        deliver(&guard, &store, &held_bytes, 6, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert!(store
        .with_fleet_record_transaction(|tx| guard.fleet_secret_use_state(tx, &old_key, &row_key, 6))
        .unwrap()
        .is_none());
    assert_eq!(
        store.fleet_held_record(&old_key).unwrap().unwrap().answer,
        applied()
    );
}

#[tokio::test]
async fn new_agent_generation_and_exact_answer_deactivate_older_and_sibling_records() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let prepare = |request_id, generation, duration| {
        guard
            .prepare_secret_permission(
                &store,
                1,
                SecretPreparation::Agent {
                    name: "sample",
                    stamp: VerifiedAgentStamp::Head {
                        scope: &head_scope(),
                        agent_id: Some(AGENT),
                    },
                    duration,
                    request_id,
                    generation,
                },
            )
            .unwrap()
    };
    let old = prepare("old", 1, AgentPermissionDuration::Hour);
    let (old_key, old_bytes) = signed_preparation(&old, &signer);
    assert_answer(
        deliver(&guard, &store, &old_bytes, 2, &book, &reports).await,
        ResultState::Waiting,
        "answer_pending",
    );
    let hour = prepare("new", 2, AgentPermissionDuration::Hour);
    let permanent = prepare(
        "new",
        2,
        AgentPermissionDuration::Permanent { workers: true },
    );
    let (permanent_key, permanent_bytes) = signed_preparation(&permanent, &signer);
    assert_answer(
        deliver(&guard, &store, &permanent_bytes, 2, &book, &reports).await,
        ResultState::Waiting,
        "answer_pending",
    );
    let (_, hour_bytes) = signed_preparation(&hour, &signer);
    pending_answer(&store, "new", &hour_bytes);
    assert_eq!(
        deliver(&guard, &store, &hour_bytes, 3, &book, &reports).await,
        applied()
    );
    recheck(&guard, &store, 4, book.keys.clone()).await;
    for key in [old_key, permanent_key] {
        assert_answer(
            store.fleet_held_record(&key).unwrap().unwrap().answer,
            ResultState::Refused,
            "not_prepared",
        );
    }
}

#[tokio::test]
async fn credential_replacement_checks_the_fingerprint_as_well_as_the_incarnation() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (mut call, provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"first-fixture"))
        .unwrap();
    let prepare = |call: &SecretFlowApproval| {
        guard
            .prepare_secret_permission(
                &store,
                1,
                SecretPreparation::FlowCredential {
                    call,
                    credential_id: provider.default_id,
                    provider: provider.key,
                },
            )
            .unwrap()
    };
    let original = prepare(&call);
    let (old_key, bytes) = signed_preparation(&original, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );
    let row_key = store
        .with_fleet_record_transaction(|tx| {
            Ok(tx.accepted_grants(FLEET)?[0].rows[0].row_key.clone())
        })
        .unwrap();

    call.flow.version += 1;
    let (_, bytes) = signed_preparation(&prepare(&call), &signer);
    store.replace_envelope_for_test(provider.default_id, saved_key(b"different-fixture"));
    assert_answer(
        deliver(&guard, &store, &bytes, 3, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert!(store
        .with_fleet_record_transaction(|tx| guard.fleet_secret_use_state(tx, &old_key, &row_key, 3))
        .unwrap()
        .is_none());
}

#[test]
fn replacing_credential_clears_preparation_before_the_next_request() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (call, provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"first-fixture"))
        .unwrap();
    let prepare = |now| {
        guard
            .prepare_secret_permission(
                &store,
                now,
                SecretPreparation::FlowCredential {
                    call: &call,
                    credential_id: provider.default_id,
                    provider: provider.key,
                },
            )
            .unwrap()
    };
    let original = prepare(1);
    assert_preparation_state(&store, &original, Some(&call), 1, true);

    store
        .overwrite_unconditional_audited(
            provider.default_id,
            &saved_key(b"different-fixture"),
            crate::audit::AuditCtx::admin(crate::AuditOp::Overwrite),
        )
        .unwrap();
    assert_preparation_state(&store, &original, Some(&call), 2, false);
    let repeated = prepare(2);
    assert_ne!(repeated.record_id, original.record_id);
    assert_preparation_state(&store, &repeated, Some(&call), 2, true);
}

#[tokio::test]
async fn provider_location_drift_invalidates_before_any_container_arrives() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (call, mut provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"fixture"))
        .unwrap();
    let built = guard
        .prepare_secret_permission(
            &store,
            1,
            SecretPreparation::FlowCredential {
                call: &call,
                credential_id: provider.default_id,
                provider: provider.key,
            },
        )
        .unwrap();

    provider.auth = Some(crate::catalog::AuthDescriptor {
        header: "X-Api-Key",
        scheme: crate::catalog::AuthScheme::Raw,
    });
    let mut drifted = FleetRecordGuard::new(MACHINE.into());
    drifted.secret_catalog_override = Some(crate::catalog::ProviderCatalog {
        api_keys: Box::leak(Box::new([provider])),
        logins: &[],
        token_keys: &[],
    });
    recheck(&drifted, &store, 2, vec![]).await;
    let (_, bytes) = signed_preparation(&built, &signer);
    assert_answer(
        deliver(&guard, &store, &bytes, 3, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
}

#[tokio::test]
async fn committed_connection_invalidates_the_preparation_with_the_same_binding_name() {
    use crate::agent_secret::{ApprovalEnvelope, ApprovalItem, USE_ENVELOPE_TAG};
    use crate::audit::AuditCtx;
    use crate::store::{DesktopApprovalCheck, DesktopApprovalOp, EntryApprovalSelector};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let (_dir, _, store) = secret_rig();
    store
        .set_federation_self_member_audited(
            "fed-computer:00000000000000000000000000000011",
            AuditCtx::admin(crate::AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(
            true,
            AuditCtx::admin(crate::AuditOp::SecretDesktopConfirmSet),
        )
        .unwrap();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let call = flow_call();
    let prepared = guard
        .prepare_secret_permission(&store, 1, SecretPreparation::FlowSecret(&call))
        .unwrap();
    assert_preparation_state(&store, &prepared, Some(&call), 1, true);
    let (_, bytes) = signed_preparation(&prepared, &signer);

    let (connection, provider) = saved_key_call();
    let selector = EntryApprovalSelector::Provider {
        provider: provider.key.into(),
        connect_ref: Some("fixture-connection".into()),
    };
    let file =
        || store.request_entry_flow_approval(&connection, &selector, guard.secret_catalog(), || 2);
    // While the preparation holds the binding name, a connection request is refused.
    assert_eq!(
        file(),
        Err(crate::store::flow_entries::EntryFlowError::GrantConflict)
    );
    // A preparation that appears between the filing and the commit is retired by the commit.
    let set_active = |active: bool| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE secret_prepared_records SET active = ?2 WHERE record_id = ?1",
                    params![prepared.record_id, active],
                )
            })
            .unwrap()
    };
    set_active(false);
    let legacy = file().unwrap();
    set_active(true);
    assert_preparation_state(&store, &prepared, Some(&call), 2, true);
    let statement = URL_SAFE_NO_PAD
        .decode(legacy["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items: vec![ApprovalItem {
            request_id: legacy["request_id"].as_str().unwrap().into(),
            statement_sha256: crate::store::sha256_hex_of_bytes(&statement),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: "00000000000000000000000000000011".into(),
        issued_at_ms: 3,
    };
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            3,
        )
        .unwrap()
    else {
        panic!("expected a connection approval")
    };
    let response = store.commit_desktop_approval(plan, || 3).unwrap();
    assert_eq!(response["results"][0]["outcome"], "granted");
    assert_preparation_state(&store, &prepared, Some(&call), 4, false);
    assert_answer(
        deliver(&guard, &store, &bytes, 4, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
}
