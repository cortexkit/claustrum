//! Automation grant bindings, keyed by (`install_id`, manifest entry `name`): one active
//! preparation per binding, `replaces` naming the binding's applied record, upgrades that move
//! one binding at a time, and the fences that keep one source per binding and selector.

use super::secret_preparation_tests::{
    assert_preparation_state, flow_call, saved_key, saved_key_call, signed_preparation,
};
use super::*;
use crate::agent_secret::{SecretError, SecretFlowApproval};
use crate::store::flow_entries::EntryFlowError;
use crate::store::EntryApprovalSelector;

const DAY: i64 = crate::fleet_record_guard::SECRET_GRANT_DELIVER_WINDOW_MS;
const OTHER_INC: &str = "00000000000000000000000000000002";

fn signer_book(signer: &SigningKey) -> Book<'static> {
    Book {
        keys: vec![public(signer, None)],
        calls: Box::leak(Box::new(Cell::new(0))),
    }
}

fn versioned(mut call: SecretFlowApproval, name: &str, version: u64) -> SecretFlowApproval {
    call.name = name.into();
    call.flow.version = version;
    call
}

/// A second agent secret with the same destination as `sample`.
fn seed_other_secret(store: &EncryptedStore) {
    put_secret(store, "other", OTHER_INC, "/repos/a");
}

fn put_secret(store: &EncryptedStore, name: &str, incarnation: &str, path: &str) {
    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "INSERT INTO agent_secrets
         (name, kind, incarnation, state, host, path_prefix, location, record_version, key_id, envelope, created_at_ms)
         VALUES (?1, 'agent_api_key', ?2, 'active', 'x.test', ?3, 'header:X-Api-Key', 1, 'test', x'00', 1)",
        params![name, incarnation, path],
    )).unwrap();
}

fn replaces(built: &BuiltSecretPermission) -> Vec<Value> {
    let payload: Value = serde_json::from_slice(&built.payload_bytes).unwrap();
    payload["replaces"].as_array().cloned().unwrap_or_default()
}

fn state(store: &EncryptedStore, key: &RecordKey) -> RecordAnswer {
    store.fleet_held_record(key).unwrap().unwrap().answer
}

/// The accepted records whose rows the flow `call` names could use at `now`.
fn serving(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    now: u64,
) -> Vec<String> {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(guard
                .fleet_secret_use_candidates(tx, now, |_, row| {
                    crate::fleet_record_guard::fleet_flow_holder_matches(row, &call.flow, MACHINE)
                })?
                .into_iter()
                .filter(|candidate| candidate.binding_name == call.name)
                .map(|candidate| candidate.key.id)
                .collect())
        })
        .unwrap()
}

fn prepare_secret(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    now: i64,
) -> Result<BuiltSecretPermission, EntryFlowError> {
    guard.prepare_secret_permission(store, now, SecretPreparation::FlowSecret(call))
}

fn prepare_key(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    provider: &crate::catalog::ApiKeyProvider,
    now: i64,
) -> Result<BuiltSecretPermission, EntryFlowError> {
    guard.prepare_secret_permission(
        store,
        now,
        SecretPreparation::FlowCredential {
            call,
            credential_id: provider.default_id,
            provider: provider.key,
        },
    )
}

async fn apply(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    built: &BuiltSecretPermission,
    signer: &SigningKey,
    now: u64,
) -> RecordKey {
    let (key, bytes) = signed_preparation(built, signer);
    assert_eq!(
        deliver(
            guard,
            store,
            &bytes,
            now,
            &signer_book(signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    key
}

#[tokio::test]
async fn a_two_key_upgrade_moves_each_binding_alone_and_a_late_record_leaves_version_seven() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    seed_other_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let sample7 = versioned(flow_call(), "sample", 7);
    let other7 = versioned(flow_call(), "other", 7);
    let sample8 = versioned(flow_call(), "sample", 8);
    let other8 = versioned(flow_call(), "other", 8);

    let a7 = prepare_secret(&guard, &store, &sample7, 1).unwrap();
    let b7 = prepare_secret(&guard, &store, &other7, 1).unwrap();
    // One active preparation per binding: the two entries of one install do not collide.
    assert_preparation_state(&store, &a7, Some(&sample7), 1, true);
    assert_preparation_state(&store, &b7, Some(&other7), 1, true);
    let a7_key = apply(&guard, &store, &a7, &signer, 2).await;
    let b7_key = apply(&guard, &store, &b7, &signer, 2).await;
    assert!(
        serving(&guard, &store, &sample8, 2).is_empty(),
        "version 7 covers only itself"
    );

    // Each version-8 record names only its own binding's version-7 record.
    let a8_late = prepare_secret(&guard, &store, &sample8, 3).unwrap();
    assert_eq!(replaces(&a8_late), [json!(a7_key.id)]);
    let late = u64::try_from(3 + DAY + 1).unwrap();
    let (a8_late_key, bytes) = signed_preparation(&a8_late, &signer);
    let answer = deliver(
        &guard,
        &store,
        &bytes,
        late,
        &signer_book(&signer),
        &Reports::default(),
    )
    .await;
    assert_ne!(answer, applied());
    assert_no_effect(&store, &Record::decode(&a8_late.record_bytes).unwrap());
    assert_eq!(state(&store, &a7_key), applied());
    assert_eq!(
        serving(&guard, &store, &sample7, late),
        std::slice::from_ref(&a7_key.id)
    );
    assert_ne!(state(&store, &a8_late_key), applied());

    // Only the `sample` entry moves to version 8; `other` was dropped from the manifest.
    let now = i64::try_from(late).unwrap();
    let a8 = prepare_secret(&guard, &store, &sample8, now).unwrap();
    assert_ne!(a8.record_id, a8_late.record_id);
    assert_eq!(replaces(&a8), [json!(a7_key.id)]);
    let a8_key = apply(&guard, &store, &a8, &signer, late + 1).await;
    assert_eq!(state(&store, &a7_key).state, ResultState::Superseded);
    assert_eq!(state(&store, &b7_key), applied());
    assert_eq!(serving(&guard, &store, &sample8, late + 1), [a8_key.id]);
    assert!(serving(&guard, &store, &sample7, late + 1).is_empty());
    assert_eq!(serving(&guard, &store, &other7, late + 1), [b7_key.id]);
    assert!(serving(&guard, &store, &other8, late + 1).is_empty());
}

#[tokio::test]
async fn replaces_must_name_the_applied_record_and_lower_versions_change_nothing() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let reports = Reports::default();
    let v7 = versioned(flow_call(), "sample", 7);
    let a7_key = apply(
        &guard,
        &store,
        &prepare_secret(&guard, &store, &v7, 1).unwrap(),
        &signer,
        2,
    )
    .await;

    // Preparations made outside the binding rules: one names nothing while version 7 is
    // applied, the other names a record that is not the binding's.
    for named in [vec![], vec![id(99)]] {
        let built = guard
            .build_secret_permission(
                FLEET,
                3,
                named,
                SecretPermissionInput::FlowSecret {
                    name: "sample",
                    flow: &versioned(flow_call(), "sample", 8).flow,
                    destination: &store
                        .with_fleet_record_transaction(|tx| tx.current_secret_scope("sample"))
                        .unwrap()
                        .unwrap()
                        .1,
                    methods: Some(&["GET".to_owned()][..]),
                },
            )
            .unwrap();
        store
            .with_fleet_record_transaction(|tx| {
                tx.save_secret_preparation(
                    &built,
                    &crate::store::fleet_records::secrets::SecretPin::Secret(SECRET_INC.into()),
                    "sample",
                    None,
                    Some(&versioned(flow_call(), "sample", 8).flow),
                    None,
                )
            })
            .unwrap();
        let (_, bytes) = signed_preparation(&built, &signer);
        assert_answer(
            deliver(&guard, &store, &bytes, 4, &book, &reports).await,
            ResultState::Refused,
            "not_prepared",
        );
        assert_eq!(state(&store, &a7_key), applied());
    }

    let v8 = versioned(flow_call(), "sample", 8);
    let p8 = prepare_secret(&guard, &store, &v8, 5).unwrap();
    assert_eq!(replaces(&p8), [json!(a7_key.id)]);
    // Lower than the active version-8 preparation, or than the applied version 7.
    for version in [7, 6] {
        assert_eq!(
            prepare_secret(
                &guard,
                &store,
                &versioned(flow_call(), "sample", version),
                6
            )
            .map(|built| built.record_id),
            Err(SecretError::InvalidParams.into())
        );
        assert_preparation_state(&store, &p8, Some(&v8), 6, true);
    }
    assert_eq!(state(&store, &a7_key), applied());
}

#[tokio::test]
async fn a_removed_predecessor_retires_the_preparation_naming_it() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let reports = Reports::default();
    let v7 = versioned(flow_call(), "sample", 7);
    let v8 = versioned(flow_call(), "sample", 8);
    let a7_key = apply(
        &guard,
        &store,
        &prepare_secret(&guard, &store, &v7, 1).unwrap(),
        &signer,
        2,
    )
    .await;
    let stale = prepare_secret(&guard, &store, &v8, 3).unwrap();
    assert_eq!(replaces(&stale), [json!(a7_key.id)]);

    let removal = machine_revoke(
        90,
        4,
        vec![Cancel::Grant {
            grant_id: a7_key.id.clone(),
            row_key: None,
            action_id: None,
        }],
    );
    let bytes = signed(&removal, None, &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 5, &book, &reports).await,
        applied()
    );
    assert!(serving(&guard, &store, &v7, 5).is_empty());

    // An identical repeat request gets a fresh record that names nothing.
    let fresh = prepare_secret(&guard, &store, &v8, 6).unwrap();
    assert_ne!(fresh.record_id, stale.record_id);
    assert!(replaces(&fresh).is_empty());
    assert_preparation_state(&store, &stale, None, 6, false);
    let (_, bytes) = signed_preparation(&stale, &signer);
    assert_answer(
        deliver(&guard, &store, &bytes, 7, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    apply(&guard, &store, &fresh, &signer, 8).await;
}

#[tokio::test]
async fn a_recheck_retires_a_preparation_whose_predecessor_is_gone() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let v7 = versioned(flow_call(), "sample", 7);
    let v8 = versioned(flow_call(), "sample", 8);
    let a7_key = apply(
        &guard,
        &store,
        &prepare_secret(&guard, &store, &v7, 1).unwrap(),
        &signer,
        2,
    )
    .await;
    let stale = prepare_secret(&guard, &store, &v8, 3).unwrap();
    let bytes = signed(
        &machine_revoke(
            90,
            4,
            vec![Cancel::Grant {
                grant_id: a7_key.id,
                row_key: None,
                action_id: None,
            }],
        ),
        None,
        &device(&signer),
        &signer,
    );
    deliver(
        &guard,
        &store,
        &bytes,
        5,
        &signer_book(&signer),
        &Reports::default(),
    )
    .await;
    assert_preparation_state(&store, &stale, None, 5, true);
    recheck(&guard, &store, 6, vec![public(&signer, None)]).await;
    assert_preparation_state(&store, &stale, None, 6, false);
}

#[tokio::test]
async fn an_inert_copy_is_never_a_predecessor() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = flow_call();
    let mut copy = credential_input(8);
    copy.computers = vec![OTHER.into()];
    if let Holder::Flow {
        machine_id,
        install_id,
        ..
    } = &mut copy.rows[0].holder
    {
        *machine_id = OTHER.into();
        *install_id = call.flow.install_id.clone();
    }
    let (_, bytes) = fixtures::device_grant(copy, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            2,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        answer("wrong_computer")
    );
    assert_eq!(store.fleet_secret_inert_listing().unwrap().copies.len(), 1);

    let first = prepare_secret(&guard, &store, &call, 3).unwrap();
    assert!(replaces(&first).is_empty());
    let first_key = apply(&guard, &store, &first, &signer, 4).await;
    let next = prepare_secret(&guard, &store, &versioned(call, "sample", 2), 5).unwrap();
    assert_eq!(replaces(&next), [json!(first_key.id)]);
}

#[tokio::test]
async fn an_accepted_credential_keeps_its_binding_after_cleanup_and_restart() {
    let (_dir, descriptor, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let (call, provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"fixture"))
        .unwrap();
    let first = prepare_key(&guard, &store, &call, &provider, 1).unwrap();
    let first_key = apply(&guard, &store, &first, &signer, 2).await;
    // The binding outlives its preparation.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DELETE FROM secret_prepared_records", [])
        })
        .unwrap();
    let store = restart(store, &descriptor);
    let row_key = store
        .with_fleet_record_transaction(|tx| {
            Ok(tx.accepted_grants(FLEET)?[0].rows[0].row_key.clone())
        })
        .unwrap();
    let state_now = store
        .with_fleet_record_transaction(|tx| {
            Ok(guard
                .fleet_secret_use_state(tx, &first_key, &row_key, 3)?
                .map(|state| (state.binding_name, state.resolved_provider)))
        })
        .unwrap();
    assert_eq!(
        state_now,
        Some((call.name.clone(), Some(provider.key.to_owned())))
    );

    // A new version keeping the entry's label replaces it.
    let upgrade = versioned(saved_key_call().0, &call.name, call.flow.version + 1);
    let next = prepare_key(&guard, &store, &upgrade, &provider, 4).unwrap();
    assert_eq!(replaces(&next), [json!(first_key.id)]);
    apply(&guard, &store, &next, &signer, 5).await;
    assert_eq!(state(&store, &first_key).state, ResultState::Superseded);
}

#[tokio::test]
async fn one_binding_holds_a_provider_and_its_own_upgrade_or_held_repeat_is_no_conflict() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let (base, provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"fixture"))
        .unwrap();
    let first = versioned(saved_key_call().0, "first", 1);
    let second = versioned(saved_key_call().0, "second", 1);

    let prepared = prepare_key(&guard, &store, &first, &provider, 1).unwrap();
    assert_eq!(
        prepare_key(&guard, &store, &second, &provider, 2).map(|built| built.record_id),
        Err(EntryFlowError::GrantConflict)
    );
    assert_preparation_state(&store, &prepared, Some(&first), 2, true);
    let first_key = apply(&guard, &store, &prepared, &signer, 3).await;
    assert_eq!(
        prepare_key(&guard, &store, &second, &provider, 4).map(|built| built.record_id),
        Err(EntryFlowError::GrantConflict)
    );
    assert_eq!(state(&store, &first_key), applied());

    // The binding's own applied record, even held, is a predecessor, not a conflict.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_secret_grant_use SET destination_changed = 1 WHERE grant_id = ?1",
                [&first_key.id],
            )
        })
        .unwrap();
    let repeat = prepare_key(&guard, &store, &first, &provider, 5).unwrap();
    assert_ne!(repeat.record_id, prepared.record_id);
    assert_eq!(replaces(&repeat), [json!(first_key.id)]);
    let repeat_key = apply(&guard, &store, &repeat, &signer, 6).await;
    assert_eq!(state(&store, &first_key).state, ResultState::Superseded);
    let upgrade = prepare_key(&guard, &store, &versioned(first, "first", 2), &provider, 7).unwrap();
    assert_eq!(replaces(&upgrade), [json!(repeat_key.id)]);
    // Another version of the flow is another selector.
    assert!(prepare_key(&guard, &store, &versioned(base, "second", 3), &provider, 8).is_ok());
}

#[tokio::test]
async fn a_destination_edit_retires_the_preparation_even_when_reverted() {
    for held in [false, true] {
        let (_dir, _, store) = secret_rig();
        seed_secret(&store);
        let guard = FleetRecordGuard::new(MACHINE.into());
        let signer = key(52);
        let book = signer_book(&signer);
        let reports = Reports::default();
        let call = flow_call();
        let prepared = prepare_secret(&guard, &store, &call, 1).unwrap();
        let (key, bytes) = signed_preparation(&prepared, &signer);
        if held {
            let empty = Book {
                keys: vec![],
                calls: &Cell::new(0),
            };
            assert_answer(
                deliver(&guard, &store, &bytes, 2, &empty, &reports).await,
                ResultState::Waiting,
                "signer_unknown",
            );
        }
        // Editing a secret's destination replaces it with a new incarnation; so does the revert.
        for (incarnation, path) in [
            (OTHER_INC, "/changed"),
            ("00000000000000000000000000000003", "/repos/a"),
        ] {
            store
                .secret_operator_delete_audited(&call.name, "operator")
                .unwrap();
            put_secret(&store, &call.name, incarnation, path);
        }
        if held {
            recheck(&guard, &store, 3, book.keys.clone()).await;
            assert_answer(state(&store, &key), ResultState::Refused, "not_prepared");
        } else {
            assert_answer(
                deliver(&guard, &store, &bytes, 3, &book, &reports).await,
                ResultState::Refused,
                "not_prepared",
            );
        }
        let repeat = prepare_secret(&guard, &store, &call, 4).unwrap();
        assert_ne!(repeat.record_bytes, prepared.record_bytes);
        apply(&guard, &store, &repeat, &signer, 5).await;
    }
}

pub(super) fn trust_local_desktop(store: &EncryptedStore) {
    use crate::audit::AuditCtx;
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
}

pub(super) fn file_connection(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    now: i64,
) -> Result<Value, EntryFlowError> {
    let (call, provider) = saved_key_call();
    store.request_entry_flow_approval_on_machine(
        Some(MACHINE),
        &call,
        &EntryApprovalSelector::Provider {
            provider: provider.key.into(),
            connect_ref: Some("fixture-connection".into()),
        },
        true,
        guard.secret_catalog(),
        || now,
    )
}

/// Commit a filed connection statement through the local trusted Desktop.
pub(super) fn commit_connection(store: &EncryptedStore, filed: &Value, now: u64) -> Value {
    use crate::agent_secret::{ApprovalEnvelope, ApprovalItem, USE_ENVELOPE_TAG};
    use crate::store::{DesktopApprovalCheck, DesktopApprovalOp};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let statement = URL_SAFE_NO_PAD
        .decode(filed["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items: vec![ApprovalItem {
            request_id: filed["request_id"].as_str().unwrap().into(),
            statement_sha256: crate::store::sha256_hex_of_bytes(&statement),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: "00000000000000000000000000000011".into(),
        issued_at_ms: now,
    };
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            i64::try_from(now).unwrap(),
        )
        .unwrap()
    else {
        panic!("expected a connection approval")
    };
    store
        .commit_desktop_approval(plan, || i64::try_from(now).unwrap())
        .unwrap()
}

pub(super) fn rows(store: &EncryptedStore, table: &str) -> i64 {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        })
        .unwrap()
}

#[tokio::test]
async fn a_fleet_request_after_a_pending_connection_conflicts_even_once_a_key_appears() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (call, provider) = saved_key_call();
    let filed = file_connection(&guard, &store, 2).unwrap();
    assert_eq!(filed["status"], "approval_required");

    store
        .create(provider.default_id, &saved_key(b"fixture"))
        .unwrap();
    let conflicts = |now| {
        assert_eq!(
            prepare_key(&guard, &store, &call, &provider, now).map(|built| built.record_id),
            Err(EntryFlowError::GrantConflict)
        );
        assert_eq!(
            prepare_secret(&guard, &store, &flow_call(), now).map(|built| built.record_id),
            Err(EntryFlowError::GrantConflict)
        );
    };
    conflicts(3);
    assert_eq!(rows(&store, "secret_prepared_records"), 0);

    let response = commit_connection(&store, &filed, 4);
    assert_eq!(response["results"][0]["outcome"], "granted");
    assert_eq!(rows(&store, "flow_entry_grants"), 1);
    conflicts(5);
    assert_eq!(rows(&store, "secret_prepared_records"), 0);
}

/// The same as above for a connection that already has its key when it is asked for.
#[tokio::test]
async fn a_fleet_request_after_a_bound_connection_conflicts() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let (_, provider) = saved_key_call();
    store
        .create_login_key_with_connect_ref(
            guard.secret_catalog(),
            provider.default_id,
            &saved_key(b"fixture"),
            "fixture-connection",
            "fixture",
            None,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    let filed = file_connection(&guard, &store, 2).unwrap();
    assert_eq!(filed["status"], "approval_required");
    let conflicts = |now| {
        assert_eq!(
            prepare_secret(&guard, &store, &flow_call(), now).map(|built| built.record_id),
            Err(EntryFlowError::GrantConflict)
        );
    };
    conflicts(3);
    let response = commit_connection(&store, &filed, 4);
    assert_eq!(response["results"][0]["outcome"], "granted");
    conflicts(5);
    assert_eq!(rows(&store, "secret_prepared_records"), 0);
}

#[tokio::test]
async fn a_connection_request_after_a_fleet_preparation_or_grant_conflicts() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let prepared = prepare_secret(&guard, &store, &flow_call(), 1).unwrap();
    assert_eq!(
        file_connection(&guard, &store, 2),
        Err(EntryFlowError::GrantConflict)
    );
    let applied_key = apply(&guard, &store, &prepared, &signer, 3).await;
    assert_eq!(
        file_connection(&guard, &store, 4),
        Err(EntryFlowError::GrantConflict)
    );
    assert_eq!(rows(&store, "flow_entry_requests"), 0);
    assert_eq!(serving(&guard, &store, &flow_call(), 4), [applied_key.id]);
}

#[tokio::test]
async fn a_connection_commit_after_the_fleet_grant_applied_is_refused() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let prepared = prepare_secret(&guard, &store, &flow_call(), 1).unwrap();
    // Let both sources be pending at once, as if each request had missed the other.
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
    let filed = file_connection(&guard, &store, 2).unwrap();
    set_active(true);
    let applied_key = apply(&guard, &store, &prepared, &signer, 3).await;

    let response = commit_connection(&store, &filed, 4);
    assert!(
        response.to_string().contains("grant_conflict"),
        "{response}"
    );
    assert_eq!(rows(&store, "flow_entry_grants"), 0);
    assert_eq!(serving(&guard, &store, &flow_call(), 4), [applied_key.id]);
}
