//! `secret.revoke_flow_grants` once this vault uses fleet permissions. It acts only on the
//! installs this computer asked for. In one transaction it cancels the install's outstanding
//! preparations for good, consumes its pending connection requests, removes its applied fleet
//! grants by signed removal and its local connection rows. Routine cleanup cancels nothing,
//! and moving a binding between a connection and a fleet grant goes through this revoke.

use super::flow_binding_tests::{commit_connection, file_connection, rows, trust_local_desktop};
use super::secret_preparation_tests::{flow_call, saved_key_call, signed_preparation};
use super::secret_removal_tests::{
    apply_flow, local_intents, local_removals, off_target_intents, prepare_flow, put_other_secret,
    serving, signer_book, versioned, INSTALL,
};
use super::*;
use crate::agent_secret::SecretError;
use crate::store::flow_entries::EntryFlowError;
use crate::store::EntryApprovalSelector;
use serde_json::Value;

/// File a connection request for `install` at `now`, as `file_connection` does for the
/// default install.
fn file_connection_for(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    install: &str,
    now: i64,
) -> Result<Value, EntryFlowError> {
    let (mut call, provider) = saved_key_call();
    call.flow.install_id = install.into();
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

/// The number of active, uncancelled preparations with this record id.
fn active_preparations(store: &EncryptedStore, record_id: &str) -> i64 {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT COUNT(*) FROM secret_prepared_records p WHERE record_id = ?1 AND active = 1
                   AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations c
                                   WHERE c.record_id = p.record_id)",
                [record_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

#[tokio::test]
async fn an_install_revoke_changes_everything_in_one_transaction_and_late_records_stay_refused() {
    let (_dir, descriptor, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    put_other_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let sample = versioned("sample", 1);
    let other = versioned("other", 1);
    let granted = apply_flow(&guard, &store, &sample, &signer, 2).await;
    let outstanding = prepare_flow(&guard, &store, &other, 3).unwrap();
    // A connection request for a third binding of the same install, still pending.
    let (mut connection, provider) = saved_key_call();
    connection.name = "key-a".into();
    let filed = store
        .request_entry_flow_approval_on_machine(
            Some(MACHINE),
            &connection,
            &EntryApprovalSelector::Provider {
                provider: provider.key.into(),
                connect_ref: Some("fixture-connection".into()),
            },
            true,
            guard.secret_catalog(),
            || 4,
        )
        .unwrap();
    assert_eq!(filed["status"], "approval_required");

    // A failure on the last step leaves the earlier steps undone as well.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "CREATE TRIGGER fail_request_consumption BEFORE DELETE ON flow_entry_requests
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        store.revoke_flow_grants(INSTALL, None),
        Err(SecretError::StoreError)
    );
    assert_eq!(rows(&store, "secret_prepared_cancellations"), 0);
    assert_eq!(active_preparations(&store, &outstanding.record_id), 1);
    assert!(local_intents(&store).is_empty());
    assert_eq!(local_removals(&store), 0);
    assert_eq!(rows(&store, "flow_entry_requests"), 1);
    assert_eq!(
        serving(&guard, &store, &sample, 5),
        std::slice::from_ref(&granted.id)
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DROP TRIGGER fail_request_consumption", [])
        })
        .unwrap();

    // The returned count covers only the one applied grant. The cancelled preparation and
    // the consumed request are not grants.
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 1);
    assert_eq!(rows(&store, "secret_prepared_cancellations"), 1);
    assert_eq!(active_preparations(&store, &outstanding.record_id), 0);
    assert_eq!(rows(&store, "flow_entry_requests"), 0);
    assert_eq!(
        local_intents(&store),
        [(granted.id.clone(), None, "unbuilt".to_owned())]
    );
    assert_eq!(local_removals(&store), 1);
    assert!(serving(&guard, &store, &sample, 5).is_empty());

    // The cancelled record arrives for the first time after a restart.
    let store = restart(store, &descriptor);
    let book = signer_book(&signer);
    let (_, late) = signed_preparation(&outstanding, &signer);
    assert_answer(
        deliver(&guard, &store, &late, 6, &book, &Reports::default()).await,
        ResultState::Refused,
        "not_prepared",
    );
    // A repeat request prepares a fresh record; the cancelled one stays refused.
    let fresh = prepare_flow(&guard, &store, &other, 7).unwrap();
    assert_ne!(fresh.record_id, outstanding.record_id);
    assert_answer(
        deliver(&guard, &store, &late, 8, &book, &Reports::default()).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert!(serving(&guard, &store, &other, 8).is_empty());
}

#[tokio::test]
async fn an_install_revoke_leaves_another_computers_grant_for_the_same_install_and_version() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let call = versioned("sample", 1);
    let own = apply_flow(&guard, &store, &call, &signer, 2).await;

    // The other computer's grant for the same install and version, kept here as a copy.
    let mut input = secret_input(9);
    input.computers = vec![OTHER.into()];
    input.rows[0].holder = Holder::Flow {
        machine_id: OTHER.into(),
        flow_id: call.flow.flow_id.clone(),
        install_id: INSTALL.into(),
        version: 1,
        code_hash: call.flow.code_hash.clone(),
    };
    input.rows[0].methods = Some(vec!["GET".into()]);
    let (copy, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 3, &book, &Reports::default()).await,
        answer("wrong_computer")
    );

    assert_eq!(store.revoke_flow_grants(INSTALL, Some(1)).unwrap(), 1);
    assert_eq!(
        local_intents(&store),
        [(own.id, None, "unbuilt".to_owned())]
    );
    assert!(off_target_intents(&store).is_empty());
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key.id, copy.id);
    assert!(!copies[0].removed);
    // The copy is removed only by its grant id.
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 0);
    assert!(!store.fleet_secret_inert_listing().unwrap().copies[0].removed);
}

#[tokio::test]
async fn routine_pending_and_expiry_cleanup_keeps_a_preparation_acceptable_until_its_deadline() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    // Filed before the preparation, so it expires first.
    let early = file_connection_for(&guard, &store, "install-two", 1).unwrap();
    let built = prepare_flow(&guard, &store, &flow_call(), 2).unwrap();
    let late = built.deliver_until_ms - 1;

    // Another request at `late` runs the pending cleanup, which drops the expired one.
    file_connection_for(&guard, &store, "install-three", late).unwrap();
    let early_left: i64 = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT COUNT(*) FROM flow_entry_requests WHERE request_id = ?1",
                [early["request_id"].as_str().unwrap()],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(early_left, 0);
    store.sweep_agent_card_filings(late, true).unwrap();
    let late = u64::try_from(late).unwrap();
    recheck(&guard, &store, late, vec![public(&signer, None)]).await;
    assert_eq!(rows(&store, "secret_prepared_cancellations"), 0);
    assert_eq!(active_preparations(&store, &built.record_id), 1);

    let (key, bytes) = signed_preparation(&built, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            late,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    assert_eq!(serving(&guard, &store, &flow_call(), late), [key.id]);
}

#[tokio::test]
async fn moving_a_binding_from_a_fleet_grant_to_a_connection_needs_the_install_revoke_first() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    apply_flow(&guard, &store, &flow_call(), &signer, 1).await;
    assert_eq!(
        file_connection(&guard, &store, 2),
        Err(EntryFlowError::GrantConflict)
    );

    // Narrowed here at once, before Connected Devices returns the signed removal.
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 1);
    let filed = file_connection(&guard, &store, 3).unwrap();
    assert_eq!(filed["status"], "approval_required");
    let response = commit_connection(&store, &filed, 4);
    assert_eq!(response["results"][0]["outcome"], "granted");
    assert_eq!(rows(&store, "flow_entry_grants"), 1);
    assert!(serving(&guard, &store, &flow_call(), 4).is_empty());
}

#[tokio::test]
async fn moving_a_binding_from_a_connection_to_a_fleet_grant_needs_the_install_revoke_first() {
    let (_dir, _, store) = secret_rig();
    trust_local_desktop(&store);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let conflicts = |now| {
        assert_eq!(
            prepare_flow(&guard, &store, &flow_call(), now).map(|built| built.record_id),
            Err(EntryFlowError::GrantConflict)
        );
    };

    // A live connection row: the revoke removes it and counts it.
    let filed = file_connection(&guard, &store, 1).unwrap();
    let response = commit_connection(&store, &filed, 2);
    assert_eq!(response["results"][0]["outcome"], "granted");
    conflicts(3);
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 1);
    assert_eq!(rows(&store, "flow_entry_grants"), 0);

    // A pending connection request: the revoke consumes it without counting it.
    file_connection(&guard, &store, 4).unwrap();
    conflicts(5);
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 0);
    assert_eq!(rows(&store, "flow_entry_requests"), 0);

    let built = prepare_flow(&guard, &store, &flow_call(), 6).unwrap();
    let (key, bytes) = signed_preparation(&built, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            7,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    assert_eq!(serving(&guard, &store, &flow_call(), 7), [key.id]);
}
