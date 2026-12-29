//! Secret permissions across a recovery with the 24 words. Recovery deletes the accepted
//! records and Connected Devices delivers them again, often long after their delivery
//! deadline. What was accepted before works again once the removals have arrived too; what
//! had ended, or was never accepted, stays ended.

use super::secret_preparation_tests::signed_preparation;
use super::secret_removal_tests::{prepare_flow, serving, signer_book, versioned};
use super::*;
use crate::agent_secret::{
    self, AskingScope, SecretError, SecretMaterial, SecretScope, SecretSender, SecretUse,
};
use crate::recovery::{recover::RecoveryPreflight, RecoveryKey};
use crate::secret::SecretBytes;
use crate::store::FleetAgentUse;

fn sealed_secret(store: &EncryptedStore) {
    seed_secret(store);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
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
            tx.test_execute("UPDATE agent_secrets SET envelope = ?1", [envelope])
        })
        .unwrap();
}

/// Recover the vault as `ck auth recover` does.
pub(super) fn recover(
    dir: &TestTempDir,
    descriptor: &StorageDescriptor,
    store: EncryptedStore,
) -> EncryptedStore {
    let words = RecoveryKey::new([67; 32]);
    store.ensure_fleet_keys(1).unwrap();
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &words)
        .unwrap();
    drop(store);
    let (store, _, _) = RecoveryPreflight::open(descriptor)
        .unwrap()
        .authenticate(words)
        .unwrap()
        .commit()
        .unwrap();
    store
}

fn asking() -> AskingScope {
    AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "head-scope".into(),
        epoch: 1,
    }
}

/// Prepare an agent permission for one card request and sign it.
fn agent_permission(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    duration: AgentPermissionDuration,
    request_id: &str,
    generation: u64,
) -> (RecordKey, Vec<u8>, u64) {
    let asking = asking();
    let built = guard
        .prepare_local_fleet_permission(
            store,
            1,
            SecretPreparation::Agent {
                name: "sample",
                stamp: VerifiedAgentStamp::Head {
                    scope: &asking,
                    agent_id: Some(AGENT),
                },
                duration,
                request_id,
                generation,
            },
        )
        .unwrap();
    let (key, bytes) = signed_preparation(&built, &key(52));
    (key, bytes, built.deliver_until_ms as u64)
}

async fn arrives(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    now: u64,
) -> RecordAnswer {
    let book = signer_book(&key(52));
    deliver(guard, store, bytes, now, &book, &Reports::default()).await
}

fn use_sample(store: &EncryptedStore, now: u64) -> Result<FleetAgentUse, SecretError> {
    let scope = asking();
    let call = SecretUse {
        name: "sample".into(),
        sender: SecretSender::Aft,
        scope: scope.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some(AGENT.into()),
        target: super::secret_preparation_tests::flow_call().target,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(AGENT),
    };
    store
        .fleet_agent_use(Some(MACHINE), stamp, &call, || now as i64)
        .map_err(|refusal| refusal.error)
}

#[tokio::test]
async fn accepted_secret_permissions_work_again_after_a_recovery_past_their_deadline() {
    let (dir, descriptor, store) = secret_rig();
    sealed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let permanent = AgentPermissionDuration::Permanent { workers: false };
    let (agent, agent_bytes, deadline) =
        agent_permission(&guard, &store, permanent, "request-1", 1);
    pending_answer(&store, "request-1", &agent_bytes);
    assert_eq!(arrives(&guard, &store, &agent_bytes, 2).await, applied());
    let signer = key(52);
    let mut flows = Vec::new();
    for version in [1, 2] {
        let built = prepare_flow(&guard, &store, &versioned("sample", version), 2).unwrap();
        let (_, bytes) = signed_preparation(&built, &signer);
        assert_eq!(arrives(&guard, &store, &bytes, 3).await, applied());
        flows.push(bytes);
    }
    // Signed in time, but it never reached this vault before the recovery.
    let missed = prepare_flow(&guard, &store, &versioned("sample", 3), 3).unwrap();
    let (_, missed) = signed_preparation(&missed, &signer);

    let store = recover(&dir, &descriptor, store);
    let late = deadline + 1_000;
    let count = |sql: &'static str| -> i64 {
        store
            .with_fleet_record_transaction(|tx| tx.test_query(sql, [], |r| r.get(0)))
            .unwrap()
    };
    assert_eq!(count("SELECT count(*) FROM fleet_accepted_grants"), 0);
    assert_eq!(arrives(&guard, &store, &agent_bytes, late).await, applied());
    // The records can arrive in any order: the newer flow version before the one it replaces.
    assert_eq!(arrives(&guard, &store, &flows[1], late).await, applied());
    assert_eq!(
        arrives(&guard, &store, &flows[0], late).await.state,
        ResultState::Superseded
    );
    assert_eq!(
        arrives(&guard, &store, &missed, late).await,
        answer("window_ended")
    );

    // Until the removals have arrived too, the secret isn't released and no card is filed.
    assert!(matches!(
        use_sample(&store, late),
        Err(SecretError::GrantRevocationsPending)
    ));
    assert_eq!(count("SELECT count(*) FROM secret_agent_cards"), 0);
    store.fleet_records_caught_up(FLEET, 9).unwrap();
    assert!(matches!(
        use_sample(&store, late),
        Ok(FleetAgentUse::Released(_))
    ));
    assert_eq!(
        serving(&guard, &store, &versioned("sample", 2), late).len(),
        1
    );
    assert!(serving(&guard, &store, &versioned("sample", 1), late).is_empty());
    // Every remembered record has been accepted again.
    assert_eq!(
        count("SELECT count(*) FROM settings WHERE name = 'fleet.recovered_grants'"),
        0
    );
    assert_eq!(
        store.fleet_held_record(&agent).unwrap().unwrap().phase,
        RecordPhase::Accepted
    );
}

#[tokio::test]
async fn recovery_does_not_restore_missing_accepted_coverage_from_the_preparation() {
    let (dir, descriptor, store) = secret_rig();
    sealed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let call = versioned("sample", 1);
    let built = prepare_flow(&guard, &store, &call, 1).unwrap();
    let (key, bytes) = signed_preparation(&built, &key(52));
    assert_eq!(arrives(&guard, &store, &bytes, 2).await, applied());
    assert_eq!(serving(&guard, &store, &call, 2).len(), 1);
    store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(
                tx.test_execute(
                    "DELETE FROM fleet_secret_covered WHERE grant_id = ?1",
                    [&key.id]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();

    let store = recover(&dir, &descriptor, store);
    let late = built.deliver_until_ms as u64 + 1_000;
    assert_eq!(arrives(&guard, &store, &bytes, late).await, applied());
    store.fleet_records_caught_up(FLEET, 9).unwrap();
    store.with_fleet_record_transaction(|tx| {
        let row: String = tx.test_query("SELECT row_key FROM fleet_secret_grant_use WHERE grant_id = ?1", [&key.id], |r| r.get(0))?;
        assert!(guard.fleet_secret_use_state(tx, &key, &row, late)?.is_none());
        assert!(tx.test_query("SELECT NOT destination_changed AND NOT first_released FROM fleet_secret_grant_use WHERE grant_id = ?1", [&key.id], |r| r.get::<_, bool>(0))?);
        assert_eq!(tx.test_query("SELECT COUNT(*) FROM fleet_secret_covered WHERE grant_id = ?1", [&key.id], |r| r.get::<_, i64>(0))?, 0);
        Ok(())
    }).unwrap();
}

#[tokio::test]
async fn a_recovery_brings_back_no_permission_that_had_ended() {
    let (dir, descriptor, store) = secret_rig();
    sealed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = versioned("sample", 1);
    let built = prepare_flow(&guard, &store, &call, 1).unwrap();
    let (removed, removed_bytes) = signed_preparation(&built, &signer);
    let flow_deadline = built.deliver_until_ms as u64;
    assert_eq!(arrives(&guard, &store, &removed_bytes, 2).await, applied());
    // Removed here, and the vault was recovered before anybody signed the removal.
    assert_eq!(
        store
            .secret_permissions_revoke(&removed.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    // An hour-long permission that is over by the time of the recovery, which uses the real
    // clock.
    let (_, hour_bytes, deadline) = agent_permission(
        &guard,
        &store,
        AgentPermissionDuration::Hour,
        "request-1",
        1,
    );
    pending_answer(&store, "request-1", &hour_bytes);
    assert_eq!(arrives(&guard, &store, &hour_bytes, 2).await, applied());

    let store = recover(&dir, &descriptor, store);
    store.fleet_records_caught_up(FLEET, 9).unwrap();
    let late = deadline.max(flow_deadline) + 1_000;
    for bytes in [&removed_bytes, &hour_bytes] {
        assert_eq!(
            arrives(&guard, &store, bytes, late).await,
            answer("window_ended")
        );
    }
    assert!(serving(&guard, &store, &call, late).is_empty());
}

/// Connected Devices delivers the same container again after a recovery. Its signature needs
/// the list, although the other thing signed with it never came to this vault.
#[tokio::test]
async fn a_permission_signed_in_a_list_works_again_after_a_recovery_past_its_deadline() {
    let (dir, descriptor, store) = secret_rig();
    sealed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let permanent = AgentPermissionDuration::Permanent { workers: false };
    let (agent, single, deadline) = agent_permission(&guard, &store, permanent, "request-1", 1);
    let bytes = fixtures::sign_as_list(&[&single], &["0a".repeat(32)], &key(52)).remove(0);
    pending_answer(&store, "request-1", &bytes);
    assert_eq!(arrives(&guard, &store, &bytes, 2).await, applied());

    let store = recover(&dir, &descriptor, store);
    let late = deadline + 1_000;
    assert_eq!(arrives(&guard, &store, &bytes, late).await, applied());
    store.fleet_records_caught_up(FLEET, 9).unwrap();
    assert!(matches!(
        use_sample(&store, late),
        Ok(FleetAgentUse::Released(_))
    ));
    assert_eq!(
        store.fleet_held_record(&agent).unwrap().unwrap().phase,
        RecordPhase::Accepted
    );
}
