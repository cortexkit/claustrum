//! Removing secret grants once this vault uses fleet permissions: a removal narrows at once in the same
//! transaction that queues its signed revoke, a stored revoke cuts a secret grant only when
//! it lists exactly the grant's computers and names its id, and a removal of another
//! computer's grant narrows the inert copy here until its signed revoke returns.

use super::secret_preparation_tests::{flow_call, signed_preparation};
use super::*;
use crate::agent_secret::{SecretError, SecretFlowApproval};
use crate::store::fleet_records::PendingLocalRevoke;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

const OTHER_INC: &str = "00000000000000000000000000000002";
pub(super) const INSTALL: &str = "install-one";

pub(super) fn versioned(name: &str, version: u64) -> SecretFlowApproval {
    let mut call = flow_call();
    call.name = name.into();
    call.flow.version = version;
    call
}

pub(super) fn signer_book(signer: &SigningKey) -> Book<'static> {
    Book {
        keys: vec![public(signer, None)],
        calls: Box::leak(Box::new(Cell::new(0))),
    }
}

pub(super) fn put_other_secret(store: &EncryptedStore) {
    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "INSERT INTO agent_secrets
         (name, kind, incarnation, state, host, path_prefix, location, record_version, key_id, envelope, created_at_ms)
         VALUES ('other', 'agent_api_key', ?1, 'active', 'x.test', '/repos/a', 'header:X-Api-Key', 1, 'test', x'00', 1)",
        [OTHER_INC],
    )).unwrap();
}

pub(super) fn prepare_flow(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    now: i64,
) -> Result<BuiltSecretPermission, crate::store::flow_entries::EntryFlowError> {
    guard.prepare_secret_permission(store, now, SecretPreparation::FlowSecret(call))
}

pub(super) async fn apply_flow(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    signer: &SigningKey,
    now: u64,
) -> RecordKey {
    let built = prepare_flow(guard, store, call, now as i64).unwrap();
    let (key, bytes) = signed_preparation(&built, signer);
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

/// The accepted records that could serve the flow `call` at `now`.
pub(super) fn serving(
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

fn listed_revoke(n: u8, issued: u64, computers: Computers, cancels: Vec<Cancel>) -> Record {
    Record::Revoke(Revoke {
        id: id(n),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers,
        issued_at_ms: issued,
        cancels,
    })
}

fn on(computers: &[&str]) -> Computers {
    Computers::Listed(computers.iter().map(|id| (*id).to_owned()).collect())
}

fn whole(grant_id: &str) -> Cancel {
    Cancel::Grant {
        grant_id: grant_id.into(),
        row_key: None,
        action_id: None,
    }
}

/// Local revoke intents as (grant id, row key, state).
pub(super) fn local_intents(store: &EncryptedStore) -> Vec<(String, Option<String>, String)> {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query_rows(
                "SELECT grant_id, row_key, state FROM fleet_local_revoke_intents ORDER BY rowid",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
        .unwrap()
}

/// Off-target removal intents as (target, grant id, row key, completed).
pub(super) fn off_target_intents(
    store: &EncryptedStore,
) -> Vec<(String, String, Option<String>, bool)> {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query_rows(
                "SELECT target_computer_id, grant_id, row_key, completed_at_ms IS NOT NULL
                 FROM fleet_secret_off_target_removal_intents ORDER BY record_id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
        })
        .unwrap()
}

pub(super) fn local_removals(store: &EncryptedStore) -> i64 {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query("SELECT count(*) FROM fleet_local_removals", [], |r| {
                r.get(0)
            })
        })
        .unwrap()
}

fn revoke_record(pending: &PendingLocalRevoke) -> Revoke {
    let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
        panic!("a queued removal is a revoke")
    };
    revoke
}

fn sign_queued(pending: &PendingLocalRevoke, signer: &SigningKey) -> Vec<u8> {
    let record = Record::decode(&pending.record).unwrap();
    signed(&record, None, &device(signer), signer)
}

#[tokio::test]
async fn an_own_grant_removal_stops_use_at_once_and_its_signed_revoke_completes_it() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = versioned("sample", 1);
    let grant = apply_flow(&guard, &store, &call, &signer, 2).await;
    assert_eq!(
        serving(&guard, &store, &call, 3),
        std::slice::from_ref(&grant.id)
    );

    assert_eq!(
        store
            .secret_permissions_revoke(&grant.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    // Narrowed before anything is signed or sent; the box id is learned by the queue.
    assert!(serving(&guard, &store, &call, 3).is_empty());
    assert_eq!(
        local_intents(&store),
        [(grant.id.clone(), None, "unbuilt".to_owned())]
    );
    assert_eq!(local_removals(&store), 1);
    assert_eq!(
        store
            .secret_operator_revoke_audited(&grant.id, "operator")
            .unwrap(),
        json!({"outcome":"not_found"})
    );
    assert_eq!(local_intents(&store).len(), 1);

    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let pending = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let revoke = revoke_record(&pending);
    assert_eq!(revoke.issuer, "claustrum");
    assert_eq!(revoke.computers, on(&[MACHINE]));
    assert_eq!(revoke.cancels, [whole(&grant.id)]);

    assert_eq!(
        deliver(
            &guard,
            &store,
            &sign_queued(&pending, &signer),
            4,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    assert_eq!(
        local_intents(&store),
        [(grant.id.clone(), None, "signed".to_owned())]
    );
    assert_eq!(local_removals(&store), 0);
    assert!(serving(&guard, &store, &call, 5).is_empty());
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_flow_revoke_narrows_without_connected_devices_and_lets_an_older_version_prepare() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let v7 = versioned("sample", 7);
    let grant = apply_flow(&guard, &store, &v7, &signer, 2).await;
    assert_eq!(
        prepare_flow(&guard, &store, &versioned("sample", 6), 3).map(|built| built.record_id),
        Err(SecretError::InvalidParams.into())
    );

    // Nothing reaches Connected Devices here: the queue is never drained.
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 1);
    assert!(serving(&guard, &store, &v7, 4).is_empty());
    assert_eq!(
        local_intents(&store),
        [(grant.id, None, "unbuilt".to_owned())]
    );
    prepare_flow(&guard, &store, &versioned("sample", 6), 4).unwrap();
    // Another install's revoke finds nothing more to remove.
    assert_eq!(store.revoke_flow_grants("install-two", None).unwrap(), 0);
}

#[tokio::test]
async fn a_two_grant_removal_narrows_and_queues_both_or_neither_across_a_restart() {
    let (_dir, descriptor, store) = secret_rig();
    seed_secret(&store);
    put_other_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let sample = versioned("sample", 1);
    let other = versioned("other", 1);
    apply_flow(&guard, &store, &sample, &signer, 2).await;
    apply_flow(&guard, &store, &other, &signer, 2).await;
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "CREATE TRIGGER fail_second_intent BEFORE INSERT ON fleet_local_revoke_intents
                 WHEN (SELECT count(*) FROM fleet_local_revoke_intents) >= 1
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        store.revoke_flow_grants(INSTALL, None),
        Err(SecretError::StoreError)
    );

    let store = restart(store, &descriptor);
    assert!(local_intents(&store).is_empty());
    assert_eq!(local_removals(&store), 0);
    assert_eq!(serving(&guard, &store, &sample, 3).len(), 1);
    assert_eq!(serving(&guard, &store, &other, 3).len(), 1);
    store
        .with_fleet_record_transaction(|tx| tx.test_execute("DROP TRIGGER fail_second_intent", []))
        .unwrap();

    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 2);
    let store = restart(store, &descriptor);
    assert_eq!(local_intents(&store).len(), 2);
    assert_eq!(local_removals(&store), 2);
    assert!(serving(&guard, &store, &sample, 3).is_empty());
    assert!(serving(&guard, &store, &other, 3).is_empty());
}

#[tokio::test]
async fn only_a_revoke_listing_exactly_the_grants_computer_and_naming_it_cuts_a_secret_grant() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let call = versioned("sample", 1);
    let grant = apply_flow(&guard, &store, &call, &signer, 2).await;
    let row_key = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT row_key FROM fleet_grant_rows WHERE grant_id = ?1",
                [&grant.id],
                |r| r.get::<_, String>(0),
            )
        })
        .unwrap();

    let no_effect = [
        listed_revoke(80, 3, on(&[MACHINE, OTHER]), vec![whole(&grant.id)]),
        listed_revoke(81, 3, Computers::Fleet, vec![whole(&grant.id)]),
        listed_revoke(
            82,
            3,
            on(&[MACHINE]),
            vec![Cancel::Subject {
                subject: "secret:sample".into(),
                row_key: None,
                action_id: None,
            }],
        ),
        listed_revoke(
            83,
            3,
            on(&[MACHINE]),
            vec![Cancel::Grant {
                grant_id: grant.id.clone(),
                row_key: Some("not-a-row".into()),
                action_id: None,
            }],
        ),
        listed_revoke(
            84,
            3,
            on(&[MACHINE]),
            vec![Cancel::Grant {
                grant_id: grant.id.clone(),
                row_key: None,
                action_id: Some("secret.other".into()),
            }],
        ),
    ];
    for revoke in &no_effect {
        let bytes = signed(revoke, None, &device(&signer), &signer);
        deliver(&guard, &store, &bytes, 4, &book, &Reports::default()).await;
        assert_eq!(
            serving(&guard, &store, &call, 4),
            std::slice::from_ref(&grant.id)
        );
    }

    let row = listed_revoke(
        85,
        3,
        on(&[MACHINE]),
        vec![Cancel::Grant {
            grant_id: grant.id.clone(),
            row_key: Some(row_key),
            action_id: Some("use".into()),
        }],
    );
    let bytes = signed(&row, None, &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 4, &book, &Reports::default()).await,
        applied()
    );
    assert!(serving(&guard, &store, &call, 4).is_empty());
}

#[tokio::test]
async fn a_revoke_stored_before_its_grant_applies_at_acceptance_only_when_it_matches() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    put_other_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let sample = versioned("sample", 1);
    let other = versioned("other", 1);
    let kept = prepare_flow(&guard, &store, &sample, 1).unwrap();
    let cut = prepare_flow(&guard, &store, &other, 1).unwrap();

    for revoke in [
        listed_revoke(80, 1, on(&[MACHINE, OTHER]), vec![whole(&kept.record_id)]),
        listed_revoke(81, 1, on(&[MACHINE]), vec![whole(&cut.record_id)]),
    ] {
        let bytes = signed(&revoke, None, &device(&signer), &signer);
        assert_eq!(
            deliver(&guard, &store, &bytes, 2, &book, &Reports::default()).await,
            applied()
        );
    }
    for built in [&kept, &cut] {
        let (_, bytes) = signed_preparation(built, &signer);
        deliver(&guard, &store, &bytes, 3, &book, &Reports::default()).await;
    }
    assert_eq!(
        serving(&guard, &store, &sample, 3),
        std::slice::from_ref(&kept.record_id)
    );
    assert!(serving(&guard, &store, &other, 3).is_empty());
}

/// A key book holding one device key and one computer's vault key.
struct VaultBook {
    device: DeviceKey,
    box_id: String,
    vault: [u8; 32],
}

impl KeyBook for VaultBook {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (records::fingerprint(&self.device.public_key) == fingerprint).then(|| self.device.clone())
    }
    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        if box_id == self.box_id {
            vec![self.vault]
        } else {
            Vec::new()
        }
    }
}

#[tokio::test]
async fn a_revoke_signed_by_this_computers_vault_narrows_its_grant() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = versioned("sample", 1);
    let grant = apply_flow(&guard, &store, &call, &signer, 2).await;
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let book = || VaultBook {
        device: public(&signer, None),
        box_id: MACHINE.into(),
        vault: pair.public_key().as_ref().try_into().unwrap(),
    };
    let revoke = listed_revoke(80, 3, on(&[MACHINE]), vec![whole(&grant.id)]);
    let vault = Signer::Computer {
        box_id: MACHINE.into(),
    };
    let signature = pair.sign(&records::signing_input(&revoke, &vault));
    let bytes = records::encode_container(&revoke, &vault, signature.as_ref(), None).unwrap();
    assert_eq!(
        guard
            .deliver(
                &store,
                &bytes,
                || 4,
                ready(Some(book())),
                &Reports::default()
            )
            .await
            .unwrap(),
        applied()
    );
    assert!(serving(&guard, &store, &call, 4).is_empty());
}

#[tokio::test]
async fn removing_another_computers_grant_shows_its_copy_removed_until_the_revoke_returns() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = signer_book(&signer);
    let mut input = secret_input(8);
    input.computers = vec![OTHER.into()];
    let (copy, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &Reports::default()).await,
        answer("wrong_computer")
    );
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert_eq!(copies.len(), 1);
    assert!(!copies[0].removed);

    assert_eq!(
        store
            .secret_permissions_revoke(&copy.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert!(copies[0].removed && copies[0].rows.iter().all(|row| row.removed));
    assert_eq!(
        off_target_intents(&store),
        [(OTHER.to_owned(), copy.id.clone(), None, false)]
    );
    assert!(local_intents(&store).is_empty());
    assert_eq!(local_removals(&store), 0);
    assert_eq!(
        store
            .secret_permissions_revoke(&copy.id, "operator", 3)
            .unwrap(),
        json!({"outcome":"not_found"})
    );

    // The queue hands it to Connected Devices on every pass until its revoke returns.
    let pending = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let revoke = revoke_record(&pending);
    assert_eq!(revoke.computers, on(&[OTHER]));
    assert_eq!(revoke.cancels, [whole(&copy.id)]);
    assert!(store
        .next_local_fleet_revoke(MACHINE, &pending.record_id)
        .unwrap()
        .is_none());
    assert_eq!(
        deliver(
            &guard,
            &store,
            &sign_queued(&pending, &signer),
            4,
            &book,
            &Reports::default()
        )
        .await,
        answer("wrong_computer")
    );
    assert_eq!(
        off_target_intents(&store),
        [(OTHER.to_owned(), copy.id.clone(), None, true)]
    );
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    assert!(store.fleet_secret_inert_listing().unwrap().copies[0].removed);
}

#[tokio::test]
async fn an_id_naming_an_own_grant_and_another_computers_copy_is_refused_and_changes_nothing() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = versioned("sample", 1);
    let grant = apply_flow(&guard, &store, &call, &signer, 2).await;
    let mut input = secret_input(8);
    input.grant_id = grant.id.clone();
    input.computers = vec![OTHER.into()];
    let (_, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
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

    assert!(matches!(
        store.secret_operator_revoke_audited(&grant.id, "operator"),
        Err(StoreOpError::GrantIdAmbiguous)
    ));
    assert_eq!(
        store.secret_permissions_revoke(&grant.id, "operator", 3),
        Err(SecretError::InvalidParams)
    );
    assert!(local_intents(&store).is_empty());
    assert!(off_target_intents(&store).is_empty());
    assert_eq!(local_removals(&store), 0);
    assert_eq!(serving(&guard, &store, &call, 3), [grant.id]);
    assert!(!store.fleet_secret_inert_listing().unwrap().copies[0].removed);
}

#[tokio::test]
async fn before_the_switch_a_fleet_grant_id_removes_nothing() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let grant = apply_flow(&guard, &store, &versioned("sample", 1), &signer, 2).await;
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("UPDATE secret_permission_state SET mode = 'forwarded'", [])
        })
        .unwrap();
    assert!(!store.secret_permissions_fleet().unwrap());
    assert_eq!(
        store
            .secret_operator_revoke_audited(&grant.id, "operator")
            .unwrap(),
        json!({"outcome":"not_found"})
    );
    assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 0);
    assert!(local_intents(&store).is_empty());
    assert_eq!(local_removals(&store), 0);
}

#[tokio::test]
async fn after_the_switch_a_local_session_grant_keeps_its_local_removal_and_retired_rows_stay_hidden(
) {
    const SESSION: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const RETIRED: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    store
        .with_fleet_record_transaction(|tx| {
            for table in ["secret_grants", "retired_secret_grants"] {
                let (id, retired) = if table == "secret_grants" {
                    (SESSION, "")
                } else {
                    (RETIRED, ", retired_at_ms")
                };
                let value = if retired.is_empty() { "" } else { ", 1" };
                tx.test_execute(
                    &format!(
                        "INSERT INTO {table} (grant_id, secret_name, incarnation, scope_owner,
                         scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                         envelope_sha256, agent_id, session_epoch{retired})
                         VALUES (?1, 'sample', ?2, 'reserved:prefrontal', 'head', 'scope', 'scope',
                         'session', 9000000000000, 1, 'digest', ?3, 1{value})"
                    ),
                    params![id, SECRET_INC, AGENT],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let listed = |store: &EncryptedStore| {
        store.secret_permissions_list(None, 2).unwrap()["grants"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let ids = listed(&store);
    assert!(ids.iter().any(|id| id == SESSION));
    assert!(!ids.iter().any(|id| id == RETIRED));

    assert_eq!(
        store
            .secret_permissions_revoke(RETIRED, "operator", 2)
            .unwrap(),
        json!({"outcome":"not_found"})
    );
    assert_eq!(
        store
            .secret_permissions_revoke(SESSION, "operator", 2)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    assert!(!listed(&store).iter().any(|id| id == SESSION));
    assert!(local_intents(&store).is_empty());
    assert!(off_target_intents(&store).is_empty());
}
