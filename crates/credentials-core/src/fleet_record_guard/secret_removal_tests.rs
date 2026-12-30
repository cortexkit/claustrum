//! Removing secret grants once this vault uses fleet permissions: a removal narrows at once in the same
//! transaction that queues its signed revoke, a stored revoke cuts a secret grant only when
//! it is addressed to the fleet or to exactly the grant's computers and names its id, and a
//! removal of another computer's grant reaches that computer as a fleet-wide revoke.

use super::secret_preparation_tests::{flow_call, signed_preparation};
use super::*;
use crate::agent_secret::{SecretError, SecretFlowApproval};
use crate::store::fleet_records::PendingLocalRevoke;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

#[path = "own_removal_state_tests.rs"]
mod own_removal_state_tests;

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
async fn a_revoke_cuts_a_secret_grant_only_by_its_id_and_for_its_computer_or_the_fleet() {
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
        listed_revoke(79, 3, on(&[OTHER]), vec![whole(&grant.id)]),
        listed_revoke(81, 3, Computers::Fleet, vec![whole(&id(99))]),
        listed_revoke(
            86,
            3,
            Computers::Fleet,
            vec![Cancel::Subject {
                subject: "secret:sample".into(),
                row_key: None,
                action_id: None,
            }],
        ),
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

    // A fleet-wide revoke naming exactly this grant is how another computer removes it.
    let (_dir, _, elsewhere) = secret_rig();
    seed_secret(&elsewhere);
    let other_grant = apply_flow(&guard, &elsewhere, &call, &signer, 2).await;
    let wide = listed_revoke(87, 3, Computers::Fleet, vec![whole(&other_grant.id)]);
    let bytes = signed(&wide, None, &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &elsewhere, &bytes, 4, &book, &Reports::default()).await,
        applied()
    );
    assert!(serving(&guard, &elsewhere, &call, 4).is_empty());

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
async fn removing_another_computers_grant_marks_its_copy_and_completes_when_the_revoke_returns() {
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
        json!({"outcome":"revoked"})
    );
    // The page still lists the copy, so a second removal succeeds and queues nothing new.
    assert_eq!(off_target_intents(&store).len(), 1);

    // The queue hands it to Connected Devices on every pass until its revoke returns.
    let pending = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let revoke = revoke_record(&pending);
    assert_eq!(revoke.computers, Computers::Fleet);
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
        applied()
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

/// A vault on `machine` with its own fleet record key.
fn vault_on(machine: &str) -> (TestTempDir, EncryptedStore, FleetRecordGuard) {
    let (dir, _, store) = secret_rig();
    seed_secret(&store);
    store.ensure_fleet_keys(1).unwrap();
    (dir, store, FleetRecordGuard::new(machine.into()))
}

/// Whether the store's accepted grant `id` still allows use on `machine`.
fn serves(guard: &FleetRecordGuard, store: &EncryptedStore, id: &str, now: u64) -> bool {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(guard
                .fleet_secret_use_candidates(tx, now, |_, _| true)?
                .iter()
                .any(|candidate| candidate.key.id == id))
        })
        .unwrap()
}

/// The key book a vault reads while `computers` are paired: the approving device and each
/// computer's vault key.
struct FleetBook {
    device: DeviceKey,
    computers: Vec<(String, [u8; 32])>,
}

impl KeyBook for FleetBook {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        (records::fingerprint(&self.device.public_key) == fingerprint).then(|| self.device.clone())
    }
    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.computers
            .iter()
            .filter(|(id, _)| id == box_id)
            .map(|(_, key)| *key)
            .collect()
    }
}

fn vault_key(store: &EncryptedStore) -> [u8; 32] {
    let key = store.get(crate::fleet::RECORD_KEY_ID).unwrap();
    crate::signing::ed25519_public_bytes(std::str::from_utf8(key.payload.expose()).unwrap())
        .unwrap()
}

async fn deliver_to(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    bytes: &[u8],
    now: u64,
    book: FleetBook,
) -> RecordAnswer {
    guard
        .deliver(store, bytes, || now, ready(Some(book)), &Reports::default())
        .await
        .unwrap()
}

/// The next queued removal, signed by the vault's own signer as Connected Devices has it done.
fn signed_by_vault(guard: &FleetRecordGuard, store: &EncryptedStore, now: u64) -> Vec<u8> {
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
    let pending = store
        .next_local_fleet_revoke(guard.machine_id(), "")
        .unwrap()
        .unwrap();
    let record = Record::decode(&pending.record).unwrap();
    let signed = sign_record(
        store,
        Some(guard),
        &BASE64_URL_SAFE_NO_PAD.encode(&pending.record),
        now,
    )
    .expect("the vault signs its own removal");
    let signature = BASE64_URL_SAFE_NO_PAD
        .decode(&signed.signature_b64url)
        .unwrap();
    records::encode_container(&record, &signed.signer, &signature, None).unwrap()
}

/// A grant that serves on the computer `OTHER`, with its inert copy on the computer
/// `MACHINE`, which has removed it at 3.
struct RemovedElsewhere {
    here: (TestTempDir, EncryptedStore, FleetRecordGuard),
    there: (TestTempDir, EncryptedStore, FleetRecordGuard),
    device: SigningKey,
    grant: String,
}

impl RemovedElsewhere {
    async fn new() -> Self {
        let here = vault_on(MACHINE);
        let there = vault_on(OTHER);
        let device = key(52);
        let built = prepare_flow(&there.2, &there.1, &versioned("sample", 1), 1).unwrap();
        let (grant, bytes) = signed_preparation(&built, &device);
        let book = || FleetBook {
            device: public(&device, None),
            computers: Vec::new(),
        };
        assert_eq!(
            deliver_to(&there.2, &there.1, &bytes, 2, book()).await,
            applied()
        );
        assert_eq!(
            deliver_to(&here.2, &here.1, &bytes, 2, book()).await,
            answer("wrong_computer")
        );
        assert_eq!(
            here.1
                .secret_permissions_revoke(&grant.id, "operator", 3)
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        // Removing it here changes nothing there yet.
        assert!(serves(&there.2, &there.1, &grant.id, 3));
        Self {
            here,
            there,
            device,
            grant: grant.id,
        }
    }

    fn book(&self, paired: bool) -> FleetBook {
        FleetBook {
            device: public(&self.device, None),
            computers: paired
                .then(|| (MACHINE.to_owned(), vault_key(&self.here.1)))
                .into_iter()
                .collect(),
        }
    }
}

#[tokio::test]
async fn a_grant_removed_for_another_computer_stops_serving_there() {
    let t = RemovedElsewhere::new().await;
    let (_, here, here_guard) = &t.here;
    let (_, there, there_guard) = &t.there;
    assert_eq!(unresolved(here), 1);
    let bytes = signed_by_vault(here_guard, here, 4);
    assert_eq!(
        deliver_to(there_guard, there, &bytes, 5, t.book(true)).await,
        applied()
    );
    assert!(!serves(there_guard, there, &t.grant, 5));
    // It is addressed to every computer, so it comes back here and completes the removal.
    assert_eq!(
        deliver_to(here_guard, here, &bytes, 5, t.book(true)).await,
        applied()
    );
    assert_eq!(
        off_target_intents(here),
        [(OTHER.to_owned(), t.grant.clone(), None, true)]
    );
    assert!(here.next_local_fleet_revoke(MACHINE, "").unwrap().is_none());
}

#[tokio::test]
async fn fleet_wide_own_removal_counts_until_its_verified_container_is_retained() {
    use crate::store::fleet_records::{LocalRevokeSubmission, RecordPhase};
    let t = RemovedElsewhere::new().await;
    let (_, here, guard) = &t.here;
    let offer = here.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let bytes = signed_by_vault(guard, here, 4);
    let record = Record::decode(&offer.record).unwrap();
    here.finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert_eq!(unresolved(here), 1);
    here.finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Refused)
        .unwrap();
    assert_eq!(unresolved(here), 1);

    assert_eq!(
        deliver_to(guard, here, &bytes, 5, t.book(false)).await,
        answer("signer_unknown")
    );
    assert_eq!(unresolved(here), 1);
    assert_eq!(
        deliver_to(guard, here, &bytes, 6, t.book(true)).await,
        applied()
    );
    assert_eq!(unresolved(here), 0);
    assert_eq!(
        here.fleet_held_record(&record_key(&record))
            .unwrap()
            .unwrap()
            .phase,
        RecordPhase::Accepted
    );
    assert_eq!(
        here.fleet_held_container_page(0, 6, 8)
            .unwrap()
            .into_iter()
            .map(|(_, b)| b)
            .collect::<Vec<_>>(),
        std::slice::from_ref(&bytes)
    );
    here.finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert!(here.next_local_fleet_revoke(MACHINE, "").unwrap().is_none());
    assert!(here.fleet_secret_inert_listing().unwrap().copies[0].removed);

    here.with_fleet_record_transaction(|tx| {
        tx.test_execute(
        "INSERT INTO fleet_local_revoke_intents (fleet_id, record_id, grant_id, issued_at_ms, state)
         VALUES (?1, 'unsigned-local', ?2, 5, 'unbuilt')", params![FLEET, t.grant],
    )
    })
    .unwrap();
    assert_eq!(unresolved(here), 1);
    here.with_recovery_transaction(|tx| tx.reset_fleet_records(7))
        .unwrap();
    assert!(here.fleet_held_container_page(0, 7, 8).unwrap().is_empty());
    assert_eq!(
        off_target_intents(here),
        [(OTHER.to_owned(), t.grant.clone(), None, true)]
    );
    assert!(local_intents(here).is_empty());
    assert_eq!(unresolved(here), 1);
    assert_eq!(
        deliver_to(guard, here, &bytes, 8, t.book(true)).await,
        applied()
    );
    assert_eq!(unresolved(here), 0);
}

#[tokio::test]
async fn a_fleet_wide_removal_from_a_computer_outside_the_fleet_cuts_nothing() {
    let t = RemovedElsewhere::new().await;
    let (_, here, here_guard) = &t.here;
    let (_, there, there_guard) = &t.there;
    let bytes = signed_by_vault(here_guard, here, 4);
    // The signing computer has been removed from the fleet: its key no longer counts.
    assert_eq!(
        deliver_to(there_guard, there, &bytes, 5, t.book(false)).await,
        answer("signer_unknown")
    );
    assert!(serves(there_guard, there, &t.grant, 5));

    // The same cancel signed by a current computer, but for another fleet.
    let revoke = Record::Revoke(Revoke {
        fleet_id: FLEET_B.into(),
        ..match listed_revoke(90, 3, Computers::Fleet, vec![whole(&t.grant)]) {
            Record::Revoke(revoke) => revoke,
            _ => unreachable!(),
        }
    });
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signer = Signer::Computer {
        box_id: THIRD_BOX.into(),
    };
    let signature = pair.sign(&records::signing_input(&revoke, &signer));
    let bytes = records::encode_container(&revoke, &signer, signature.as_ref(), None).unwrap();
    let book = FleetBook {
        device: public(&t.device, None),
        computers: vec![(
            THIRD_BOX.to_owned(),
            pair.public_key().as_ref().try_into().unwrap(),
        )],
    };
    assert_eq!(
        deliver_to(there_guard, there, &bytes, 5, book).await,
        answer("fleet_mismatch")
    );
    assert!(serves(there_guard, there, &t.grant, 5));
}

const THIRD_BOX: &str = "cccccccccccccccccccccccccccccccc";

#[tokio::test]
async fn only_a_requested_removal_of_another_computers_grant_is_signed() {
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
    let t = RemovedElsewhere::new().await;
    let (_, here, guard) = &t.here;
    let pending = here.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    let sign = |record: &Record| {
        let bytes = BASE64_URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap());
        sign_record(here, Some(guard), &bytes, 4)
            .map(|_| ())
            .map_err(|refusal| refusal.code)
    };
    let queued = Record::decode(&pending.record).unwrap();
    assert_eq!(sign(&queued), Ok(()));
    let revoke = revoke_record(&pending);
    // Another grant under the queued id, and the queued cancel listing the other computer.
    assert_eq!(
        sign(&Record::Revoke(Revoke {
            cancels: vec![whole(&id(99))],
            ..revoke_record(&pending)
        })),
        Err("revoke_not_requested")
    );
    assert_eq!(
        sign(&Record::Revoke(Revoke {
            computers: on(&[OTHER]),
            ..revoke
        })),
        Err("revoke_not_addressed")
    );
    here.with_fleet_record_transaction(|tx| {
        tx.test_execute(
            "UPDATE fleet_secret_off_target_removal_intents SET completed_at_ms = 5, open_request = NULL",
            [],
        )
    })
    .unwrap();
    // Closing the request proves nothing about the other computer. Until a signed copy is
    // back, the same removal can be signed again.
    assert_eq!(sign(&queued), Ok(()));
}

#[tokio::test]
async fn a_refused_removal_of_another_computers_grant_can_be_started_again() {
    use crate::store::fleet_records::LocalRevokeSubmission;
    for late_first in [true, false] {
        let t = RemovedElsewhere::new().await;
        let (_, here, _) = &t.here;
        let removed = || here.fleet_secret_inert_listing().unwrap().copies[0].removed;
        let next = || here.next_local_fleet_revoke(MACHINE, "").unwrap();
        let pending = next().unwrap();
        here.finish_local_fleet_revoke(&pending, LocalRevokeSubmission::Refused)
            .unwrap();
        assert!(!removed());
        assert!(next().is_none());
        assert_eq!(unresolved(here), 1);

        assert_eq!(
            here.secret_permissions_revoke(&t.grant, "operator", 5)
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        assert_eq!(
            here.secret_permissions_revoke(&t.grant, "operator", 6)
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        assert!(removed());
        let again = next().unwrap();
        assert_eq!(again.record_id, pending.record_id);
        assert_eq!(again.record, pending.record);
        assert_eq!(off_target_intents(here).len(), 1);

        if late_first {
            here.finish_local_fleet_revoke(&pending, LocalRevokeSubmission::Refused)
                .unwrap();
            assert!(removed());
        }
        here.finish_local_fleet_revoke(&again, LocalRevokeSubmission::Accepted)
            .unwrap();
        assert!(removed());
        if !late_first {
            here.finish_local_fleet_revoke(&pending, LocalRevokeSubmission::Refused)
                .unwrap();
            assert!(removed());
        }
        assert_eq!(unresolved(here), 1);
        let (refused, latest) = here
            .with_raw_conn(|conn| {
                conn.query_row(
            "SELECT refused, latest_offer_result FROM fleet_secret_off_target_removal_intents", [],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, String>(1)?)),
        )
            })
            .unwrap();
        assert!(refused);
        assert_eq!(latest, if late_first { "accepted" } else { "refused" });
        here.finish_local_fleet_revoke(&again, LocalRevokeSubmission::Refused)
            .unwrap();
        assert!(!removed());
        assert!(next().is_none());
        assert_eq!(unresolved(here), 1);
    }
}

fn unresolved(store: &EncryptedStore) -> usize {
    store
        .with_fleet_record_read(|tx| tx.unresolved_own_removal_count(FLEET))
        .unwrap()
}

#[tokio::test]
async fn a_removal_queued_for_one_listed_computer_is_sent_to_the_fleet() {
    let t = RemovedElsewhere::new().await;
    let (_, here, guard) = &t.here;
    let old = listed_revoke(91, 3, on(&[OTHER]), vec![whole(&t.grant)]);
    let key = record_key(&old);
    here.with_fleet_record_transaction(|tx| {
        tx.test_execute(
            "UPDATE fleet_secret_off_target_removal_intents
             SET record_id = ?1, record_digest = ?2, record = ?3",
            params![key.id, key.digest, old.canonical_bytes().unwrap()],
        )
    })
    .unwrap();
    here.prepare_local_fleet_revokes(MACHINE).unwrap();
    let pending = here.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_ne!(pending.record_id, key.id);
    let revoke = revoke_record(&pending);
    assert_eq!(revoke.computers, Computers::Fleet);
    assert_eq!(revoke.issued_at_ms, 3);
    assert_eq!(revoke.cancels, [whole(&t.grant)]);
    // Preparing again leaves a fleet-wide removal alone, and it reaches the other computer.
    here.prepare_local_fleet_revokes(MACHINE).unwrap();
    let bytes = signed_by_vault(guard, here, 4);
    assert_eq!(
        deliver_to(&t.there.2, &t.there.1, &bytes, 5, t.book(true)).await,
        applied()
    );
    assert!(!serves(&t.there.2, &t.there.1, &t.grant, 5));
}

#[tokio::test]
async fn a_secret_permission_taken_away_on_a_removed_computer_stays_away_after_its_return() {
    use crate::store::grant_revoke::{GrantRevokeApplication, GrantRevokeRequest};

    for way in ["row", "grant", "install", "signed revoke", "event", "none"] {
        let (_dir, _, store) = secret_rig();
        seed_secret(&store);
        let guard = FleetRecordGuard::new(MACHINE.into());
        let signer = key(52);
        let call = versioned("sample", 1);
        let grant = apply_flow(&guard, &store, &call, &signer, 2).await;
        let row = || {
            store.secret_permissions_list(None, 3).unwrap()["grants"][0]["id"]
                .as_str()
                .map(str::to_owned)
        };
        store.record_removal_from_account(true).unwrap();
        assert!(serving(&guard, &store, &call, 3).is_empty());
        let id = row().expect("the row stays listed");
        assert!(id.starts_with("fleet:"));
        let revoked = json!({"outcome":"revoked"});
        match way {
            "row" => assert_eq!(
                store
                    .secret_permissions_revoke_on_machine(&id, "operator", 3, Some(MACHINE))
                    .unwrap(),
                revoked
            ),
            "grant" => assert_eq!(
                store
                    .secret_permissions_revoke_on_machine(&grant.id, "operator", 3, Some(MACHINE))
                    .unwrap(),
                revoked
            ),
            "install" => assert_eq!(store.revoke_flow_grants(INSTALL, None).unwrap(), 1),
            "signed revoke" => {
                let record = listed_revoke(90, 3, on(&[MACHINE]), vec![whole(&grant.id)]);
                let bytes = signed(&record, None, &device(&signer), &signer);
                let book = signer_book(&signer);
                assert_eq!(
                    deliver(&guard, &store, &bytes, 3, &book, &Reports::default()).await,
                    applied()
                );
            }
            "event" => {
                let request = GrantRevokeRequest {
                    account: "box_fixture",
                    revoke_id: "event",
                    module: crate::MODULE_ID,
                    grant_id: &id,
                    granted_at_ms: None,
                    requested_at_ms: 3,
                    device_checked: false,
                    fleet: None,
                };
                let GrantRevokeApplication::Confirmed(confirmation) =
                    store.apply_grant_revoke(&request, Some(MACHINE)).unwrap()
                else {
                    panic!("this removal is confirmed at once")
                };
                let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
                assert_eq!(body["outcome"], "revoked");
            }
            _ => {
                store.record_removal_from_account(false).unwrap();
                assert_eq!(
                    serving(&guard, &store, &call, 4),
                    [grant.id],
                    "without a removal it counts again"
                );
                continue;
            }
        }
        assert_eq!(row(), None, "{way}");
        store.record_removal_from_account(false).unwrap();
        assert!(serving(&guard, &store, &call, 4).is_empty(), "{way}");
        assert_eq!(row(), None, "{way}");
    }
}
