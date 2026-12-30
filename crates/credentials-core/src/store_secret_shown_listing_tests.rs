use std::collections::BTreeSet;

use cingulate_grant::GrantInput;
use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Kind, Record, Revoke, Signer};
use p256::ecdsa::SigningKey;
use rusqlite::params;

use super::*;
use crate::{
    agent_secret::{FlowIdentity, SecretScope},
    fleet_record_guard::record_shown,
    store::{
        fleet_records::{LocalRevokeSubmission, RecordHeader, RecordKey, ShownGroup},
        taxonomy_tests,
    },
    test_support::{fleet_records, secret_page},
};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "00000000000000000000000000000001";
const A: &str = "00000000000000000000000000000002";
const B: &str = "00000000000000000000000000000003";
const FP_A: &str = "11111111111111111111111111111111";
const FP_B: &str = "22222222222222222222222222222222";
const NOW: i64 = 20;

fn api() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.test".into(),
        location: "header:X-Api-Key".into(),
        path_prefix: None,
    }
}

fn id(n: u16) -> String {
    format!("{n:032x}")
}

fn offer(input: GrantInput, seed: u8) -> (RecordKey, Vec<u8>) {
    let signer = SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
    fleet_records::device_grant(input, FLEET, 10, 11, &signer)
}

fn agent(n: u16, target: &str, name: &str, expiry: Option<i64>) -> GrantInput {
    secret_page::agent_grant_input(
        &id(n),
        target,
        name,
        &api(),
        "agent_a",
        expiry.is_none(),
        expiry,
    )
}

fn keep(store: &EncryptedStore, bytes: &[u8]) {
    record_shown(store, Some(MACHINE), bytes, 10).unwrap();
}

fn read(store: &EncryptedStore) -> Vec<ShownGroup> {
    store.fleet_shown_groups(Some(MACHINE), NOW as u64).unwrap()
}

fn list(
    store: &EncryptedStore,
    groups: &[ShownGroup],
    statuses: &BTreeMap<RecordKey, ShownStatus>,
) -> Value {
    store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                shown_groups: groups,
                shown_statuses: Some(statuses),
                ..FleetPageInputs::default()
            },
            || NOW,
        )
        .unwrap()
}

fn applied(fp: &str) -> ShownStatus {
    ShownStatus::Applied(fp.into())
}

#[test]
fn shown_list_uses_signed_display_fields_and_keeps_a_matching_local_name_separate() {
    let (_root, store) = taxonomy_tests::rig("shown-list-fields", 64);
    secret_page::switched(&store, FLEET, true);
    secret_page::agent_secret(&store, "sample", &id(16), &api());
    let flow = secret_page::flow_grant_input(
        &id(3),
        A,
        "sample",
        &api(),
        &FlowIdentity {
            flow_id: "flow-test".into(),
            install_id: "install-test".into(),
            version: 3,
            code_hash: "d".repeat(64),
        },
        Some(vec!["GET".into()]),
    );
    let (record, payload) = fleet_records::grant(flow.clone(), FLEET, 10, 11);
    let canonical = record.canonical_bytes().unwrap();
    let Record::Grant(record) = record else {
        panic!("expected a grant")
    };
    let (flow_key, flow_bytes) = offer(flow, 44);
    let record_digest = fingerprint(&canonical);
    assert_eq!(
        BTreeSet::from([
            record_digest.clone(),
            fingerprint(&payload),
            fingerprint(&flow_bytes)
        ])
        .len(),
        3
    );

    let login_scope = SecretScope::SiteLogin {
        origin: "https://login.test".into(),
    };
    let mut login = secret_page::agent_grant_input(
        &id(2),
        B,
        "login",
        &login_scope,
        "agent_a",
        false,
        Some(40),
    );
    login.rows[0].actions = vec![
        crate::agent_policy::secret_vocabulary::load()
            .unwrap()
            .sign_in,
    ];
    let (login_key, login_bytes) = offer(login, 44);
    let (same_name, same_bytes) = offer(agent(1, A, "sample", None), 44);
    let (first_name, first_bytes) = offer(agent(4, A, "earlier", None), 44);
    for bytes in [&login_bytes, &flow_bytes, &same_bytes, &first_bytes] {
        keep(&store, bytes);
    }
    let statuses = BTreeMap::from([
        (login_key.clone(), applied(FP_B)),
        (flow_key, applied(FP_A)),
        (same_name, applied(FP_A)),
        (first_name, applied(FP_A)),
    ]);
    let mut page = list(&store, &read(&store), &statuses);
    let shown = page
        .as_object_mut()
        .unwrap()
        .remove("shown_grants")
        .unwrap();
    assert_eq!(page, store.secret_desktop_list(|| NOW).unwrap());
    assert_eq!(page["secrets"][0]["name"], "sample");
    assert_eq!(page["secrets"][0]["fleet_grants"], json!([]));
    let keys: Vec<_> = shown
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["grant"]["grant_id"].as_str().unwrap())
        .collect();
    assert_eq!(keys, [id(4), id(1), id(3), id(2)]);
    assert_eq!(
        shown[2],
        json!({
            "computer":format!("fed-computer:{FP_A}"), "name":"sample", "can_revoke":true,
            "grant":{"grant_id":record.id, "record_digest":record_digest, "state":"live",
                "holder":{"kind":"flow", "flow_id":"flow-test", "install_id":"install-test", "version":3},
                "duration":"version", "methods":["GET"]}
        })
    );
    assert_eq!(
        shown[3],
        json!({
            "computer":format!("fed-computer:{FP_B}"), "name":"login", "can_revoke":true,
            "grant":{"grant_id":login_key.id, "record_digest":login_key.digest, "state":"live",
                "holder":{"kind":"agent", "agent_id":"agent_a", "workers":false},
                "duration":"hour", "expires_at_ms":40, "sign_in":true}
        })
    );
}

fn exec(store: &EncryptedStore, sql: &str) {
    store
        .with_fleet_record_transaction(|tx| tx.test_execute(sql, []))
        .unwrap();
}

#[test]
fn shown_list_rechecks_local_gates_and_exact_instances_after_lookup() {
    let (_root, store) = taxonomy_tests::rig("shown-list-final-fence", 65);
    secret_page::switched(&store, FLEET, true);
    let (key, bytes) = offer(agent(1, A, "sample", Some(30)), 44);
    keep(&store, &bytes);
    let groups = read(&store);
    let status = BTreeMap::from([(key.clone(), applied(FP_A))]);
    let check = || list(&store, &groups, &status).get("shown_grants").is_some();
    assert!(check());
    for (close, open) in [
        ("UPDATE secret_permission_state SET mode='forwarded'", "UPDATE secret_permission_state SET mode='fleet'"),
        ("UPDATE secret_switch_runs SET caught_up_receipt_id=NULL", "UPDATE secret_switch_runs SET caught_up_receipt_id=1"),
        ("UPDATE fleet_paused_fleets SET paused = 1", "UPDATE fleet_paused_fleets SET paused = 0"),
        ("INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)", "DELETE FROM settings WHERE name='fleet.computer_removed_from_account'"),
    ] {
        exec(&store, close);
        assert!(!check(), "gate did not close: {close}");
        exec(&store, open);
        assert!(check());
    }
    for (machine, now) in [(None, NOW), (Some(MACHINE), 30)] {
        assert!(store
            .secret_desktop_list_with(
                FleetPageInputs {
                    machine,
                    shown_groups: &groups,
                    shown_statuses: Some(&status),
                    ..FleetPageInputs::default()
                },
                || now
            )
            .unwrap()
            .get("shown_grants")
            .is_none());
    }
    let signer = &groups[0].members()[0].grant.signer;
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_approver_key_removals VALUES (?1, x'03', 1, 2)",
                [signer],
            )
        })
        .unwrap();
    assert!(!check());
    exec(&store, "DELETE FROM fleet_approver_key_removals");
    let (_, replacement) = offer(agent(1, A, "sample", Some(30)), 45);
    keep(&store, &replacement);
    assert!(!check());
    assert!(list(&store, &read(&store), &status)
        .get("shown_grants")
        .is_some());

    let control = secret_page::keep_inert_copy(&store, FLEET, agent(1, B, "checked", None), 10);
    assert_ne!(control.digest, key.digest);
    let reply = list(&store, &read(&store), &status);
    assert!(reply.get("shown_grants").is_none());
    assert_eq!(
        reply["other_computers"][0]["secrets"][0]["fleet_grants"][0]["record_digest"],
        control.digest
    );
}

#[test]
fn shown_list_resolves_conflicts_before_filtering_the_sibling() {
    let (_root, store) = taxonomy_tests::rig("shown-list-conflicts", 66);
    secret_page::switched(&store, FLEET, true);
    let (g, a) = offer(agent(1, A, "sample", None), 44);
    let (h, b) = offer(agent(1, B, "sample", Some(NOW)), 45);
    for bytes in [&a, &b] {
        keep(&store, bytes);
    }
    let snapshot = read(&store);
    store.with_fleet_record_transaction(|tx| {
        let signer = &snapshot[0].members().iter().find(|m| m.grant.key == h).unwrap().grant.signer;
        tx.test_execute("INSERT INTO fleet_counted_device_keys (fingerprint, public_key, fleet_since_ms, is_local, state)
            VALUES (?1, x'01', 1, 0, 'counting')", [signer])
    }).unwrap();
    let mut statuses = BTreeMap::from([(g.clone(), applied(FP_A))]);
    assert!(list(&store, &snapshot, &statuses)
        .get("shown_grants")
        .is_none());
    for h_status in [ShownStatus::Undecided, applied(FP_B)] {
        statuses.insert(h.clone(), h_status);
        assert!(list(&store, &snapshot, &statuses)
            .get("shown_grants")
            .is_none());
    }
    statuses.insert(h, ShownStatus::Ended);
    let first = list(&store, &snapshot, &statuses);
    assert_eq!(first["shown_grants"][0]["grant"]["record_digest"], g.digest);
    assert_eq!(read(&store)[0].members().len(), 1);
    assert_eq!(
        list(&store, &read(&store), &BTreeMap::from([(g, applied(FP_A))])),
        first
    );
}

#[test]
fn shown_list_removing_follows_only_an_open_intent_for_the_id_and_row() {
    let (_root, store) = taxonomy_tests::rig("shown-list-removing", 67);
    secret_page::switched(&store, FLEET, true);
    let (g, bytes) = offer(agent(1, B, "sample", None), 44);
    keep(&store, &bytes);
    let groups = read(&store);
    let row = &groups[0].members()[0].grant.row_key;
    let status = BTreeMap::from([(g.clone(), applied(FP_B))]);
    let shown = || list(&store, &groups, &status)["shown_grants"][0].clone();
    let has_open = || {
        store
            .with_fleet_record_read(|tx| tx.has_open_off_target_removal(FLEET, &g.id, row))
            .unwrap()
    };
    let queue = |n, fleet, row_key| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.queue_off_target_removal(fleet, A, &g.id, row_key, &id(n), 21)
            })
            .unwrap()
    };
    queue(10, FLEET, Some("wrong-row"));
    queue(11, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", None);
    let baseline = shown();
    assert_eq!(baseline["can_revoke"], true);
    assert!(baseline["grant"].get("removing").is_none());
    for (n, row_key) in [(12, Some(row.as_str())), (13, None)] {
        queue(n, FLEET, row_key);
        assert!(has_open());
        let removing = shown();
        assert_eq!(removing["grant"]["removing"], true);
        assert_eq!(removing["can_revoke"], false);
        assert!(list(&store, &groups, &BTreeMap::new())
            .get("shown_grants")
            .is_none());
        if row_key.is_some() {
            exec(&store, "UPDATE fleet_secret_off_target_removal_intents SET completed_at_ms=21, open_request=NULL WHERE row_key!='wrong-row'");
        } else {
            store
                .finish_local_fleet_revoke_fixture(&id(n), LocalRevokeSubmission::Refused)
                .unwrap();
            assert_eq!(shown(), baseline);
            assert!(!has_open());
            queue(14, FLEET, row_key);
            let offer = store
                .next_local_fleet_revoke(MACHINE, &id(12))
                .unwrap()
                .unwrap();
            assert_eq!(offer.record_id, id(n));
            store
                .finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Accepted)
                .unwrap();
            assert_eq!(shown()["grant"]["removing"], true);
            assert_eq!(shown()["can_revoke"], false);
            assert!(has_open());
            store
                .finish_local_fleet_revoke(&offer, LocalRevokeSubmission::Refused)
                .unwrap();
        }
        assert_eq!(shown(), baseline);
        assert!(!has_open());
    }
}

fn cancel(
    store: &EncryptedStore,
    n: u16,
    computers: Computers,
    row_key: Option<String>,
    action_id: Option<String>,
) {
    let revoke = Record::Revoke(Revoke {
        id: id(n),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers,
        issued_at_ms: 20,
        cancels: vec![Cancel::Grant {
            grant_id: id(1),
            row_key,
            action_id,
        }],
    });
    let bytes = revoke.canonical_bytes().unwrap();
    let header = RecordHeader {
        key: RecordKey {
            id: id(n),
            digest: fingerprint(&bytes),
        },
        kind: Kind::Revoke,
        fleet_id: FLEET.into(),
        deliver_until_ms: None,
    };
    store
        .with_fleet_record_transaction(|tx| tx.keep_off_target_revoke(&header, &bytes, 20))
        .unwrap();
}

#[test]
fn shown_list_checked_cancels_cover_members_not_conflict_groups_and_survive_resend() {
    use crate::{contract, test_support::open_ready_sqlite, MasterKey};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    let (root, store) = taxonomy_tests::rig("shown-list-cancels", 68);
    let reopen = || {
        EncryptedStore::open(
            open_ready_sqlite(&StorageDescriptor {
                module_id: contract::MODULE_ID.into(),
                storage_namespace: contract::STORAGE_NAMESPACE.into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
            MasterKey::from_bytes([68; 32]),
        )
        .unwrap()
    };
    secret_page::switched(&store, FLEET, true);
    let (g, a) = offer(agent(1, A, "sample", None), 44);
    let (h, b) = offer(agent(1, B, "sample", None), 45);
    for bytes in [&a, &b] {
        keep(&store, bytes);
    }
    let outcomes = |h_status| BTreeMap::from([(g.clone(), applied(FP_A)), (h.clone(), h_status)]);
    let read_page = |store: &EncryptedStore, hs| list(store, &read(store), &outcomes(hs));

    // Neither a two-target scope, a nonmatching row, nor a nonmatching action covers
    // the grant for computer A.
    cancel(
        &store,
        10,
        Computers::Listed(vec![A.into(), B.into()]),
        None,
        None,
    );
    cancel(
        &store,
        11,
        Computers::Listed(vec![A.into()]),
        Some("0".repeat(64)),
        None,
    );
    cancel(
        &store,
        12,
        Computers::Listed(vec![A.into()]),
        None,
        Some("github.actions.job_log".into()),
    );
    // A revoke for B misses the grant for A even though both versions have the same ID.
    cancel(&store, 13, Computers::Listed(vec![B.into()]), None, None);
    for hs in [applied(FP_B), ShownStatus::Undecided] {
        assert!(read_page(&store, hs).get("shown_grants").is_none());
    }
    let first = read_page(&store, ShownStatus::Ended);
    assert_eq!(first["shown_grants"][0]["can_revoke"], true);
    assert_eq!(first["shown_grants"][0]["grant"]["record_digest"], g.digest);
    assert_eq!(read_page(&store, ShownStatus::Ended), first);

    drop(store);
    let store = reopen();
    assert!(store.test_fleet_catch_up_question(FLEET).is_none());
    assert!(read(&store).is_empty());
    for bytes in [&a, &b] {
        keep(&store, bytes);
    }
    assert_eq!(read_page(&store, ShownStatus::Ended), first);
    cancel(&store, 14, Computers::Listed(vec![A.into()]), None, None);
    assert!(read_page(&store, ShownStatus::Ended)
        .get("shown_grants")
        .is_none());

    // A whole-fleet checked revoke is recorded even without a verified copy of the grant.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_record_removals VALUES (?1, ?2, ?3, ?4, ?5, 20, ?6)",
                params![
                    id(15),
                    "e".repeat(64),
                    FLEET,
                    serde_json::to_string(&Computers::Fleet).unwrap(),
                    serde_json::to_string(&vec![Cancel::Grant {
                        grant_id: g.id.clone(),
                        row_key: None,
                        action_id: None
                    }])
                    .unwrap(),
                    serde_json::to_string(&Signer::Device {
                        fingerprint: "9".repeat(64)
                    })
                    .unwrap()
                ],
            )
        })
        .unwrap();
    drop(store);
    let store = reopen();
    let (later, c) = offer(agent(1, B, "different-version", None), 44);
    keep(&store, &c);
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
    assert!(list(
        &store,
        &read(&store),
        &BTreeMap::from([(later, applied(FP_B))])
    )
    .get("shown_grants")
    .is_none());
}
