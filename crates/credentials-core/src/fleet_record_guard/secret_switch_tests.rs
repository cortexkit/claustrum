use super::*;

use crate::fleet_record_guard::{SecretSwitchPreparation, SwitchCard, MAX_SWITCH_CARD_RECORDS};
use crate::store::fleet_records::{SecretSwitchRefusal, SwitchOutcome, VerifiedHead};
use crate::store::GrantCardFilingOutcome;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const HEAD_B: &str = "agent_example_b";
const FLOW_HASH: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn heads() -> Vec<VerifiedHead> {
    [(AGENT, "Ada"), (HEAD_B, "Lin"), ("agent_example_c", "Sam")]
        .into_iter()
        .map(|(agent_id, display_name)| VerifiedHead {
            agent_id: agent_id.into(),
            display_name: display_name.into(),
        })
        .collect()
}

/// A vault that still forwards, with a current fleet and the `sample` secret.
fn forwarded_rig() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let (dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    seed_secret(&store);
    (dir, descriptor, store)
}

fn sql(store: &EncryptedStore, statement: &str, values: impl rusqlite::Params) -> usize {
    store
        .with_fleet_record_transaction(|tx| tx.test_execute(statement, values))
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn agent_grant(
    store: &EncryptedStore,
    id: &str,
    duration: &str,
    scope_kind: &str,
    coverage: &str,
    agent: Option<&str>,
    asking: &str,
) {
    let inserted = sql(
        store,
        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
             scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, agent_id,
              asking_member_id, covered)
         SELECT ?1, name, incarnation, 'reserved:prefrontal', ?2, 'H', ?3, ?4, 9999999999999, 1,
                'hash', ?5, ?6, (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation = agent_secrets.incarnation)
           FROM agent_secrets WHERE name = 'sample'",
        rusqlite::params![id, scope_kind, coverage, duration, agent, asking],
    );
    assert_eq!(inserted, 1);
}

fn flow_grant(store: &EncryptedStore, id: &str, install: &str, methods: Option<&str>) {
    let inserted = sql(
        store,
        "INSERT INTO secret_flow_grants (grant_id, secret_name, incarnation, flow_id, flow_version,
              flow_code_hash, flow_install_id, methods, granted_at_ms, envelope_sha256, covered)
         SELECT ?1, name, incarnation, 'release-flow', 1, ?2, ?3, ?4, 1, 'hash',
                (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation = agent_secrets.incarnation)
           FROM agent_secrets WHERE name = 'sample'",
        rusqlite::params![id, FLOW_HASH, install, methods],
    );
    assert_eq!(inserted, 1);
}

/// A saved key and one automation's entry grant for it, plus a connection item that the
/// switch neither inventories nor retires.
fn saved_key_grants(store: &EncryptedStore) {
    let provider = *crate::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap();
    store
        .create(
            provider.default_id,
            &super::secret_preparation_tests::saved_key(b"fixture"),
        )
        .unwrap();
    let pin = store
        .with_fleet_record_transaction(|tx| tx.test_entry_pin(provider.default_id))
        .unwrap()
        .unwrap();
    sql(
        store,
        "INSERT INTO flow_entry_grants (grant_id, provider, name, flow_id, flow_version,
             flow_code_hash, flow_install_id, credential_id, incarnation, fingerprint, host,
             location, path_prefix, methods, granted_at_ms, envelope_sha256)
         VALUES ('entry-1', ?1, 'OPENAI', 'release-flow', 1, ?2, 'install-entry', ?3, ?4, ?5, ?6,
                 'authorization_bearer', '/v1', '[\"POST\"]', 1, 'hash')",
        rusqlite::params![
            provider.key,
            FLOW_HASH,
            provider.default_id,
            pin.incarnation,
            pin.fingerprint,
            provider.hosts[0]
        ],
    );
    sql(
        store,
        "INSERT INTO flow_entry_grants (grant_id, provider, name, flow_id, flow_version,
             flow_code_hash, flow_install_id, connect_ref, host, location, path_prefix, methods,
             granted_at_ms, envelope_sha256)
         VALUES ('connect-1', ?1, 'CONNECTED', 'release-flow', 1, ?2, 'install-connect', 'ref',
                 ?3, 'authorization_bearer', '/', '[\"GET\"]', 1, 'hash')",
        rusqlite::params![provider.key, FLOW_HASH, provider.hosts[0]],
    );
}

fn outcomes(preparation: &SecretSwitchPreparation) -> BTreeMap<String, String> {
    preparation
        .entries
        .iter()
        .map(|entry| {
            let outcome = match &entry.outcome {
                SwitchOutcome::Mapped { display_name } => {
                    format!("mapped:{}", display_name.as_deref().unwrap_or("-"))
                }
                SwitchOutcome::Unmappable { reason } => reason.clone(),
            };
            (entry.grant_id.clone(), outcome)
        })
        .collect()
}

fn prepare_switch(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    now: i64,
) -> Result<SecretSwitchPreparation, SecretSwitchRefusal> {
    guard.prepare_secret_switch(store, now, &heads()).unwrap()
}

fn card_body(store: &EncryptedStore, run_id: &str) -> (Option<Value>, Option<String>) {
    let (body, state) = store
        .with_fleet_record_transaction(|tx| tx.test_switch_run(run_id))
        .unwrap()
        .expect("the run is recorded");
    (
        body.map(|body| serde_json::from_slice(&body).unwrap()),
        state,
    )
}

/// The record and payload bytes of each card entry, in filing order.
fn card_records(body: &Value) -> Vec<(Record, Vec<u8>)> {
    let grant = &body["grant"];
    let entries = match grant["records"].as_array() {
        Some(entries) => entries.clone(),
        None => vec![grant.clone()],
    };
    entries
        .iter()
        .map(|entry| {
            let decode = |field: &str| {
                URL_SAFE_NO_PAD
                    .decode(entry[field].as_str().unwrap())
                    .unwrap()
            };
            (
                Record::decode(&decode("record_b64url")).unwrap(),
                decode("payload_b64url"),
            )
        })
        .collect()
}

fn check(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    run_id: &str,
    now: u64,
) -> Result<(), SecretSwitchRefusal> {
    store
        .with_fleet_record_transaction(|tx| guard.check_secret_switch_baseline(tx, run_id, now))
        .unwrap()
}

fn changed(ids: &[&str]) -> Result<(), SecretSwitchRefusal> {
    Err(SecretSwitchRefusal::InventoryChanged {
        ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        role_changed: false,
    })
}

/// While a start waits for another write to end, the command that asked for it may give up. So
/// the start reads the time only once it holds the store. If it is too late by then, it
/// changes nothing, not even an earlier run that is still open.
#[test]
fn a_start_reads_the_time_once_it_holds_the_store_and_a_late_one_changes_nothing() {
    let (dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(
        &store,
        "a-head",
        "permanent",
        "head",
        "agent_and_workers",
        Some(AGENT),
        "",
    );
    let earlier = prepare_switch(&guard, &store, 1).unwrap();

    let probe = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    probe.busy_timeout(std::time::Duration::ZERO).unwrap();
    let store_is_held = || {
        let competing_write = probe.execute_batch("BEGIN IMMEDIATE; ROLLBACK;");
        assert_eq!(
            competing_write.err().and_then(|e| e.sqlite_error_code()),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
    };
    let late = guard.prepare_secret_switch_in_time(
        &store,
        || {
            store_is_held();
            None
        },
        &heads(),
    );
    assert_eq!(late.unwrap(), None);
    card_body(&store, &earlier.run_id);
    assert_eq!(check(&guard, &store, &earlier.run_id, 2), Ok(()));

    let in_time = guard.prepare_secret_switch_in_time(&store, || Some(2), &heads());
    let started = in_time.unwrap().expect("it is in time").unwrap();
    assert_eq!(check(&guard, &store, &started.run_id, 2), Ok(()));
}

#[test]
fn inventory_maps_live_head_permissions_and_leaves_the_rest_off_the_card() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(
        &store,
        "a-head",
        "permanent",
        "head",
        "agent_and_workers",
        Some(AGENT),
        "",
    );
    agent_grant(
        &store,
        "b-head",
        "permanent",
        "head",
        "scope",
        Some(HEAD_B),
        "",
    );
    agent_grant(
        &store,
        "c-unverified",
        "permanent",
        "head",
        "scope",
        Some("agent_x"),
        "",
    );
    agent_grant(
        &store,
        "d-remote",
        "permanent",
        "head",
        "scope",
        Some("agent_y"),
        "fed-computer:00000000000000000000000000000002",
    );
    agent_grant(
        &store,
        "e-worker",
        "permanent",
        "session",
        "scope",
        Some("agent_z"),
        "",
    );
    agent_grant(
        &store,
        "f-dup",
        "permanent",
        "head",
        "scope",
        Some("agent_example_c"),
        "",
    );
    agent_grant(
        &store,
        "g-dup",
        "permanent",
        "head",
        "agent_and_workers",
        Some("agent_example_c"),
        "",
    );
    for duration in ["once", "hour", "session"] {
        agent_grant(
            &store,
            &format!("short-{duration}"),
            duration,
            "head",
            "scope",
            Some(AGENT),
            "",
        );
    }
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    flow_grant(&store, "i-flow-no-methods", "install-other", None);
    saved_key_grants(&store);

    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    let expected: BTreeMap<String, String> = [
        ("a-head", "mapped:Ada"),
        ("b-head", "mapped:Lin"),
        ("c-unverified", "agent_not_verified"),
        ("d-remote", "asked_on_other_computer"),
        ("e-worker", "scope_kind_not_head"),
        ("f-dup", "binding_conflict"),
        ("g-dup", "binding_conflict"),
        ("h-flow", "mapped:-"),
        ("i-flow-no-methods", "methods_invalid"),
        ("entry-1", "mapped:-"),
    ]
    .into_iter()
    .map(|(id, outcome)| (id.to_owned(), outcome.to_owned()))
    .collect();
    assert_eq!(outcomes(&preparation), expected);
    assert_eq!(preparation.unmappable().count(), 6);
    assert_eq!(
        preparation.card,
        SwitchCard::Batch {
            records: 4,
            deadline_ms: 1 + SECRET_GRANT_DELIVER_WINDOW_MS
        }
    );

    let (body, state) = card_body(&store, &preparation.run_id);
    let body = body.unwrap();
    assert_eq!(state.as_deref(), Some("unfiled"));
    assert_eq!(body["kind"], "grant");
    assert_eq!(body["dedup_key"], preparation.run_id.as_str());
    let grant = body["grant"].as_object().unwrap();
    assert_eq!(
        grant.keys().collect::<Vec<_>>(),
        ["records"],
        "no alternatives or local choices"
    );
    let records = card_records(&body);
    let holders: Vec<Value> = records
        .iter()
        .map(|(record, payload)| {
            let Record::Grant(header) = record else {
                panic!("a grant")
            };
            assert_eq!(header.computers, Computers::Listed(vec![MACHINE.into()]));
            assert_eq!(
                header.deliver_until_ms,
                1 + SECRET_GRANT_DELIVER_WINDOW_MS as u64
            );
            let payload: Value = serde_json::from_slice(payload).unwrap();
            assert_eq!(payload["decision"], "keep_existing");
            assert_eq!(payload["rows"].as_array().unwrap().len(), 1);
            payload["rows"][0]["holder"].clone()
        })
        .collect();
    assert_eq!(holders[0]["agent_id"], AGENT);
    assert_eq!(
        holders[0]["workers"], true,
        "agent_and_workers maps to workers"
    );
    assert_eq!(holders[1]["agent_id"], HEAD_B);
    assert_eq!(holders[1]["workers"], false);
    assert_eq!(holders[2]["install_id"], "install-flow");
    assert_eq!(holders[3]["install_id"], "install-entry");

    let retire = store
        .with_fleet_record_transaction(|tx| tx.secret_switch_retire_set())
        .unwrap();
    assert_eq!(
        retire.secret_grants.len(),
        10,
        "short rows and unmappable rows retire too"
    );
    assert!(retire.secret_grants.contains(&"short-once".to_owned()));
    assert_eq!(retire.secret_flow_grants, ["h-flow", "i-flow-no-methods"]);
    assert_eq!(
        retire.flow_entry_grants,
        ["entry-1"],
        "a connection item stays"
    );
}

#[test]
fn the_switch_card_keeps_the_reviewed_flow_destination_and_omits_an_unreadable_one() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    flow_grant(&store, "reviewed", "install-reviewed", Some(r#"["GET"]"#));
    flow_grant(
        &store,
        "unreadable",
        "install-unreadable",
        Some(r#"["GET"]"#),
    );

    // Both grants depend on the same broad live rule. Only the reviewed destination
    // narrows that rule to the reports subtree.
    let reviewed = json!({
        "host": "x.test", "path_prefix": "/repos/a/reports", "location": "header:X-Api-Key"
    });
    for (id, destination) in [
        ("reviewed", reviewed.to_string()),
        ("unreadable", "{}".into()),
    ] {
        assert_eq!(
            sql(
                &store,
                "UPDATE secret_flow_grants SET destination=?1 WHERE grant_id=?2",
                rusqlite::params![destination, id]
            ),
            1
        );
    }

    let prepared = prepare_switch(&guard, &store, 1).unwrap();
    let unreadable = prepared
        .entries
        .iter()
        .find(|entry| entry.grant_id == "unreadable")
        .unwrap();
    assert!(matches!(
        unreadable.outcome,
        SwitchOutcome::Unmappable { .. }
    ));
    assert!(unreadable.destination.is_none());

    let (body, _) = card_body(&store, &prepared.run_id);
    let records = card_records(&body.unwrap());
    assert_eq!(records.len(), 1);
    let payload: Value = serde_json::from_slice(&records[0].1).unwrap();
    let [row] = payload["rows"].as_array().unwrap().as_slice() else {
        panic!("expected one flow on the switch card");
    };
    assert_eq!(row["holder"]["install_id"], "install-reviewed");
    assert_eq!(row["subject"]["destination"]["kind"], "agent_api_key");
    assert_eq!(row["subject"]["destination"]["use"], reviewed);
    assert_eq!(row["methods"], json!(["GET"]));
}

#[test]
fn a_saved_key_grant_on_a_remote_vault_goes_on_that_vaults_own_card() {
    let (_dir, _, store) = forwarded_rig();
    sql(
        &store,
        "INSERT INTO settings (name, value, updated_at_ms) VALUES
            ('secrets.home_member', 'fed-computer:00000000000000000000000000000002', 0),
            ('federation.self_member', 'fed-computer:00000000000000000000000000000003', 0)",
        [],
    );
    let guard = FleetRecordGuard::new(MACHINE.into());
    saved_key_grants(&store);
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    assert_eq!(
        preparation.role,
        crate::store::fleet_records::SwitchRole::Remote
    );
    assert_eq!(
        outcomes(&preparation),
        BTreeMap::from([("entry-1".to_owned(), "mapped:-".to_owned())])
    );
    assert_eq!(
        preparation.card,
        SwitchCard::Single {
            deadline_ms: 1 + SECRET_GRANT_DELIVER_WINDOW_MS
        }
    );
    let (body, _) = card_body(&store, &preparation.run_id);
    let body = body.unwrap();
    assert!(
        body["grant"]["record_b64url"].is_string(),
        "an ordinary grant card"
    );
    assert!(body["grant"].get("records").is_none());
    assert_eq!(card_records(&body).len(), 1);
}

#[test]
fn no_mappable_permission_files_no_card() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(&store, "short", "hour", "head", "scope", Some(AGENT), "");
    agent_grant(
        &store,
        "unverified",
        "permanent",
        "head",
        "scope",
        Some("agent_x"),
        "",
    );
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    assert_eq!(preparation.card, SwitchCard::None);
    assert_eq!(card_body(&store, &preparation.run_id), (None, None));
    assert_eq!(check(&guard, &store, &preparation.run_id, 2), Ok(()));
}

#[test]
fn switch_card_accepts_32_mappable_permissions_and_refuses_33_writing_nothing() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let many: Vec<VerifiedHead> = (0..=MAX_SWITCH_CARD_RECORDS)
        .map(|n| VerifiedHead {
            agent_id: format!("agent_many_{n:02}"),
            display_name: format!("Head {n}"),
        })
        .collect();
    for head in &many[..MAX_SWITCH_CARD_RECORDS] {
        agent_grant(
            &store,
            &head.agent_id,
            "permanent",
            "head",
            "scope",
            Some(&head.agent_id),
            "",
        );
    }
    let accepted = guard
        .prepare_secret_switch(&store, 1, &many)
        .unwrap()
        .unwrap();
    assert!(matches!(
        accepted.card,
        SwitchCard::Batch { records: 32, .. }
    ));
    let (body, _) = card_body(&store, &accepted.run_id);
    assert_eq!(card_records(&body.unwrap()).len(), 32);

    let last = &many[MAX_SWITCH_CARD_RECORDS];
    agent_grant(
        &store,
        &last.agent_id,
        "permanent",
        "head",
        "scope",
        Some(&last.agent_id),
        "",
    );
    // A no-op update reports how many rows the table holds.
    let rows = |store: &EncryptedStore| {
        sql(
            store,
            "UPDATE secret_prepared_records SET rowid = rowid",
            [],
        )
    };
    let prepared_before = rows(&store);
    assert_eq!(
        guard.prepare_secret_switch(&store, 2, &many).unwrap(),
        Err(SecretSwitchRefusal::BatchTooLarge { mappable: 33 })
    );
    assert_eq!(rows(&store), prepared_before);
    assert!(
        card_body(&store, &accepted.run_id).0.is_some(),
        "the earlier run is untouched"
    );
    assert_eq!(
        check(&guard, &store, &accepted.run_id, 3),
        changed(&[&last.agent_id])
    );
}

#[test]
fn commit_check_refuses_every_change_to_the_baseline_and_reset_discards_the_run() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(
        &store,
        "a-head",
        "permanent",
        "head",
        "scope",
        Some(AGENT),
        "",
    );
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    agent_grant(&store, "short", "once", "head", "scope", Some(AGENT), "");
    let first = prepare_switch(&guard, &store, 1).unwrap();
    let run = first.run_id.as_str();
    assert_eq!(check(&guard, &store, run, 2), Ok(()));

    // A short row is not inventoried, so a new one changes nothing.
    agent_grant(
        &store,
        "short-2",
        "session",
        "head",
        "scope",
        Some(AGENT),
        "",
    );
    assert_eq!(check(&guard, &store, run, 2), Ok(()));
    agent_grant(
        &store,
        "added",
        "permanent",
        "head",
        "scope",
        Some(HEAD_B),
        "",
    );
    assert_eq!(check(&guard, &store, run, 2), changed(&["added"]));
    sql(
        &store,
        "DELETE FROM secret_grants WHERE grant_id = 'added'",
        [],
    );
    assert_eq!(check(&guard, &store, run, 2), Ok(()));
    sql(
        &store,
        "UPDATE secret_grants SET coverage = 'agent_and_workers' WHERE grant_id = 'a-head'",
        [],
    );
    assert_eq!(check(&guard, &store, run, 2), changed(&["a-head"]));
    sql(
        &store,
        "UPDATE secret_grants SET coverage = 'scope' WHERE grant_id = 'a-head'",
        [],
    );
    sql(
        &store,
        "DELETE FROM secret_flow_grants WHERE grant_id = 'h-flow'",
        [],
    );
    assert_eq!(check(&guard, &store, run, 2), changed(&["h-flow"]));
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    assert_eq!(check(&guard, &store, run, 2), Ok(()));

    // A prepared record no longer held, or past its deadline, names its grant.
    let deadline = (1 + SECRET_GRANT_DELIVER_WINDOW_MS) as u64;
    assert_eq!(check(&guard, &store, run, deadline - 1), Ok(()));
    assert_eq!(
        check(&guard, &store, run, deadline),
        changed(&["a-head", "h-flow"])
    );
    sql(
        &store,
        "UPDATE secret_prepared_records SET active = 0
          WHERE flow_install_id IS NULL",
        [],
    );
    assert_eq!(check(&guard, &store, run, 2), changed(&["a-head"]));
    sql(&store, "UPDATE secret_prepared_records SET active = 1", []);

    // A changed role names no grant.
    sql(
        &store,
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('secrets.home_member', 'self', 0)",
        [],
    );
    assert_eq!(
        check(&guard, &store, run, 2),
        Err(SecretSwitchRefusal::InventoryChanged {
            ids: vec![],
            role_changed: true
        })
    );
    sql(
        &store,
        "DELETE FROM settings WHERE name = 'secrets.home_member'",
        [],
    );
    assert_eq!(check(&guard, &store, run, 2), Ok(()));

    // Reset discards the run's records and baseline; a rerun prepares fresh ones.
    let (body, _) = card_body(&store, run);
    let old_records = card_records(&body.unwrap());
    let discarded = store
        .with_fleet_record_transaction(|tx| tx.reset_open_secret_switch_runs(3))
        .unwrap();
    assert_eq!(discarded, [run.to_owned()]);
    for (record, _) in &old_records {
        let key = record_key(record);
        let active = store
            .with_fleet_record_transaction(|tx| tx.test_preparation_active(&key.id))
            .unwrap();
        assert!(!active, "a discarded record cannot apply");
    }
    assert_eq!(
        check(&guard, &store, run, 3),
        Err(SecretSwitchRefusal::InventoryChanged {
            ids: vec![],
            role_changed: true
        })
    );
    let rerun = prepare_switch(&guard, &store, 4).unwrap();
    assert_ne!(rerun.run_id, run);
    let (body, _) = card_body(&store, &rerun.run_id);
    let fresh = card_records(&body.unwrap());
    assert_eq!(fresh.len(), 2);
    for ((old, _), (new, _)) in old_records.iter().zip(&fresh) {
        assert_ne!(record_key(old).id, record_key(new).id);
    }
    assert_eq!(check(&guard, &store, &rerun.run_id, 5), Ok(()));
}

#[test]
fn a_rerun_discards_the_earlier_uncommitted_run() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    let first = prepare_switch(&guard, &store, 1).unwrap();
    let second = prepare_switch(&guard, &store, 2).unwrap();
    assert!(store
        .with_fleet_record_transaction(|tx| tx.test_switch_run(&first.run_id))
        .unwrap()
        .is_none());
    assert_eq!(
        check(&guard, &store, &first.run_id, 3),
        Err(SecretSwitchRefusal::InventoryChanged {
            ids: vec![],
            role_changed: true
        })
    );
    assert_eq!(check(&guard, &store, &second.run_id, 3), Ok(()));
}

#[test]
fn a_switched_vault_prepares_nothing() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    commit_switch(&store, 1);
    assert_eq!(
        prepare_switch(&guard, &store, 2),
        Err(SecretSwitchRefusal::AlreadySwitched)
    );
}

/// A forwarding vault with one agent, one flow and one saved-key permission.
fn three_permissions() -> (TestTempDir, StorageDescriptor, EncryptedStore) {
    let (dir, descriptor, store) = forwarded_rig();
    app(&store, "demo", "20418", Some(AGENT));
    agent_grant(
        &store,
        "a-head",
        "permanent",
        "head",
        "scope",
        Some(AGENT),
        "",
    );
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    saved_key_grants(&store);
    (dir, descriptor, store)
}

/// The ids of the grants whose permission is listed, after checking that each is usable now.
fn in_effect(guard: &FleetRecordGuard, store: &EncryptedStore, now: i64) -> BTreeSet<String> {
    let usable: BTreeSet<String> = store
        .with_fleet_record_read(|tx| guard.fleet_secret_use_candidates(tx, now as u64, |_, _| true))
        .unwrap()
        .into_iter()
        .map(|state| state.key.id)
        .collect();
    let listed = store.secret_permissions_list(None, now).unwrap()["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["fleet"]["grant_id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(usable, listed);
    usable
}

#[tokio::test]
async fn approved_switch_records_apply_after_catch_up_and_stay_in_effect_across_restarts() {
    let (_dir, descriptor, store) = three_permissions();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    let (body, _) = card_body(&store, &preparation.run_id);
    let records = card_records(&body.unwrap());
    assert_eq!(records.len(), 3);
    let ids: BTreeSet<String> = records.iter().map(|(r, _)| record_key(r).id).collect();
    for (_, payload) in &records {
        let payload: Value = serde_json::from_slice(payload).unwrap();
        assert_eq!(payload["decision"], "keep_existing");
    }

    let signer = key(52);
    let keys = || vec![public(&signer, None)];
    let book = Book {
        keys: keys(),
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let containers: Vec<_> = records
        .iter()
        .map(|(record, payload)| signed(record, Some(payload), &device(&signer), &signer))
        .collect();
    // One record arrives before the commit and the rest before catch-up. All are held.
    for (index, bytes) in containers.iter().enumerate() {
        if index == 1 {
            guard
                .commit_secret_switch(&store, &preparation.run_id, 2)
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            deliver(&guard, &store, bytes, 2, &book, &reports).await,
            answer("awaiting_switch")
        );
    }

    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    recheck(&guard, &store, 3, keys()).await;
    assert!(in_effect(&guard, &store, 3).is_empty());
    assert!(store.record_fleet_caught_up(Some(FLEET), 3).unwrap());
    recheck(&guard, &store, 3, keys()).await;
    assert_eq!(in_effect(&guard, &store, 3), ids);

    // The switch is complete now. Neither a restart, a recheck nor a redelivery ends them.
    let store = restart(store, &descriptor);
    let guard = FleetRecordGuard::new(MACHINE.into());
    assert_eq!(in_effect(&guard, &store, 4), ids);
    recheck(&guard, &store, 4, keys()).await;
    for bytes in &containers {
        assert_eq!(
            deliver(&guard, &store, bytes, 4, &book, &reports).await,
            applied()
        );
    }
    assert_eq!(in_effect(&guard, &store, 4), ids);
}

#[tokio::test]
async fn keep_existing_is_refused_for_every_secret_record_the_switch_did_not_prepare() {
    let (_dir, descriptor, store) = three_permissions();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let discarded = prepare_switch(&guard, &store, 1).unwrap();
    let (body, _) = card_body(&store, &discarded.run_id);
    let mut refused = card_records(&body.unwrap());
    let run = prepare_switch(&guard, &store, 1).unwrap();
    let mut foreign = super::secret_input(77);
    foreign.decision = Decision::KeepExisting;
    refused.push(grant(foreign, 1, UNTIL));

    let signer = key(52);
    let reports = Reports::default();
    let check = |store: EncryptedStore, now: u64| {
        let (refused, signer, reports) = (&refused, &signer, &reports);
        async move {
            let guard = FleetRecordGuard::new(MACHINE.into());
            for (record, payload) in refused {
                let bytes = signed(record, Some(payload), &device(signer), signer);
                assert_eq!(
                    guard
                        .deliver(&store, &bytes, || now, unexpected_keybook(), reports)
                        .await
                        .unwrap(),
                    answer("keep_existing_not_covered")
                );
                assert!(store
                    .fleet_held_record(&record_key(record))
                    .unwrap()
                    .is_none());
            }
            store
        }
    };
    let store = check(store, 2).await;
    guard
        .commit_secret_switch(&store, &run.run_id, 2)
        .unwrap()
        .unwrap();
    assert!(store.record_fleet_caught_up(Some(FLEET), 3).unwrap());
    let store = check(restart(store, &descriptor), 3).await;
    assert!(in_effect(&guard, &store, 3).is_empty());
}

#[tokio::test]
async fn a_paired_computer_lists_another_computers_switch_record_without_authority() {
    let (_dir, _, store) = three_permissions();
    let switching = FleetRecordGuard::new(MACHINE.into());
    let run = prepare_switch(&switching, &store, 1).unwrap();
    let (body, _) = card_body(&store, &run.run_id);
    let mut records = card_records(&body.unwrap());
    let kept = records.len();
    // An ordinary permission for the same computer is listed the same way.
    records.push(grant(super::secret_input(78), 1, UNTIL));

    let (_paired_dir, descriptor, paired) = super::secret_rig();
    let guard = FleetRecordGuard::new(OTHER.into());
    let signer = key(52);
    let reports = Reports::default();
    let calls = Cell::new(0);
    for (record, payload) in &records {
        let bytes = signed(record, Some(payload), &device(&signer), &signer);
        // The signer is not known yet, so the copy waits for a later recheck.
        let book = Book {
            keys: vec![],
            calls: &calls,
        };
        assert_eq!(
            deliver(&guard, &paired, &bytes, 2, &book, &reports).await,
            answer("wrong_computer")
        );
    }
    assert!(paired
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());

    let paired = restart(paired, &descriptor);
    let guard = FleetRecordGuard::new(OTHER.into());
    recheck(&guard, &paired, 3, vec![public(&signer, None)]).await;
    let listed: BTreeSet<_> = paired
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .into_iter()
        .map(|copy| {
            assert_eq!(copy.target_computer_id, MACHINE);
            assert!(!copy.removed);
            copy.key.id
        })
        .collect();
    assert_eq!(listed.len(), kept + 1);
    assert_eq!(
        listed,
        records.iter().map(|(r, _)| record_key(r).id).collect()
    );
    assert!(in_effect(&guard, &paired, 3).is_empty());
    assert!(reports.sent().is_empty());
}

#[test]
fn switch_card_filing_waits_for_commit_retries_after_the_feed_and_reads_settlements() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(
        &store,
        "a-head",
        "permanent",
        "head",
        "scope",
        Some(AGENT),
        "",
    );
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    let run = preparation.run_id.clone();
    assert_eq!(
        store.secret_switch_card_pending(2).unwrap(),
        None,
        "not before the commit"
    );
    assert!(store
        .claim_secret_switch_card_filing(2, true)
        .unwrap()
        .is_none());
    sql(
        &store,
        "UPDATE secret_switch_runs SET committed_at_ms = 2 WHERE run_id = ?1",
        [&run],
    );
    assert!(store.access_feed_needed(|| 2).unwrap());
    assert_eq!(store.secret_switch_card_pending(2).unwrap(), Some(true));

    let attempt = store
        .claim_secret_switch_card_filing(2, false)
        .unwrap()
        .unwrap();
    assert!(!attempt.retry);
    assert_eq!(attempt.run_id, run);
    assert_eq!(Some(attempt.body.clone()), card_body(&store, &run).0);
    store
        .record_secret_switch_card_filing(&run, GrantCardFilingOutcome::Unknown)
        .unwrap();
    assert!(
        store
            .claim_secret_switch_card_filing(3, false)
            .unwrap()
            .is_none(),
        "a lost reply is retried only after the feed is read"
    );
    let retry = store
        .claim_secret_switch_card_filing(3, true)
        .unwrap()
        .unwrap();
    assert!(retry.retry);
    assert_eq!(retry.body, attempt.body, "a retry re-sends the exact card");

    // Before the card id is known, a feed record carrying one of the run's records matches.
    let withdrawn = json!({
        "elicitation_id": "card-1", "state": "withdrawn", "kind": "grant",
        "grant": attempt.body["grant"].clone(),
    });
    store
        .apply_consent_answers_page_with_agent_cards(0, 1, true, (&[], &[]), &[withdrawn], || 3)
        .unwrap();
    assert_eq!(
        card_body(&store, &run).1.as_deref(),
        Some("unfiled"),
        "refiled after a withdrawal"
    );
    store
        .claim_secret_switch_card_filing(3, false)
        .unwrap()
        .unwrap();
    store
        .record_secret_switch_card_filing(&run, GrantCardFilingOutcome::Filed("card-2"))
        .unwrap();
    let status = store.secret_switch_card_status().unwrap().unwrap();
    assert_eq!(
        (
            status.state.as_str(),
            status.card_id.as_deref(),
            status.batch
        ),
        ("filed", Some("card-2"), true)
    );

    // A decline signs nothing, ends the card and makes the run's records inactive.
    let declined = json!({
        "elicitation_id": "card-2", "state": "answered", "answered_choice_id": "decline",
    });
    store
        .apply_consent_answers_page_with_agent_cards(1, 2, true, (&[], &[]), &[declined], || 4)
        .unwrap();
    let status = store.secret_switch_card_status().unwrap().unwrap();
    assert_eq!(status.state, "declined");
    for (record, _) in card_records(&attempt.body) {
        let key = record_key(&record);
        assert!(!store
            .with_fleet_record_transaction(|tx| tx.test_preparation_active(&key.id))
            .unwrap());
    }
    assert!(
        store
            .claim_secret_switch_card_filing(5, true)
            .unwrap()
            .is_none(),
        "never refiled"
    );
    assert!(!store.access_feed_needed(|| 5).unwrap());
}

#[test]
fn an_unfiled_switch_card_expires_at_its_earliest_record_deadline() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    sql(
        &store,
        "UPDATE secret_switch_runs SET committed_at_ms = 2 WHERE run_id = ?1",
        [&preparation.run_id],
    );
    let deadline = 1 + SECRET_GRANT_DELIVER_WINDOW_MS;
    store.sweep_secret_switch_cards(deadline - 1).unwrap();
    assert_eq!(
        store.secret_switch_card_pending(deadline - 1).unwrap(),
        Some(false)
    );
    store.sweep_secret_switch_cards(deadline).unwrap();
    assert!(store
        .claim_secret_switch_card_filing(deadline, true)
        .unwrap()
        .is_none());
    let status = store.secret_switch_card_status().unwrap().unwrap();
    assert_eq!((status.state.as_str(), status.batch), ("expired", false));
}

#[path = "secret_switch_commit_tests.rs"]
mod commit_tests;

#[test]
fn a_switch_with_permissions_to_ask_for_waits_until_a_removed_computer_returns() {
    let (_dir, _, store) = three_permissions();
    let guard = FleetRecordGuard::new(MACHINE.into());
    store.record_removal_from_account(true).unwrap();
    assert_eq!(
        prepare_switch(&guard, &store, 1).unwrap_err(),
        SecretSwitchRefusal::NoCurrentFleet
    );

    store.record_removal_from_account(false).unwrap();
    let run = prepare_switch(&guard, &store, 1).unwrap().run_id;
    store.record_removal_from_account(true).unwrap();
    assert!(matches!(
        guard.commit_secret_switch(&store, &run, 2).unwrap(),
        Err(SecretSwitchRefusal::InventoryChanged {
            role_changed: true,
            ..
        })
    ));

    store.record_removal_from_account(false).unwrap();
    let run = prepare_switch(&guard, &store, 3).unwrap().run_id;
    assert!(guard.commit_secret_switch(&store, &run, 4).unwrap().is_ok());
    store.record_removal_from_account(true).unwrap();
    assert_eq!(store.secret_switch_card_pending(5).unwrap(), None);
    assert!(store
        .claim_secret_switch_card_filing(5, true)
        .unwrap()
        .is_none());
    store.record_removal_from_account(false).unwrap();
    assert!(store.secret_switch_card_pending(6).unwrap().is_some());
    assert!(store
        .claim_secret_switch_card_filing(6, true)
        .unwrap()
        .is_some());
    // Approvals may already show a card whose filing reply was lost, so it is followed.
    store
        .record_secret_switch_card_filing(&run, GrantCardFilingOutcome::Unknown)
        .unwrap();
    store.record_removal_from_account(true).unwrap();
    assert!(store
        .claim_secret_switch_card_filing(7, true)
        .unwrap()
        .is_some_and(|attempt| attempt.retry));
}
