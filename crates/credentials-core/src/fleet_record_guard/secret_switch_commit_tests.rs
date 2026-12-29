//! The secrets switch commit: one transaction that writes the mode `"fleet"`, retires the old
//! grant rows, consumes forwarded requests and starts card filing and catch-up.

use super::*;

use crate::store::fleet_records::SecretSwitchRetireSet;
use rusqlite::types::Value as SqlValue;

type TableRow = BTreeMap<String, SqlValue>;

/// Every row of a query, keyed by column name, so a retired row can be compared with the
/// live row it came from whatever the column order.
fn table_rows(store: &EncryptedStore, query: &str) -> Vec<TableRow> {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query_rows(query, [], |r| {
                let statement = r.as_ref();
                (0..statement.column_count())
                    .map(|i| Ok((statement.column_name(i)?.to_owned(), r.get(i)?)))
                    .collect()
            })
        })
        .unwrap()
}

fn count(store: &EncryptedStore, query: &str) -> i64 {
    store
        .with_fleet_record_transaction(|tx| tx.test_query(query, [], |r| r.get(0)))
        .unwrap()
}

fn mode_is_fleet(store: &EncryptedStore) -> bool {
    store
        .with_fleet_record_transaction(|tx| tx.permission_mode_is_fleet())
        .unwrap()
}

/// A request filed while forwarding, in `secret_pending_requests`.
fn pending(store: &EncryptedStore, id: &str, kind: &str, consumed: bool) {
    let statement = format!("{{\"request\":\"{id}\"}}");
    sql(
        store,
        "INSERT INTO secret_pending_requests (request_id, request_kind, secret_name, incarnation,
             member_id, statement_bytes, statement_sha256, request_expires_at_ms, consumed)
         VALUES (?1, ?2, 'sample', ?3, 'member', ?4, ?5, 9999999999999, ?6)",
        rusqlite::params![
            id,
            kind,
            SECRET_INC,
            statement.as_bytes(),
            crate::store::sha256_hex_of_bytes(statement.as_bytes()),
            consumed
        ],
    );
}

/// A connection statement `secret.request_flow_approval` issued while forwarding.
fn pending_connection(store: &EncryptedStore, id: &str) {
    sql(
        store,
        "INSERT INTO flow_entry_requests (request_id, provider, name, flow_id, flow_version,
             flow_code_hash, flow_install_id, connect_ref, host, location, path_prefix, methods,
             member_id, statement_bytes, request_expires_at_ms)
         VALUES (?1, 'openai', 'CONNECTED', 'release-flow', 1, ?2, 'install-connect', 'ref',
                 'api.openai.com', 'authorization_bearer', '/', '[\"GET\"]', 'member', x'7b7d',
                 9999999999999)",
        rusqlite::params![id, FLOW_HASH],
    );
}

fn commit(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    run_id: &str,
    now: u64,
) -> Result<crate::store::fleet_records::SecretSwitchDataStep, SecretSwitchRefusal> {
    guard.commit_secret_switch(store, run_id, now).unwrap()
}

#[test]
fn switching_copies_website_coverage_to_both_retired_grant_tables() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    agent_grant(
        &store,
        "agent",
        "permanent",
        "head",
        "scope",
        Some(AGENT),
        "",
    );
    flow_grant(&store, "flow", "install-flow", Some("[\"GET\"]"));
    let tables = ["secret_grants", "secret_flow_grants"];
    let before = tables.map(|table| table_rows(&store, &format!("SELECT covered FROM {table}")));
    for rows in &before {
        assert!(
            matches!(rows[0].get("covered"), Some(SqlValue::Text(covered))
            if serde_json::from_str::<Vec<String>>(covered).unwrap().len() == 1)
        );
    }
    let prepared = prepare_switch(&guard, &store, 1).unwrap();
    commit(&guard, &store, &prepared.run_id, 2).unwrap();
    for (table, expected) in tables.into_iter().zip(before) {
        assert_eq!(
            table_rows(&store, &format!("SELECT covered FROM retired_{table}")),
            expected,
            "{table}"
        );
    }
}

#[test]
fn commit_switches_the_mode_retires_legacy_rows_and_consumes_forwarded_requests() {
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
    // Not inventoried, but retired with the rest: its next use asks again.
    agent_grant(&store, "a-once", "once", "head", "scope", Some(AGENT), "");
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    saved_key_grants(&store);
    pending(&store, "r-worker", "approve", false);
    pending(&store, "r-delete", "delete", false);
    pending(&store, "r-answered", "approve", true);
    pending_connection(&store, "r-connect");
    let live = [
        ("secret_grants", ""),
        ("secret_flow_grants", ""),
        ("flow_entry_grants", " WHERE connect_ref IS NULL"),
    ]
    .map(|(table, filter)| {
        table_rows(
            &store,
            &format!("SELECT * FROM {table}{filter} ORDER BY grant_id"),
        )
    });

    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    assert!(!mode_is_fleet(&store), "preparation alone changes no mode");
    let step = commit(&guard, &store, &preparation.run_id, 2).unwrap();
    assert!(mode_is_fleet(&store));
    assert_eq!(
        step.retired,
        SecretSwitchRetireSet {
            secret_grants: vec!["a-head".into(), "a-once".into()],
            secret_flow_grants: vec!["h-flow".into()],
            flow_entry_grants: vec!["entry-1".into()],
        }
    );
    assert_eq!(
        step.consumed_requests,
        ["r-connect", "r-delete", "r-worker"]
    );

    // Each retired row keeps every column of its live row, stamped with the commit time, and
    // only the connection item stays live.
    for ((table, _), rows) in [
        ("secret_grants", ""),
        ("secret_flow_grants", ""),
        ("flow_entry_grants", ""),
    ]
    .iter()
    .zip(&live)
    {
        let mut retired = table_rows(
            &store,
            &format!("SELECT * FROM retired_{table} ORDER BY grant_id"),
        );
        for row in &mut retired {
            assert_eq!(row.remove("retired_at_ms"), Some(SqlValue::Integer(2)));
        }
        assert_eq!(&retired, rows, "{table}");
        assert!(!rows.is_empty(), "{table}");
    }
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM secret_flow_grants"), 0);
    assert_eq!(
        table_rows(&store, "SELECT grant_id FROM flow_entry_grants"),
        [TableRow::from([(
            "grant_id".to_owned(),
            SqlValue::Text("connect-1".into())
        )])]
    );

    // Every forwarded request is consumed and stays resolvable as filed in `"forwarded"`.
    for table in ["secret_pending_requests", "flow_entry_requests"] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE consumed = 0")
            ),
            0,
            "{table}"
        );
    }
    let filed = table_rows(
        &store,
        "SELECT request_id, mode, filing_destination FROM secret_filed_requests ORDER BY request_id",
    );
    let ids: Vec<_> = filed.iter().map(|row| row["request_id"].clone()).collect();
    assert_eq!(
        ids,
        ["r-answered", "r-connect", "r-delete", "r-worker"].map(|id| SqlValue::Text(id.into()))
    );
    assert!(filed
        .iter()
        .all(|row| row["mode"] == SqlValue::Text("forwarded".into())
            && row["filing_destination"] == SqlValue::Null));
    let connect_digest: String = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT statement_sha256 FROM secret_filed_requests WHERE request_id = 'r-connect'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(connect_digest, crate::store::sha256_hex_of_bytes(b"{}"));

    // The card is recorded to file, and catch-up waits for the first receipt after commit.
    assert_eq!(store.secret_switch_card_pending(3).unwrap(), Some(true));
    assert_eq!(
        store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Pending
    );
    // A card still unfiled at its earliest record deadline counts as expired, never filed.
    let SwitchCard::Batch { deadline_ms, .. } = preparation.card else {
        panic!("three mappable permissions make a batch card");
    };
    store.sweep_secret_switch_cards(deadline_ms).unwrap();
    assert!(store
        .claim_secret_switch_card_filing(deadline_ms, true)
        .unwrap()
        .is_none());
    assert_eq!(
        store.secret_switch_card_status().unwrap().unwrap().state,
        "expired"
    );

    // The mode never goes back, and a rerun writes nothing.
    assert_eq!(
        commit(&guard, &store, &preparation.run_id, 4),
        Err(SecretSwitchRefusal::AlreadySwitched)
    );
    assert_eq!(
        prepare_switch(&guard, &store, 4),
        Err(SecretSwitchRefusal::AlreadySwitched)
    );
    assert!(mode_is_fleet(&store));
}

#[test]
fn a_refused_commit_changes_nothing_and_discards_the_run_for_a_fresh_rerun() {
    let (_dir, _, store) = forwarded_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    flow_grant(&store, "h-flow", "install-flow", Some("[\"GET\"]"));
    pending(&store, "r-worker", "approve", false);
    let preparation = prepare_switch(&guard, &store, 1).unwrap();
    let (body, _) = card_body(&store, &preparation.run_id);
    let records = card_records(&body.unwrap());
    agent_grant(
        &store,
        "a-added",
        "permanent",
        "head",
        "scope",
        Some(AGENT),
        "",
    );

    assert_eq!(
        commit(&guard, &store, &preparation.run_id, 2).map(|_| ()),
        changed(&["a-added"])
    );
    assert!(!mode_is_fleet(&store));
    for (query, expected) in [
        ("SELECT count(*) FROM secret_grants", 1),
        ("SELECT count(*) FROM secret_flow_grants", 1),
        ("SELECT count(*) FROM retired_secret_grants", 0),
        ("SELECT count(*) FROM retired_secret_flow_grants", 0),
        (
            "SELECT count(*) FROM secret_pending_requests WHERE consumed = 0",
            1,
        ),
        ("SELECT count(*) FROM secret_filed_requests", 0),
        (
            "SELECT count(*) FROM secret_switch_runs WHERE committed_at_ms IS NOT NULL",
            0,
        ),
    ] {
        assert_eq!(count(&store, query), expected, "{query}");
    }
    // The refused run is discarded: its records can no longer apply and it cannot commit.
    assert!(store
        .with_fleet_record_transaction(|tx| tx.test_switch_run(&preparation.run_id))
        .unwrap()
        .is_none());
    for (record, _) in &records {
        assert!(!store
            .with_fleet_record_transaction(|tx| tx.test_preparation_active(&record_key(record).id))
            .unwrap());
    }
    assert_eq!(
        commit(&guard, &store, &preparation.run_id, 3),
        Err(SecretSwitchRefusal::InventoryChanged {
            ids: vec![],
            role_changed: true
        })
    );
    assert!(!mode_is_fleet(&store));

    // A rerun records a new baseline and commits.
    let rerun = prepare_switch(&guard, &store, 4).unwrap();
    let step = commit(&guard, &store, &rerun.run_id, 5).unwrap();
    assert!(mode_is_fleet(&store));
    assert_eq!(step.retired.secret_grants, ["a-added"]);
    assert_eq!(step.consumed_requests, ["r-worker"]);
}

#[path = "secret_switch_automatic_tests.rs"]
mod automatic_tests;
