use super::*;
use crate::store::taxonomy_tests::rig;
use std::sync::{Arc, Barrier};

/// Every settings row, damaged values included.
fn settings(store: &EncryptedStore) -> Vec<(String, rusqlite::types::Value, i64)> {
    store
        .with_raw_conn(|conn| {
            conn.prepare("SELECT name, value, updated_at_ms FROM settings ORDER BY name")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .unwrap()
}

fn stored(store: &EncryptedStore, name: &str) -> Option<rusqlite::types::Value> {
    settings(store)
        .into_iter()
        .find(|row| row.0 == name)
        .map(|row| row.1)
}

fn text(value: &str) -> Option<rusqlite::types::Value> {
    Some(rusqlite::types::Value::Text(value.to_owned()))
}

/// `(op, payload_hash, credential_id)` of the audit rows one actor wrote, oldest first.
fn audits(store: &EncryptedStore, actor: &str) -> Vec<(String, String, Option<String>)> {
    store
        .with_raw_conn(|conn| {
            conn.prepare(
                "SELECT op, payload_hash, credential_id FROM audit_log
                 WHERE actor = ?1 AND payload_hash IS NOT NULL ORDER BY seq",
            )?
            .query_map([actor], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
        })
        .unwrap()
}

fn reopen(root: &std::path::Path, seed: u8) -> EncryptedStore {
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    EncryptedStore::open(
        cortexkit_store::open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([seed; 32]),
    )
    .unwrap()
}

/// Run the operator's own command for one switch.
fn operator_sets(store: &EncryptedStore, name: &str, enabled: bool) -> bool {
    let ctx = |op| AuditCtx::admin(op);
    match name {
        MEMBER_MAPPING_SETTING => {
            store.set_federation_member_mapping_audited(enabled, ctx(AuditOp::FederationGateSet))
        }
        PHONE_MAPPING_SETTING => {
            store.set_secret_phone_mapping_audited(enabled, ctx(AuditOp::SecretPhoneGateSet))
        }
        DESKTOP_CONFIRM_SETTING => {
            store.set_secret_desktop_confirm_audited(enabled, ctx(AuditOp::SecretDesktopConfirmSet))
        }
        MULTI_HOST_SETTING => {
            store.set_secret_multi_host_audited(enabled, ctx(AuditOp::SecretMultiHostSet))
        }
        LOCAL_PROGRAMS_SETTING => {
            store.set_secret_local_programs_audited(enabled, ctx(AuditOp::SecretLocalProgramsSet))
        }
        BASIC_AUTH_SETTING => {
            store.set_secret_basic_auth_audited(enabled, ctx(AuditOp::SecretBasicAuthSet))
        }
        other => panic!("no operator command for {other}"),
    }
    .unwrap()
}

#[test]
fn a_new_store_gets_every_access_switch_on_with_the_operator_commands_audit_rows() {
    let (root, store) = rig("access-switches-new", 71);
    let before = settings(&store);
    for (name, _) in ACCESS_SWITCHES {
        assert_eq!(stored(&store, name), None, "{name}");
    }
    assert_eq!(store.cached_mapping_gates(), Some((false, Some(false))));
    let first = audits(&store, "vault").len();

    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 6);

    for name in [
        "federation.member_mapping",
        "secret.phone_mapping",
        "secret.desktop_confirm",
        "secret.multi_host",
        "secret.local_programs",
        "secret.basic_auth",
    ] {
        assert_eq!(stored(&store, name), text("true"), "{name}");
    }
    // Admission reads the two mapping gates from memory, so they must already be on.
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(true))));
    // Nothing else changed: the switches this must leave alone still have no row.
    let others: Vec<_> = settings(&store)
        .into_iter()
        .filter(|row| !ACCESS_SWITCHES.iter().any(|(name, _)| *name == row.0))
        .collect();
    assert_eq!(others, before);

    // The operator commands on another store are the reference for op and payload hash.
    let (_other_root, by_operator) = rig("access-switches-operator", 72);
    for (name, _) in ACCESS_SWITCHES {
        assert!(operator_sets(&by_operator, name, true));
    }
    let written = audits(&store, "vault").split_off(first);
    assert_eq!(written.len(), 6);
    assert_eq!(written, audits(&by_operator, "offline-cli"));
    let alarms: i64 = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM audit_log WHERE alarm != 0",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(alarms, 0);
    store.verify_audit_chain().unwrap();

    drop(store);
    assert_eq!(
        reopen(&root, 71).cached_mapping_gates(),
        Some((true, Some(true)))
    );
}

#[test]
fn a_second_call_writes_and_audits_nothing() {
    let (root, store) = rig("access-switches-twice", 73);
    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 6);
    let (rows, tip) = (settings(&store), store.audit_tip().unwrap());
    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 0);
    assert_eq!((settings(&store), store.audit_tip().unwrap()), (rows, tip));
    drop(store);

    // The same holds after a restart.
    let store = reopen(&root, 73);
    let (rows, tip) = (settings(&store), store.audit_tip().unwrap());
    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 0);
    assert_eq!((settings(&store), store.audit_tip().unwrap()), (rows, tip));
}

#[test]
fn a_switch_somebody_turned_off_stays_off_even_if_it_was_never_set_before() {
    for (index, (name, _)) in ACCESS_SWITCHES.into_iter().enumerate() {
        let seed = 80 + index as u8;
        let (root, store) = rig(&format!("access-switches-off-{index}"), seed);
        assert_eq!(stored(&store, name), None, "{name}");
        let audited = audits(&store, "offline-cli").len();
        assert!(operator_sets(&store, name, false), "{name}");
        assert_eq!(stored(&store, name), text("false"), "{name}");
        assert_eq!(audits(&store, "offline-cli").len(), audited + 1, "{name}");
        // Repeating "off" has nothing to record.
        assert!(!operator_sets(&store, name, false), "{name}");
        assert_eq!(audits(&store, "offline-cli").len(), audited + 1, "{name}");
        let off = settings(&store).into_iter().find(|row| row.0 == name);
        drop(store);

        let store = reopen(&root, seed);
        assert_eq!(store.turn_on_unset_access_switches().unwrap(), 5, "{name}");
        assert_eq!(
            settings(&store).into_iter().find(|row| row.0 == name),
            off,
            "{name}"
        );
        for (other, _) in ACCESS_SWITCHES {
            let wanted = if other == name { "false" } else { "true" };
            assert_eq!(stored(&store, other), text(wanted), "{name}: {other}");
        }
        assert_eq!(
            store.cached_mapping_gates(),
            Some((
                name != MEMBER_MAPPING_SETTING,
                Some(name != PHONE_MAPPING_SETTING)
            )),
            "{name}"
        );
    }
}

#[test]
fn a_damaged_value_is_left_as_it_is() {
    let (_root, store) = rig("access-switches-damaged", 90);
    let damaged = [
        rusqlite::types::Value::Text("TRUE".into()),
        rusqlite::types::Value::Text(String::new()),
        rusqlite::types::Value::Blob(b"true".to_vec()),
        rusqlite::types::Value::Text("off".into()),
        rusqlite::types::Value::Blob(vec![0]),
        rusqlite::types::Value::Text("damaged".into()),
    ];
    store
        .with_raw_conn(|conn| {
            for ((name, _), value) in ACCESS_SWITCHES.into_iter().zip(damaged) {
                conn.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                    rusqlite::params![name, value],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let (rows, tip) = (settings(&store), store.audit_tip().unwrap());
    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 0);
    assert_eq!((settings(&store), store.audit_tip().unwrap()), (rows, tip));
}

#[test]
fn two_callers_at_once_turn_each_switch_on_once() {
    let (_root, store) = rig("access-switches-race", 91);
    let audited = audits(&store, "vault").len();
    let store = Arc::new(store);
    let start = Arc::new(Barrier::new(2));
    let callers: Vec<_> = (0..2)
        .map(|_| {
            let (store, start) = (Arc::clone(&store), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                store.turn_on_unset_access_switches().unwrap()
            })
        })
        .collect();
    let mut counts: Vec<_> = callers
        .into_iter()
        .map(|caller| caller.join().unwrap())
        .collect();
    counts.sort_unstable();
    assert_eq!(counts, [0, 6]);
    assert_eq!(audits(&store, "vault").len(), audited + 6);
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(true))));
    store.verify_audit_chain().unwrap();
}

#[test]
fn a_failed_write_leaves_every_switch_unset_and_the_next_call_tries_again() {
    let (_root, store) = rig("access-switches-refused", 92);
    // Refusing the last audit row shows that the earlier switches are rolled back with it.
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_log
                 WHEN NEW.op = 'secret_basic_auth_set'
                 BEGIN SELECT RAISE(ABORT, 'blocked audit'); END;",
            )
        })
        .unwrap();
    let (rows, tip) = (settings(&store), store.audit_tip().unwrap());
    let error = store.turn_on_unset_access_switches().unwrap_err();
    assert!(error.to_string().contains("blocked audit"), "{error}");
    assert_eq!((settings(&store), store.audit_tip().unwrap()), (rows, tip));
    assert_eq!(store.cached_mapping_gates(), Some((false, Some(false))));

    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_audit"))
        .unwrap();
    assert_eq!(store.turn_on_unset_access_switches().unwrap(), 6);
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(true))));
}
