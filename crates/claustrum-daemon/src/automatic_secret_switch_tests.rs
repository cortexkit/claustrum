//! Real starts of the daemon's frame loop on one home directory, with stand-ins for the
//! modules it asks.

use crate::{
    new_vault_mode::tests::Home,
    secret_switch_preflight::REQUIRED_APPROVALS_CAPABILITIES,
    tests::federation_fixture_support::{
        temp_root, wait_until, Reply, SharedCallosumStandIn, TARGET_MODULE,
    },
};
use serde_json::json;

const MACHINE: &str = "0000000000000000000000000000000a";
const FLEET: &str = "0000000000000000000000000000000f";
const KEYBOOK_WATCH: &str = "callosum.fleet_keybook_watch";

/// The stored mode and the number of automatic moves in the audit log.
fn state(home: &Home) -> (String, i64) {
    rusqlite::Connection::open(home.path())
        .unwrap()
        .query_row(
            "SELECT mode, (SELECT count(*) FROM audit_log
                            WHERE op = 'secret_permission_switch'
                              AND credential_id GLOB 'secret-permissions|automatic|*')
               FROM secret_permission_state",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[tokio::test]
async fn a_start_of_the_daemon_moves_a_ready_vault_and_the_next_start_leaves_it() {
    let home = Home::new();
    let store = home.open().await;
    store.set_authorization_mode_for_test("grants").unwrap();
    store.fleet_name_current(FLEET).unwrap();
    store.fleet_records_caught_up(FLEET, 1).unwrap();
    drop(store);
    assert_eq!(state(&home), ("forwarded".into(), 0));

    let root = temp_root("automatic-secret-switch");
    let stand = SharedCallosumStandIn::start(&root).await;
    stand.set_catalog_modules(vec![
        json!({
            "module_id": "cingulate",
            "capabilities": {"provides": REQUIRED_APPROVALS_CAPABILITIES},
        }),
        json!({
            "module_id": "aft",
            "capabilities": {"provides": ["secret-use-fleet/v1"]},
        }),
    ]);
    stand.answer(
        TARGET_MODULE,
        "consent.app_features",
        Reply::Ok(json!({"apps": [{"kind": "desktop", "lacks": []}]})),
    );
    stand.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::RouteRefusal("unavailable".into()),
    );
    stand.answer(
        TARGET_MODULE,
        KEYBOOK_WATCH,
        Reply::RouteRefusal("unavailable".into()),
    );

    let first = home
        .start_on(&[], false, Some(MACHINE), stand.connection_file().into())
        .await;
    wait_until(|| stand.saw_method(KEYBOOK_WATCH)).await;
    assert_eq!(state(&home), ("forwarded".into(), 0));

    // The previous catch-up qualifies only when the watch presents its membership.
    stand.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::Ok(json!({"devices": [], "self": {"static_public_key_hex": "ab".repeat(32)}})),
    );
    stand.answer(
        TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Ok(json!({"peers": []})),
    );
    stand.answer(
        TARGET_MODULE,
        KEYBOOK_WATCH,
        Reply::Watch(json!({
            "box_id": MACHINE, "fleet_id": FLEET, "membership": "test",
            "computers": [], "devices": [],
        })),
    );
    wait_until(|| state(&home).0 == "fleet").await;
    first.stop().await;

    let mut second = home
        .start_on(&[], false, Some(MACHINE), stand.connection_file().into())
        .await;
    second.serves_routes().await;
    second.stop().await;
    assert_eq!(state(&home), ("fleet".into(), 1));
}
