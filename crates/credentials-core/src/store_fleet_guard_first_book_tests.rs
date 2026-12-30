use super::*;

#[test]
fn fleet_guard_does_not_wait_for_a_first_book_when_the_watch_needs_an_update() {
    let (_dir, _, vault) = rig("first-book-watch-update");
    assert!(vault.fleet_guard_waiting_for_first_book());

    vault.fleet_guard_watch_unsupported();

    assert!(vault.connected_devices_update_needed());
    assert!(!vault.fleet_guard_waiting_for_first_book());
}

#[test]
fn fleet_guard_does_not_wait_for_a_book_when_resync_needs_an_update() {
    let (_dir, _, vault) = rig("first-book-resync-update");
    assert!(vault.fleet_guard_waiting_for_first_book());
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(!vault.connected_devices_update_needed());
    let request = ask(&vault);
    assert!(vault.fleet_guard_refuse_request(&request).is_some());

    // A refused watch closes startup again without marking the watch operation unsupported.
    vault.fleet_guard_watch_ended(true);

    assert!(vault.connected_devices_update_needed());
    assert!(!vault.fleet_guard_waiting_for_first_book());
}

#[test]
fn fleet_guard_does_not_wait_for_a_first_book_that_names_the_fleet_during_a_known_hold() {
    let (_dir, _, vault) = rig("first-book-known-hold");
    assert!(vault.fleet_guard_waiting_for_first_book());

    // A book without a fleet can report a hold but cannot open the startup gate.
    submit(&vault, json!({"hold": "hold"}));

    assert_eq!(standing(&vault).unwrap().id, "hold");
    assert!(!vault.connected_devices_update_needed());
    assert!(!vault.fleet_guard_waiting_for_first_book());
}
