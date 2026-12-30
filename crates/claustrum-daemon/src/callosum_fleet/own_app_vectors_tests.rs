//! Connected Devices' own recordings of the approval key of another computer's desktop app.

use super::*;

fn recorded() -> Value {
    serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/callosum/own-app-key-v1/paired-devices.json"
    ))
    .unwrap()
}

/// When the key began to count for records and for answers, and the recorded removals.
type Counted = (Option<(i64, Option<i64>)>, i64);

fn counted(db: &std::path::Path) -> Counted {
    let conn = rusqlite::Connection::open(db).unwrap();
    let key = conn
        .query_row(
            "SELECT fleet_since_ms, answer_since_ms FROM fleet_counted_device_keys
              WHERE state = 'counting'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok();
    let removals = conn
        .query_row(
            "SELECT count(*) FROM fleet_approver_key_removals",
            [],
            |row| row.get(0),
        )
        .unwrap();
    (key, removals)
}

fn replay(steps: &[(&str, u64, Counted)]) {
    let recorded = recorded();
    let (_, _, store, db, _root) = scoped_rig_with_db(246);
    for (name, now, expected) in steps {
        let reply = &named(&recorded, name)["reply"];
        let snapshot = keybook::decode_devices(reply).unwrap_or_else(|| panic!("{name}"));
        store
            .reconcile_fleet_devices(Some(&snapshot), *now)
            .unwrap();
        assert_eq!(counted(&db), *expected, "{name}");
    }
}

#[test]
fn own_app_recordings_count_for_records_and_answer_only_while_the_app_is_paired() {
    replay(&[("computer_only", 10, (Some((0, None)), 0))]);
    replay(&[("own_app_first", 140, (Some((120, Some(130))), 0))]);
    replay(&[
        ("paired_app_first", 140, (Some((100, Some(100))), 0)),
        // The computer still vouches for the key, so losing the app is no removal of it.
        ("paired_app_removed", 150, (Some((120, None)), 0)),
        ("paired_app_returns", 310, (Some((120, Some(300))), 0)),
        ("own_app_off", 320, (Some((300, Some(300))), 0)),
        ("computer_loses_app_permission", 330, (None, 1)),
    ]);
}

#[test]
fn own_app_watch_recording_starts_and_an_older_reader_sees_none() {
    let recorded = recorded();
    let keys = |body: &Value| keybook::decode_devices(body).unwrap().own_apps.len();
    let notices = recorded["watch"]["notices"].as_array().unwrap();
    assert_eq!(notices.iter().map(keys).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(keys(&named(&recorded, "own_app_off")["reply"]), 0);
}
