//! What `ck auth events` shows, on a stopped vault whose event rows each test writes itself.

use super::*;

const EMPTY: &str = "no authentication events recorded";

/// A vault whose store has the event table with these rows, in the order of insertion.
fn vault_with(tag: &str, rows: &[&str]) -> GrantCliVault {
    let vault = GrantCliVault::new(tag);
    vault.bootstrap();
    let payload = payload_file("fixture");
    // The first write creates the tables.
    let put = vault.run(&[
        "put",
        "--id",
        "apikey:events-fixture",
        "--payload-file",
        payload.as_str(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    let db = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    for row in rows {
        db.execute(
            &format!(
                "INSERT INTO auth_events
                 (ts_ms, last_seen_ms, repeat_count, credential_id, kind, detail, applied,
                  principal_kind, principal_id)
                 VALUES ({row})"
            ),
            [],
        )
        .unwrap();
    }
    vault
}

fn shown(vault: &GrantCliVault, limit: &str) -> String {
    let out = vault.run(&["events", "--limit", limit]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

const FAILURE: &str = "1000, 1000, 1, 'apikey:one', 'refresh_failed', 'status', 0, NULL, NULL";

#[test]
fn a_first_use_beside_its_failed_renewal_is_not_shown_as_a_success() {
    // The vault records the use of the permission before it renews the login.
    let vault = vault_with(
        "events-first-use",
        &[
            "1000, 1000, 1, 'apikey:used', 'scoped_first_use', 'read', 1, 'reserved', 'probe'",
            "1001, 1001, 1, 'apikey:used', 'refresh_failed', 'status', 0, NULL, NULL",
        ],
    );
    let text = shown(&vault, "20");
    // Without the row of the failed renewal the output would say nothing against a success.
    for kind in ["scoped_first_use", "refresh_failed"] {
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("apikey:used") && line.contains(kind))
                .count(),
            1,
            "{kind}: {text}"
        );
    }
    assert!(
        text.contains(
            "A scoped_first_use row is\n\
             no error: a program used its permission for a login or key for the first time. \
             The row\ndoesn't say whether the program then got what it asked for.\n"
        ),
        "{text}"
    );
    assert!(!text.to_lowercase().contains("success"), "{text}");
    assert!(text.contains("Renewals that worked aren't shown."));
}

#[test]
fn a_repeated_event_comes_before_a_newer_row_that_was_seen_earlier() {
    let vault = vault_with(
        "events-order",
        &[
            "1000, 3000, 2, 'apikey:again', 'refresh_failed', 'status', 0, NULL, NULL",
            "2000, 2000, 1, 'apikey:once', 'refresh_failed', 'status', 0, NULL, NULL",
        ],
    );
    let text = shown(&vault, "1");
    assert!(!text.contains("apikey:once"), "{text}");
    let row = text
        .lines()
        .find(|line| line.contains("apikey:again"))
        .unwrap();
    assert!(row.starts_with("1970-01-01 00:00:03  "), "{row}");
    assert!(
        row.ends_with("(2 times, 1970-01-01 00:00:01 to 1970-01-01 00:00:03)"),
        "{row}"
    );
}

#[test]
fn a_limit_of_zero_is_refused_and_only_an_empty_table_is_called_empty() {
    let vault = vault_with("events-limit", &[FAILURE]);
    let refused = vault.run(&["events", "--limit", "0"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--limit must be at least 1"));
    let one = shown(&vault, "1");
    assert!(one.contains("apikey:one") && !one.contains(EMPTY), "{one}");

    let empty = shown(&vault_with("events-empty", &[]), "1");
    assert!(empty.contains(EMPTY), "{empty}");
    assert!(
        empty.contains("That doesn't show that every login works."),
        "{empty}"
    );
}
