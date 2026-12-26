use rusqlite::{params, types::Value as SqlValue, Connection};

use super::taxonomy_tests::{rig, sqlite};
use super::{migrate_through_for_test, EncryptedStore};
use crate::{enrollment::is_lower_hex_32, gh_manifest::sha256_hex};

const INSERT_REQUEST: &str = "INSERT INTO access_requests
    (request_id, request_key, op_bytes, op_sha256, kind, statement_bytes, statement_sha256,
     state, requester_actor, created_at_ms, expires_at_ms, card_state, elicitation_id)
    VALUES (?1, ?2, X'7B7D', 'op-digest', 'grant', X'7B7D', 'statement-digest', ?3,
            'operator_app:alfonso-desktop', 100, 200, ?4, ?5)";

pub(super) fn remove_initial_answers_cursor(settings: &mut Vec<Vec<SqlValue>>) {
    let name = SqlValue::Text("access.answers_cursor".into());
    let index = settings.iter().position(|row| row[0] == name).unwrap();
    assert_eq!(
        settings.remove(index),
        [name, SqlValue::Text("0".into()), SqlValue::Integer(0)]
    );
}

pub(super) fn remove_initial_last_use(consumers: &mut [Vec<SqlValue>]) {
    for row in consumers {
        assert_eq!(row.pop(), Some(SqlValue::Null));
    }
}

fn assert_refusal(result: rusqlite::Result<usize>, expected: &str) {
    match result {
        Err(rusqlite::Error::SqliteFailure(_, Some(message))) => assert_eq!(message, expected),
        other => panic!("expected {expected}, got {other:?}"),
    }
}

fn card(conn: &Connection, request: &str) -> rusqlite::Result<(String, Option<String>)> {
    conn.query_row(
        "SELECT card_state, elicitation_id FROM access_requests WHERE request_id = ?1",
        [request],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

#[test]
fn access_request_storage_refuses_every_unlisted_card_transition() {
    let (_root, store) = rig("access-card-transitions", 165);
    store
        .with_raw_conn(|conn| {
            for (from, old_id, allowed) in [
                ("unfiled", None, &["open", "withdraw_owed", "closed"][..]),
                ("open", Some("recorded"), &["withdraw_owed", "closed"][..]),
                ("withdraw_owed", Some("recorded"), &["closed"][..]),
                ("closed", None, &["withdraw_owed"][..]),
                ("closed", Some("recorded"), &[][..]),
            ] {
                for to in ["unfiled", "open", "withdraw_owed", "closed"] {
                    conn.execute(
                        INSERT_REQUEST,
                        params!["request", "request-key", "pending", from, old_id],
                    )?;
                    let new_id = old_id.or(match to {
                        "open" | "withdraw_owed" => Some("first-id"),
                        _ => None,
                    });
                    let result = conn.execute(
                        "UPDATE access_requests SET card_state = ?1, elicitation_id = ?2",
                        params![to, new_id],
                    );
                    if from == to || allowed.contains(&to) {
                        assert_eq!(result.unwrap(), 1, "{from} -> {to} with {old_id:?}");
                        assert_eq!(
                            card(conn, "request")?,
                            (to.into(), new_id.map(str::to_owned))
                        );
                    } else {
                        assert_refusal(result, "invalid access request card transition");
                        assert_eq!(
                            card(conn, "request")?,
                            (from.into(), old_id.map(str::to_owned))
                        );
                    }
                    conn.execute("DELETE FROM access_requests", [])?;
                }
            }

            conn.execute(
                INSERT_REQUEST,
                params!["request", "request-key", "expired", "closed", None::<&str>],
            )?;
            assert_refusal(
                conn.execute(
                    "UPDATE access_requests SET card_state = 'withdraw_owed'",
                    [],
                ),
                "invalid access request card transition",
            );
            assert_eq!(
                conn.execute(
                    "UPDATE access_requests SET elicitation_id = 'settled-card'",
                    []
                )?,
                1,
                "a settled feed record can supply the first id without reopening the card"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn access_request_storage_clears_only_the_id_of_an_open_card_on_a_waiting_request() {
    let (_root, store) = rig("access-card-unsent", 165);
    store
        .with_raw_conn(|conn| {
            let clear = "UPDATE access_requests SET card_state = 'unfiled', elicitation_id = NULL";
            for (state, from, allowed) in [
                ("pending", "open", true),
                ("pending", "withdraw_owed", false),
                ("pending", "closed", false),
                ("approved", "open", false),
                ("expired", "open", false),
            ] {
                conn.execute(
                    INSERT_REQUEST,
                    params!["request", "request-key", state, from, "recorded"],
                )?;
                let result = conn.execute(clear, []);
                if allowed {
                    assert_eq!(result.unwrap(), 1, "{state} {from}");
                    assert_eq!(card(conn, "request")?, ("unfiled".into(), None));
                } else {
                    assert_refusal(result, "access request elicitation_id is write-once");
                    assert_eq!(card(conn, "request")?, (from.into(), Some("recorded".into())));
                }
                conn.execute("DELETE FROM access_requests", [])?;
            }

            // The id goes only together with the open state, and no decision may slip in.
            conn.execute(
                INSERT_REQUEST,
                params!["request", "request-key", "pending", "open", "recorded"],
            )?;
            for refused in [
                "UPDATE access_requests SET card_state = 'closed', elicitation_id = NULL",
                "UPDATE access_requests SET card_state = 'unfiled', elicitation_id = NULL, state = 'approved'",
                "UPDATE access_requests SET elicitation_id = 'second-card'",
            ] {
                assert_refusal(
                    conn.execute(refused, []),
                    "access request elicitation_id is write-once",
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn access_request_storage_keeps_terminal_states_and_recorded_card_ids() {
    let (_root, store) = rig("access-request-terminal", 165);
    store
        .with_raw_conn(|conn| {
            const TERMINAL: [&str; 4] = ["approved", "failed", "refused", "expired"];
            for state in TERMINAL {
                conn.execute(
                    INSERT_REQUEST,
                    params![state, state, "pending", "closed", "first-card"],
                )?;
                assert_eq!(
                    conn.execute(
                        "UPDATE access_requests SET state = ?1 WHERE request_id = ?1",
                        [state]
                    )?,
                    1
                );
                for to in TERMINAL
                    .into_iter()
                    .chain(["pending"])
                    .filter(|to| *to != state)
                {
                    assert_refusal(
                        conn.execute(
                            "UPDATE access_requests SET state = ?2 WHERE request_id = ?1",
                            [state, to],
                        ),
                        "access request state is terminal",
                    );
                }
            }
            for id in [Some("second-card"), None] {
                assert_refusal(
                    conn.execute("UPDATE access_requests SET elicitation_id = ?1", [id]),
                    "access request elicitation_id is write-once",
                );
            }
            let replace = INSERT_REQUEST.replacen("INSERT", "INSERT OR REPLACE", 1);
            for (id, key) in [("approved", "new-key"), ("new-id", "approved")] {
                assert_refusal(
                    conn.execute(
                        &replace,
                        params![id, key, "pending", "unfiled", None::<&str>],
                    ),
                    "access request already exists",
                );
            }
            assert_eq!(
                card(conn, "approved")?,
                ("closed".into(), Some("first-card".into()))
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn access_request_storage_extra_cards_only_close_and_prune_with_the_request() {
    let (_root, store) = rig("access-extra-card-transitions", 165);
    store
        .with_raw_conn(|conn| {
            for request in ["request-a", "request-b"] {
                conn.execute(
                    INSERT_REQUEST,
                    params![request, request, "pending", "unfiled", None::<&str>],
                )?;
                conn.execute(
                    "INSERT INTO access_request_extra_cards VALUES (?1, 'extra-id', 'withdraw_owed')",
                    [request],
                )?;
            }
            let extra_state = |request| -> rusqlite::Result<String> {
                conn.query_row(
                    "SELECT card_state FROM access_request_extra_cards WHERE request_id = ?1",
                    [request],
                    |row| row.get(0),
                )
            };
            for state in ["unfiled", "open"] {
                assert_refusal(
                    conn.execute("UPDATE access_request_extra_cards SET card_state = ?1", [state]),
                    "invalid extra card transition",
                );
            }
            assert_eq!(
                conn.execute(
                    "UPDATE access_request_extra_cards SET card_state = 'closed' WHERE request_id = 'request-a'",
                    [],
                )?,
                1
            );
            for state in ["unfiled", "open", "withdraw_owed"] {
                assert_refusal(
                    conn.execute(
                        "UPDATE access_request_extra_cards SET card_state = ?1 WHERE request_id = 'request-a'",
                        [state],
                    ),
                    "invalid extra card transition",
                );
            }
            assert_refusal(
                conn.execute("UPDATE access_request_extra_cards SET elicitation_id = 'new-id'", []),
                "extra card identity is immutable",
            );
            assert_eq!(
                conn.execute(
                    "INSERT OR REPLACE INTO access_request_extra_cards VALUES ('request-a', 'extra-id', 'withdraw_owed')",
                    [],
                )?,
                0,
            );
            assert_eq!(extra_state("request-a")?, "closed");
            assert_eq!(extra_state("request-b")?, "withdraw_owed");
            conn.execute("DELETE FROM access_requests WHERE request_id = 'request-a'", [])?;
            assert!(matches!(extra_state("request-a"), Err(rusqlite::Error::QueryReturnedNoRows)));
            assert_eq!(extra_state("request-b")?, "withdraw_owed");
            Ok(())
        })
        .unwrap();
}

#[test]
fn access_request_storage_upgrade_initializes_cursor_and_leaves_prior_last_use_null() {
    let (_root, store) = sqlite("access-schema-upgrade", 165);
    migrate_through_for_test(&store, 57).unwrap();
    store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO enrolled_consumers (enrollment_id, name, approved_at_ms, approved_by)
                 VALUES ('existing', 'plugin', 100, 'direct')",
                [],
            )
        })
        .unwrap();
    EncryptedStore::migrate(&store).unwrap();
    store
        .with_conn(|conn| {
            let cursor: String = conn.query_row(
                "SELECT value FROM settings WHERE name = 'access.answers_cursor'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(cursor, "0");
            let last_used: Option<i64> = conn.query_row(
                "SELECT last_used_ms FROM enrolled_consumers WHERE enrollment_id = 'existing'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(last_used, None);
            Ok(())
        })
        .unwrap();
}

#[test]
fn access_request_ids_and_statement_digests_differ_without_member_ids_at_fixed_clock() {
    let (_root_a, store_a) = rig("access-request-id-a", 165);
    let (_root_b, store_b) = rig("access-request-id-b", 165);
    let issue = |store: &EncryptedStore| {
        assert_eq!(store.federation_self_member().unwrap(), None);
        let id = store.mint_access_request_id().unwrap();
        assert!(is_lower_hex_32(&id));

        let op = br#"{"op":"admin.grant_create_v2","operation":"read","principal":"reserved:sample","selector":"apikey:example","selector_kind":"exact"}"#;
        let mut statement = serde_json::json!({
            "v": "ck-vault-access-statement/v1",
            "request_id": id,
            "op_sha256": sha256_hex(op),
            "kind": "grant",
            "principal": "reserved:sample",
            "grants": [{"selector_kind": "exact", "selector": "apikey:example", "operation": "read"}],
            "issued_at_ms": 1_800_000_000_000_i64,
            "expires_at_ms": 1_800_003_600_000_i64,
        });
        statement.sort_all_objects();
        let digest = sha256_hex(&serde_json::to_vec(&statement).unwrap());
        (id, digest)
    };
    let (id_a, digest_a) = issue(&store_a);
    let (id_b, digest_b) = issue(&store_b);
    assert_ne!(id_a, id_b);
    assert_ne!(digest_a, digest_b);
}
