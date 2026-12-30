use super::*;
use crate::{
    audit::{AuditCtx, AuditOp},
    store::{
        restore_items::RestoreItemReadError,
        restore_keys::{visit_restore_keys, RestoreKeyRow},
        restore_source::RestoreSourceSnapshot,
        taxonomy_tests::rig,
        EncryptedStore,
    },
    CredentialKind, VaultRecord,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HERE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sql<T>(store: &EncryptedStore, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> T {
    store.with_raw_conn(f).unwrap()
}

fn key(kind: CredentialKind, payload: &[u8]) -> VaultRecord {
    VaultRecord::new_static(kind, "fixture", payload.to_vec(), None)
}

fn key_outcomes(
    source: &EncryptedStore,
    destination: &EncryptedStore,
) -> BTreeMap<String, Option<RestoreOutcome>> {
    sql(source, |conn| {
        let snapshot = conn.unchecked_transaction()?;
        let view = RestoreSourceSnapshot {
            conn: &snapshot,
            key: &source.key,
        };
        let mut outcomes = BTreeMap::new();
        sql(destination, |conn| {
            let before = conn.total_changes();
            let snapshot = conn.unchecked_transaction()?;
            let names = RestoreNames::read(&snapshot, &destination.key).unwrap();
            visit_restore_keys(&view, |_, row| -> Result<(), RestoreItemReadError> {
                let RestoreKeyRow::Candidate(candidate) = row else {
                    panic!("expected a portable fixture");
                };
                let outcome = names
                    .key_taken_outcome(&candidate, &destination.key)
                    .unwrap();
                outcomes.insert(candidate.id.to_owned(), outcome);
                if outcome.is_none() {
                    assert!(candidate.prepare().is_ok());
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(conn.total_changes(), before, "classification wrote a row");
            Ok(())
        });
        Ok(outcomes)
    })
}

#[test]
fn local_remote_and_published_owned_names_win_without_writes() {
    let (_source_root, source) = rig("restore-names-source", 201);
    let (_dest_root, destination) = rig("restore-names-dest", 202);
    let cases = [
        ("apikey:retired", Some(RestoreOutcome::AlreadyHere)),
        ("apikey:remote", Some(RestoreOutcome::AlreadyHere)),
        ("apikey:owned", Some(RestoreOutcome::AlreadyHere)),
        ("apikey:free", None),
        (
            "opaque:broca-deployment:10",
            Some(RestoreOutcome::AlreadyHere),
        ),
        (
            "opaque:broca-deployment:11",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        (
            "opaque:broca-deployment:12",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        (
            "opaque:broca-deployment:13",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        (
            "opaque:broca-deployment:14",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        (
            "opaque:broca-deployment:15",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        (
            "opaque:broca-deployment:16",
            Some(RestoreOutcome::ChatKeyConflict),
        ),
        ("opaque:broca-deployment:17", None),
    ];
    let api = key(CredentialKind::ApiKey, b"fixture one");
    let chat = key(CredentialKind::Opaque, b"fixture one");
    for (id, _) in cases {
        source
            .create(
                id,
                if id.starts_with("opaque:") {
                    &chat
                } else {
                    &api
                },
            )
            .unwrap();
    }
    for (id, record) in [
        ("apikey:retired", &api),
        ("opaque:broca-deployment:10", &chat),
        (
            "opaque:broca-deployment:11",
            &key(CredentialKind::Opaque, b"fixture two"),
        ),
        ("opaque:broca-deployment:12", &chat),
        ("opaque:broca-deployment:13", &chat),
        ("opaque:broca-deployment:14", &api),
    ] {
        destination.create(id, record).unwrap();
    }
    sql(&destination, |conn| {
        // Keep the local rows independent of the sync reservations tested below.
        conn.execute_batch("UPDATE sync_state SET ever_published = 1;
            DELETE FROM sync_owned_items;
            DELETE FROM sync_name_backing;
            INSERT INTO sync_credential_labels VALUES ('opaque:broca-deployment:10', 'other label');
            UPDATE credentials SET state = 'retired' WHERE credential_id IN ('apikey:retired', 'opaque:broca-deployment:12');
            UPDATE credentials SET envelope = X'00' WHERE credential_id = 'opaque:broca-deployment:13';")?;
        for id in ["apikey:remote", "opaque:broca-deployment:15"] {
            conn.execute(
                "INSERT INTO remote_records (credential_id, home_member, incarnation, kind,
                    last_home_version, last_home_state, created_at_ms, updated_at_ms)
                 VALUES (?1, 'home', '00000000000000000000000000000000', 'oauth', 1, 'active', 1, 1)",
                [id],
            )?;
        }
        // Isolate an owned reservation with neither a local row nor a backing.
        for id in ["apikey:owned", "opaque:broca-deployment:16"] {
            conn.execute(
                "INSERT INTO sync_owned_items (item_id, domain, name, version, created_at_ms, envelope)
                 VALUES (?1, 'credential', ?1, 1, 1, X'00')",
                [id],
            )?;
        }
        Ok(())
    });
    let outcomes = key_outcomes(&source, &destination);
    for (id, expected) in cases {
        assert_eq!(outcomes[id], expected, "{id}");
    }
}

fn peer_item(n: u8, domain: &str, name: &str, value: Value) -> Value {
    json!({"item_id": format!("{n:032x}"), "owner": PEER,
        "name": {"domain": domain, "id": name}, "version": 1, "created_at_ms": 1,
        "value": value})
}

fn receive(store: &EncryptedStore, generation: u64, items: &[Value]) {
    use crate::store::{SyncApplyOutcome, SyncReadContext};

    let frame = json!({"kind": "list", "generation": generation.to_string(), "items": items,
        "notes": [], "for_you": {"floor": "0", "held": [], "deleted": [],
            "regressed": [], "notes_done": []}});
    let outcome = store.apply_verified_sync_list(
        &SyncReadContext {
            fingerprint: PEER,
            stream_key: "pair",
            writer_box: PEER,
            own_box: HERE,
            generation,
        },
        &serde_json::to_vec(&frame).unwrap(),
    );
    assert!(
        matches!(outcome, Ok(SyncApplyOutcome::Applied)),
        "{outcome:?}"
    );
}

#[test]
fn held_live_conflicting_and_unreadable_peer_names_win_in_each_sync_domain() {
    let (_source_root, source) = rig("restore-peer-names-source", 203);
    let (_dest_root, destination) = rig("restore-peer-names-dest", 204);
    let cases = [
        ("apikey:held", "opaque:broca-deployment:20", "peer-held"),
        ("apikey:live", "opaque:broca-deployment:21", "peer-live"),
        (
            "apikey:conflict",
            "opaque:broca-deployment:22",
            "peer-conflict",
        ),
        (
            "apikey:unreadable",
            "opaque:broca-deployment:23",
            "peer-unreadable",
        ),
    ];
    let api = key(CredentialKind::ApiKey, b"fixture one");
    let chat = key(CredentialKind::Opaque, b"fixture one");
    for (id, chat_id, _) in cases {
        source.create(id, &api).unwrap();
        source.create(chat_id, &chat).unwrap();
    }
    source.create("apikey:suppressed", &api).unwrap();
    source.create("apikey:free", &api).unwrap();
    sql(&source, |conn| {
        conn.execute_batch("UPDATE credentials SET this_computer_only = 1;")
    });

    receive(
        &destination,
        1,
        &[
            peer_item(1, "credential", cases[3].0, json!({"kind": "future"})),
            peer_item(2, "credential", cases[3].1, json!({"kind": "future"})),
            peer_item(3, "secret", cases[3].2, json!({"kind": "future"})),
            peer_item(
                4,
                "credential",
                "apikey:suppressed",
                json!({"kind": "future"}),
            ),
        ],
    );
    sql(&destination, |conn| {
        // Waiting items have no local row, backing, hold or live reference.
        for table in [
            "credentials",
            "agent_secrets",
            "sync_name_backing",
            "sync_held_rows",
            "sync_live_peer_refs",
        ] {
            let rows = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })?;
            assert_eq!(rows, 0, "{table}");
        }
        // Deleting an item can suppress a name even while an old list still contains it.
        conn.execute(
            "INSERT INTO sync_deletion_memory VALUES (?1, 1, 'note', 1)",
            [format!("{:032x}", 4)],
        )?;
        // Seed the durable references without a local row or a backing to hide a missed check.
        for (domain, name) in [
            ("credential", cases[0].0),
            ("credential", cases[0].1),
            ("secret", cases[0].2),
        ] {
            conn.execute(
                "INSERT INTO sync_held_rows VALUES (?1, ?2, ?3, 'pair')",
                params![domain, name, PEER],
            )?;
        }
        for (case, owners) in [(cases[1], &[PEER][..]), (cases[2], &[PEER, HERE][..])] {
            let (id, chat_id, secret) = case;
            for (domain, name) in [
                ("credential", id),
                ("credential", chat_id),
                ("secret", secret),
            ] {
                for owner in owners {
                    conn.execute(
                        "INSERT INTO sync_live_peer_refs VALUES (?1, ?2, ?3, 1, ?4)",
                        params![domain, name, format!("{owner}:{name}"), owner],
                    )?;
                }
            }
        }
        Ok(())
    });

    let outcomes = key_outcomes(&source, &destination);
    sql(&destination, |conn| {
        let before = conn.total_changes();
        let snapshot = conn.unchecked_transaction()?;
        let names = RestoreNames::read(&snapshot, &destination.key).unwrap();
        for (id, chat_id, secret) in cases {
            assert_eq!(outcomes[id], Some(RestoreOutcome::AlreadyHere), "{id}");
            assert_eq!(
                outcomes[chat_id],
                Some(RestoreOutcome::ChatKeyConflict),
                "{chat_id}"
            );
            assert!(names.secret_taken(secret).unwrap(), "{secret}");
            assert!(!names.secret_taken(id).unwrap(), "domains must be distinct");
        }
        assert_eq!(conn.total_changes(), before, "classification wrote a row");
        Ok(())
    });
    assert_eq!(outcomes["apikey:suppressed"], None);
    assert_eq!(outcomes["apikey:free"], None);
}

#[test]
fn a_held_local_program_address_reserves_only_its_own_computers_name() {
    let (_root, store) = rig("restore-local-program-name", 207);
    sql(&store, |conn| {
        for name in [local_programs::address("sudo", HERE), "plain".to_owned()] {
            conn.execute(
                "INSERT INTO sync_held_rows VALUES ('secret', ?1, ?2, 'pair')",
                params![name, PEER],
            )?;
        }
        let names = RestoreNames::read(conn, &store.key).unwrap();
        assert!(names.local_program_taken("sudo", HERE).unwrap());
        assert!(!names.local_program_taken("sudo", PEER).unwrap());
        assert!(names.local_program_taken("plain", HERE).unwrap());
        assert!(!names.local_program_taken("free", HERE).unwrap());
        Ok(())
    });
}

#[test]
fn unreadable_backing_is_taken_but_local_and_peer_deletions_leave_names_free() {
    let (_source_root, source) = rig("restore-deleted-names-source", 205);
    let (_dest_root, destination) = rig("restore-deleted-names-dest", 206);
    let api = key(CredentialKind::ApiKey, b"fixture one");
    for id in [
        "apikey:deleted-here",
        "apikey:deleted-by-peer",
        "apikey:backing-only",
    ] {
        source.create(id, &api).unwrap();
    }
    sql(&destination, |conn| {
        conn.execute_batch("UPDATE sync_state SET ever_published = 1;")
    });
    destination.create("apikey:deleted-here", &api).unwrap();
    destination
        .remove_audited("apikey:deleted-here", AuditCtx::vault(AuditOp::Remove))
        .unwrap();
    let peer_value =
        json!({"kind": "api_key", "payload": STANDARD.encode(b"fixture two"), "provider_ids": []});
    let backed = peer_item(5, "credential", "apikey:backing-only", peer_value.clone());
    let deleted = peer_item(6, "credential", "apikey:deleted-by-peer", peer_value);
    receive(&destination, 1, &[backed.clone(), deleted]);
    receive(&destination, 2, &[backed]);
    sql(&destination, |conn| {
        // Isolate the backing that remains when the retained list cannot be opened.
        conn.execute_batch(
            "UPDATE sync_retained_lists SET corrupt = 1;
            DELETE FROM sync_live_peer_refs;
            DELETE FROM credentials WHERE credential_id = 'apikey:backing-only';",
        )?;
        for table in [
            "sync_retired_items",
            "sync_deletion_memory",
            "sync_name_backing",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))?,
                1,
                "{table}"
            );
        }
        Ok(())
    });
    let outcomes = key_outcomes(&source, &destination);
    assert_eq!(
        outcomes["apikey:backing-only"],
        Some(RestoreOutcome::AlreadyHere)
    );
    assert_eq!(outcomes["apikey:deleted-here"], None);
    assert_eq!(outcomes["apikey:deleted-by-peer"], None);
}

#[test]
fn any_local_secret_or_module_row_reserves_only_its_own_name() {
    let (_root, store) = rig("restore-local-secret-names", 207);
    let owner = ModuleSecretOwner::new("plugin").unwrap();
    let other = ModuleSecretOwner::new("plugin-other").unwrap();
    store
        .put_module_secret(&owner, "plugin.token", b"fixture", None, Some(true))
        .unwrap();
    sql(&store, |conn| {
        conn.execute_batch("UPDATE module_secrets SET state = 'corrupt';
            INSERT INTO agent_secrets (name, kind, incarnation, state, host, location, record_version,
                key_id, envelope, created_at_ms)
            VALUES ('plugin.token', 'agent_api_key', '00000000000000000000000000000000', 'corrupt',
                'fixture', 'authorization_bearer', 1, 'fixture', X'00', 1);")?;
        let snapshot = conn.unchecked_transaction()?;
        let names = RestoreNames::read(&snapshot, &store.key).unwrap();
        assert!(names.module_item_taken(&owner, "plugin.token").unwrap());
        assert!(!names.module_item_taken(&other, "plugin.token").unwrap());
        assert!(!names.module_item_taken(&owner, "plugin.Token").unwrap());
        assert!(names.secret_taken("plugin.token").unwrap());
        assert!(!names.secret_taken("plugin.Token").unwrap());
        assert!(!names.credential_taken("plugin.token").unwrap());
        Ok(())
    });
}

#[test]
fn destination_read_failures_are_redacted_and_never_report_a_free_name() {
    let (_root, store) = rig("restore-name-storage-error", 208);
    sql(&store, |conn| {
        conn.execute_batch("DROP TABLE sync_held_rows;")?;
        let snapshot = conn.unchecked_transaction()?;
        let names = RestoreNames::read(&snapshot, &store.key).unwrap();
        assert_eq!(
            names.credential_taken("apikey:free"),
            Err(RestoreNameReadError::Storage)
        );
        assert_eq!(
            names.secret_taken("secret-free"),
            Err(RestoreNameReadError::Storage)
        );
        drop(snapshot);
        conn.execute_batch("DROP TABLE sync_retained_lists;")?;
        assert_eq!(
            RestoreNames::read(conn, &store.key).err(),
            Some(RestoreNameReadError::Storage)
        );
        Ok(())
    });
}
