use super::super::*;
use super::{with_install_clock, writer_clock};
use serde_json::json;
use std::sync::{
    atomic::{AtomicI64, Ordering},
    mpsc,
};

#[test]
fn operator_install_keeps_the_sample_even_if_commit_follows_the_request() {
    let (root, store) = taxonomy_tests::rig("grant-sample-order", 166);
    let path = root.join("store.db");
    let store = &store;
    // The logical clock advances on explicit handshakes, never on a sleep.
    let clock = std::sync::Arc::new(AtomicI64::new(10));
    for (selector, before, request, after) in [
        ("apikey:before-fence", 10, 11, 12),
        ("apikey:after-sample", 20, 21, 20),
        ("apikey:equal", 30, 30, 30),
    ] {
        clock.store(before, Ordering::Relaxed);
        let reader = rusqlite::Connection::open(&path).unwrap();
        let stored_time = || {
            reader
                .query_row(
                    "SELECT created_at_ms FROM read_grants WHERE selector = ?1",
                    [selector],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .unwrap()
        };
        let installed = std::thread::scope(|scope| {
            let (start_tx, start_rx) = mpsc::channel();
            let (sample_tx, sample_rx) = mpsc::channel();
            let (commit_tx, commit_rx) = mpsc::channel();
            let db = path.clone();
            let writer_time = clock.clone();
            scope.spawn(move || {
                start_rx.recv().unwrap();
                with_install_clock(
                    move || {
                        let sampled = writer_clock(&db, writer_time.load(Ordering::Relaxed))();
                        sample_tx.send(sampled).unwrap();
                        commit_rx.recv().unwrap();
                        sampled
                    },
                    || {
                        store.grant_create_v2(
                            "reserved",
                            "plexus",
                            SelectorKind::Exact,
                            selector,
                            GrantOperation::Read,
                            "operator",
                        )
                    },
                )
                .unwrap();
            });
            if after > request {
                clock.store(request, Ordering::Relaxed);
                clock.store(after, Ordering::Relaxed);
            }
            start_tx.send(()).unwrap();
            let sampled = sample_rx.recv().unwrap();
            assert_eq!(stored_time(), None);
            clock.store(request.max(after) + 1, Ordering::Relaxed);
            commit_tx.send(()).unwrap();
            sampled
        });
        assert_eq!(stored_time(), Some(after));
        assert_eq!(stored_time(), Some(installed));
    }
}

#[test]
fn saved_credential_provenance_tracks_incarnations_not_the_audit_key() {
    let (root, store) = taxonomy_tests::rig("grant-incarnation-origin", 166);
    let path = root.join("store.db");
    let selector = "apikey:example";
    let requested_at = 100;
    let operator_install = |at| {
        with_install_clock(writer_clock(&path, at), || {
            store.grant_create_v2(
                "reserved",
                "plexus",
                SelectorKind::Exact,
                selector,
                GrantOperation::Read,
                "operator",
            )
        })
        .unwrap()
    };
    let default_install = |at| {
        with_install_clock(writer_clock(&path, at), || {
            store.create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Exact,
                selector,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
        })
    };
    let stored = || {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT provenance, created_at_ms FROM read_grants",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
            })
            .unwrap()
    };
    let listed_id = || {
        let reply = store.secret_permissions_list(None, requested_at).unwrap();
        let grants = reply["grants"].as_array().unwrap();
        assert_eq!(grants.len(), 1);
        grants[0]["id"].as_str().unwrap().to_string()
    };

    operator_install(requested_at - 1);
    let id = listed_id();
    // Model a pre-migration grant with its original operator audit entry still present.
    store
        .with_raw_conn(|conn| {
            conn.execute("UPDATE read_grants SET provenance = 'legacy_unproved'", [])
        })
        .unwrap();
    let audit = store.audit_tip().unwrap();
    let generation = store.grants_generation().unwrap();
    assert!(matches!(
        default_install(requested_at + 1),
        Err(StoreOpError::AlreadyExists)
    ));
    assert_eq!(
        operator_install(requested_at + 1),
        json!({"grant_created": false, "already_granted": true})
    );
    assert_eq!(stored(), ("legacy_unproved".into(), requested_at - 1));
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert_eq!(store.grants_generation().unwrap(), generation);

    let remove = || {
        assert_eq!(
            store
                .secret_permissions_revoke(&id, "operator", requested_at)
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        assert!(store.list_read_grants().unwrap().is_empty());
    };
    remove();
    operator_install(requested_at + 1);
    assert_eq!(listed_id(), id);
    assert_eq!(stored(), ("operator".into(), requested_at + 1));
    remove();
    default_install(requested_at).unwrap();
    assert_eq!(listed_id(), id);
    assert_eq!(stored(), ("built_in_default".into(), requested_at));
    remove();
    store.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO access_requests
             (request_id, request_key, op_bytes, op_sha256, kind, state, requester_actor,
              created_at_ms, expires_at_ms, card_state)
             VALUES ('request', 'request', X'7B7D', 'digest', 'grant', 'approved', 'operator', 1, 200, 'closed')",
            [],
        )?;
        let at = writer_clock(&path, requested_at)();
        store.grant_create_v2_tx(
            tx, ApplyAuthority::AccessRequest("request"), "reserved", "plexus", SelectorKind::Exact,
            selector, GrantOperation::Read, "approver", at,
        )?.unwrap();
        Ok(())
    }).unwrap();
    assert_eq!(listed_id(), id);
    assert_eq!(stored(), ("card".into(), requested_at));
    assert!(matches!(
        default_install(requested_at + 1),
        Err(StoreOpError::AlreadyExists)
    ));
    assert_eq!(stored(), ("card".into(), requested_at));
}
