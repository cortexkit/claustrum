use super::*;
use crate::{
    admin_approval::ApprovalContext,
    admin_ops::{apply, apply_terminal, AdminOpBody},
    store::{taxonomy_tests::rig, GrantOperation, SelectorKind},
};

fn grant(selector: &str, remove: bool) -> AdminOpBody {
    if remove {
        AdminOpBody::GrantRevokeV2 {
            v: 2,
            principal_kind: "reserved".into(),
            principal_id: "notes-reader".into(),
            selector_kind: SelectorKind::Exact,
            selector: selector.into(),
            operation: GrantOperation::Read,
        }
    } else {
        AdminOpBody::GrantCreateV2 {
            v: 2,
            principal_kind: "reserved".into(),
            principal_id: "notes-reader".into(),
            selector_kind: SelectorKind::Exact,
            selector: selector.into(),
            operation: GrantOperation::Read,
        }
    }
}

fn command(store: &EncryptedStore, op: AdminOpBody) -> Result<Value, StoreOpError> {
    apply_terminal(store, op, "offline-cli", ApprovalContext::Offline, None)
}

#[test]
fn terminal_history_only_records_transitions_in_the_permissions_list() {
    let (_temp, store) = rig("terminal-history-listed", 95);
    let selector = "apikey:openai:notes";
    let create = || grant(selector, false);
    let revoke = || grant(selector, true);
    assert!(command(&store, revoke()).is_err());
    assert_eq!(store.terminal_history_end().unwrap(), 0);
    assert_eq!(command(&store, create()).unwrap()["grant_created"], true);
    assert_eq!(command(&store, create()).unwrap()["grant_created"], false);
    let end = store.terminal_history_end().unwrap();
    assert_ne!(end, 0, "offline grant did not queue its history report");
    let mut listed = store.secret_permissions_list(None, now_ms()).unwrap()["grants"].clone();
    assert_eq!(
        listed[0]["scope_label"],
        "can read the secret of this credential"
    );
    listed[0]["scope_label"] = json!("can read the secret of apikey:openai:notes");
    let (seq, given) = store
        .next_terminal_report(Kind::Given, 0, end)
        .unwrap()
        .unwrap();
    assert_eq!(given["rows"], listed);
    assert_eq!(given["by"], json!({"place":"this_computer"}));
    assert!(store
        .next_terminal_report(Kind::Given, seq, end)
        .unwrap()
        .is_none());
    command(&store, revoke()).unwrap();
    let end = store.terminal_history_end().unwrap();
    let (_, removed) = store
        .next_terminal_report(Kind::Removed, 0, end)
        .unwrap()
        .unwrap();
    assert_eq!(removed["rows"], listed);
    assert_ne!(removed["id"], given["id"]);
    assert_eq!(
        store.secret_permissions_list(None, now_ms()).unwrap()["grants"],
        json!([])
    );

    // Applying a change directly, as non-terminal routes do, never creates a press.
    apply(&store, create(), "operator", ApprovalContext::Exempt).unwrap();
    apply(&store, revoke(), "operator", ApprovalContext::Exempt).unwrap();
    assert_eq!(store.terminal_history_end().unwrap(), end);
}

#[test]
fn terminal_history_outbox_failure_rolls_back_grant_and_audit() {
    let (_temp, store) = rig("terminal-history-rollback", 95);
    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_terminal_report BEFORE INSERT ON terminal_history_outbox
         BEGIN SELECT RAISE(ABORT, 'fixture refuses insert'); END;",
            )
        })
        .unwrap();
    let tip = store.audit_tip().unwrap();
    assert!(command(&store, grant("apikey:openai:notes", false)).is_err());
    assert_eq!(store.audit_tip().unwrap(), tip);
    assert_eq!(
        store.secret_permissions_list(None, now_ms()).unwrap()["grants"],
        json!([])
    );
}

#[test]
fn terminal_history_offline_commit_survives_reopening_the_vault() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    let (root, store) = rig("terminal-history-reopen", 95);
    command(&store, grant("apikey:openai:notes", false)).unwrap();
    let end = store.terminal_history_end().unwrap();
    let before = store
        .next_terminal_report(Kind::Given, 0, end)
        .unwrap()
        .unwrap();
    drop(store);
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: crate::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let reopened =
        EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([95; 32])).unwrap();
    assert_eq!(
        reopened.next_terminal_report(Kind::Given, 0, end).unwrap(),
        Some(before)
    );
}

#[test]
fn terminal_history_keeps_200_to_the_day_30_boundary() {
    let (_temp, store) = rig("terminal-history-retention", 95);
    let now = now_ms();
    let count = |tx: &Transaction<'_>| {
        tx.query_row("SELECT count(*) FROM terminal_history_outbox", [], |row| {
            row.get::<_, i64>(0)
        })
    };
    store
        .fenced_write(|tx| {
            for _ in 0..200 {
                Press { verified: false }.save(
                    tx,
                    Kind::Removed,
                    now,
                    vec![json!({"id":"row"})],
                )?;
            }
            assert_eq!(count(tx)?, 200);
            Press { verified: false }.save(tx, Kind::Given, now, vec![json!({"id":"row"})])?;
            assert_eq!(count(tx)?, 200);
            let min: i64 =
                tx.query_row("SELECT MIN(seq) FROM terminal_history_outbox", [], |row| {
                    row.get(0)
                })?;
            assert_eq!(min, 2);
            prune(tx, now + 30 * 24 * 60 * 60 * 1000 - 1)?;
            assert_eq!(count(tx)?, 200);
            prune(tx, now + 30 * 24 * 60 * 60 * 1000)?;
            assert_eq!(count(tx)?, 0);
            Ok(())
        })
        .unwrap();
}

#[test]
fn terminal_history_caps_rows_and_wire_bytes_and_keeps_scope_of_omissions() {
    let render = |rows| report_params("press", Kind::Removed, 7, false, rows, false).unwrap();
    let row = || json!({"id":"row", "scope_label":"read", "holder":{"kind":"module"}});
    let mut rows = vec![row(); 64];
    assert_eq!(render(rows.clone())["rows"].as_array().unwrap().len(), 64);
    assert!(render(rows.clone()).get("more").is_none());
    rows.push(json!({"fleet":{"computers":["here","there"]}}));
    let report = render(rows);
    assert_eq!(report["rows"].as_array().unwrap().len(), 64);
    assert_eq!(report["more"], 1);
    assert_eq!(report["scope"], "all_computers");

    let size = |params| {
        json!({"method":"permissions.report_removed", "params":params})
            .to_string()
            .len()
    };
    let measured = size(render(vec![row()]));
    let widest = |extra| {
        let mut wide = row();
        wide["scope_label"] = json!(format!("read{}", "x".repeat(extra)));
        wide
    };
    let bytes = 1_310_720 - measured;
    let fit = render(vec![widest(bytes)]);
    assert_eq!(size(fit), 1_310_720);
    assert!(report_params(
        "press",
        Kind::Removed,
        7,
        false,
        vec![widest(bytes + 1)],
        false
    )
    .is_none());
    let overflow = render(vec![widest(bytes + 1), row()]);
    assert_eq!(overflow["more"], 1);
    assert!(size(overflow) <= 1_310_720);
}

#[test]
fn terminal_history_names_what_a_permission_is_about() {
    let named = |id: &str, subject: &str, label: &str| {
        let mut row = json!({"id": id, "subject_label": subject, "scope_label": label});
        name_subject(&mut row);
        assert_eq!(row["subject_label"], subject);
        row["scope_label"].as_str().unwrap().to_owned()
    };
    for (subject, label, expected) in [
        (
            "oauth:anthropic:work",
            "can see this account and its plan, but not its secret",
            "can see the account and plan of oauth:anthropic:work, but not its secret",
        ),
        (
            "signing:notes",
            "can sign with this credential",
            "can sign with signing:notes",
        ),
        (
            "Web search keys",
            "can store browser sign-ins in this group, which currently contains 2 credentials",
            "can store browser sign-ins in “Web search keys”, which currently contains 2 credentials",
        ),
        (
            "github_app:notes",
            "can get GitHub tokens limited to what you allowed this bot",
            "can get GitHub tokens limited to what you allowed github_app:notes",
        ),
    ] {
        assert_eq!(named("cg_1", subject, label), expected);
    }
    // A saved key's text already names it, and a person can have put any words into that name.
    let text = "may use “this credential” for sign-ins";
    assert_eq!(named("sg_1", "this credential", text), text);
}
