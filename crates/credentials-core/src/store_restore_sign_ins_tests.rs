use super::*;
use crate::{
    audit::{AuditCtx, AuditOp},
    store::{sync_local, GrantOperation, SelectorKind},
    test_support::open_ready_sqlite,
    MasterKey, StoreOpError,
};
use RestoreItemType::{OtherCredential, SignIn};
use RestoreOutcome::{AlreadyHere, Damaged, Restored, Skipped};
use RestoreReason::{NotAcceptedHere, NotActive, NotPortable, SignInAgain, Unreadable};

const WARN: &str = "oauth:anthropic:00-warning-sentinel";
const MCP: &str = "oauth:mcp:01-resource-sentinel";
const REUSABLE: &str = "oauth:meta:02-reusable-sentinel";
const ROTATING_EXPIRED: &str = "oauth:test:03-expired-sentinel";
const ROTATING_CURRENT: &str = "oauth:test:04-current-sentinel";
const HARD_END: &str = "oauth:test:05-hard-end-sentinel";
const UNKNOWN: &str = "oauth:test:06-unknown-sentinel";
const NEEDS_REAUTH: &str = "oauth:test:07-inactive-sentinel";
const STALE: &str = "oauth:test:08-stale-sentinel";
const INTENT: &str = "oauth:test:09-intent-sentinel";
const LEAVING: &str = "oauth:test:10-leaving-sentinel";
const RETIRED: &str = "oauth:test:11-retired-sentinel";
const APP: &str = "oauth:test:12-app-sentinel";
const MOVED: &str = "oauth:test:13-moved-sentinel";
const WRONG_VERSION: &str = "oauth:test:14-version-sentinel";
const CONTRADICTION: &str = "oauth:test:15-contradiction-sentinel";
const BAD_AUDIENCE: &str = "oauth:test:16-audience-sentinel";
const BAD_GRANT: &str = "oauth:test:17-grant-sentinel";
const ALIAS_ONLY: &str = "oauth:test:18-alias-sentinel";
const SIGN_IN_ID: &str = "77777777777777777777777777777777";
const REUSABLE_SESSION: &str = r#"{"identity_token":"reusable-sentinel","refresh_token":null}"#;
const FUTURE: i64 = i64::MAX;

fn replacement(kept: bool) -> crate::store::replacement::ReplacementEvent {
    use crate::store::replacement::{ReplacementEvent, ReplacementState};
    let state = if kept {
        ReplacementState::Kept
    } else {
        ReplacementState::Replaced
    };
    ReplacementEvent::new("ab".repeat(16), 10, state).unwrap()
}

#[test]
fn restore_sign_ins_respects_identity_and_token_independently_after_keep() {
    let (root, source) = rig("restore-login-origin", 201);
    let (_dest_root, dest) = rig("restore-login-here", 202);
    let saved = login("anthropic", "", FUTURE);
    create_login(&dest, "oauth:former", &saved);
    let (_, original, _, _) = lifetime(&dest, "oauth:former");
    dest.apply_replacement(Some(&replacement(false))).unwrap();
    dest.apply_replacement(Some(&replacement(true))).unwrap();

    for (name, value) in [
        ("oauth:new-token", "changed"),
        ("oauth:new-id", "access-sentinel"),
        ("oauth:new", "different"),
    ] {
        let mut record = saved.clone();
        record.oauth.as_mut().unwrap().access_token = value.to_string().into();
        create_login(&source, name, &record);
    }
    sql(&source, |conn| {
        conn.execute(
            "UPDATE credentials SET sign_in_id = ?1 WHERE credential_id = 'oauth:new-token'",
            [&original],
        )
    });
    let copy = WorkingCopy::from_source(root.path(), source);
    let request = context(46, BTreeMap::new()).unwrap();
    let before = destination_state(&dest);
    let preview = copy.check(&dest, &request).unwrap();
    assert_eq!(destination_state(&dest), before);
    assert_eq!(preview.summary.totals().sign_in_again, 2);
    assert_eq!(preview.summary.totals().restored, 1);
    assert_eq!(
        copy.run(&dest, &request, RestoreMode::Apply).unwrap(),
        preview
    );
    for id in ["oauth:new-token", "oauth:new-id"] {
        assert!(matches!(dest.get(id), Err(StoreOpError::NotFound)));
    }
    assert!(dest.get("oauth:new").is_ok());
    assert!(
        copy.run(&dest, &request, RestoreMode::Apply)
            .unwrap()
            .replay
    );
}

#[test]
fn restore_sign_ins_rechecks_after_classification_even_when_a_notice_has_not_committed() {
    for pending in [false, true] {
        let (root, source) = rig("restore-login-check", 203);
        let (_dest_root, dest) = rig("restore-login-place", 204);
        create_login(&source, WARN, &login("anthropic", "", FUTURE));
        let copy = WorkingCopy::from_source(root.path(), source);
        let request = context(47, BTreeMap::new()).unwrap();
        if pending {
            sql(&dest, |conn| {
                conn.execute_batch("CREATE TRIGGER reject_notice BEFORE INSERT ON replacement_ledger BEGIN SELECT RAISE(ABORT, 'no room'); END;")
            });
        }
        let dest = std::sync::Arc::new(dest);
        let weak = std::sync::Arc::downgrade(&dest);
        dest.set_restore_after_classification_hook(move |_, summary| {
            assert_eq!(summary.totals().restored, 1);
            let dest = weak.upgrade().unwrap();
            assert_eq!(
                dest.apply_replacement(Some(&replacement(false))).is_err(),
                pending
            );
            assert_eq!(dest.replacement_pending(), pending);
        });
        let applied = copy.run(&dest, &request, RestoreMode::Apply).unwrap();
        assert_eq!(applied.summary.totals().sign_in_again, 1);
        assert_eq!(applied.summary.totals().restored, 0);
        assert!(matches!(dest.get(WARN), Err(StoreOpError::NotFound)));
    }
}

#[test]
fn restore_sign_ins_respects_a_recovered_match_without_writing_during_preview() {
    let (root, source) = rig("restore-login-recovered", 207);
    let (_dest_root, dest) = rig("restore-login-fenced", 208);
    let record = login("anthropic", "", FUTURE);
    create_login(&source, WARN, &record);
    create_login(&dest, "oauth:former", &record);
    dest.apply_replacement(Some(&replacement(true))).unwrap();
    // Reproduce a row that was unreadable at capture and opens again now:
    // only its sign-in id is on file, and the backup has a different one.
    assert_eq!(
        sql(&dest, |conn| conn
            .execute("DELETE FROM replacement_token_fence", [])),
        1
    );
    assert_ne!(lifetime(&dest, "oauth:former").1, lifetime(&source, WARN).1);
    let copy = WorkingCopy::from_source(root.path(), source);
    let request = context(49, BTreeMap::new()).unwrap();
    let preview = copy.check(&dest, &request).unwrap();
    assert_eq!(preview.summary.totals().sign_in_again, 1);
    assert_eq!(
        sql(&dest, |conn| conn.query_row(
            "SELECT count(*) FROM replacement_token_fence",
            [],
            |r| r.get::<_, i64>(0)
        )),
        0
    );
    assert_eq!(
        copy.run(&dest, &request, RestoreMode::Apply).unwrap(),
        preview
    );
    assert!(matches!(dest.get(WARN), Err(StoreOpError::NotFound)));
}

#[test]
fn restore_sign_ins_never_revives_a_login_fenced_in_the_backup() {
    let (root, source) = rig("restore-login-blocked-source", 209);
    let (_dest_root, dest) = rig("restore-login-free", 210);
    create_login(&source, WARN, &login("anthropic", "", FUTURE));
    source.apply_replacement(Some(&replacement(true))).unwrap();
    sql(&source, |conn| {
        conn.execute(
            "UPDATE credentials SET state='active' WHERE credential_id=?1",
            [WARN],
        )
    });
    let copy = WorkingCopy::from_source(root.path(), source);
    let request = context(50, BTreeMap::new()).unwrap();
    let preview = copy.check(&dest, &request).unwrap();
    assert_eq!(preview.summary.totals().sign_in_again, 1);
    assert_eq!(
        copy.run(&dest, &request, RestoreMode::Apply).unwrap(),
        preview
    );
    assert!(matches!(dest.get(WARN), Err(StoreOpError::NotFound)));
}

#[test]
fn restore_sign_ins_cannot_commit_a_skip_on_ledger_failure() {
    let (root, source) = rig("restore-login-copy", 205);
    let (_dest_root, dest) = rig("restore-login-retry", 206);
    create_login(&source, WARN, &login("anthropic", "", FUTURE));
    let copy = WorkingCopy::from_source(root.path(), source);
    let request = context(48, BTreeMap::new()).unwrap();
    sql(&dest, |conn| {
        conn.execute_batch("ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger")
    });
    let before = destination_state(&dest);
    for mode in [RestoreMode::Check, RestoreMode::Apply] {
        assert_eq!(copy.run(&dest, &request, mode), Err(RestoreError::Storage));
        assert_eq!(destination_state(&dest), before);
    }
    sql(&dest, |conn| {
        conn.execute_batch("ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger")
    });
    let applied = copy.run(&dest, &request, RestoreMode::Apply).unwrap();
    assert!(!applied.replay);
    assert_eq!(applied.summary.totals().restored, 1);
    assert!(dest.get(WARN).is_ok());
}

fn login(adapter: &str, refresh: &str, end: i64) -> VaultRecord {
    VaultRecord::new_oauth(
        "login",
        adapter,
        OAuthCredential {
            access_token: "access-sentinel".to_owned().into(),
            refresh_token: refresh.to_owned().into(),
            expires_at_ms: Some(end),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        PAYLOAD.to_vec(),
    )
}

fn create_login(store: &EncryptedStore, name: &str, record: &VaultRecord) {
    assert!(store
        .create_audited(name, record, AuditCtx::admin(AuditOp::Login))
        .is_ok());
}

fn insert_move(
    conn: &Connection,
    name: &str,
    incarnation: &str,
    state: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO login_moves (move_id, direction, credential_id, incarnation, peer_member,
                                  version, state, created_at_ms)
         VALUES (lower(hex(randomblob(16))), 'out', ?1, ?2, 'test-peer', 1, ?3, 1)",
        params![name, incarnation, state],
    )?;
    Ok(())
}

fn insert_alias(conn: &Connection, name: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO remote_records (credential_id, home_member, incarnation, kind,
                   last_home_version, last_home_state, created_at_ms, updated_at_ms)
         VALUES (?1, 'test-peer', lower(hex(randomblob(16))), 'oauth', 1, 'active', 1, 1)",
        [name],
    )?;
    Ok(())
}

fn lifetime(store: &EncryptedStore, name: &str) -> (String, String, i64, Option<i64>) {
    sql(store, |conn| {
        conn.query_row(
            "SELECT incarnation, COALESCE(sign_in_id, incarnation), record_version, signed_in_at_ms
             FROM credentials WHERE credential_id = ?1",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
    })
}

fn report_entries(
    summary: &RestoreSummary,
) -> Vec<(RestoreItemType, u64, RestoreOutcome, Option<RestoreReason>)> {
    summary
        .entries()
        .iter()
        .map(|entry| {
            assert!(entry.chat_number().is_none() && entry.module_id().is_none());
            (
                entry.item_type(),
                entry.position(),
                entry.outcome(),
                entry.reason(),
            )
        })
        .collect()
}

fn non_reusable_are_absent(store: &EncryptedStore) {
    for (index, id) in [
        ROTATING_EXPIRED,
        ROTATING_CURRENT,
        HARD_END,
        UNKNOWN,
        NEEDS_REAUTH,
        STALE,
        INTENT,
        LEAVING,
        RETIRED,
        APP,
        MOVED,
        WRONG_VERSION,
        CONTRADICTION,
        BAD_AUDIENCE,
        BAD_GRANT,
        ALIAS_ONLY,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(store.get(id), Err(StoreOpError::NotFound)),
            "unexpected credential at fixture index {index}"
        );
    }
}

fn seed_sign_ins(source: &EncryptedStore) -> VaultRecord {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let mut warning = login("anthropic", "", 1);
    warning.identity.account_id = Some("provider-account-sentinel".into());
    create_login(source, WARN, &warning);
    assert!(source
        .overwrite_cas_audited(
            WARN,
            &warning,
            &crate::store::payload_hash(PAYLOAD),
            AuditCtx::admin(AuditOp::Login),
        )
        .is_ok());
    let mut mcp = login("mcp", "", FUTURE);
    mcp.resource = Some("http://LOCALHOST:8472/service/".into());
    mcp.issuer = Some("http://localhost:8472/issuer".into());
    mcp.granted_scopes = Some(vec!["read:records".into()]);
    let oauth = mcp.oauth.as_mut().unwrap();
    oauth.scopes = vec!["read:records".into(), "write:records".into()];
    oauth.token_url = "http://localhost:8472/token".into();
    oauth.service_resource = Some("http://localhost:8472/".into());
    create_login(source, MCP, &mcp);
    let mut reusable = login("meta", REUSABLE_SESSION, 1);
    let oauth = reusable.oauth.as_mut().unwrap();
    oauth.token_url = crate::refresh_adapters::meta::KEY_URL.into();
    oauth.client_id = Some(crate::refresh_adapters::meta::CLIENT_ID.into());
    create_login(source, REUSABLE, &reusable);
    for (name, record) in [
        (ROTATING_EXPIRED, login("anthropic", "rotating-sentinel", 1)),
        (
            ROTATING_CURRENT,
            login("anthropic", "rotating-sentinel", FUTURE),
        ),
        (UNKNOWN, login("unknown", "unknown-sentinel", FUTURE)),
        (NEEDS_REAUTH, warning.clone()),
        (STALE, warning.clone()),
        (INTENT, warning.clone()),
        (LEAVING, warning.clone()),
        (RETIRED, warning.clone()),
        (
            APP,
            login(
                crate::refresh_adapters::github_app::ADAPTER_NAME,
                "app-sentinel",
                FUTURE,
            ),
        ),
        (MOVED, warning.clone()),
        (WRONG_VERSION, warning.clone()),
    ] {
        create_login(source, name, &record);
    }
    let mut ended = mcp.clone();
    ended.expires_at_ms = Some(1);
    ended.oauth.as_mut().unwrap().expires_at_ms = Some(1);
    create_login(source, HARD_END, &ended);

    let mut contradiction = login("openai", "rotating-sentinel", FUTURE);
    let claims = URL_SAFE_NO_PAD
        .encode(br#"{"https://api.openai.com/auth":{"chatgpt_account_id":"from-token-sentinel"}}"#);
    contradiction.oauth.as_mut().unwrap().access_token = format!("e30.{claims}.test").into();
    contradiction.identity.account_id = Some("contradictory-account-sentinel".into());
    put_record(source, CONTRADICTION, "active", &contradiction);
    let mut bad = mcp.clone();
    bad.resource = Some("not an audience".into());
    create_login(source, BAD_AUDIENCE, &bad);
    let mut bad = mcp.clone();
    bad.granted_scopes = Some(vec!["write:records read:records".into()]);
    create_login(source, BAD_GRANT, &bad);

    let moved_incarnation = lifetime(source, MOVED).0;
    let leaving_incarnation = lifetime(source, LEAVING).0;
    let mut wrong_version = warning.clone();
    wrong_version.record_version = 2;
    let body = Zeroizing::new(wrong_version.encode().unwrap());
    let sealed = envelope::seal(
        &source.key,
        &body,
        &RecordBinding {
            credential_id: WRONG_VERSION,
            record_version: 1,
        },
    )
    .unwrap();
    assert!(source.open_intent(INTENT, 1, "intent-sentinel").is_ok());
    assert!(source
        .create_read_grant_audited(
            "enrolled",
            "old-principal-sentinel",
            SelectorKind::Exact,
            WARN,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .is_ok());
    sql(source, |conn| {
        conn.execute(
            "UPDATE credentials SET sign_in_id = ?2 WHERE credential_id = ?1",
            params![WARN, SIGN_IN_ID],
        )?;
        conn.execute("UPDATE credentials SET incarnation = lower(hex(randomblob(16))) WHERE credential_id = ?1", [CONTRADICTION])?;
        conn.execute(
            "UPDATE credentials SET state = 'needs_reauth' WHERE credential_id = ?1",
            [NEEDS_REAUTH],
        )?;
        conn.execute(
            "UPDATE credentials SET stale_pending = 1 WHERE credential_id = ?1",
            [STALE],
        )?;
        conn.execute(
            "UPDATE credentials SET state = 'retired', envelope = X'00' WHERE credential_id = ?1",
            [RETIRED],
        )?;
        conn.execute(
            "UPDATE credentials SET envelope = ?2 WHERE credential_id = ?1",
            params![WRONG_VERSION, sealed],
        )?;
        conn.execute(
            "DELETE FROM credential_categories WHERE credential_id IN (?1, ?2)",
            params![WARN, MCP],
        )?;
        conn.execute(
            "INSERT INTO credential_categories VALUES (?1, 'speech')",
            [MCP],
        )?;
        conn.execute(
            "INSERT INTO sync_credential_labels VALUES (?1, ?2)",
            params![MCP, LABEL],
        )?;
        insert_move(conn, MOVED, &moved_incarnation, "moved")?;
        insert_move(conn, LEAVING, &leaving_incarnation, "leaving")?;
        insert_move(conn, WARN, "22222222222222222222222222222222", "moved")?;
        insert_alias(conn, ALIAS_ONLY)
    });
    mcp
}

#[test]
fn restore_sign_ins_reopens_only_reusable_logins_and_replays_after_removal() {
    let (source_root, source) = rig("restore-login-source", 187);
    let (dest_root, dest) = rig("restore-login-dest", 188);
    let expected_mcp = seed_sign_ins(&source);
    let expected_identity = source.get(WARN).unwrap().identity;
    let warn_life = lifetime(&source, WARN);
    assert_eq!(warn_life.2, 2);
    let mcp_life = lifetime(&source, MCP);
    let copy = WorkingCopy::from_source(source_root.path(), source);
    let context = context(44, BTreeMap::new()).unwrap();
    let before = destination_state(&dest);
    let mut watch = dest.subscribe_writes();

    let check = capture_restore_logs(|| copy.check(&dest, &context)).unwrap();
    assert!(!check.replay);
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());
    for id in [WARN, MCP, REUSABLE] {
        assert!(matches!(dest.get(id), Err(StoreOpError::NotFound)));
    }
    non_reusable_are_absent(&dest);
    assert_eq!(
        report_entries(&check.summary),
        [
            (OtherCredential, 15, Damaged, Some(Unreadable)),
            (OtherCredential, 12, Skipped, Some(NotActive)),
            (SignIn, 4, Skipped, Some(SignInAgain)),
            (SignIn, 5, Skipped, Some(SignInAgain)),
            (SignIn, 6, Skipped, Some(SignInAgain)),
            (SignIn, 7, Skipped, Some(SignInAgain)),
            (SignIn, 8, Skipped, Some(SignInAgain)),
            (SignIn, 9, Skipped, Some(SignInAgain)),
            (SignIn, 10, Skipped, Some(SignInAgain)),
            (SignIn, 11, Skipped, Some(SignInAgain)),
            (SignIn, 16, Skipped, Some(NotAcceptedHere)),
            (SignIn, 17, Skipped, Some(NotAcceptedHere)),
            (SignIn, 18, Skipped, Some(NotAcceptedHere)),
            (SignIn, 1, Restored, None),
            (SignIn, 2, Restored, None),
            (SignIn, 3, Restored, None),
        ]
    );
    assert_eq!(
        check
            .summary
            .count(OtherCredential, Skipped, Some(NotPortable)),
        2
    );
    assert_eq!(check.summary.count(SignIn, Skipped, Some(SignInAgain)), 8);
    assert_eq!(check.summary.omitted(), 0);
    assert!(!format!("{check:?}").contains("-sentinel"));

    let applied = capture_restore_logs(|| copy.run(&dest, &context, RestoreMode::Apply)).unwrap();
    assert_eq!(applied, check);
    assert!(watch.has_changed().unwrap());
    watch.borrow_and_update();
    non_reusable_are_absent(&dest);
    let (incarnation, sign_in_id, record_version, signed_in_at_ms) = lifetime(&dest, WARN);
    assert!(incarnation != warn_life.0 && sign_in_id == SIGN_IN_ID);
    assert_eq!(record_version, 1);
    assert!(signed_in_at_ms.is_some() && signed_in_at_ms == warn_life.3);
    let warn = dest.get(WARN).unwrap();
    assert!(warn.identity == expected_identity && !warn.identity.is_empty());
    assert_eq!(warn.expires_at_ms, Some(1));
    assert!(sql(&dest, |conn| sync_local::credential_categories(conn, WARN)).is_empty());
    let (incarnation, sign_in_id, record_version, signed_in_at_ms) = lifetime(&dest, MCP);
    assert!(incarnation != mcp_life.0 && sign_in_id == mcp_life.0 && sign_in_id == mcp_life.1);
    assert_eq!(record_version, 1);
    assert_eq!(signed_in_at_ms, mcp_life.3);
    assert!(dest.get(MCP).unwrap() == expected_mcp);
    assert_eq!(
        sql(&dest, |conn| sync_local::credential_categories(conn, MCP)),
        ["speech"]
    );
    let label: String = sql(&dest, |conn| {
        conn.query_row(
            "SELECT label FROM sync_credential_labels WHERE credential_id = ?1",
            [MCP],
            |r| r.get(0),
        )
    });
    assert!(label == LABEL);
    assert!(
        dest.get(REUSABLE)
            .unwrap()
            .oauth
            .unwrap()
            .refresh_token
            .expose()
            == REUSABLE_SESSION
    );
    assert_eq!(destination_state(&dest).2 - before.2, 3);
    assert_eq!(
        sql(&dest, |conn| conn.query_row(
            "SELECT (SELECT count(*) FROM read_grants) + (SELECT count(*) FROM login_moves) +
                (SELECT count(*) FROM refresh_intent) + (SELECT count(*) FROM remote_records) +
                (SELECT count(*) FROM handles) + (SELECT count(*) FROM sync_owned_items)",
            [],
            |r| r.get::<_, i64>(0),
        )),
        0
    );
    assert!(dest
        .remove_audited(WARN, AuditCtx::admin(AuditOp::Remove))
        .is_ok());
    drop(dest);
    fs::remove_file(&copy.db).unwrap();

    let dest = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&descriptor(&dest_root.join("store.db"))).unwrap(),
        MasterKey::from_bytes([188; 32]),
    )
    .unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();
    for mode in [RestoreMode::Check, RestoreMode::Apply] {
        let replay = copy.run(&dest, &context, mode).unwrap();
        assert!(replay.replay);
        assert_eq!(replay.summary, applied.summary);
    }
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());
    assert!(matches!(dest.get(WARN), Err(StoreOpError::NotFound)));
    assert!(dest.get(MCP).unwrap() == expected_mcp && dest.get(REUSABLE).is_ok());
    non_reusable_are_absent(&dest);
}

#[test]
fn restore_sign_ins_checks_each_destination_reservation_before_advising_sign_in_again() {
    let (source_root, source) = rig("restore-login-reserved-source", 189);
    let (_dest_root, dest) = rig("restore-login-reserved-dest", 190);
    let [local, alias, sync, handoff, free] = [
        "oauth:test:00-local-sentinel",
        "oauth:test:01-alias-sentinel",
        "oauth:test:02-sync-sentinel",
        "oauth:test:03-handoff-sentinel",
        "oauth:test:04-unoccupied-sentinel",
    ];
    let unsafe_login = login("anthropic", "rotating-sentinel", FUTURE);
    for name in [local, alias, sync, handoff, free] {
        create_login(&source, name, &unsafe_login);
    }
    let current = login("anthropic", "", FUTURE);
    create_login(&dest, local, &current);
    let original = lifetime(&dest, local);
    sql(&dest, |conn| {
        insert_alias(conn, alias)?;
        insert_move(conn, handoff, "55555555555555555555555555555555", "leaving")?;
        conn.execute(
            "INSERT INTO sync_owned_items (item_id, domain, name, version, created_at_ms, envelope)
             VALUES ('55555555555555555555555555555555', 'credential', ?1, 1, 1, X'00')",
            [sync],
        )
    });
    let copy = WorkingCopy::from_source(source_root.path(), source);
    let context = context(45, BTreeMap::new()).unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();
    let check = capture_restore_logs(|| copy.check(&dest, &context)).unwrap();
    assert_eq!(destination_state(&dest), before);
    assert_eq!(
        report_entries(&check.summary),
        [
            (SignIn, 5, Skipped, Some(SignInAgain)),
            (SignIn, 1, AlreadyHere, None),
            (SignIn, 2, AlreadyHere, None),
            (SignIn, 3, AlreadyHere, None),
            (SignIn, 4, AlreadyHere, None),
        ]
    );
    let applied = capture_restore_logs(|| copy.run(&dest, &context, RestoreMode::Apply)).unwrap();
    assert_eq!(applied, check);
    assert!(!watch.has_changed().unwrap());
    assert!(lifetime(&dest, local) == original && dest.get(local).unwrap() == current);
    assert_eq!(destination_state(&dest).2, before.2);
    for id in [alias, sync, handoff, free] {
        assert!(matches!(dest.get(id), Err(StoreOpError::NotFound)));
    }
}
