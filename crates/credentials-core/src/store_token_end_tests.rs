use super::super::migration_10_tests::{every_table_row, vault_schema_objects};
use super::*;
use crate::admin_ops::{apply, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1};
use crate::plan_detection::DetectedPlan;

const ID: &str = "oauth:anthropic:deadline";
const END: i64 = 1_924_992_000_000;

fn long_lived_record(ends_at_ms: i64) -> VaultRecord {
    let mut record = oauth_record();
    record.expires_at_ms = Some(ends_at_ms);
    let oauth = record.oauth.as_mut().unwrap();
    oauth.expires_at_ms = Some(ends_at_ms);
    oauth.refresh_token = String::new().into();
    record
}

fn stored_end(store: &EncryptedStore) -> Option<(String, u64, i64)> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation, record_version, ends_at_ms FROM credential_token_ends WHERE credential_id = ?1",
                [ID],
                |row| Ok((row.get(0)?, get_sql_uint(row, 1)?, row.get(2)?)),
            )
            .optional()
        })
        .unwrap()
}

fn assert_current_end(store: &EncryptedStore, version: u64, ends_at_ms: i64) -> String {
    let meta = store.meta(ID).unwrap();
    let incarnation = meta.incarnation.unwrap();
    assert_eq!(meta.record_version, version);
    assert_eq!(
        stored_end(store),
        Some((incarnation.clone(), version, ends_at_ms))
    );
    assert_eq!(meta.token_ends_at_ms, Some(ends_at_ms));
    incarnation
}

fn profile(tier: Option<&str>, raw: &str, observed_at_ms: i64) -> DetectedPlan {
    DetectedPlan {
        tier: tier.map(str::to_owned),
        raw: Some(raw.into()),
        observed_at_ms,
    }
}

fn plan_probe(store: &EncryptedStore) -> ClaudeProfileProbe {
    store.long_lived_plan_probe(ID).unwrap().unwrap()
}

fn envelope_bytes(store: &EncryptedStore) -> Vec<u8> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT envelope FROM credentials WHERE credential_id = ?1",
                [ID],
                |row| row.get(0),
            )
        })
        .unwrap()
}

#[test]
fn token_end_health_includes_the_30_day_boundary_and_not_one_ms_later() {
    use crate::health::{EarliestTokenEnd, VaultHealthStatus};

    let (_root, store) = tmp_store(59);
    store.create(ID, &long_lived_record(END)).unwrap();
    let thirty_days_before_end = END - 2_592_000_000;
    let before_window = store.health_snapshot_at(thirty_days_before_end - 1);
    assert_eq!(before_window.status, VaultHealthStatus::Ok);
    assert_eq!(before_window.token_ends_soon, 0);
    assert!(before_window.token_ends_soon_ids.is_empty());

    for now in [thirty_days_before_end, thirty_days_before_end + 1, END + 1] {
        let health = store.health_snapshot_at(now);
        assert_eq!(health.token_ends_soon, 1);
        assert_eq!(health.status, VaultHealthStatus::Degraded);
        assert_eq!(health.token_ends_soon_ids, [ID]);
        assert_eq!(
            health.earliest_token_end,
            Some(EarliestTokenEnd {
                ends_at_ms: END,
                ended: now > END,
            })
        );
    }
}

#[test]
fn token_end_health_uses_only_current_active_rows_and_does_not_mask_fencing() {
    use crate::health::VaultHealthStatus;

    let (_root, store) = tmp_store(59);
    for (id, end) in [
        ("oauth:anthropic:a", END + 1),
        ("oauth:anthropic:c", END),
        ("oauth:anthropic:b", END),
        ("oauth:anthropic:latched", END - 1),
        ("oauth:anthropic:retired", END - 1),
        ("oauth:anthropic:wrong_version", END - 1),
        ("oauth:anthropic:wrong_incarnation", END - 1),
    ] {
        store.create(id, &long_lived_record(end)).unwrap();
    }
    store.invalidate("oauth:anthropic:latched").unwrap();
    store
        .retire_and_revoke_all_audited(
            "oauth:anthropic:retired",
            AuditCtx::admin(AuditOp::Invalidate),
        )
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "UPDATE credential_token_ends SET record_version = 0
                 WHERE credential_id = 'oauth:anthropic:wrong_version';
                 UPDATE credential_token_ends SET incarnation = 'previous'
                 WHERE credential_id = 'oauth:anthropic:wrong_incarnation';
                 UPDATE cortexkit_fence SET epoch = 999 WHERE id = 0;",
            )
        })
        .unwrap();
    assert!(matches!(
        store.create(ID, &long_lived_record(END)),
        Err(StoreOpError::Fenced { .. })
    ));

    let health = store.health_snapshot_at(END);
    assert_eq!(health.status, VaultHealthStatus::Failing);
    assert_eq!(health.token_ends_soon, 3);
    assert_eq!(
        health.token_ends_soon_ids,
        [
            "oauth:anthropic:b",
            "oauth:anthropic:c",
            "oauth:anthropic:a"
        ]
    );
    assert_eq!(health.needs_reauth_ids, ["oauth:anthropic:latched"]);
}

#[test]
fn detected_plan_rewrites_one_version_and_preserves_tier_age_for_raw_only_changes() {
    let (_root, store) = tmp_store(59);
    let mut record = long_lived_record(END).with_identity(RecordIdentity {
        account_id: Some("claude-account".into()),
        email: Some("fixture@example.invalid".into()),
        ..Default::default()
    });
    record.detected_plan = Some(profile(Some("pro"), "claude_pro", 100));
    store.create(ID, &record).unwrap();
    let original = store.get(ID).unwrap();
    let incarnation = assert_current_end(&store, 1, END);
    let audit_before = store.read_audit(None).unwrap().len();
    let mut writes = store.subscribe_writes();

    for (version, plan, tier_since) in [
        (
            2,
            profile(Some("pro"), "default_claude_pro", 200),
            Some(100),
        ),
        (
            3,
            profile(Some("max_5x"), "default_claude_max_5x", 300),
            Some(300),
        ),
        (4, profile(None, "default_claude_future", 400), None),
    ] {
        assert!(store
            .commit_long_lived_plan(plan_probe(&store), plan.clone())
            .unwrap());
        assert!(writes.has_changed().unwrap());
        writes.borrow_and_update();
        assert_eq!(assert_current_end(&store, version, END), incarnation);
        let current = store.get(ID).unwrap();
        assert_eq!(current.detected_plan.as_ref(), Some(&plan));
        assert_eq!(current.detected_plan_tier_observed_at_ms, tier_since);
        let mut expected = original.clone();
        expected.record_version = version;
        expected.detected_plan = Some(plan);
        expected.detected_plan_tier_observed_at_ms = tier_since;
        assert_eq!(current.encode().unwrap(), expected.encode().unwrap());
    }
    let audit = store.read_audit(None).unwrap();
    assert_eq!(audit.len(), audit_before + 3);
    assert_eq!(
        audit.iter().filter(|row| row.op == "detected_plan").count(),
        3
    );
    let bytes = envelope_bytes(&store);
    assert!(!store
        .commit_long_lived_plan(
            plan_probe(&store),
            profile(None, "default_claude_future", 500)
        )
        .unwrap());
    assert_eq!(envelope_bytes(&store), bytes);
    assert_eq!(store.read_audit(None).unwrap().len(), audit.len());
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn detected_plan_cas_rejects_replaced_recreated_and_non_active_rows() {
    for change in ["replace", "recreate", "invalidate", "logout"] {
        let (_root, store) = tmp_store(59);
        store.create(ID, &long_lived_record(END)).unwrap();
        let probe = plan_probe(&store);
        match change {
            "replace" => store
                .overwrite_unconditional_audited(
                    ID,
                    &long_lived_record(END + 1),
                    AuditCtx::admin(AuditOp::Login),
                )
                .unwrap(),
            "recreate" => {
                store
                    .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
                store.create(ID, &long_lived_record(END + 1)).unwrap();
            }
            "invalidate" => store.invalidate(ID).unwrap(),
            "logout" => {
                store
                    .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let meta = store.meta(ID).unwrap();
        let bytes = envelope_bytes(&store);
        let end = stored_end(&store);
        let audit = store.read_audit(None).unwrap().len();
        let writes = store.subscribe_writes();
        assert!(
            matches!(
                store.commit_long_lived_plan(probe, profile(Some("pro"), "claude_pro", 100)),
                Err(StoreOpError::CasMismatch)
            ),
            "{change}"
        );
        assert_eq!(store.meta(ID).unwrap(), meta);
        assert_eq!(envelope_bytes(&store), bytes);
        assert_eq!(stored_end(&store), end);
        assert_eq!(store.read_audit(None).unwrap().len(), audit);
        assert!(!writes.has_changed().unwrap());
    }
}

#[test]
fn detected_plan_losing_the_writer_fence_writes_nothing() {
    let (_root, store) = tmp_store(59);
    store.create(ID, &long_lived_record(END)).unwrap();
    let incarnation = assert_current_end(&store, 1, END);
    let probe = plan_probe(&store);
    let bytes = envelope_bytes(&store);
    let audit = store.read_audit(None).unwrap().len();
    let writes = store.subscribe_writes();
    store
        .with_raw_conn(|conn| {
            conn.execute("UPDATE cortexkit_fence SET epoch = 999 WHERE id = 0", [])
        })
        .unwrap();
    assert!(matches!(
        store.commit_long_lived_plan(probe, profile(Some("pro"), "claude_pro", 100)),
        Err(StoreOpError::Fenced { .. })
    ));
    assert!(store.is_fenced_out());
    assert_eq!(envelope_bytes(&store), bytes);
    assert_eq!(assert_current_end(&store, 1, END), incarnation);
    assert_eq!(store.read_audit(None).unwrap().len(), audit);
    assert!(!writes.has_changed().unwrap());
}

fn store_admin(
    store: &EncryptedStore,
    record: VaultRecord,
    mode: StoreMode,
    audit_op: AdminAuditOp,
) {
    apply(
        store,
        AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: ID.into(),
            record: Box::new(record),
            mode,
            audit_op,
        },
        "operator",
        crate::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
}

#[test]
fn put_and_import_project_only_the_current_long_lived_envelope() {
    for creator in [AdminAuditOp::Put, AdminAuditOp::Import] {
        let (_root, store) = tmp_store(59);
        store_admin(&store, long_lived_record(END), StoreMode::Create, creator);
        let incarnation = assert_current_end(&store, 1, END);
        store_admin(
            &store,
            oauth_record(),
            StoreMode::ReplaceCas {
                expected_hash_hex: hex32(&payload_hash(store.get(ID).unwrap().payload.expose())),
            },
            AdminAuditOp::Put,
        );
        assert_eq!(stored_end(&store), None);

        for record in [long_lived_record(END + 1), oauth_record()] {
            apply(
                &store,
                AdminOpBody::StoreWithIdentityPolicy {
                    items: None,
                    v: ADMIN_OP_SCHEMA_V1,
                    id: ID.into(),
                    record: Box::new(record.clone()),
                    audit_op: AdminAuditOp::Import,
                    clear_identity: false,
                    keep_granted_scopes: None,
                    replace_account: None,
                },
                "operator",
                crate::admin_approval::ApprovalContext::Exempt,
            )
            .unwrap();
            if record.is_long_lived() {
                assert_eq!(assert_current_end(&store, 3, END + 1), incarnation);
            } else {
                assert_eq!(stored_end(&store), None);
            }
        }
    }
}

#[test]
fn refresh_commit_and_refreshing_resignin_delete_end_rows() {
    let (_root, store) = tmp_store(59);
    store.create(ID, &long_lived_record(END)).unwrap();
    let incarnation = assert_current_end(&store, 1, END);
    assert!(matches!(
        store.commit_refresh(ID, 2, &incarnation, &oauth_record(), None),
        Err(StoreOpError::CasMismatch)
    ));
    assert_current_end(&store, 1, END);
    assert_eq!(
        store
            .commit_refresh(ID, 1, &incarnation, &oauth_record(), None)
            .unwrap(),
        2
    );
    assert_eq!(stored_end(&store), None);

    store
        .overwrite_unconditional_audited(
            ID,
            &long_lived_record(END),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    assert_current_end(&store, 3, END);
    store
        .overwrite_unconditional_audited(ID, &oauth_record(), AuditCtx::admin(AuditOp::Login))
        .unwrap();
    assert_eq!(stored_end(&store), None);
}

#[test]
fn removal_deletes_end_rows_even_without_foreign_keys() {
    for foreign_keys in [true, false] {
        let (_root, store) = tmp_store(59);
        store.create(ID, &long_lived_record(END)).unwrap();
        assert_current_end(&store, 1, END);
        store
            .with_raw_conn(|conn| {
                conn.pragma_update(None, "foreign_keys", foreign_keys)?;
                let enabled: bool =
                    conn.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
                assert_eq!(enabled, foreign_keys);
                Ok(())
            })
            .unwrap();
        store
            .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        assert_eq!(stored_end(&store), None, "foreign_keys={foreign_keys}");
    }
}

#[test]
fn end_row_survives_lifecycle_and_category_edits_and_tracks_new_identity_version() {
    let (_root, store) = tmp_store(59);
    let record = long_lived_record(END).with_identity(RecordIdentity {
        account_id: Some("claude-account".to_owned()),
        ..Default::default()
    });
    store.create(ID, &record).unwrap();
    let incarnation = assert_current_end(&store, 1, END);

    assert!(store
        .invalidate_in_incarnation(
            ID,
            1,
            &incarnation,
            AuditCtx::vault(AuditOp::Invalidate),
            None,
        )
        .unwrap());
    assert_eq!(store.meta(ID).unwrap().state, RecordState::NeedsReauth);
    assert_eq!(assert_current_end(&store, 1, END), incarnation);

    store
        .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Retired);
    assert_eq!(assert_current_end(&store, 1, END), incarnation);
    assert!(store
        .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
        .unwrap());
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
    assert_eq!(assert_current_end(&store, 1, END), incarnation);

    assert!(store
        .set_categories_audited(
            ID,
            SetCategoryMode::Set,
            &["test-category".to_owned()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap());
    assert_eq!(assert_current_end(&store, 1, END), incarnation);

    store
        .set_identity_audited(
            ID,
            RecordIdentity {
                org_name: Some("New organization label".to_owned()),
                ..record.identity
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
        .unwrap();
    assert_eq!(assert_current_end(&store, 2, END), incarnation);
}

#[test]
fn metadata_readers_hide_end_rows_with_either_binding_mismatch() {
    let (root, store) = tmp_store(59);
    store.create(ID, &long_lived_record(END)).unwrap();
    let incarnation = assert_current_end(&store, 1, END);
    let path = root.join("store.db");
    for (row_incarnation, row_version, expected) in [
        (incarnation.as_str(), 2, None),
        ("previous-incarnation", 1, None),
        (incarnation.as_str(), 1, Some(END)),
    ] {
        store.with_raw_conn(|conn| conn.execute(
            "UPDATE credential_token_ends SET incarnation = ?2, record_version = ?3 WHERE credential_id = ?1",
            rusqlite::params![ID, row_incarnation, row_version],
        )).unwrap();

        assert_eq!(store.meta(ID).unwrap().token_ends_at_ms, expected);
        let online = store.list_meta().unwrap();
        let offline = list_meta_read_only(&path).unwrap();
        for rows in [online, offline] {
            let [(id, row)] = rows.as_slice() else {
                panic!("expected one listed row");
            };
            assert_eq!(id, ID);
            assert_eq!(row.record_version, 1);
            assert_eq!(row.incarnation.as_deref(), Some(incarnation.as_str()));
            assert_eq!(row.token_ends_at_ms, expected);
        }
    }
}

#[test]
fn listing_keeps_version_and_end_together_across_a_replacement() {
    let (root, store) = tmp_store(59);
    store.create(ID, &long_lived_record(END)).unwrap();
    let path = root.join("store.db");
    let mut conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let tx = conn.transaction().unwrap();
    // Pin the reader snapshot before a writer commits a new version and deadline.
    let schema = read_schema_version(&tx).unwrap();
    store
        .overwrite_unconditional_audited(
            ID,
            &long_lived_record(END + 1),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();

    let before = super::super::metadata::list_meta_from_conn(&tx, schema).unwrap();
    let after = list_meta_read_only(&path).unwrap();
    assert_eq!(
        (before[0].1.record_version, before[0].1.token_ends_at_ms),
        (1, Some(END))
    );
    assert_eq!(
        (after[0].1.record_version, after[0].1.token_ends_at_ms),
        (2, Some(END + 1))
    );
}

/// A login of a provider that never renews, as its own sign-in stores it: Devin's one token
/// is saved as both halves, DigitalOcean's has no second one.
fn login_without_renewal(adapter: &str, ends_at_ms: i64) -> VaultRecord {
    let mut record = long_lived_record(ends_at_ms);
    record.refresh_adapter = Some(adapter.into());
    if adapter == "devin" {
        let oauth = record.oauth.as_mut().unwrap();
        oauth.refresh_token = oauth.access_token.clone();
    }
    record
}

#[test]
fn a_login_that_cannot_be_renewed_needs_a_sign_in_from_its_end_and_not_before() {
    use crate::health::{VaultHealth, VaultHealthStatus};

    for (adapter, id) in [
        ("devin", "oauth:devin"),
        ("devin", "devin:work"),
        ("digitalocean", "oauth:digitalocean:work"),
    ] {
        let (_root, store) = tmp_store(59);
        store
            .create(id, &login_without_renewal(adapter, END))
            .unwrap();
        assert_eq!(store.meta(id).unwrap().token_ends_at_ms, Some(END), "{id}");

        let before = store.health_snapshot_at(END - 1);
        assert_eq!(before.status, VaultHealthStatus::Ok, "{id}");
        assert_eq!((before.active, before.token_ends_soon), (1, 0), "{id}");
        for now in [END, END + 1] {
            let ended = store.health_snapshot_at(now);
            assert_eq!(ended.status, VaultHealthStatus::Degraded, "{id}");
            assert_eq!((ended.active, ended.token_ends_soon), (0, 0), "{id}");
            assert_eq!(ended.needs_reauth_ids, [id]);
            assert_eq!(ended.earliest_token_end, None, "{id}");
        }
        // Health changes nothing: the row itself waits for a read.
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
        // The status report counts from the listed rows and must agree.
        let rows = store.list_meta().unwrap();
        for (now, counts) in [(END - 1, (1, 0, 0)), (END, (0, 1, 0))] {
            let status = VaultHealth::summarize_at(&rows, 0, false, now);
            assert_eq!(
                (status.active, status.needs_reauth, status.token_ends_soon),
                counts,
                "{id}"
            );
        }
    }
}

/// Too long for the list of ids, but the count and the kind of notice still depend on it.
#[test]
fn a_very_long_id_counts_an_ended_login_like_a_short_one() {
    use crate::health::VaultHealth;

    let (_root, store) = tmp_store(59);
    let label = "x".repeat(2_000);
    for (id, record) in [
        (
            format!("oauth:devin:{label}"),
            login_without_renewal("devin", END),
        ),
        (format!("oauth:anthropic:{label}"), long_lived_record(END)),
    ] {
        store.create(&id, &record).unwrap();
    }
    let rows = store.list_meta().unwrap();
    for health in [
        store.health_snapshot_at(END),
        VaultHealth::summarize_at(&rows, 0, false, END),
    ] {
        assert_eq!(
            (health.active, health.needs_reauth, health.token_ends_soon),
            (1, 1, 1)
        );
        assert!(health.needs_reauth_ids.is_empty());
        assert!(health.token_ends_soon_ids.is_empty());
    }
}

/// Programs that get the date know only the id. They would send the person to the provider
/// that the id names, and that is the wrong one here.
#[test]
fn a_login_under_the_id_of_another_provider_shows_no_end_date_and_is_over_at_it_all_the_same() {
    use crate::health::{VaultHealth, VaultHealthStatus};

    let (_root, store) = tmp_store(59);
    let logins = [
        ("oauth:digitalocean:work", "devin"),
        ("oauth:anthropic:work", "digitalocean"),
        ("devin:work", "anthropic"),
    ];
    for (id, adapter) in logins {
        store
            .create(id, &login_without_renewal(adapter, END))
            .unwrap();
    }
    let over = ["oauth:anthropic:work", "oauth:digitalocean:work"];
    let check = || {
        let rows = store.list_meta().unwrap();
        for (id, meta) in &rows {
            assert_eq!(meta.token_ends_at_ms, None, "{id}");
            assert_eq!(store.meta(id).unwrap(), *meta, "{id}");
        }
        // The last time is a clock that was set right again.
        for (now, ended) in [(END - 1, false), (END, true), (END - 1, false)] {
            for health in [
                store.health_snapshot_at(now),
                VaultHealth::summarize_at(&rows, 0, false, now),
            ] {
                // The Claude token is served until Anthropic refuses it.
                let counts = if ended { (1, 2, 0) } else { (3, 0, 0) };
                assert_eq!(
                    (health.active, health.needs_reauth, health.token_ends_soon),
                    counts
                );
                assert_eq!(health.status == VaultHealthStatus::Ok, !ended);
                if ended {
                    assert_eq!(health.needs_reauth_ids, over);
                    // So the advice names no provider.
                    assert_eq!(health.ids_without_provider, over.map(str::to_owned).into());
                }
            }
        }
        for (id, _) in logins {
            assert_eq!(store.meta(id).unwrap().state, RecordState::Active, "{id}");
        }
    };
    check();

    // The version before this one noted no date for them, and that it was done.
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "DELETE FROM credential_token_ends;
                 INSERT OR REPLACE INTO settings (name, value, updated_at_ms)
                 VALUES ('token_ends.filled', '2', 0);",
            )
        })
        .unwrap();
    assert_eq!(store.health_snapshot_at(END).needs_reauth, 0);
    assert_eq!(store.fill_in_token_ends().unwrap(), 2);
    check();
    assert_eq!(store.fill_in_token_ends().unwrap(), 0);

    // The same login under an id that names no provider keeps its date. Whether it is over
    // at that date depends on the login, not on the id.
    for (own_name, adapter) in [("my devin", "devin"), ("my claude", "anthropic")] {
        store
            .create(own_name, &login_without_renewal(adapter, END))
            .unwrap();
        assert_eq!(store.meta(own_name).unwrap().token_ends_at_ms, Some(END));
    }
    let health = store.health_snapshot_at(END);
    assert_eq!(health.needs_reauth_ids, ["my devin", over[0], over[1]]);
    assert_eq!(health.token_ends_soon_ids, ["my claude"]);
    let rows = store.list_meta().unwrap();
    let listed = crate::health::VaultHealth::summarize_at(&rows, 0, false, END);
    assert_eq!(listed.needs_reauth_ids, health.needs_reauth_ids);
    assert_eq!(listed.token_ends_soon_ids, health.token_ends_soon_ids);
}

/// A new sign-in can put another provider's login under the same id.
#[test]
fn every_write_of_a_record_notes_whose_login_it_is() {
    let (_root, store) = tmp_store(59);
    let noted = || store.meta(ID).unwrap().refresh_adapter;
    store
        .create(ID, &login_without_renewal("devin", END))
        .unwrap();
    assert_eq!(noted().as_deref(), Some("devin"));
    store
        .overwrite_unconditional_audited(
            ID,
            &long_lived_record(END),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    assert_eq!(noted().as_deref(), Some("anthropic"));
    let incarnation = store.meta(ID).unwrap().incarnation.unwrap();
    store
        .commit_refresh(ID, 2, &incarnation, &oauth_record(), None)
        .unwrap();
    assert_eq!(noted(), oauth_record().refresh_adapter);

    let key = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None);
    store.create("apikey:openai", &key).unwrap();
    let key = store.meta("apikey:openai").unwrap();
    assert_eq!(key.refresh_adapter.as_deref(), Some(""));
}

#[test]
fn a_login_that_is_renewed_gets_no_end_date_and_no_warning_shortly_before_its_token_ends() {
    use crate::health::VaultHealthStatus;

    let (_root, store) = tmp_store(59);
    let mut record = oauth_record();
    record.expires_at_ms = Some(END);
    record.oauth.as_mut().unwrap().expires_at_ms = Some(END);
    store.create(ID, &record).unwrap();
    assert_eq!(stored_end(&store), None);
    for now in [END - 1, END, END + 1] {
        let health = store.health_snapshot_at(now);
        assert_eq!(health.status, VaultHealthStatus::Ok);
        assert_eq!((health.active, health.token_ends_soon), (1, 0));
    }
}

#[test]
fn logins_stored_before_the_vault_kept_end_dates_get_theirs_once() {
    use crate::store::CREDENTIAL_OPEN_COUNT;

    let (_root, store) = tmp_store(59);
    let mut mcp = login_without_renewal("mcp", END + 3);
    mcp.resource = Some("https://mcp.example.test/mcp".into());
    let logins = [
        ("oauth:anthropic:year", long_lived_record(END), Some(END)),
        (
            "oauth:devin",
            login_without_renewal("devin", END + 1),
            Some(END + 1),
        ),
        (
            "oauth:digitalocean",
            login_without_renewal("digitalocean", END + 2),
            Some(END + 2),
        ),
        ("oauth:mcp:mcp.example.test", mcp, Some(END + 3)),
        ("oauth:anthropic:renewed", oauth_record(), None),
        (
            "oauth:devin:damaged",
            login_without_renewal("devin", END),
            None,
        ),
    ];
    for (id, record, _) in &logins {
        store.create(id, record).unwrap();
    }
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "DELETE FROM credential_token_ends;
                 UPDATE credentials SET envelope = x'00' WHERE credential_id = 'oauth:devin:damaged';",
            )
        })
        .unwrap();
    let version = |id: &str| store.meta(id).unwrap().record_version;
    let audit = store.read_audit(None).unwrap().len();

    assert_eq!(store.fill_in_token_ends().unwrap(), 4);
    for (id, _, end) in &logins {
        assert_eq!(store.meta(id).unwrap().token_ends_at_ms, *end, "{id}");
        assert_eq!(version(id), 1, "{id}");
    }
    // The record that can't be opened stays as it was; only a read quarantines it.
    assert_eq!(
        store.meta("oauth:devin:damaged").unwrap().state,
        RecordState::Active
    );
    assert_eq!(store.read_audit(None).unwrap().len(), audit);

    // The next start opens nothing, although two of the logins still have no date.
    let opened = CREDENTIAL_OPEN_COUNT.get();
    let writes = store.subscribe_writes();
    assert_eq!(store.fill_in_token_ends().unwrap(), 0);
    assert_eq!(CREDENTIAL_OPEN_COUNT.get(), opened);
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn migration_59_creates_only_the_end_table_and_does_not_backfill() {
    let (root, sqlite) = super::super::taxonomy_tests::sqlite("token-end-upgrade", 59);
    migrate_through_for_test(&sqlite, 58).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([59; MASTER_KEY_LEN])).unwrap();
    store.create(ID, &long_lived_record(END)).unwrap();
    let path = root.join("store.db");
    let (before_listing, before_version) = list_meta_read_only_with_schema(&path).unwrap();
    assert_eq!(before_version, 58);
    assert_eq!(before_listing.len(), 1);
    assert_eq!(before_listing[0].0, ID);
    assert_eq!(before_listing[0].1.token_ends_at_ms, None);

    let before_schema = vault_schema_objects(&store.store);
    let before_rows = every_table_row(&store.store);
    migrate_through_for_test(&store.store, 59).unwrap();
    let (after_listing, after_version) = list_meta_read_only_with_schema(&path).unwrap();
    assert_eq!(after_version, 59);
    assert_eq!(after_listing, before_listing);
    assert!(matches!(
        refuse_store_ahead_of_binary(after_version, 58),
        Err(StoreError::Backend(_))
    ));
    assert!(store.get(ID).unwrap().is_long_lived());

    let mut after_schema = vault_schema_objects(&store.store);
    after_schema.retain(|(_, name, _)| {
        name != "credential_token_ends" && name != "sqlite_autoindex_credential_token_ends_1"
    });
    assert_eq!(after_schema, before_schema);
    let mut after_rows = every_table_row(&store.store);
    assert_eq!(after_rows.remove("credential_token_ends"), Some(vec![]));
    assert_eq!(after_rows, before_rows);

    store
        .set_identity_audited(
            ID,
            RecordIdentity {
                account_id: Some("claude-account".to_owned()),
                ..Default::default()
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
        .unwrap();
    assert_current_end(&store, 2, END);
}
