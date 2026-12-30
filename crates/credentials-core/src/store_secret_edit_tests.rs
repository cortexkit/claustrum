use super::*;
use crate::secret::Secret;
use crate::store::sync_local::tests::{count, item_meta, item_value, stop_audit};
use crate::store::{taxonomy_tests::rig, AuditCtx};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::json;

pub(super) const NAME: &str = "reports";
pub(super) const CALLER: &str = "operator";
pub(super) const FIRST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
pub(super) const NEXT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const HOUSE: &str = "header:X-Api-Key";

pub(super) fn api(fields: Value) -> SecretScope {
    SecretScope::from_input("agent_api_key", &fields, Some(HOUSE))
        .unwrap()
        .canonicalized()
        .unwrap()
}

pub(super) fn encoded(material: &SecretMaterial) -> String {
    URL_SAFE_NO_PAD.encode(agent_secret::deposit_plaintext(material).expose())
}

pub(super) fn new_material() -> SecretMaterial {
    SecretMaterial::ApiKey(Secret::new(b"fixture-replacement-token-f731".to_vec()))
}

pub(super) fn put(
    store: &EncryptedStore,
    scope: &SecretScope,
    material: &SecretMaterial,
    marked: bool,
) -> String {
    store
        .fenced_write(|tx| {
            store.insert_prepared_secret_tx(
                tx,
                NAME,
                scope,
                material,
                marked,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap()
}

pub(super) fn admit(_: &Connection) -> Result<(), StoreOpError> {
    Ok(())
}

pub(super) fn question(store: &EncryptedStore, edit: &SecretEdit<'_>) -> Box<SecretEditReview> {
    match store.review_secret_edit(edit, CALLER, &admit).unwrap() {
        SecretEditOutcome::Confirm(review) => review,
        SecretEditOutcome::Complete(_) => panic!("a changed secret needs confirmation"),
    }
}

fn complete(store: &EncryptedStore, edit: &SecretEdit<'_>) -> SecretEditReply {
    match store.review_secret_edit(edit, CALLER, &admit).unwrap() {
        SecretEditOutcome::Complete(reply) => reply,
        SecretEditOutcome::Confirm(_) => panic!("this edit should not need confirmation"),
    }
}

pub(super) fn metadata(store: &EncryptedStore) -> (String, i64, i64, i64, bool) {
    store.with_raw_conn(|conn| conn.query_row(
        "SELECT incarnation, revision, record_version, created_at_ms, this_computer_only FROM agent_secrets WHERE name=?1",
        [NAME], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )).unwrap()
}

#[test]
fn first_website_requires_location_and_refuses_unusable_saved_or_replacement_values() {
    let (_root, store) = rig("edit-first-website", 38);
    let short = SecretMaterial::ApiKey(Secret::new(b"short".to_vec()));
    let incarnation = put(&store, &SecretScope::ProgramsOnly, &short, true);
    let before = store.secret_desktop_list(|| 1_000).unwrap();
    assert_eq!(before["program_secrets"][0]["name"], NAME);
    assert_eq!(before["secrets"], json!([]));
    let mut edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: None,
        material_b64url: None,
        items: None,
    };
    for fields in [
        json!({"host":"api.test"}),
        json!({"host":"api.test", "location":null}),
        json!({"rules":[], "location":HOUSE}),
    ] {
        assert!(matches!(
            store.review_secret_edit(
                &SecretEdit {
                    scope: Some(&fields),
                    ..edit
                },
                CALLER,
                &admit
            ),
            Err(SecretEditError::InvalidParams)
        ));
    }
    let website = json!({"host":"api.test", "location":HOUSE});
    let replacement = encoded(&short);
    edit.scope = Some(&website);
    for material_b64url in [None, Some(replacement.as_str())] {
        edit.material_b64url = material_b64url;
        assert!(matches!(
            store.review_secret_edit(&edit, CALLER, &admit),
            Err(SecretEditError::Store(StoreOpError::SecretKeyUnusable(
                agent_secret::UnusableKeyReason::TooShort
            )))
        ));
    }
    assert_eq!(store.secret_desktop_list(|| 1_000).unwrap(), before);

    let usable = encoded(&new_material());
    edit.material_b64url = Some(&usable);
    let review = question(&store, &edit);
    assert_eq!(review.added(), &[api(json!({"host":"api.test"}))]);
    let done = store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_eq!(done.incarnation, incarnation);
    let after = store.secret_desktop_list(|| 1_000).unwrap();
    assert!(after.get("program_secrets").is_none());
    assert_eq!(after["secrets"][0]["location"], HOUSE);
    assert_eq!(after["secrets"][0]["this_computer_only"], true);
}

#[test]
fn refusing_the_last_website_keeps_the_row_and_its_existing_permission() {
    let (_root, store) = rig("edit-last-api-website", 38);
    let scope = api(json!({"host":"api.test", "path_prefix":"/repos"}));
    let incarnation = put(&store, &scope, &new_material(), true);
    grant_recorded_review(&store, &incarnation, &scope);
    assert_eq!(
        use_reviewed_api(&store, "api.test", 443, "/repos/a")["status"],
        "released"
    );
    let before = store.secret_desktop_list(|| 1_000).unwrap();
    let fields = json!({"rules":[]});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&fields),
        material_b64url: None,
        items: None,
    };
    assert!(matches!(
        store.review_secret_edit(&edit, CALLER, &admit),
        Err(SecretEditError::LastWebsite)
    ));
    let with_location = json!({"host":"api.test", "location":"header:X-Other"});
    assert!(matches!(
        store.review_secret_edit(
            &SecretEdit {
                scope: Some(&with_location),
                ..edit
            },
            CALLER,
            &admit
        ),
        Err(SecretEditError::InvalidParams)
    ));
    assert_eq!(store.secret_desktop_list(|| 1_000).unwrap(), before);
    assert_eq!(
        use_reviewed_api(&store, "api.test", 443, "/repos/a")["status"],
        "released"
    );
}

#[test]
fn replacement_reseals_and_spends_forwarded_release_receipts_in_the_sync_write() {
    let (_root, store) = rig("edit-receipts", 38);
    let scope = api(json!({"host":"api.test"}));
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original-token-e9".to_vec()));
    let incarnation = put(&store, &scope, &original, false);
    let before = metadata(&store);
    let lineage = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT lineage FROM agent_secrets WHERE name=?1",
                [NAME],
                |r| r.get::<_, String>(0),
            )
        })
        .unwrap();
    let (own_item, version) = item_meta(&store, SyncName::Secret(NAME)).unwrap();
    store.fenced_write(|tx| {
        tx.execute("UPDATE agent_secrets SET held_item=?1, held_version=?2 WHERE name=?3", params![own_item, version, NAME])?;
        tx.execute("INSERT INTO secret_release_receipts VALUES ('sender','old','aad',?1,'once','grant',X'12',X'34',9999999999999)", [&incarnation])?;
        tx.execute("INSERT INTO secret_release_receipts VALUES ('sender','separate','aad','different','once','grant',X'12',X'34',9999999999999)", [])?;
        Ok(())
    }).unwrap();
    let next = new_material();
    let b64url = encoded(&next);
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(&b64url),
        items: None,
    };
    let review = question(&store, &edit);
    assert_eq!(metadata(&store), before);
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    let audit_before = store.read_audit(None).unwrap();

    stop_audit(&store, true);
    assert!(store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .is_err());
    assert_eq!(metadata(&store), before);
    assert_eq!(
        item_meta(&store, SyncName::Secret(NAME)),
        Some((own_item.clone(), version))
    );
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    stop_audit(&store, false);

    let reply = store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_eq!(
        reply,
        SecretEditReply {
            already_edited: false,
            incarnation: incarnation.clone(),
            revision: 2
        }
    );
    assert_eq!(metadata(&store), (before.0, 2, before.2, before.3, false));
    assert_eq!(
        item_meta(&store, SyncName::Secret(NAME)),
        Some((own_item.clone(), version + 1))
    );
    store.with_raw_conn(|conn| {
        let held: (String, i64, String, Vec<u8>) = conn.query_row(
            "SELECT held_item, held_version, lineage, envelope FROM agent_secrets WHERE name=?1",
            [NAME], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        assert_eq!((&held.0, held.1, held.2), (&own_item, version + 1, lineage));
        assert_eq!(agent_secret::open(&store.key, &incarnation, NAME, &scope, &held.3).unwrap(), next);
        let receipt = |nonce| conn.query_row("SELECT expires_at_ms, length(enc), length(ciphertext) FROM secret_release_receipts WHERE nonce=?1", [nonce], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)));
        assert_eq!(receipt("old")?, (0, 0, 0));
        assert_eq!(receipt("separate")?, (9999999999999, 1, 1));
        Ok(())
    }).unwrap();
    let audit = store.read_audit(None).unwrap();
    assert_eq!(audit.len(), audit_before.len() + 1);
    assert_eq!(
        audit.iter().filter(|row| row.op == "secret_edit").count(),
        1
    );
    assert!(complete(&store, &edit).already_edited);
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn canonical_noop_records_only_a_caller_bound_receipt_that_survives_deletion() {
    let (root, store) = rig("edit-noop", 38);
    let scope = api(json!({"rules":[{"host":"api.test"},{"host":"x.test"}]}));
    let incarnation = put(&store, &scope, &new_material(), true);
    let same = json!({"rules":[{"host":"x.test"},{"host":"api.test"}]});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&same),
        material_b64url: None,
        items: None,
    };
    let audit = store.read_audit(None).unwrap();
    let row = metadata(&store);
    let writes = store.subscribe_writes();
    assert_eq!(
        complete(&store, &edit),
        SecretEditReply {
            already_edited: false,
            incarnation: incarnation.clone(),
            revision: 1
        }
    );
    assert_eq!(metadata(&store), row);
    assert_eq!(item_meta(&store, SyncName::Secret(NAME)), None);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(count(&store, "secret_edit_receipts"), 1);
    assert!(!writes.has_changed().unwrap());

    store.secret_operator_delete_audited(NAME, CALLER).unwrap();
    let audit = store.read_audit(None).unwrap();
    drop(store);
    let store = crate::store::taxonomy_tests::reopen(&root, 38);
    assert_eq!(
        complete(&store, &edit),
        SecretEditReply {
            already_edited: true,
            incarnation: incarnation.clone(),
            revision: 1
        }
    );
    assert!(matches!(
        store.review_secret_edit(&edit, "local-desktop", &admit),
        Err(SecretEditError::Store(StoreOpError::NotFound))
    ));
    let different = SecretEdit {
        scope: Some(&json!({"host":"api.test"})),
        ..edit
    };
    assert!(matches!(
        store.review_secret_edit(&different, CALLER, &admit),
        Err(SecretEditError::InvalidParams)
    ));
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn a_marked_value_edit_publishes_only_after_clearing_the_mark() {
    let (_root, store) = rig("edit-marked-value", 38);
    let scope = api(json!({"host":"api.test"}));
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original-token-e9".to_vec()));
    let incarnation = put(&store, &scope, &original, true);
    let next = new_material();
    let b64url = encoded(&next);
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(&b64url),
        items: None,
    };
    let review = question(&store, &edit);
    let reply = store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_eq!(reply.incarnation, incarnation);
    assert_eq!(reply.revision, 2);
    assert!(metadata(&store).4);
    assert_eq!(count(&store, "sync_owned_items"), 0);
    assert_eq!(count(&store, "sync_replace_notes"), 0);

    store
        .set_secret_this_computer_only_approved(
            NAME,
            crate::store::this_computer_only::ReviewedRow::default(),
            false,
            None,
            CALLER,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    assert_eq!(metadata(&store).1, 2);
    assert!(!metadata(&store).4);
    let published = item_value(&store, SyncName::Secret(NAME));
    let expected = base64::engine::general_purpose::STANDARD
        .encode(agent_secret::deposit_plaintext(&next).expose());
    assert!(published["material"].as_str() == Some(expected.as_str()));
}

#[test]
fn edit_admission_stays_current_until_the_sqlite_commit() {
    use std::sync::{Arc, Mutex, TryLockError};

    let (_root, store) = rig("edit-route-guard", 38);
    let incarnation = put(
        &store,
        &api(json!({"host":"api.test"})),
        &new_material(),
        true,
    );
    let scope = json!({"host":"x.test"});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&scope),
        material_b64url: None,
        items: None,
    };
    let review = question(&store, &edit);
    let route = Arc::new(Mutex::new(()));
    let on_commit = Arc::clone(&route);
    store
        .with_raw_writer_mut(|conn| {
            // A rebind must still be excluded when SQLite starts the commit, not
            // just when the store checks the request at the start of the write.
            conn.commit_hook(Some(move || {
                !matches!(on_commit.try_lock(), Err(TryLockError::WouldBlock))
            }))
        })
        .unwrap();
    let reply = store
        .commit_secret_edit(&edit, CALLER, &review, &|_| Ok(route.lock().unwrap()))
        .unwrap();
    assert_eq!(reply.revision, 2);
    assert!(route.try_lock().is_ok());
}

#[test]
fn the_commit_rechecks_the_mark_admission_and_disappearance() {
    let (_root, store) = rig("edit-raced", 38);
    let incarnation = put(
        &store,
        &api(json!({"host":"api.test"})),
        &new_material(),
        false,
    );
    let target = json!({"host":"x.test"});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&target),
        material_b64url: None,
        items: None,
    };
    let review = question(&store, &edit);
    let audit = store.read_audit(None).unwrap();
    let lost = |_: &Connection| Err::<(), _>(StoreOpError::NotFound);
    assert!(matches!(
        store.commit_secret_edit(&edit, CALLER, &review, &lost),
        Err(SecretEditError::Store(StoreOpError::NotFound))
    ));
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET this_computer_only=1 WHERE name=?1",
                [NAME],
            )
        })
        .unwrap();
    assert!(
        matches!(store.commit_secret_edit(&edit, CALLER, &review, &admit), Err(SecretEditError::RowChanged { row: Some(row) }) if row.this_computer_only && row.revision == 1)
    );
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    store.secret_operator_delete_audited(NAME, CALLER).unwrap();
    assert!(matches!(
        store.commit_secret_edit(&edit, CALLER, &review, &admit),
        Err(SecretEditError::RowChanged { row: None })
    ));
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
}

fn multi_host(store: &EncryptedStore, enabled: bool) {
    store
        .set_secret_multi_host_audited(enabled, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
}

pub(super) fn local_grant(
    store: &EncryptedStore,
    id: &str,
    incarnation: &str,
    covered: Option<&str>,
) {
    store.fenced_write(|tx| tx.execute(
        "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,
          coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,covered)
         VALUES (?1,?2,?3,'reserved:prefrontal-core','head','H','scope','permanent',0,1,'fixture',?4)",
        params![id, NAME, incarnation, covered],
    )).unwrap();
}

fn grant_recorded_review(store: &EncryptedStore, incarnation: &str, reviewed: &SecretScope) {
    store
        .set_federation_self_member_audited(
            "fed-computer:11111111111111111111111111111111",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store.fenced_write(|tx| {
        let covered = crate::test_support::secret_fixtures::website_review(
            tx, NAME, incarnation, Some(reviewed),
        )?;
        tx.execute(
            "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,
              coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,covered,settlement_destination)
             VALUES ('review',?1,?2,'reserved:prefrontal-core','head','H','scope','permanent',0,1,'fixture',?3,?4)",
            params![NAME, incarnation, covered, reviewed.use_fields().to_string()],
        )?;
        Ok(())
    }).unwrap();
}

fn use_reviewed_api(
    store: &EncryptedStore,
    host: &str,
    port: u16,
    path: &str,
) -> serde_json::Value {
    let call = agent_secret::SecretUse {
        name: NAME.into(),
        sender: agent_secret::SecretSender::Aft,
        scope: agent_secret::AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 1,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: None,
        target: agent_secret::UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: host.into(),
            port,
            path: path.into(),
        },
    };
    store.secret_use(&call, || 1_000).unwrap().reply
}

#[test]
fn a_live_rule_does_not_release_outside_the_recorded_review() {
    let (_root, store) = rig("edit-recorded-narrow-review", 38);
    let live = api(json!({"host":"api.test"}));
    let reviewed = api(json!({"host":"api.test", "path_prefix":"/repos/a"}));
    let incarnation = put(&store, &live, &new_material(), true);
    grant_recorded_review(&store, &incarnation, &reviewed);

    assert_eq!(
        use_reviewed_api(&store, "api.test", 443, "/repos/a")["status"],
        "released"
    );
    assert_eq!(
        use_reviewed_api(&store, "api.test", 443, "/repos/b")["status"],
        "approval_required"
    );
}

#[test]
fn saved_secret_lists_count_only_live_local_reviews_and_zero_for_unproven_rows() {
    let (_root, store) = rig("edit-list-live-reviews", 38);
    let live = api(json!({"host":"api.test"}));
    let reviewed = api(json!({"host":"api.test", "path_prefix":"/repos/a"}));
    let incarnation = put(&store, &live, &new_material(), true);
    grant_recorded_review(&store, &incarnation, &reviewed);
    local_grant(&store, "missing-set", &incarnation, None);
    store.fenced_write(|tx| {
        tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,
          coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,covered,asking_member_id)
          SELECT 'forwarded',secret_name,incarnation,scope_owner,scope_kind,scope_ref,'scope','permanent',0,1,
            'fixture',covered,'fed-computer:22222222222222222222222222222222' FROM secret_grants WHERE grant_id='review'", [])
    }).unwrap();
    let row = || store.secret_desktop_list(|| 1000).unwrap()["secrets"][0].clone();
    let listed = row();
    assert_eq!(
        listed["edit_keeps"],
        json!({"permissions":1,"automations":0})
    );
    assert_eq!(listed["grants"][1]["covers"], json!({"rules":[]}));
    assert_eq!(
        listed["grants"][2]["covers"],
        json!({"rules":[{"host":"api.test","path_prefix":"/repos/a"}]})
    );

    store
        .fenced_write(|tx| tx.execute("UPDATE agent_secrets SET unproven=1 WHERE name=?1", [NAME]))
        .unwrap();
    assert_eq!(
        row()["edit_keeps"],
        json!({"permissions":0,"automations":0})
    );
}

#[test]
fn a_wildcard_review_does_not_survive_on_an_overlapping_exact_host() {
    let (_root, store) = rig("edit-wildcard-to-exact-review", 38);
    let live = api(json!({"rules":[{"host":"*.example.test"},{"host":"a.example.test"}]}));
    let wildcard = api(json!({"rules":[{"host":"*.example.test"}]}));
    let exact = json!({"host":"a.example.test"});
    let incarnation = put(&store, &live, &new_material(), true);
    // The approval shows the wildcard, not the separate exact-host rule it overlaps.
    grant_recorded_review(&store, &incarnation, &wildcard);
    assert_eq!(
        use_reviewed_api(&store, "a.example.test", 443, "/")["status"],
        "released"
    );

    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&exact),
        material_b64url: None,
        items: None,
    };
    let review = question(&store, &edit);
    store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_eq!(
        use_reviewed_api(&store, "a.example.test", 443, "/")["status"],
        "approval_required"
    );
}

#[test]
fn a_recorded_review_distinguishes_the_same_host_at_two_ports() {
    let live = api(json!({"rules":[{"host":"api.test"},{"host":"api.test","port":8443}]}));
    for (port, other, label, reviewed) in [
        (
            443,
            8443,
            "edit-default-port-review",
            api(json!({"host":"api.test"})),
        ),
        (
            8443,
            443,
            "edit-explicit-port-review",
            api(json!({"host":"api.test","port":8443})),
        ),
    ] {
        let (_root, store) = rig(label, 38);
        store.set_port_rules_ready(true);
        multi_host(&store, true);
        let incarnation = put(&store, &live, &new_material(), true);
        grant_recorded_review(&store, &incarnation, &reviewed);

        assert_eq!(
            use_reviewed_api(&store, "api.test", port, "/")["status"],
            "released"
        );
        assert_eq!(
            use_reviewed_api(&store, "api.test", other, "/")["status"],
            "approval_required"
        );
    }
}

#[test]
fn editing_a_committed_switch_refiles_only_remaining_reviews_at_the_original_deadline() {
    use crate::fleet_record_guard::FleetRecordGuard;
    use crate::store::fleet_records::{SecretSwitchRefusal, VerifiedHead};
    use crate::store::GrantCardFilingOutcome;

    let (_root, store) = rig("edit-open-switch", 38);
    let guard = FleetRecordGuard::new("11111111111111111111111111111111".into());
    let fleet = "22222222222222222222222222222222";
    let heads = [VerifiedHead {
        agent_id: "agent-A".into(),
        display_name: "A".into(),
    }];
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms)
        VALUES ('fleet.current', ?1, 0)",
                [fleet],
            )
        })
        .unwrap();
    multi_host(&store, true);
    let x = json!({"host":"api.test"});
    let both = json!({"rules":[x,{"host":"b.test"}]});
    let incarnation = put(&store, &api(both.clone()), &new_material(), true);
    store.fenced_write(|tx| tx.execute(
        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
          scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, agent_id, covered)
         SELECT 'reviewed', name, incarnation, 'reserved:prefrontal-core', 'head', 'H',
           'scope', 'permanent', 0, 1, 'fixture', 'agent-A',
           (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation)
         FROM agent_secrets WHERE name=?1", [NAME],
    )).unwrap();
    let edit = |revision, edit_id, scope: &Value| {
        let edit = SecretEdit {
            edit_id,
            name: NAME,
            incarnation: &incarnation,
            revision,
            scope: Some(scope),
            material_b64url: None,
            items: None,
        };
        store
            .commit_secret_edit(&edit, CALLER, &question(&store, &edit), &admit)
            .unwrap();
    };

    let now = now_ms();
    let stale = guard
        .prepare_secret_switch(&store, now, &heads)
        .unwrap()
        .unwrap();
    edit(1, FIRST, &x);
    assert!(matches!(
        guard
            .commit_secret_switch(&store, &stale.run_id, now as u64)
            .unwrap(),
        Err(SecretSwitchRefusal::InventoryChanged { .. })
    ));
    // Review both sites again for the committed card. Re-adding a rule alone did not do that.
    edit(2, NEXT, &both);
    store.fenced_write(|tx| tx.execute(
        "UPDATE secret_grants SET covered=(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=?1)",
        [&incarnation],
    )).unwrap();
    let fresh = guard
        .prepare_secret_switch(&store, now, &heads)
        .unwrap()
        .unwrap();
    guard
        .commit_secret_switch(&store, &fresh.run_id, now as u64)
        .unwrap()
        .unwrap();
    let original = store
        .claim_secret_switch_card_filing(now, true)
        .unwrap()
        .unwrap();
    let deadline = store
        .secret_switch_card_status()
        .unwrap()
        .unwrap()
        .deadline_ms;
    edit(3, "01ARZ3NDEKTSV4RRFFQ69G5FAX", &x);
    // A reply already in flight belongs to the withdrawn card, never to its replacement.
    store
        .record_secret_switch_card_filing(
            &original.card_key,
            GrantCardFilingOutcome::Filed("old-card"),
        )
        .unwrap();
    let withdrawals = store.secret_switch_card_withdrawals(now).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("old-card"));
    assert_eq!(withdrawals[0].body, original.body);
    assert!(store
        .claim_secret_switch_card_filing(now, true)
        .unwrap()
        .is_none());
    store
        .confirm_secret_switch_card_withdrawal(&original.card_key)
        .unwrap();
    let replacement = store
        .claim_secret_switch_card_filing(now, true)
        .unwrap()
        .unwrap();
    assert_eq!(replacement.run_id, original.run_id);
    assert_ne!(replacement.card_key, original.card_key);
    assert_eq!(
        store
            .secret_switch_card_status()
            .unwrap()
            .unwrap()
            .deadline_ms,
        deadline
    );
    assert_eq!(count(&store, "secret_grants"), 0);
    assert_eq!(count(&store, "retired_secret_grants"), 1);
    let (active, destination): (i64, String) = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*), destination FROM secret_prepared_records WHERE active=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(active, 1);
    let destination: Value = serde_json::from_str(&destination).unwrap();
    assert_eq!(destination["use"]["host"], "api.test");
}

#[test]
fn removal_shrinks_reviewed_sets_and_readding_does_not_restore_them() {
    let (_root, store) = rig("edit-coverage", 38);
    let two = json!({"rules":[{"host":"api.test"},{"host":"x.test"}]});
    let one = json!({"host":"api.test"});
    let incarnation = put(&store, &api(two.clone()), &new_material(), true);
    let lineage = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT lineage FROM agent_secrets WHERE name=?1",
                [NAME],
                |r| r.get::<_, String>(0),
            )
        })
        .unwrap();
    assert!(crate::federation::is_lower_hex_16_bytes(&lineage));
    let rule_id = |rule: &str| {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT local_id FROM agent_secret_rules WHERE rule=?1 AND incarnation=?2",
                    params![rule, incarnation],
                    |r| r.get::<_, String>(0),
                )
            })
            .unwrap()
    };
    let kept = rule_id(r#"{"host":"api.test"}"#);
    let removed = rule_id(r#"{"host":"x.test"}"#);
    local_grant(
        &store,
        "partial",
        &incarnation,
        Some(&json!([kept, removed]).to_string()),
    );
    local_grant(
        &store,
        "empty",
        &incarnation,
        Some(&json!([removed]).to_string()),
    );
    local_grant(&store, "unreadable", &incarnation, Some("not json"));
    let leave = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&one),
        material_b64url: None,
        items: None,
    };
    let review = question(&store, &leave);
    assert_eq!(review.removed(), &[api(json!({"host":"x.test"}))]);
    assert_eq!(
        store
            .commit_secret_edit(&leave, CALLER, &review, &admit)
            .unwrap()
            .revision,
        2
    );

    let return_rule = SecretEdit {
        edit_id: NEXT,
        revision: 2,
        scope: Some(&two),
        ..leave
    };
    assert!(matches!(
        store.review_secret_edit(&return_rule, CALLER, &admit),
        Err(SecretEditError::Store(
            StoreOpError::SecretMultiHostDisabled
        ))
    ));
    multi_host(&store, true);
    let review = question(&store, &return_rule);
    multi_host(&store, false);
    assert!(matches!(
        store.commit_secret_edit(&return_rule, CALLER, &review, &admit),
        Err(SecretEditError::Store(
            StoreOpError::SecretMultiHostDisabled
        ))
    ));
    assert_eq!(metadata(&store).1, 2);
    multi_host(&store, true);
    assert_eq!(
        store
            .commit_secret_edit(&return_rule, CALLER, &review, &admit)
            .unwrap()
            .revision,
        3
    );

    assert_eq!(rule_id(r#"{"host":"api.test"}"#), kept);
    assert_ne!(rule_id(r#"{"host":"x.test"}"#), removed);
    assert_eq!(count(&store, "secret_grants"), 2);
    assert_eq!(item_meta(&store, SyncName::Secret(NAME)), None);
    assert!(metadata(&store).4);
    store
        .with_raw_conn(|conn| {
            for (id, value) in [
                ("partial", json!([kept]).to_string()),
                ("unreadable", "not json".into()),
            ] {
                let actual: String = conn.query_row(
                    "SELECT covered FROM secret_grants WHERE grant_id=?1",
                    [id],
                    |r| r.get(0),
                )?;
                assert_eq!(actual, value);
            }
            Ok(())
        })
        .unwrap();
    store
        .set_secret_this_computer_only_approved(
            NAME,
            crate::store::this_computer_only::ReviewedRow::default(),
            false,
            None,
            CALLER,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    assert!(!metadata(&store).4);
    let published = item_value(&store, SyncName::Secret(NAME));
    assert_eq!(published["scope"], api(two).use_fields());
    assert_eq!(published["lineage"], lineage);
    assert!(published["rule_ids"][0].is_null());
    let added = published["rule_ids"][1].as_str().unwrap();
    assert!(crate::federation::is_lower_hex_16_bytes(added));
    assert_ne!(added, rule_id(r#"{"host":"x.test"}"#));
}

#[test]
fn a_local_program_value_edit_keeps_its_unsigned_permission_with_the_switch_off() {
    let (_root, store) = rig("edit-local-program", 38);
    let fields = json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]});
    let scope = SecretScope::from_input("local_program", &fields, None).unwrap();
    let original = SecretMaterial::LocalProgram(Secret::new("fixture-old-password".into()));
    let incarnation = put(&store, &scope, &original, false);
    let target = json!({"program":"sudo","use":"sudo_password","target":{"user":"root"},
        "command":"apt update","workdir":"/home/alice","purpose":"update packages", "expects":"password prompt","undoable":"no"});
    crate::test_support::secret_page::local_secret_grant(
        &store,
        "sudo",
        NAME,
        &incarnation,
        "once",
        None,
        Some(crate::test_support::secret_page::LocalUseRequest::Program(
            &target,
        )),
        65_536,
        None,
    );
    let password = SecretMaterial::LocalProgram(Secret::new("fixture-new-password".into()));
    let b64url = encoded(&password);
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&fields),
        material_b64url: Some(&b64url),
        items: None,
    };
    assert!(matches!(
        store.review_secret_edit(&edit, CALLER, &admit),
        Err(SecretEditError::InvalidParams)
    ));
    let edit = SecretEdit {
        scope: None,
        ..edit
    };
    let review = question(&store, &edit);
    let reply = store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_eq!(reply.incarnation, incarnation);
    assert_eq!(reply.revision, 2);
    assert_eq!(count(&store, "secret_grants"), 1);
    let listing = store.secret_desktop_list(|| 1000).unwrap();
    assert_eq!(
        listing["secrets"][0]["edit_keeps"],
        json!({"permissions":1,"automations":0})
    );
    assert!(listing["secrets"][0]["grants"][0].get("covers").is_none());
    store
        .with_raw_conn(|conn| {
            let (_, found) = store.read_secret_edit_row(conn, NAME)?.unwrap();
            assert_eq!(found, password);
            Ok(())
        })
        .unwrap();
}

#[test]
fn an_empty_field_of_a_new_login_value_keeps_the_saved_one() {
    let (_root, store) = rig("edit-login-fields", 38);
    let login = |username: &str, password: &str, otpauth: Option<&str>| SecretMaterial::SiteLogin {
        username: Secret::new(username.to_owned()),
        password: Secret::new(password.to_owned()),
        otpauth: otpauth.map(|uri| Secret::new(uri.to_owned())),
    };
    let codes = |label: &str| format!("otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP");
    let scope = SecretScope::from_input("site_login", &json!({"origin":"https://x.test"}), None)
        .unwrap()
        .canonicalized()
        .unwrap();
    let old = codes("old");
    let new = codes("new");
    let incarnation = put(&store, &scope, &login("ann", "first", Some(&old)), true);
    let edit = |material: &SecretMaterial, edit_id: &str, revision: u64| {
        let value = encoded(material);
        let edit = SecretEdit {
            edit_id,
            name: NAME,
            incarnation: &incarnation,
            revision,
            scope: None,
            material_b64url: Some(&value),
            items: None,
        };
        let review = match store.review_secret_edit(&edit, CALLER, &admit)? {
            SecretEditOutcome::Confirm(review) => review,
            SecretEditOutcome::Complete(_) => panic!("a new value needs confirmation"),
        };
        store.commit_secret_edit(&edit, CALLER, &review, &admit)
    };
    let saved = || {
        store
            .with_raw_conn(|conn| Ok(store.read_secret_edit_row(conn, NAME)?.unwrap().1))
            .unwrap()
    };

    assert!(matches!(
        edit(&login("", "", None), FIRST, 1),
        Err(SecretEditError::InvalidParams)
    ));
    edit(&login("", "second", None), FIRST, 1).unwrap();
    assert_eq!(saved(), login("ann", "second", Some(&old)));
    edit(&login("bob", "", Some(&new)), NEXT, 2).unwrap();
    assert_eq!(saved(), login("bob", "second", Some(&new)));
}
