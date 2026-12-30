use super::tests::{admit, api, encoded, local_grant, metadata, new_material, put, question};
use super::tests::{CALLER, FIRST, NAME, NEXT};
use super::*;
use crate::secret::Secret;
use crate::store::sync_local::tests::{count, item_meta, item_value};
use crate::store::{taxonomy_tests::rig, SyncReadContext};
use serde_json::json;

fn value_edit<'a>(incarnation: &'a str, value: &'a str) -> SecretEdit<'a> {
    SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(value),
        items: None,
    }
}

fn commit(store: &EncryptedStore, edit: &SecretEdit<'_>) -> SecretEditReply {
    store
        .commit_secret_edit(edit, CALLER, &question(store, edit), &admit)
        .unwrap()
}

#[test]
fn secret_edit_rejects_a_stale_revision_before_asking_for_confirmation() {
    let (_root, store) = rig("edit-stale-revision", 38);
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original".to_vec()));
    let incarnation = put(&store, &api(json!({"host":"api.test"})), &original, true);
    let value = encoded(&new_material());
    let first = value_edit(&incarnation, &value);
    assert_eq!(commit(&store, &first).revision, 2);

    let original_value = encoded(&original);
    let stale = SecretEdit {
        edit_id: NEXT,
        material_b64url: Some(&original_value),
        ..first
    };
    let audit = store.read_audit(None).unwrap();
    let before = metadata(&store);
    assert!(matches!(
        store.review_secret_edit(&stale, CALLER, &admit),
        Err(SecretEditError::RowChanged { row: Some(row) })
            if row.revision == 2 && row.incarnation == incarnation
    ));
    assert_eq!(metadata(&store), before);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(count(&store, "secret_edit_receipts"), 1);
}

#[test]
fn secret_edit_confirmation_does_not_authorize_another_value() {
    let (_root, store) = rig("edit-other-value", 38);
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original".to_vec()));
    let incarnation = put(&store, &api(json!({"host":"api.test"})), &original, true);
    let value = encoded(&new_material());
    let edit = value_edit(&incarnation, &value);
    let review = question(&store, &edit);
    let different_value = encoded(&SecretMaterial::ApiKey(Secret::new(
        b"fixture-other-replacement".to_vec(),
    )));
    let different = SecretEdit {
        material_b64url: Some(&different_value),
        ..edit
    };
    assert!(matches!(
        store.commit_secret_edit(&different, CALLER, &review, &admit),
        Err(SecretEditError::InvalidParams)
    ));
    assert_eq!(metadata(&store).1, 1);
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    assert_eq!(
        store
            .commit_secret_edit(&edit, CALLER, &review, &admit)
            .unwrap()
            .revision,
        2
    );
}

#[test]
fn secret_edit_confirmation_does_not_authorize_another_admitted_caller() {
    let (_root, store) = rig("edit-other-caller", 38);
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original".to_vec()));
    let incarnation = put(&store, &api(json!({"host":"api.test"})), &original, true);
    let value = encoded(&new_material());
    let edit = value_edit(&incarnation, &value);
    let review = question(&store, &edit);
    assert!(matches!(
        store.commit_secret_edit(&edit, "other-operator", &review, &admit),
        Err(SecretEditError::InvalidParams)
    ));
    assert_eq!(metadata(&store).1, 1);
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    assert_eq!(
        store
            .commit_secret_edit(&edit, CALLER, &review, &admit)
            .unwrap()
            .revision,
        2
    );
}

#[test]
fn secret_edit_rejects_differing_sync_copies_before_asking_for_confirmation() {
    let (_root, store) = rig("edit-sync-conflict", 38);
    let (_peer_root, peer) = rig("edit-sync-conflict-peer", 39);
    let scope = api(json!({"host":"api.test"}));
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original".to_vec()));
    let peer_value = SecretMaterial::ApiKey(Secret::new(b"fixture-peer".to_vec()));
    let incarnation = put(&store, &scope, &original, false);
    put(&peer, &scope, &peer_value, false);
    let name = SyncName::Secret(NAME);
    let (peer_item, peer_version) = item_meta(&peer, name).unwrap();
    let (own_item, own_version) = item_meta(&store, name).unwrap();
    let writer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let wire = json!({
        "kind":"list","generation":"1",
        "items":[{"item_id":peer_item,"owner":writer,"name":{"domain":"secret","id":NAME},
            "version":peer_version,"created_at_ms":10,"value":item_value(&peer, name)}],
        "notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    });
    store
        .apply_verified_sync_list(
            &SyncReadContext {
                writer_box: writer,
                fingerprint: writer,
                stream_key: "pair",
                generation: 1,
                own_box: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
            &serde_json::to_vec(&wire).unwrap(),
        )
        .unwrap();
    let mut copies =
        [(own_item.clone(), own_version), (peer_item, peer_version)].map(|(item_id, version)| {
            SyncResolveCandidate {
                item_id,
                version: u64::try_from(version).unwrap(),
            }
        });
    copies.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
    let before = metadata(&store);
    let audit = store.read_audit(None).unwrap();
    let value = encoded(&new_material());
    let edit = value_edit(&incarnation, &value);
    assert!(matches!(
        store.review_secret_edit(&edit, CALLER, &admit),
        Err(SecretEditError::Store(StoreOpError::SyncChangeOutdated))
    ));
    // The reviewed set names another version of a copy: the key is still there, so the answer shows it as it is now.
    let mut other = copies.clone();
    other[0].version += 1;
    let stale = SecretEdit {
        items: Some(&other),
        ..edit
    };
    let Err(SecretEditError::RowChanged { row: Some(row) }) =
        store.review_secret_edit(&stale, CALLER, &admit)
    else {
        panic!("a stale reviewed set must show the current row");
    };
    assert_eq!(row.incarnation, incarnation);
    let seen = SecretEdit {
        items: Some(&copies),
        ..edit
    };
    assert!(matches!(
        store.review_secret_edit(&seen, CALLER, &admit),
        Err(SecretEditError::Store(
            StoreOpError::SyncConflictUnresolved { count: 1 }
        ))
    ));
    assert_eq!(metadata(&store), before);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(count(&store, "secret_edit_receipts"), 0);
    assert_eq!(item_meta(&store, name), Some((own_item, own_version)));
}

#[test]
fn secret_edit_renews_an_unproven_key_and_ends_its_local_permission() {
    let (_root, store) = rig("edit-unproven", 38);
    let scope = api(json!({"host":"api.test"}));
    let original = SecretMaterial::ApiKey(Secret::new(b"fixture-original".to_vec()));
    let incarnation = put(&store, &scope, &original, true);
    store
        .fenced_write(|tx| tx.execute("UPDATE agent_secrets SET unproven=1 WHERE name=?1", [NAME]))
        .unwrap();
    // A permission without a stored rule set is not removed by website coverage reduction.
    local_grant(&store, "old-permission", &incarnation, None);
    assert_eq!(count(&store, "secret_grants"), 1);
    let next = new_material();
    let value = encoded(&next);
    let edit = value_edit(&incarnation, &value);
    let review = question(&store, &edit);
    assert!(review.row().unproven);

    let reply = store
        .commit_secret_edit(&edit, CALLER, &review, &admit)
        .unwrap();
    assert_ne!(reply.incarnation, incarnation);
    assert_eq!(reply.revision, 2);
    assert_eq!(count(&store, "secret_grants"), 0);
    store
        .with_raw_conn(|conn| {
            let (row, material) = store.read_secret_edit_row(conn, NAME)?.unwrap();
            assert_eq!(row.incarnation, reply.incarnation);
            assert!(!row.unproven);
            assert_eq!(row.scope, scope);
            assert_eq!(material, next);
            Ok(())
        })
        .unwrap();
}

#[test]
fn secret_edit_closes_a_fleet_agent_card_that_lost_a_reviewed_website() {
    let (_root, store) = rig("edit-agent-card", 38);
    let both = api(json!({"rules":[{"host":"api.test"},{"host":"x.test"}]}));
    let incarnation = put(&store, &both, &new_material(), true);
    store.fenced_write(|tx| {
        // A fleet card can be filed without a pending request on this computer.
        let expires = now_ms() + 60_000;
        tx.execute(
            "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,
              request_expires_at_ms,mode,filing_destination)
             VALUES ('keep',X'7B7D','digest',?1,'fleet','{}'),
                    ('withdraw',X'7B7D','digest',?1,'fleet','{}')",
            [expires],
        )?;
        tx.execute(
            "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,secret_name,incarnation,
              asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,
              local_program,card_id,covered)
             SELECT CASE rule WHEN '{\"host\":\"api.test\"}' THEN 'keep' ELSE 'withdraw' END,
              'fleet','computer',?1,?2,'owner','worker','worker',1,'scope',X'7B7D',?3,
              0,local_id,json_array(local_id)
             FROM agent_secret_rules WHERE incarnation=?2",
            params![NAME, incarnation, expires],
        )
    }).unwrap();
    let card_active = |request| {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT active FROM secret_agent_cards WHERE request_id=?1",
                    [request],
                    |r| r.get::<_, bool>(0),
                )
            })
            .unwrap()
    };
    assert!(card_active("withdraw"));
    assert!(card_active("keep"));
    assert_eq!(count(&store, "secret_pending_requests"), 0);

    let target = json!({"host":"api.test"});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&target),
        material_b64url: None,
        items: None,
    };
    assert_eq!(commit(&store, &edit).incarnation, incarnation);
    assert!(!card_active("withdraw"));
    assert!(card_active("keep"));
}

#[test]
fn secret_edit_queues_a_signable_revoke_for_a_fleet_permission_with_no_website_left() {
    use crate::fleet_record_guard::{sign_record, FleetRecordGuard};
    use crate::test_support::secret_page::{accept_secret_grant, agent_grant_input, switched};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use cortexkit_fleet_records::{Cancel, Computers, Record};

    let (_root, store) = rig("edit-fleet-revoke", 38);
    let fleet = "11111111111111111111111111111111";
    let machine = "22222222222222222222222222222222";
    let guard = FleetRecordGuard::new(machine.into());
    let now = now_ms();
    switched(&store, fleet, true);
    store.ensure_fleet_keys(now).unwrap();
    let issued = u64::try_from(now).unwrap();
    let both = api(json!({"rules":[{"host":"api.test"},{"host":"x.test"}]}));
    let incarnation = put(&store, &both, &new_material(), true);
    let ends = accept_secret_grant(
        &store,
        fleet,
        agent_grant_input(
            "33333333333333333333333333333333",
            machine,
            NAME,
            &api(json!({"host":"x.test"})),
            "agent",
            false,
            None,
        ),
        issued,
        &incarnation,
    );
    let stays = accept_secret_grant(
        &store,
        fleet,
        agent_grant_input(
            "44444444444444444444444444444444",
            machine,
            NAME,
            &both,
            "agent",
            false,
            None,
        ),
        issued,
        &incarnation,
    );
    assert_eq!(count(&store, "fleet_secret_covered"), 2);
    assert_eq!(count(&store, "fleet_local_revoke_intents"), 0);

    let target = json!({"host":"api.test"});
    let edit = SecretEdit {
        edit_id: FIRST,
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&target),
        material_b64url: None,
        items: None,
    };
    assert_eq!(commit(&store, &edit).incarnation, incarnation);
    store.prepare_local_fleet_revokes(machine).unwrap();
    let pending = store
        .next_local_fleet_revoke(machine, "")
        .unwrap()
        .expect("the grant that lost its last website needs a revoke");
    let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
        panic!("the queued record must be a revoke");
    };
    assert_eq!(revoke.computers, Computers::Listed(vec![machine.into()]));
    assert_eq!(
        revoke.cancels,
        [Cancel::Grant {
            grant_id: ends.id,
            row_key: None,
            action_id: None
        }]
    );
    assert_eq!(count(&store, "fleet_local_revoke_intents"), 1);
    assert_eq!(count(&store, "fleet_local_removals"), 1);
    assert!(store.with_raw_conn(|conn| conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_secret_covered WHERE grant_id=?1 AND json_array_length(covered)=1)",
        [stays.id], |r| r.get::<_, bool>(0),
    )).unwrap());
    sign_record(
        &store,
        Some(&guard),
        &URL_SAFE_NO_PAD.encode(&pending.record),
        u64::try_from(now_ms()).unwrap(),
    )
    .expect("the vault can sign the queued revoke for delivery");
}

#[test]
fn secret_edit_publishes_a_new_sync_version_for_an_identical_value() {
    let (_root, store) = rig("edit-repeat-sync", 38);
    let material = new_material();
    let incarnation = put(&store, &api(json!({"host":"api.test"})), &material, false);
    let name = SyncName::Secret(NAME);
    let (item, version) = item_meta(&store, name).unwrap();
    let before = item_value(&store, name);
    let value = encoded(&material);
    let edit = value_edit(&incarnation, &value);

    let reply = commit(&store, &edit);
    assert_eq!(reply.incarnation, incarnation);
    assert_eq!(reply.revision, 2);
    assert_eq!(item_meta(&store, name), Some((item, version + 1)));
    assert_eq!(item_value(&store, name), before);
}
