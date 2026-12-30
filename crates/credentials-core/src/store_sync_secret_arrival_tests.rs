use super::*;
use crate::admin_approval::ApprovalGuard;
use crate::agent_secret::{self, AskingScope, SecretMaterial, SecretSender, SecretUse, UseTarget};
use crate::store::secret_edit::{SecretEdit, SecretEditError, SecretEditOutcome};
use crate::store::taxonomy_tests::{reopen, rig, sqlite};
use crate::test_support::TestTempDir;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rusqlite::params;
use serde_json::{json, Value};

#[path = "store_sync_replacement_tests.rs"]
mod replacement;

const NAME: &str = "reports";
const OWN: &str = "00000000000000000000000000000001";
const PEER: &str = "00000000000000000000000000000002";
const OTHER: &str = "00000000000000000000000000000003";
const ITEM: &str = "00000000000000000000000000000004";
const CHOICE: &str = "00000000000000000000000000000005";
const NEW_LINEAGE: &str = "00000000000000000000000000000006";
const ADDED: &str = "00000000000000000000000000000007";
const SEED: u8 = 84;
const REPLACEMENT: &[u8] = b"fixture-replacement-token-f731";

fn anchor() -> String {
    format!("{ITEM}@1")
}

fn scope(both: bool) -> SecretScope {
    let input = if both {
        json!({"rules":[{"host":"a.test"},{"host":"b.test"}]})
    } else {
        json!({"host":"a.test"})
    };
    SecretScope::from_input("agent_api_key", &input, Some("authorization_bearer"))
        .unwrap()
        .canonicalized()
        .unwrap()
}

fn item(id: &str, owner: &str, version: u64, content: &[u8], both: bool) -> Value {
    let material = SecretMaterial::ApiKey(content.to_vec().into());
    json!({"item_id":id,"owner":owner,"version":version,"created_at_ms":10,
        "name":{"domain":"secret","id":NAME},"value":{"kind":"agent_api_key",
        "scope":scope(both).use_fields(),
        "material":STANDARD.encode(agent_secret::deposit_plaintext(&material).expose())}})
}

fn with_members(mut item: Value, lineage: &str, ids: Value) -> Value {
    item["value"]["lineage"] = lineage.into();
    item["value"]["rule_ids"] = ids;
    item
}

fn listen<'a>(peer: &'a str, generation: u64) -> SyncReadContext<'a> {
    SyncReadContext {
        fingerprint: peer,
        stream_key: "pair",
        writer_box: peer,
        own_box: OWN,
        generation,
    }
}

fn wire(generation: u64, items: &[Value]) -> Value {
    json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}})
}

fn receive(store: &EncryptedStore, peer: &str, generation: u64, item: Value) {
    apply_list(store, peer, generation, &wire(generation, &[item]));
}

fn apply_list(store: &EncryptedStore, peer: &str, generation: u64, wire: &Value) {
    let outcome = store
        .apply_verified_sync_list(
            &listen(peer, generation),
            &serde_json::to_vec(wire).unwrap(),
        )
        .unwrap();
    assert_eq!(outcome, SyncApplyOutcome::Applied);
}

fn legacy_store(label: &str) -> (TestTempDir, EncryptedStore) {
    store_through(label, PENDING_SHOWN_REVOKES_SCHEMA_VERSION)
}

fn store_through(label: &str, version: u32) -> (TestTempDir, EncryptedStore) {
    let (root, sqlite) = sqlite(label, SEED);
    migrate_through_for_test(&sqlite, version).unwrap();
    (
        root,
        EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; 32])).unwrap(),
    )
}

fn migrate(root: &TestTempDir, old: EncryptedStore) -> EncryptedStore {
    EncryptedStore::migrate(&old.store).unwrap();
    drop(old);
    reopen(root, SEED)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    incarnation: String,
    revision: i64,
    created: i64,
    record_version: i64,
    lineage: Option<String>,
    unproven: bool,
    held: (String, i64),
    backing: String,
}

fn snapshot(store: &EncryptedStore) -> Snapshot {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT incarnation, revision, created_at_ms, record_version, lineage, unproven,
         held_item, held_version, item_id FROM agent_secrets s JOIN sync_name_backing b
         USING(name) WHERE b.domain='secret' AND s.name=?1",
                [NAME],
                |r| {
                    Ok(Snapshot {
                        incarnation: r.get(0)?,
                        revision: r.get(1)?,
                        created: r.get(2)?,
                        record_version: r.get(3)?,
                        lineage: r.get(4)?,
                        unproven: r.get(5)?,
                        held: (r.get(6)?, r.get(7)?),
                        backing: r.get(8)?,
                    })
                },
            )
        })
        .unwrap()
}

fn receipt(store: &EncryptedStore, incarnation: &str) {
    store
        .fenced_write(|tx| {
            tx.execute(
        "INSERT INTO secret_release_receipts (requester, nonce, aad_sha256, incarnation, grant_kind,
          grant_id, enc, ciphertext, expires_at_ms) VALUES ('peer','nonce','digest',?1,'agent',
            'reviewed',x'12',x'34',999999)", [incarnation],
    )
        })
        .unwrap();
}

fn count(store: &EncryptedStore, statement: &str) -> i64 {
    store
        .store
        .with_conn(|c| c.query_row(statement, [], |r| r.get(0)))
        .unwrap()
}

fn local_rules(store: &EncryptedStore) -> Vec<(String, Option<String>)> {
    store
        .store
        .with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT local_id, sync_id FROM agent_secret_rules ORDER BY rule")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
}

fn use_at(store: &EncryptedStore, host: &str) -> String {
    let request = SecretUse {
        name: NAME.into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 1,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: None,
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: host.into(),
            port: 443,
            path: "/".into(),
        },
    };
    store.secret_use(&request, || 1_000).unwrap().reply["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn reviews(store: &EncryptedStore, legacy: bool, card: bool) {
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{OWN}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store.fenced_write(|tx| {
        tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,
          scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256)
          SELECT 'reviewed',name,incarnation,'reserved:prefrontal-core','head','H','scope','permanent',0,1,'fixture'
          FROM agent_secrets WHERE name=?1", [NAME])?;
        if card {
            tx.execute("INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,
                request_expires_at_ms,mode,filing_destination) VALUES ('open',x'00','fixture',999999,'fleet',?1)",
                [scope(true).use_fields().to_string()])?;
            tx.execute("INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,
                member_id,statement_bytes,statement_sha256,request_expires_at_ms)
                SELECT 'open','approve',name,incarnation,'member',x'00','fixture',999999
                FROM agent_secrets WHERE name=?1", [NAME])?;
            tx.execute("INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,secret_name,incarnation,
                asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program)
                SELECT 'open','fleet','machine',name,incarnation,'owner','worker','worker',1,'scope',x'00',999999,0
                FROM agent_secrets WHERE name=?1", [NAME])?;
        }
        if !legacy {
            for table in ["secret_grants", "secret_pending_requests", "secret_agent_cards"] {
                tx.execute(&format!("UPDATE {table} AS reviewed SET covered=(SELECT json_group_array(local_id)
                  FROM agent_secret_rules WHERE incarnation=reviewed.incarnation) WHERE secret_name=?1"), [NAME])?;
            }
        }
        Ok(())
    }).unwrap();
}

#[test]
fn marking_a_synced_secret_resets_sync_identity_and_renews_only_an_unproven_row() {
    for unproven in [false, true] {
        let (_root, store) = rig("arrival-mark", SEED);
        receive(
            &store,
            PEER,
            1,
            with_members(
                item(ITEM, PEER, 1, b"sample", false),
                &anchor(),
                json!([ADDED]),
            ),
        );
        reviews(&store, false, false);
        if unproven {
            receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
        }
        let before = snapshot(&store);
        assert_eq!(before.unproven, unproven);
        let before_rules = local_rules(&store);
        receipt(&store, &before.incarnation);
        let reviewed = store.sync_items_for("secret", NAME).unwrap().unwrap();
        assert!(!store
            .check_secret_this_computer_only_target(NAME, Some(&before.incarnation), true)
            .unwrap());
        let audit = store.read_audit(None).unwrap();
        store
            .set_secret_this_computer_only_approved(
                NAME,
                crate::store::this_computer_only::ReviewedRow {
                    incarnation: Some(&before.incarnation),
                    ..Default::default()
                },
                true,
                Some(&reviewed),
                "operator",
                ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let (incarnation, revision, lineage, isolated) = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT incarnation, revision, lineage,
                            this_computer_only=1 AND unproven=0
                            AND held_item IS NULL AND held_version IS NULL
                     FROM agent_secrets WHERE name=?1 AND created_at_ms=?2 AND record_version=?3",
                    params![NAME, before.created, before.record_version],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, bool>(3)?,
                        ))
                    },
                )
            })
            .unwrap();
        assert_ne!(Some(&lineage), before.lineage.as_ref());
        assert!(crate::federation::is_lower_hex_16_bytes(&lineage));
        assert!(isolated);
        assert_eq!(count(&store, "SELECT count(*) FROM sync_owned_items"), 0);
        assert_eq!(count(&store, "SELECT count(*) FROM sync_name_backing"), 0);
        let after_rules = local_rules(&store);
        assert_eq!(after_rules.len(), 1);
        assert!(after_rules[0].1.is_none());
        let audits = store.read_audit(None).unwrap();
        assert_eq!(audits.len(), audit.len() + 1);
        assert_eq!(audits.last().unwrap().op, "set_this_computer_only");
        if unproven {
            assert_ne!(incarnation, before.incarnation);
            assert_eq!(revision, before.revision + 1);
            assert_ne!(after_rules[0].0, before_rules[0].0);
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
            assert_eq!(
                count(&store, "SELECT expires_at_ms FROM secret_release_receipts"),
                0
            );
        } else {
            assert_eq!(incarnation, before.incarnation);
            assert_eq!(revision, before.revision);
            assert_eq!(after_rules[0].0, before_rules[0].0);
            assert_eq!(use_at(&store, "a.test"), "released");
            assert_eq!(
                count(&store, "SELECT expires_at_ms FROM secret_release_receipts"),
                999999
            );
        }
    }
}

#[test]
fn a_local_edit_rechecks_unproven_then_renews_all_the_rule_identities() {
    let (_root, store) = rig("arrival-edit-unproven", SEED);
    receive(
        &store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([ADDED]),
        ),
    );
    reviews(&store, false, false);
    let before = snapshot(&store);
    let old_rules = local_rules(&store);
    let old_items = store.sync_items_for("secret", NAME).unwrap();
    let admit = |_: &Connection| Ok(());
    let review = |edit: &SecretEdit<'_>| {
        let SecretEditOutcome::Confirm(review) =
            store.review_secret_edit(edit, "operator", &admit).unwrap()
        else {
            panic!("a new value needs confirmation");
        };
        review
    };
    let replacement = SecretMaterial::ApiKey(REPLACEMENT.to_vec().into());
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(agent_secret::deposit_plaintext(&replacement).expose());
    let edit = SecretEdit {
        edit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        name: NAME,
        incarnation: &before.incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(&encoded),
        items: old_items.as_deref(),
    };
    let stale = review(&edit);
    assert!(!stale.row().unproven);

    receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
    let unproven = snapshot(&store);
    assert_eq!(
        unproven,
        Snapshot {
            unproven: true,
            ..before.clone()
        }
    );
    let audit = store.read_audit(None).unwrap();
    assert!(matches!(
        store.commit_secret_edit(&edit, "operator", &stale, &admit),
        Err(SecretEditError::RowChanged { row: Some(row) }) if row.unproven && row.revision == 1
    ));
    assert_eq!(snapshot(&store), unproven);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_edit_receipts"),
        0
    );

    let items = store.sync_items_for("secret", NAME).unwrap();
    let edit = SecretEdit {
        items: items.as_deref(),
        ..edit
    };
    let fresh = review(&edit);
    assert!(fresh.row().unproven);
    let edited = store
        .commit_secret_edit(&edit, "operator", &fresh, &admit)
        .unwrap();
    let after = snapshot(&store);
    assert_eq!(after.incarnation, edited.incarnation);
    assert_ne!(after.incarnation, unproven.incarnation);
    assert_eq!(after.revision, 2);
    assert_eq!(after.created, unproven.created);
    assert_eq!(after.record_version, unproven.record_version);
    assert!(!after.unproven);
    let lineage = after.lineage.unwrap();
    assert_ne!(lineage, anchor());
    assert!(crate::federation::is_lower_hex_16_bytes(&lineage));
    let rules = local_rules(&store);
    assert_ne!(rules[0].0, old_rules[0].0);
    assert!(rules[0].1.is_none());
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
    let published = owned_item(&store, OWN);
    assert_eq!(published["value"]["lineage"], lineage);
    assert_eq!(published["value"]["rule_ids"], json!([null]));
    assert_eq!(published["item_id"], after.held.0);
}

#[test]
fn offline_arrival_of_a_readded_rule_reduces_the_permission_and_withdraws_its_card() {
    for (label, legacy, projected_first) in [
        ("arrival-offline", false, false),
        ("arrival-offline-upgraded", true, false),
        ("arrival-offline-projected-first", false, true),
    ] {
        let (root, store) = if legacy {
            legacy_store(label)
        } else {
            rig(label, SEED)
        };
        let initial = item(ITEM, PEER, 1, b"sample", true);
        let initial = if legacy {
            initial
        } else {
            with_members(initial, &anchor(), json!([null, null]))
        };
        receive(&store, PEER, 1, initial);
        reviews(&store, legacy, true);
        let store = if legacy { migrate(&root, store) } else { store };
        let before = snapshot(&store);
        let original_rules = local_rules(&store);
        assert_eq!(use_at(&store, "b.test"), "released");
        assert_eq!(
            count(
                &store,
                "SELECT active FROM secret_agent_cards WHERE request_id='open'"
            ),
            1
        );
        receipt(&store, &before.incarnation);

        // The receiver missed version 2, which removed b.test entirely.
        let latest = item(ITEM, PEER, 3, b"sample", true);
        let generation = if projected_first {
            receive(&store, PEER, 2, latest.clone());
            assert_eq!(
                snapshot(&store),
                Snapshot {
                    unproven: true,
                    ..before.clone()
                }
            );
            assert_eq!(local_rules(&store), original_rules);
            assert_eq!(
                count(&store, "SELECT expires_at_ms FROM secret_release_receipts"),
                999999
            );
            3
        } else {
            2
        };
        let new = with_members(latest, &anchor(), json!([null, ADDED]));
        receive(&store, PEER, generation, new.clone());
        let after = snapshot(&store);
        assert_eq!(
            after,
            Snapshot {
                revision: 2,
                lineage: Some(anchor()),
                held: (ITEM.into(), 3),
                ..before
            }
        );
        let now_rules = local_rules(&store);
        assert_eq!(now_rules[0], original_rules[0]);
        assert_ne!(now_rules[1].0, original_rules[1].0);
        assert_eq!(now_rules[1].1.as_deref(), Some(ADDED));
        assert_eq!(
            count(
                &store,
                "SELECT active FROM secret_agent_cards WHERE request_id='open'"
            ),
            0
        );
        assert_eq!(
            count(
                &store,
                "SELECT consumed FROM secret_pending_requests WHERE request_id='open'"
            ),
            1
        );
        assert_eq!(count(&store, "SELECT count(*) FROM secret_release_receipts WHERE expires_at_ms=0 AND length(enc)=0 AND length(ciphertext)=0"), 1);
        assert_eq!(count(&store, "SELECT count(*) FROM sync_owned_items"), 0);
        assert_eq!(count(&store, "SELECT count(*) FROM sync_replace_notes"), 0);
        assert_eq!(
            count(&store, "SELECT count(*) FROM secret_edit_receipts"),
            0
        );
        let audits = store.read_audit(None).unwrap();
        let sync_edits: Vec<_> = audits.iter().filter(|row| row.op == "sync_apply").collect();
        assert_eq!(sync_edits.len(), 2);
        assert!(sync_edits.iter().all(|row| row.payload_hash.is_none()));
        assert_eq!(use_at(&store, "a.test"), "released");
        assert_eq!(use_at(&store, "b.test"), "approval_required");

        receive(&store, PEER, generation + 1, new);
        assert_eq!(snapshot(&store), after);
        assert_eq!(local_rules(&store), now_rules);
    }
}

fn owned_item(store: &EncryptedStore, owner: &str) -> Value {
    store
        .store
        .with_conn(|conn| {
            let items = live::live_owned_items(conn, &|_, _| false)?;
            let [item] = items.as_slice() else {
                panic!("expected one owned item")
            };
            let (bytes, _) = item.open(&store.key).unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            Ok(
                json!({"item_id":item.id,"owner":owner,"name":{"domain":"secret","id":NAME},
            "created_at_ms":item.created_at_ms,"version":item.version,"value":value}),
            )
        })
        .unwrap()
}

#[test]
fn arriving_first_value_edit_between_two_upgraded_stores_keeps_the_permission() {
    use crate::store::secret_edit::{SecretEdit, SecretEditOutcome};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let (writer_root, writer) = legacy_store("arrival-legacy-writer");
    let (reader_root, reader) = legacy_store("arrival-legacy-reader");
    let scope = scope(false);
    let material = SecretMaterial::ApiKey(b"sample".to_vec().into());
    let incarnation = writer
        .fenced_write(|tx| {
            writer.insert_prepared_secret_tx(
                tx,
                NAME,
                &scope,
                &material,
                false,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap();
    let initial = owned_item(&writer, PEER);
    assert!(initial["value"].get("lineage").is_none());
    receive(&reader, PEER, 1, initial.clone());
    reviews(&reader, true, false);

    let writer = migrate(&writer_root, writer);
    let reader = migrate(&reader_root, reader);
    let before = snapshot(&reader);
    receipt(&reader, &before.incarnation);
    assert_eq!(use_at(&reader, "a.test"), "released");
    let next = SecretMaterial::ApiKey(REPLACEMENT.to_vec().into());
    let next = URL_SAFE_NO_PAD.encode(agent_secret::deposit_plaintext(&next).expose());
    let edit = SecretEdit {
        edit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        name: NAME,
        incarnation: &incarnation,
        revision: 1,
        scope: None,
        material_b64url: Some(&next),
        items: None,
    };
    let admit = |_: &Connection| Ok(());
    let SecretEditOutcome::Confirm(review) = writer
        .review_secret_edit(&edit, "operator", &admit)
        .unwrap()
    else {
        panic!("replacement requires a question");
    };
    writer
        .commit_secret_edit(&edit, "operator", &review, &admit)
        .unwrap();
    let updated = owned_item(&writer, PEER);
    let id = initial["item_id"].as_str().unwrap();
    let lineage = format!("{id}@1");
    assert_eq!(updated["value"]["lineage"], lineage);
    let updated_id = updated["item_id"].as_str().unwrap().to_owned();
    let updated_version = updated["version"].as_i64().unwrap();
    receive(&reader, PEER, 2, updated);
    assert_eq!(
        snapshot(&reader),
        Snapshot {
            revision: 2,
            lineage: Some(lineage),
            held: (updated_id.clone(), updated_version),
            backing: updated_id,
            ..before
        }
    );
    assert_eq!(use_at(&reader, "a.test"), "released");
    let updated_value = reader.store.with_conn(|conn| {
        let name = SyncName::Secret(NAME);
        let row = sync_local::row_value(conn, &reader.key, name)?;
        let name = apply::ItemName::of(conn, name)?;
        Ok(matches!(live::eligible_value(&name, &row), Some(live::SyncValue::Secret(_, material, _))
            if material == SecretMaterial::ApiKey(REPLACEMENT.to_vec().into())))
    }).unwrap();
    assert!(updated_value);
    assert_eq!(
        count(&reader, "SELECT expires_at_ms FROM secret_release_receipts"),
        0
    );
}

#[test]
fn arriving_lineage_enrichment_changes_no_review_revision_or_receipt() {
    let (_root, store) = rig("arrival-enrichment", SEED);
    let original = item(ITEM, PEER, 1, b"sample", true);
    receive(&store, PEER, 1, original.clone());
    reviews(&store, false, true);
    let before = snapshot(&store);
    receipt(&store, &before.incarnation);
    // The exact same held item without lineage or rule IDs does not make the row unproven.
    receive(&store, PEER, 2, original.clone());
    assert_eq!(snapshot(&store), before);
    let audits = store.read_audit(None).unwrap();
    let original_rules = local_rules(&store);
    receive(
        &store,
        PEER,
        3,
        with_members(original, &anchor(), json!([null, null])),
    );
    assert_eq!(
        snapshot(&store),
        Snapshot {
            lineage: Some(anchor()),
            ..before
        }
    );
    assert_eq!(local_rules(&store), original_rules);
    assert_eq!(store.read_audit(None).unwrap(), audits);
    assert_eq!(
        count(
            &store,
            "SELECT active FROM secret_agent_cards WHERE request_id='open'"
        ),
        1
    );
    assert_eq!(
        count(&store, "SELECT expires_at_ms FROM secret_release_receipts"),
        999999
    );
}

#[test]
fn arriving_unrelated_lineage_ends_permissions_even_with_equal_content_or_the_same_version() {
    for (generation, content, id) in [
        (1, b"sample".as_slice(), ITEM),
        (2, b"sample".as_slice(), CHOICE),
        (2, b"different".as_slice(), CHOICE),
    ] {
        let (_root, store) = rig("arrival-unrelated", SEED + generation as u8);
        let first = item(ITEM, PEER, 1, b"sample", false);
        receive(&store, PEER, 1, first.clone());
        reviews(&store, false, false);
        let before = snapshot(&store);
        let replacement = with_members(
            item(id, PEER, 1, content, false),
            NEW_LINEAGE,
            json!([null]),
        );
        receive(&store, PEER, generation + 1, replacement);
        let after = snapshot(&store);
        assert_ne!(before.incarnation, after.incarnation);
        assert_eq!(after.revision, 1);
        assert_eq!(after.lineage.as_deref(), Some(NEW_LINEAGE));
        assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
        receive(
            &store,
            PEER,
            generation + 2,
            with_members(
                item(id, PEER, 2, b"next", false),
                NEW_LINEAGE,
                json!([null]),
            ),
        );
        assert_eq!(snapshot(&store).incarnation, after.incarnation);
        assert_eq!(snapshot(&store).revision, 2);
        assert_eq!(use_at(&store, "a.test"), "approval_required");
    }
}

#[test]
fn arriving_lineage_for_a_different_version_ends_the_held_rows_permission() {
    let (_root, store) = rig("arrival-other-held-version", SEED);
    receive(&store, PEER, 1, item(ITEM, PEER, 1, b"sample", false));
    reviews(&store, false, false);
    let before = snapshot(&store);
    assert_eq!(before.held, (ITEM.into(), 1));
    assert!(before.lineage.is_none());
    assert_eq!(use_at(&store, "a.test"), "released");

    let lineage = format!("{ITEM}@2");
    receive(
        &store,
        PEER,
        2,
        with_members(
            item(ITEM, PEER, 2, b"sample", false),
            &lineage,
            json!([null]),
        ),
    );
    let after = snapshot(&store);
    assert_eq!(after.lineage.as_deref(), Some(lineage.as_str()));
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(use_at(&store, "a.test"), "approval_required");
}

#[test]
fn arriving_key_with_a_different_location_ends_the_old_permission() {
    let (_root, store) = rig("arrival-other-location", SEED);
    receive(
        &store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            NEW_LINEAGE,
            json!([null]),
        ),
    );
    reviews(&store, false, false);
    let before = snapshot(&store);
    assert_eq!(use_at(&store, "a.test"), "released");

    let mut next = with_members(
        item(ITEM, PEER, 2, b"sample", false),
        NEW_LINEAGE,
        json!([null]),
    );
    next["value"]["scope"]["location"] = json!("header:X-Api-Key");
    receive(&store, PEER, 2, next);
    let after = snapshot(&store);
    assert_eq!(after.held, (ITEM.into(), 2));
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(use_at(&store, "a.test"), "approval_required");
}

#[test]
fn arriving_login_does_not_keep_the_program_key_row() {
    use crate::store::secret_program_places::{SecretProgramFile, SecretProgramPlaceOwner};
    use crate::test_support::absolute_program_test_path;

    let (root, store) = store_through(
        "arrival-other-kind",
        SECRET_PROGRAM_PLACE_READING_SCHEMA_VERSION,
    );
    let mut first = item(ITEM, PEER, 1, b"sample", false);
    first["value"]["scope"] = json!({"rules":[]});
    receive(&store, PEER, 1, first);
    let store = migrate(&root, store);
    let before = snapshot(&store);
    assert_eq!(before.held, (ITEM.into(), 1));
    assert!(before.lineage.is_none());
    let path = absolute_program_test_path("/usr/local/bin/fixture");
    store
        .add_secret_program_place(
            SecretProgramPlaceOwner {
                machine_id: Some(OWN),
                name: NAME,
                incarnation: &before.incarnation,
            },
            &path,
            &SecretProgramFile {
                file: path.clone(),
                size: 37,
                sha256: "1a".repeat(32),
            },
            1,
        )
        .unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_program_places"),
        1
    );

    let login = SecretMaterial::SiteLogin {
        username: "fixture-user".to_owned().into(),
        password: "fixture-password".to_owned().into(),
        otpauth: None,
    };
    let SecretScope::ApiKey { host, .. } = scope(false) else {
        panic!("expected a single website");
    };
    let mut next = item(CHOICE, PEER, 1, b"sample", false);
    next["value"] = json!({"kind":"site_login", "scope":{"origin":format!("https://{host}")},
        "material":STANDARD.encode(agent_secret::deposit_plaintext(&login).expose())});
    receive(
        &store,
        PEER,
        2,
        with_members(next, &anchor(), json!([null])),
    );
    let after = snapshot(&store);
    assert_eq!(after.held, (CHOICE.into(), 1));
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(after.revision, 1);
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_program_places"),
        0
    );
}

#[test]
fn arriving_legacy_equal_value_replaces_when_the_writer_declared_the_capability() {
    let (_root, store) = rig("arrival-capable-without-members", SEED);
    let original = item(ITEM, PEER, 1, b"sample", false);
    receive(&store, PEER, 1, original.clone());
    reviews(&store, false, false);
    let before = snapshot(&store);
    store
        .record_sync_peer_features(
            vec![(
                PEER.into(),
                "pair".into(),
                vec![SECRET_EDIT_CAPABILITY.into()],
            )],
            || true,
        )
        .unwrap();
    receive(&store, PEER, 2, original);
    assert_eq!(snapshot(&store), before);
    receive(&store, PEER, 3, item(ITEM, PEER, 2, b"sample", false));
    assert_ne!(snapshot(&store).incarnation, before.incarnation);
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
}

#[test]
fn arriving_continuing_members_do_not_keep_an_unreadable_row() {
    let (_root, store) = rig("arrival-corrupt-row", SEED);
    receive(
        &store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([null]),
        ),
    );
    reviews(&store, false, false);
    let before = snapshot(&store);
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET envelope=x'00' WHERE name=?1",
                [NAME],
            )
        })
        .unwrap();
    receive(
        &store,
        PEER,
        2,
        with_members(
            item(ITEM, PEER, 2, b"sample", false),
            &anchor(),
            json!([null]),
        ),
    );
    let after = snapshot(&store);
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(after.revision, 1);
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
    assert!(store
        .read_audit(None)
        .unwrap()
        .iter()
        .any(|row| row.op == "sync_repair"));
}

#[test]
fn arriving_concurrent_values_stay_distinct_and_a_choice_renews_only_an_unproven_row() {
    for unproven in [false, true] {
        let (_root, store) = rig("arrival-choose", SEED + u8::from(unproven));
        receive(
            &store,
            PEER,
            1,
            with_members(
                item(ITEM, PEER, 1, b"first", false),
                &anchor(),
                json!([ADDED]),
            ),
        );
        reviews(&store, false, false);
        if unproven {
            receive(&store, PEER, 2, item(ITEM, PEER, 2, b"first", false));
        }
        let before = snapshot(&store);
        assert_eq!(before.unproven, unproven);
        receive(
            &store,
            OTHER,
            1,
            with_members(
                item(CHOICE, OTHER, 1, b"alternate", false),
                &anchor(),
                json!([ADDED]),
            ),
        );
        assert_eq!(snapshot(&store), before);
        let pick = SyncResolve {
            id: format!("secret:{NAME}"),
            keep: CHOICE.into(),
            candidates: Some(vec![
                SyncResolveCandidate {
                    item_id: ITEM.into(),
                    version: if unproven { 2 } else { 1 },
                },
                SyncResolveCandidate {
                    item_id: CHOICE.into(),
                    version: 1,
                },
            ]),
        };
        store.resolve_sync_candidate(&pick, "operator").unwrap();
        let after = snapshot(&store);
        assert!(!after.unproven);
        let published = owned_item(&store, OWN);
        assert_eq!(
            published["value"]["rule_ids"],
            json!([(!unproven).then_some(ADDED)])
        );
        let lineage = after.lineage.as_deref().unwrap();
        assert_eq!(published["value"]["lineage"], lineage);
        assert_eq!(published["item_id"], after.held.0);
        if unproven {
            assert_ne!(before.incarnation, after.incarnation);
            assert_ne!(lineage, anchor());
            assert!(crate::federation::is_lower_hex_16_bytes(lineage));
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
        } else {
            assert_eq!(before.incarnation, after.incarnation);
            assert_eq!(lineage, anchor());
            assert_eq!(after.revision, 2);
            assert_eq!(use_at(&store, "a.test"), "released");
        }
    }
}

#[test]
fn arriving_handover_copy_can_prove_the_row_without_ending_its_permission() {
    let (_root, store) = rig("arrival-handover-copy", SEED);
    receive(
        &store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([null]),
        ),
    );
    reviews(&store, false, false);
    receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
    let before = snapshot(&store);
    assert!(before.unproven);
    receipt(&store, &before.incarnation);
    let mut copy = with_members(
        item(CHOICE, OTHER, 1, b"sample", false),
        &anchor(),
        json!([null]),
    );
    copy["from"] = json!({"owner":PEER,"item_id":ITEM,"version":2});
    let mut list = wire(1, &[copy]);
    list["notes"] = json!([{"owner":PEER,"item_id":ITEM,"version":2,"handover":true}]);
    apply_list(&store, OTHER, 1, &list);
    let after = snapshot(&store);
    assert_eq!(
        after,
        Snapshot {
            unproven: false,
            held: (CHOICE.into(), 1),
            backing: CHOICE.into(),
            ..before
        }
    );
    assert_eq!(use_at(&store, "a.test"), "released");
    assert_eq!(
        count(&store, "SELECT expires_at_ms FROM secret_release_receipts"),
        999999
    );
    assert_eq!(count(&store, "SELECT count(*) FROM sync_owned_items"), 0);
}

#[test]
fn making_a_handover_locally_renews_an_unproven_row_before_it_is_published() {
    let (_root, store) = rig("arrival-handover-renew", SEED);
    receive(
        &store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([ADDED]),
        ),
    );
    reviews(&store, false, false);
    receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
    let before = snapshot(&store);
    assert!(before.unproven);
    let mut list = wire(3, &[]);
    list["abandon_id"] = NEW_LINEAGE.into();
    let bytes = serde_json::to_vec(&list).unwrap();
    let (outcome, _) = store
        .fenced_write(|tx| {
            let mut copy = |tx: &Transaction<'_>,
                            retained: &[apply::Retained],
                            prior: Option<&apply::Retained>,
                            continued: &BTreeSet<String>| {
                super::super::handover::copy_live(tx, &store.key, retained, prior, continued)
            };
            store.apply_verified_sync_list_tx(tx, &listen(PEER, 3), &bytes, Some(&mut copy))
        })
        .unwrap();
    assert_eq!(outcome, SyncApplyOutcome::Applied);
    let after = snapshot(&store);
    assert_ne!(after.incarnation, before.incarnation);
    assert!(!after.unproven);
    let lineage = after.lineage.as_deref().unwrap();
    assert_ne!(lineage, anchor());
    assert!(crate::federation::is_lower_hex_16_bytes(lineage));
    let published = owned_item(&store, OWN);
    assert_eq!(published["value"]["lineage"], lineage);
    assert_eq!(published["value"]["rule_ids"], json!([null]));
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
}

#[test]
fn handover_of_an_unreadable_list_renews_only_an_unproven_row() {
    for unproven in [false, true] {
        let (_root, store) = rig("arrival-unreadable-handover", SEED + u8::from(unproven));
        receive(
            &store,
            PEER,
            1,
            with_members(
                item(ITEM, PEER, 1, b"sample", false),
                &anchor(),
                json!([null]),
            ),
        );
        reviews(&store, false, false);
        if unproven {
            receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
        }
        let before = snapshot(&store);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_retained_lists SET envelope=x'00' WHERE fingerprint=?1",
                    [PEER],
                )
            })
            .unwrap();
        let mut list = wire(3, &[]);
        list["abandon_id"] = NEW_LINEAGE.into();
        let bytes = serde_json::to_vec(&list).unwrap();
        let (outcome, _) = store
            .fenced_write(|tx| {
                let mut copy = |tx: &Transaction<'_>,
                                retained: &[apply::Retained],
                                prior: Option<&apply::Retained>,
                                continued: &BTreeSet<String>| {
                    super::super::handover::copy_live(tx, &store.key, retained, prior, continued)
                };
                store.apply_verified_sync_list_tx(tx, &listen(PEER, 3), &bytes, Some(&mut copy))
            })
            .unwrap();
        assert_eq!(outcome, SyncApplyOutcome::Applied);
        let after = snapshot(&store);
        let published = owned_item(&store, OWN);
        assert_eq!(
            published["value"]["lineage"].as_str(),
            after.lineage.as_deref()
        );
        assert_eq!(published["value"]["rule_ids"], json!([null]));
        assert_eq!(after.revision, 1);
        if unproven {
            assert_ne!(after.incarnation, before.incarnation);
            assert_ne!(after.lineage, before.lineage);
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
        } else {
            assert_eq!(after.incarnation, before.incarnation);
            assert_eq!(after.lineage, before.lineage);
            assert_eq!(use_at(&store, "a.test"), "released");
        }
    }
}

#[test]
fn rejoining_keeps_local_reviews_but_never_publishes_an_unproven_old_lineage() {
    for unproven in [false, true] {
        let (_root, store) = rig("arrival-rejoin", SEED + u8::from(unproven));
        receive(
            &store,
            PEER,
            1,
            with_members(
                item(ITEM, PEER, 1, b"sample", false),
                &anchor(),
                json!([ADDED]),
            ),
        );
        reviews(&store, false, false);
        if unproven {
            receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
        }
        let before = snapshot(&store);
        let rule = local_rules(&store).pop().unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        // The restored computer was waiting for a peer to hand the item back.
        // The row is still here, but the item is no longer available to copy.
        store
            .fenced_write(|tx| {
                tx.execute("UPDATE sync_state SET fingerprint=?1", [OWN])?;
                tx.execute("DELETE FROM sync_retained_lists", [])?;
                tx.execute(
                    "INSERT INTO sync_retired_items VALUES (?1,?2)",
                    params![ITEM, if unproven { 2 } else { 1 }],
                )?;
                tx.execute(
                    "INSERT INTO sync_held_rows VALUES ('secret',?1,?2,'pair')",
                    params![NAME, PEER],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.settle_sync_identity(OTHER, OTHER, || true).unwrap());
        let after = snapshot(&store);
        assert_eq!(after.incarnation, before.incarnation);
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.unproven, unproven);
        assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
        let expected_rule = (rule.0.clone(), if unproven { None } else { rule.1 });
        assert_eq!(local_rules(&store), [expected_rule]);
        store
            .fenced_write(|tx| {
                let items = live::live_owned_items(tx, &|_, _| false)?;
                let [item] = items.as_slice() else {
                    panic!("expected one owned item")
                };
                let (bytes, decoded) = item.open(&store.key).unwrap();
                let mut published = apply::Item::own(
                    item.id.clone(),
                    OTHER.into(),
                    item.name.clone(),
                    (item.version, item.created_at_ms),
                    item.from.clone(),
                    serde_json::from_slice(&bytes).unwrap(),
                );
                let projection = secret_members::project(&mut published, &decoded, true);
                if unproven {
                    assert!(matches!(projection, secret_members::Projection::Enriched));
                    assert_eq!(published.value["lineage"], format!("{}@1", item.id));
                    assert_ne!(published.value["lineage"], anchor());
                    assert_eq!(published.value["rule_ids"], json!([null]));
                    secret_members::persist_projection(tx, &store.key, &published)?;
                    store.sync_materialize_tx(tx, &[], OTHER, None, now_ms())?;
                } else {
                    assert!(matches!(projection, secret_members::Projection::Unchanged));
                    assert_eq!(published.value["lineage"], anchor());
                    assert_eq!(published.value["rule_ids"], json!([ADDED]));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(after, snapshot(&store));
        assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
    }
}

fn own_equal_value(store: &EncryptedStore, wire: &Value) -> String {
    let bytes = serde_json::to_vec(&wire["value"]).unwrap();
    store
        .fenced_write(|tx| {
            insert_owned_item_tx(tx, &store.key, SyncName::Secret(NAME), 20, None, &bytes)
        })
        .unwrap()
}

#[test]
fn handover_reusing_an_equal_owned_item_does_not_prove_or_renew_the_row() {
    let (_root, store) = rig("arrival-handover-equal-owned", SEED);
    let first = with_members(
        item(ITEM, PEER, 1, b"sample", false),
        &anchor(),
        json!([null]),
    );
    receive(&store, PEER, 1, first.clone());
    reviews(&store, false, false);
    let owned = own_equal_value(&store, &first);
    receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
    let before = snapshot(&store);
    assert!(before.unproven);
    assert_eq!(before.backing, ITEM);
    let mut list = wire(3, &[]);
    list["abandon_id"] = NEW_LINEAGE.into();
    let bytes = serde_json::to_vec(&list).unwrap();
    let (outcome, _) = store
        .fenced_write(|tx| {
            let mut copy = |tx: &Transaction<'_>,
                            retained: &[apply::Retained],
                            prior: Option<&apply::Retained>,
                            continued: &BTreeSet<String>| {
                super::super::handover::copy_live(tx, &store.key, retained, prior, continued)
            };
            store.apply_verified_sync_list_tx(tx, &listen(PEER, 3), &bytes, Some(&mut copy))
        })
        .unwrap();
    assert_eq!(outcome, SyncApplyOutcome::Applied);
    assert_eq!(
        snapshot(&store),
        Snapshot {
            backing: owned.clone(),
            ..before
        }
    );
    assert_eq!(owned_item(&store, OWN)["item_id"], owned);
    assert_eq!(count(&store, "SELECT count(*) FROM sync_retired_items"), 0);
    assert_eq!(use_at(&store, "a.test"), "released");
}

#[test]
fn rejoining_copies_the_owned_item_without_passing_on_an_unproven_rows_identity() {
    for unproven in [false, true] {
        let (_root, store) = rig("arrival-rejoin-owned", SEED + u8::from(unproven));
        let first = with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([ADDED]),
        );
        receive(&store, PEER, 1, first.clone());
        reviews(&store, false, false);
        let owned = own_equal_value(&store, &first);
        if unproven {
            receive(&store, PEER, 2, item(ITEM, PEER, 2, b"sample", false));
        }
        let before = snapshot(&store);
        assert_eq!(before.unproven, unproven);
        let originals = local_rules(&store);
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        store
            .fenced_write(|tx| {
                associate_backing_tx(tx, SyncName::Secret(NAME), &owned)?;
                tx.execute("UPDATE sync_state SET fingerprint=?1", [OWN])?;
                tx.execute("DELETE FROM sync_retained_lists", [])?;
                Ok(())
            })
            .unwrap();
        assert!(store.settle_sync_identity(OTHER, OTHER, || true).unwrap());
        let after = snapshot(&store);
        assert_eq!(after.incarnation, before.incarnation);
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.unproven, unproven);
        assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
        let published = owned_item(&store, OTHER);
        assert_ne!(published["item_id"], owned);
        assert_eq!(published["item_id"], after.held.0);
        assert_eq!(local_rules(&store)[0].0, originals[0].0);
        if unproven {
            assert!(after.lineage.is_none());
            assert!(local_rules(&store)[0].1.is_none());
            assert!(published["value"].get("lineage").is_none());
            assert!(published["value"].get("rule_ids").is_none());
        } else {
            assert_eq!(after.lineage, before.lineage);
            assert_eq!(local_rules(&store), originals);
            assert_eq!(published["value"]["lineage"], anchor());
            assert_eq!(published["value"]["rule_ids"], json!([ADDED]));
        }
    }
}
