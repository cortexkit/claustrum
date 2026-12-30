use super::*;
use crate::agent_secret::{self, SecretMaterial};
use crate::store::taxonomy_tests::rig;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;

const ITEM: &str = "11223344556677889900aabbccddeeff";
const LINEAGE: &str = "0123456789abcdef0123456789abcdef";
const ADDED: &str = "abcdef0123456789abcdef0123456789";

fn value() -> Value {
    let material = SecretMaterial::ApiKey(b"sample".to_vec().into());
    json!({
        "kind": "agent_api_key",
        "scope": {
            "location": "authorization_bearer",
            "rules": [{"host": "example.com", "path_prefix": ""}, {"host": "example.org", "path_prefix": "/ops"}]
        },
        "material": STANDARD.encode(agent_secret::deposit_plaintext(&material).expose()),
    })
}

fn decode(value: &Value) -> live::SyncValue {
    live::decode_value(
        &apply::ItemName {
            domain: Domain::Secret,
            id: "sample".into(),
        },
        value,
    )
}

#[test]
fn secret_members_validate_as_a_pair_and_do_not_change_content_equality() {
    let without = value();
    let mut with = without.clone();
    with["lineage"] = json!(LINEAGE);
    with["rule_ids"] = json!([null, ADDED]);
    let plain = decode(&without);
    let decoded = decode(&with);
    assert!(matches!(&decoded, live::SyncValue::Secret(_, _, Some(m))
        if m.lineage == LINEAGE && m.rule_ids == [None, Some(ADDED.into())]));
    assert!(plain.equal_group(&decoded));
    assert!(decoded.same_version_value(&plain));
    let mut other = with.clone();
    other["lineage"] = json!(format!("{ITEM}@3"));
    other["rule_ids"] = json!([ADDED, null]);
    assert!(decoded.same_version_value(&decode(&other)));

    for (field, invalid) in [
        ("lineage", Value::Null),
        ("lineage", json!(LINEAGE.to_uppercase())),
        ("lineage", json!(format!("{ITEM}@01"))),
        ("lineage", json!(format!("{ITEM}@0"))),
        ("lineage", json!(format!("{ITEM}@{}", MAX_ITEM_VERSION + 1))),
        ("rule_ids", Value::Null),
        ("rule_ids", json!([null])),
        ("rule_ids", json!([null, null, null])),
        ("rule_ids", json!([ADDED, ADDED])),
        ("rule_ids", json!([null, 42])),
        ("rule_ids", json!([null, ADDED.to_uppercase()])),
    ] {
        let mut malformed = with.clone();
        malformed[field] = invalid;
        assert!(decode(&malformed).is_waiting(), "{field}");
    }
    for field in ["lineage", "rule_ids"] {
        let mut partial = with.clone();
        partial.as_object_mut().unwrap().remove(field);
        assert!(decode(&partial).is_waiting(), "{field}");
    }
}

fn store_website(store: &EncryptedStore, material: &SecretMaterial) -> String {
    let live::SyncValue::Secret(scope, _, None) = decode(&value()) else {
        panic!("expected a legacy website key");
    };
    store
        .fenced_write(|tx| {
            store.insert_prepared_secret_tx(
                tx,
                "sample",
                &scope,
                material,
                false,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap()
}

#[test]
fn projecting_an_owned_item_does_not_give_its_lineage_to_another_value() {
    let (_root, store) = rig("secret-projection-other-value", 49);
    let material = SecretMaterial::ApiKey(b"different".to_vec().into());
    let incarnation = store_website(&store, &material);
    store.fenced_write(|tx| {
        let name = SyncName::Secret("sample");
        let value = value();
        let id = insert_owned_item_tx(tx, &store.key, name, 1, None,
            &serde_json::to_vec(&value).unwrap())?;
        let mut item = Item::own(id.clone(), ITEM.into(), ItemName::of(tx, name)?, (1, 1), None, value);
        // The legacy migration may remember an owned item by name without checking the value.
        hold(tx, &incarnation, &id, 1, None)?;
        let decoded = item.decode();
        assert!(matches!(project(&mut item, &decoded, true), Projection::Enriched));
        persist_projection(tx, &store.key, &item)?;

        let lineage: Option<String> = tx.query_row(
            "SELECT lineage FROM agent_secrets WHERE incarnation = ?1", [&incarnation], |r| r.get(0),
        )?;
        assert_eq!(lineage, None);
        let envelope: Vec<u8> = tx.query_row(
            "SELECT envelope FROM sync_owned_items WHERE item_id = ?1", [&id], |r| r.get(0),
        )?;
        let (_, enriched) = live::open_owned_value(&store.key, &id, &ItemName::of(tx, name)?, 1, &envelope).unwrap();
        assert!(matches!(enriched, live::SyncValue::Secret(_, _, Some(m)) if m.lineage == format!("{id}@1")));
        Ok(())
    }).unwrap();
}

#[test]
fn recording_owned_backing_does_not_move_an_unproven_rows_held_version() {
    let (_root, store) = rig("secret-backing-unproven", 49);
    let material = SecretMaterial::ApiKey(b"sample".to_vec().into());
    let incarnation = store_website(&store, &material);
    store
        .fenced_write(|tx| {
            let name = SyncName::Secret("sample");
            hold(tx, &incarnation, ITEM, 7, None)?;
            // An equal item from a legacy peer can leave the row serving its old version
            // without proof that the old permissions still apply to the current item.
            tx.execute(
                "UPDATE agent_secrets SET unproven=1 WHERE incarnation=?1",
                [&incarnation],
            )?;
            let id = insert_owned_item_tx(
                tx,
                &store.key,
                name,
                1,
                None,
                &serde_json::to_vec(&value()).unwrap(),
            )?;
            associate_backing_tx(tx, name, &id)?;
            record_owned_backing(tx, name)?;

            let held: (String, i64, bool) = tx.query_row(
            "SELECT held_item, held_version, unproven FROM agent_secrets WHERE incarnation = ?1",
            [&incarnation], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
            assert_eq!(held, (ITEM.into(), 7, true));
            Ok(())
        })
        .unwrap();
}
