use super::*;
use crate::agent_secret::{self, SecretMaterial};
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
