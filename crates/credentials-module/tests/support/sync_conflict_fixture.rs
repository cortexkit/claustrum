use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
use credentials_core::store::{EncryptedStore, SyncApplyOutcome, SyncReadContext};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(super) const KEY_ID: &str = "apikey:sync-listing";
pub(super) const SECRET_NAME: &str = "sync-listing-secret";
pub(super) const FIRST_MS: i64 = 1_700_000_000_000;
pub(super) const SECOND_MS: i64 = FIRST_MS + 1000;
pub(super) const THIRD_MS: i64 = SECOND_MS + 1000;
const FIRST_OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_OWNER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(super) const THIRD_OWNER: &str = "dddddddddddddddddddddddddddddddd";
pub(super) const THIRD_ITEM: &str = "55555555555555555555555555555555";
const KEY_ITEMS: [&str; 3] = [
    "11111111111111111111111111111111",
    "22222222222222222222222222222222",
    THIRD_ITEM,
];
const SECRET_ITEMS: [&str; 2] = [
    "33333333333333333333333333333333",
    "44444444444444444444444444444444",
];
const KEY_VALUES: [&[u8]; 3] = [
    b"fixture-key-first-canary",
    b"fixture-key-second-canary",
    b"fixture-key-third-canary",
];
const SECRET_VALUES: [&[u8]; 2] = [
    b"fixture-secret-first-canary",
    b"fixture-secret-second-canary",
];

pub(super) fn apply_copy(store: &EncryptedStore, copy: usize) {
    apply_copy_generation(store, KEY_ID, copy, 1);
}

pub(super) fn apply_copy_generation(
    store: &EncryptedStore,
    key_id: &str,
    copy: usize,
    generation: u64,
) {
    let owner = [FIRST_OWNER, SECOND_OWNER, THIRD_OWNER][copy];
    let created_at_ms = [FIRST_MS, SECOND_MS, THIRD_MS][copy];
    let payload = if generation == 1 {
        KEY_VALUES[copy]
    } else {
        KEY_VALUES[2]
    };
    let mut items = vec![json!({"item_id":KEY_ITEMS[copy], "owner":owner,
        "name":{"domain":"credential","id":key_id}, "version":generation,"created_at_ms":created_at_ms,
        "value":{"kind":"api_key","payload":STANDARD.encode(payload),"provider_ids":[]}
    })];
    if key_id != KEY_ID {
        items[0]["value"]["categories"] = json!(["custom"]);
    }
    if let Some(value) = SECRET_VALUES.get(copy) {
        let material = SecretMaterial::ApiKey(value.to_vec().into());
        let frame = deposit_plaintext(&material);
        items.push(json!({"item_id":SECRET_ITEMS[copy], "owner":owner,
            "name":{"domain":"secret","id":SECRET_NAME}, "version":1,"created_at_ms":created_at_ms,
            "value":{"kind":"agent_api_key","scope":{"host":"x.test","path_prefix":"/demo","location":"authorization_bearer"},
                "material":STANDARD.encode(frame.expose())}
        }));
    }
    let list = json!({
        "kind":"list", "generation":generation.to_string(), "items":items, "notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    });
    assert_eq!(
        store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: owner,
                    stream_key: "fixture",
                    writer_box: owner,
                    own_box: "cccccccccccccccccccccccccccccccc",
                    generation,
                },
                &serde_json::to_vec(&list).unwrap()
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

/// The owner of the first copy, updated to a later version, changes both values in a way
/// that this build can't read. Call it after `apply_copy(store, 0)`.
pub(super) fn apply_later_version(store: &EncryptedStore) {
    let item = |id: &str, domain: &str, name: &str, value: Value| {
        json!({"item_id":id,"owner":FIRST_OWNER,"name":{"domain":domain,"id":name},"version":2,
            "created_at_ms":FIRST_MS,"value":value})
    };
    let list = json!({
        "kind":"list","generation":"2","notes":[],
        "items":[
            item(KEY_ITEMS[0], "credential", KEY_ID, json!({"kind":"api_key",
                "payload":STANDARD.encode(KEY_VALUES[2]),"provider_ids":[],"later_setting":"on"})),
            item(SECRET_ITEMS[0], "secret", SECRET_NAME, json!({"later_shape":STANDARD.encode(SECRET_VALUES[1])})),
        ],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    });
    let ctx = SyncReadContext {
        fingerprint: FIRST_OWNER,
        stream_key: "fixture",
        writer_box: FIRST_OWNER,
        own_box: "cccccccccccccccccccccccccccccccc",
        generation: 2,
    };
    assert_eq!(
        store
            .apply_verified_sync_list(&ctx, &serde_json::to_vec(&list).unwrap())
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

pub(super) fn expected_conflict(secret: bool) -> Value {
    let ids = if secret {
        &SECRET_ITEMS[..]
    } else {
        &KEY_ITEMS[..2]
    };
    json!({"candidates":[
        {"item_id":ids[0],"version":1,"owner":FIRST_OWNER,"created_at_ms":FIRST_MS,"in_use":true},
        {"item_id":ids[1],"version":1,"owner":SECOND_OWNER,"created_at_ms":SECOND_MS}
    ]})
}

pub(super) fn assert_no_material(output: &str) {
    for canary in KEY_VALUES.into_iter().chain(SECRET_VALUES) {
        assert!(
            !output.contains(std::str::from_utf8(canary).unwrap()),
            "value leaked"
        );
        assert!(
            !output.contains(&STANDARD.encode(canary)),
            "encoded value leaked"
        );
        assert!(
            !output.contains(&format!("{:x}", Sha256::digest(canary))),
            "value digest leaked"
        );
        assert!(
            !output.contains(&STANDARD.encode(Sha256::digest(canary))),
            "encoded value digest leaked"
        );
    }
    for field in [
        "\"payload\"",
        "\"material\"",
        "\"value\"",
        "\"digest\"",
        "\"value_digest\"",
    ] {
        assert!(!output.contains(field), "unexpected field {field}");
    }
}
