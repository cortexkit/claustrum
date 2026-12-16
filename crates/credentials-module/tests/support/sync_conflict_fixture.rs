use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
use credentials_core::store::{EncryptedStore, SyncApplyOutcome, SyncReadContext};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(super) const KEY_ID: &str = "apikey:sync-listing";
pub(super) const SECRET_NAME: &str = "sync-listing-secret";
pub(super) const FIRST_MS: i64 = 1_700_000_000_000;
pub(super) const SECOND_MS: i64 = FIRST_MS + 1000;
const FIRST_OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_OWNER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const KEY_ITEMS: [&str; 2] = [
    "11111111111111111111111111111111",
    "22222222222222222222222222222222",
];
const SECRET_ITEMS: [&str; 2] = [
    "33333333333333333333333333333333",
    "44444444444444444444444444444444",
];
const KEY_VALUES: [&[u8]; 2] = [b"fixture-key-first-canary", b"fixture-key-second-canary"];
const SECRET_VALUES: [&[u8]; 2] = [
    b"fixture-secret-first-canary",
    b"fixture-secret-second-canary",
];

pub(super) fn apply_copy(store: &EncryptedStore, copy: usize) {
    let owner = [FIRST_OWNER, SECOND_OWNER][copy];
    let created_at_ms = [FIRST_MS, SECOND_MS][copy];
    let material = SecretMaterial::ApiKey(SECRET_VALUES[copy].to_vec().into());
    let frame = deposit_plaintext(&material);
    let list = json!({
        "kind":"list", "generation":"1", "items":[
            {"item_id":KEY_ITEMS[copy], "owner":owner, "name":{"domain":"credential","id":KEY_ID},
             "version":1,"created_at_ms":created_at_ms,
             "value":{"kind":"api_key","payload":STANDARD.encode(KEY_VALUES[copy]),"provider_ids":[]}},
            {"item_id":SECRET_ITEMS[copy], "owner":owner, "name":{"domain":"secret","id":SECRET_NAME},
             "version":1,"created_at_ms":created_at_ms,
             "value":{"kind":"agent_api_key","scope":{"host":"x.test","path_prefix":"/demo","location":"authorization_bearer"},
                      "material":STANDARD.encode(frame.expose())}}
        ], "notes":[], "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    });
    assert_eq!(
        store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: owner,
                    stream_key: "fixture",
                    writer_box: owner,
                    own_box: "cccccccccccccccccccccccccccccccc",
                    generation: 1,
                },
                &serde_json::to_vec(&list).unwrap()
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

pub(super) fn expected_conflict(secret: bool) -> Value {
    let ids = if secret { SECRET_ITEMS } else { KEY_ITEMS };
    json!({"candidates":[
        {"item_id":ids[0],"owner":FIRST_OWNER,"created_at_ms":FIRST_MS,"in_use":true},
        {"item_id":ids[1],"owner":SECOND_OWNER,"created_at_ms":SECOND_MS}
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
