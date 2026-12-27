//! Canonical statement codec for deleting another computer's synced local-program password.
//!
//! `ck-secret-delete-statement/v3` names the target computer by its listed
//! `fed-computer:` id and names every reviewed sync item. It never carries a local
//! row incarnation, a computer display name, secret material or an asking member:
//! those would either identify a different local record or let a caller label stand
//! in for a verified computer id.
use crate::agent_secret::{validate_name, SecretError, MAX_SECRET_JSON_INTEGER};
use serde::{Deserialize, Serialize};

/// Statement tag for deleting one computer's local-program password everywhere.
pub const DELETE_STATEMENT_V3: &str = "ck-secret-delete-statement/v3";

const FED_COMPUTER_PREFIX: &str = "fed-computer:";
const LOCAL_PROGRAM_KIND: &str = "local_program";

/// One reviewed sync item in a v3 delete statement: its sync item id and version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteStatementV3Item {
    pub item_id: String,
    pub version: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireSecretV3 {
    computer: String,
    kind: String,
    name: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireStatementV3 {
    all_computers: bool,
    items: Vec<DeleteStatementV3Item>,
    member_id: String,
    request_expires_at_ms: i64,
    request_id: String,
    secret: WireSecretV3,
    v: String,
}

/// A validated v3 delete statement. Construction and decoding both go through the
/// same field and item checks, so a `DeleteStatementV3` always re-encodes to the
/// canonical bytes its holder signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteStatementV3 {
    request_id: String,
    member_id: String,
    name: String,
    computer: String,
    items: Vec<DeleteStatementV3Item>,
    request_expires_at_ms: i64,
}

impl DeleteStatementV3 {
    /// Build a v3 statement, sorting `items` by ascending byte order of `item_id`
    /// before checking that the set is complete, unique and within sync limits.
    pub fn new(
        request_id: &str,
        member_id: &str,
        name: &str,
        computer: &str,
        items: &[DeleteStatementV3Item],
        request_expires_at_ms: i64,
    ) -> Result<Self, SecretError> {
        validate_name(name)?;
        if !valid_request_id(request_id)
            || !is_fed_computer_id(member_id)
            || !is_fed_computer_id(computer)
            || !(0..=MAX_SECRET_JSON_INTEGER as i64).contains(&request_expires_at_ms)
        {
            return Err(SecretError::InvalidParams);
        }
        let mut sorted = items.to_vec();
        sorted.sort_by(|a, b| a.item_id.as_bytes().cmp(b.item_id.as_bytes()));
        if !valid_sorted_items(&sorted) {
            return Err(SecretError::InvalidParams);
        }
        Ok(Self {
            request_id: request_id.to_owned(),
            member_id: member_id.to_owned(),
            name: name.to_owned(),
            computer: computer.to_owned(),
            items: sorted,
            request_expires_at_ms,
        })
    }

    /// Strictly decode canonical v3 statement bytes.
    ///
    /// Typed struct deserialization rejects unknown and duplicate members at every
    /// nesting level; comparing the re-encoded canonical bytes with the input also
    /// rejects unsorted keys, whitespace, non-canonical escapes and number spellings.
    /// Statement expiry against a clock is a separate check for the caller.
    pub fn decode(bytes: &[u8]) -> Result<Self, SecretError> {
        let invalid = SecretError::ApprovalInvalid;
        let wire: WireStatementV3 = serde_json::from_slice(bytes).map_err(|_| invalid)?;
        if wire.v != DELETE_STATEMENT_V3
            || !wire.all_computers
            || wire.secret.kind != LOCAL_PROGRAM_KIND
            || validate_name(&wire.secret.name).is_err()
            || !is_fed_computer_id(&wire.secret.computer)
            || !is_fed_computer_id(&wire.member_id)
            || !valid_request_id(&wire.request_id)
            || !(0..=MAX_SECRET_JSON_INTEGER as i64).contains(&wire.request_expires_at_ms)
            || !valid_sorted_items(&wire.items)
        {
            return Err(invalid);
        }
        let statement = Self {
            request_id: wire.request_id,
            member_id: wire.member_id,
            name: wire.secret.name,
            computer: wire.secret.computer,
            items: wire.items,
            request_expires_at_ms: wire.request_expires_at_ms,
        };
        if statement.canonical_bytes()? != bytes {
            return Err(invalid);
        }
        Ok(statement)
    }

    /// The exact canonical JSON bytes that are hashed and signed.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SecretError> {
        let wire = WireStatementV3 {
            all_computers: true,
            items: self.items.clone(),
            member_id: self.member_id.clone(),
            request_expires_at_ms: self.request_expires_at_ms,
            request_id: self.request_id.clone(),
            secret: WireSecretV3 {
                computer: self.computer.clone(),
                kind: LOCAL_PROGRAM_KIND.to_owned(),
                name: self.name.clone(),
            },
            v: DELETE_STATEMENT_V3.to_owned(),
        };
        let mut value = serde_json::to_value(wire).map_err(|_| SecretError::ApprovalInvalid)?;
        // Explicit sorting keeps canonical order even if map insertion order is preserved.
        value.sort_all_objects();
        serde_json::to_vec(&value).map_err(|_| SecretError::ApprovalInvalid)
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn member_id(&self) -> &str {
        &self.member_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn computer(&self) -> &str {
        &self.computer
    }

    pub fn items(&self) -> &[DeleteStatementV3Item] {
        &self.items
    }

    pub fn request_expires_at_ms(&self) -> i64 {
        self.request_expires_at_ms
    }
}

fn is_lower_hex_32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_fed_computer_id(value: &str) -> bool {
    value
        .strip_prefix(FED_COMPUTER_PREFIX)
        .is_some_and(is_lower_hex_32)
}

fn valid_request_id(value: &str) -> bool {
    value.len() == 26
        && value.as_bytes()[0] <= b'7'
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

/// Already-sorted form of the reviewed-set rule: 1–256 unique 32-lowercase-hex item
/// ids in strictly increasing byte order, versions 1 through 2^53 - 1.
fn valid_sorted_items(items: &[DeleteStatementV3Item]) -> bool {
    (1..=256).contains(&items.len())
        && items.iter().all(|item| {
            is_lower_hex_32(&item.item_id) && (1..=MAX_SECRET_JSON_INTEGER).contains(&item.version)
        })
        && items
            .windows(2)
            .all(|pair| pair[0].item_id.as_bytes() < pair[1].item_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_secret::{
        delete_statement, use_statement_mode, ApprovalEnvelope, ApprovalItem, UseStatementMode,
        SYNC_DELETE_STATEMENT_TAG, USE_ENVELOPE_TAG, USE_STATEMENT_V3,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    const REQUEST_ID: &str = "01HF7YAT000000000000000001";
    const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
    const COMPUTER: &str = "fed-computer:33333333333333333333333333333333";
    const NAME: &str = "sudo";
    const EXPIRY: i64 = 1_700_000_600_000;
    const INCARNATION: &str = "00000000000000000000000000000149";
    const FINGERPRINT: &str = "4444444444444444444444444444444444444444444444444444444444444444";

    fn item(item_id: &str, version: u64) -> DeleteStatementV3Item {
        DeleteStatementV3Item {
            item_id: item_id.to_owned(),
            version,
        }
    }

    fn items() -> Vec<DeleteStatementV3Item> {
        vec![
            item("000000000000000000000000000000b2", 7),
            item("000000000000000000000000000000a1", 3),
        ]
    }

    fn statement() -> DeleteStatementV3 {
        DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &items(), EXPIRY).unwrap()
    }

    fn canonical_bytes() -> Vec<u8> {
        statement().canonical_bytes().unwrap()
    }

    fn statement_value() -> Value {
        serde_json::from_slice(&canonical_bytes()).unwrap()
    }

    fn canonical_value_bytes(mut value: Value) -> Vec<u8> {
        value.sort_all_objects();
        serde_json::to_vec(&value).unwrap()
    }

    fn assert_decode_refuses(value: &Value) {
        let bytes = canonical_value_bytes(value.clone());
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            &parsed, value,
            "test input must be canonical JSON so refusal comes from field checks"
        );
        assert_eq!(
            DeleteStatementV3::decode(&bytes),
            Err(SecretError::ApprovalInvalid)
        );
    }

    #[test]
    fn v3_statement_matches_exact_canonical_shape_and_round_trips() {
        let statement = statement();
        let expected = br#"{"all_computers":true,"items":[{"item_id":"000000000000000000000000000000a1","version":3},{"item_id":"000000000000000000000000000000b2","version":7}],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","secret":{"computer":"fed-computer:33333333333333333333333333333333","kind":"local_program","name":"sudo"},"v":"ck-secret-delete-statement/v3"}"#;
        let bytes = statement.canonical_bytes().unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(statement.request_id(), REQUEST_ID);
        assert_eq!(statement.member_id(), MEMBER);
        assert_eq!(statement.name(), NAME);
        assert_eq!(statement.computer(), COMPUTER);
        assert_eq!(statement.request_expires_at_ms(), EXPIRY);
        assert_eq!(
            statement.items(),
            &[
                item("000000000000000000000000000000a1", 3),
                item("000000000000000000000000000000b2", 7)
            ]
        );
        assert_eq!(DeleteStatementV3::decode(&bytes), Ok(statement));
        let object = statement_value();
        assert_eq!(
            object.as_object().unwrap().keys().collect::<Vec<_>>(),
            [
                "all_computers",
                "items",
                "member_id",
                "request_expires_at_ms",
                "request_id",
                "secret",
                "v"
            ]
        );
        assert_eq!(
            object["secret"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["computer", "kind", "name"]
        );
        assert_eq!(object["all_computers"], true);
        assert_eq!(object["secret"]["kind"], "local_program");
    }

    #[test]
    fn v3_builder_orders_items_by_ascending_item_id_bytes() {
        let a = item("000000000000000000000000000000c0", 1);
        let b = item("000000000000000000000000000000aa", 2);
        let c = item("0000000000000000000000000000000f", 3);
        let d = item("00000000000000000000000000000010", 4);
        let statement = DeleteStatementV3::new(
            REQUEST_ID,
            MEMBER,
            NAME,
            COMPUTER,
            &[a.clone(), b.clone(), c.clone(), d.clone()],
            EXPIRY,
        )
        .unwrap();
        assert_eq!(statement.items(), &[c, d, b, a]);
        assert_eq!(
            DeleteStatementV3::decode(&statement.canonical_bytes().unwrap()),
            Ok(statement)
        );
    }

    #[test]
    fn v3_builder_and_decoder_enforce_item_count_version_and_id_boundaries() {
        let many = |count: usize| -> Vec<DeleteStatementV3Item> {
            (0..count)
                .map(|i| DeleteStatementV3Item {
                    item_id: format!("{i:032x}"),
                    version: 1,
                })
                .collect()
        };
        for count in [1, 2, 255, 256] {
            let input = many(count);
            let built =
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &input, EXPIRY).unwrap();
            assert_eq!(built.items().len(), count);
            let bytes = built.canonical_bytes().unwrap();
            assert_eq!(DeleteStatementV3::decode(&bytes), Ok(built));
        }
        for count in [0, 257] {
            let input = many(count);
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &input, EXPIRY),
                Err(SecretError::InvalidParams)
            );
            let value = json!({
                "all_computers": true,
                "items": input.iter().map(|i| json!({"item_id": i.item_id, "version": i.version})).collect::<Vec<_>>(),
                "member_id": MEMBER,
                "request_expires_at_ms": EXPIRY,
                "request_id": REQUEST_ID,
                "secret": {"computer": COMPUTER, "kind": "local_program", "name": NAME},
                "v": DELETE_STATEMENT_V3,
            });
            assert_decode_refuses(&value);
        }

        for (version, ok) in [
            (0, false),
            (1, true),
            (MAX_SECRET_JSON_INTEGER - 1, true),
            (MAX_SECRET_JSON_INTEGER, true),
            (MAX_SECRET_JSON_INTEGER + 1, false),
        ] {
            let one = [item("000000000000000000000000000000a1", version)];
            let built = DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &one, EXPIRY);
            assert_eq!(built.is_ok(), ok, "version {version}");
            let mut value = statement_value();
            value["items"][0]["version"] = json!(version);
            if ok {
                let bytes = canonical_value_bytes(value);
                assert!(DeleteStatementV3::decode(&bytes).is_ok());
            } else {
                assert_decode_refuses(&value);
            }
        }

        for bad_id in [
            String::new(),
            "a".repeat(31),
            "a".repeat(33),
            "A".repeat(32),
            "g".repeat(32),
            "0".repeat(31) + "G",
            COMPUTER.to_owned(),
            "fed-computer:".to_owned() + &"a".repeat(32),
        ] {
            let bad = [DeleteStatementV3Item {
                item_id: bad_id.clone(),
                version: 1,
            }];
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &bad, EXPIRY),
                Err(SecretError::InvalidParams),
                "{bad_id:?}"
            );
            let mut value = statement_value();
            value["items"] = json!([{"item_id": bad_id, "version": 1}]);
            assert_decode_refuses(&value);
        }

        for pair in [
            [
                item("000000000000000000000000000000a1", 3),
                item("000000000000000000000000000000a1", 3),
            ],
            [
                item("000000000000000000000000000000a1", 3),
                item("000000000000000000000000000000a1", 4),
            ],
        ] {
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &pair, EXPIRY),
                Err(SecretError::InvalidParams)
            );
            for order in [pair.clone(), [pair[1].clone(), pair[0].clone()]] {
                let mut value = statement_value();
                value["items"] = json!(order
                    .iter()
                    .map(|i| json!({"item_id": i.item_id, "version": i.version}))
                    .collect::<Vec<_>>());
                assert_decode_refuses(&value);
            }
        }

        // Unsorted but otherwise valid items are refused by the decoder without sorting them.
        let mut unsorted = statement_value();
        unsorted["items"] = json!([
            {"item_id": item("0000000000000000000000000000000b", 1).item_id, "version": 1},
            {"item_id": item("0000000000000000000000000000000a", 1).item_id, "version": 1}
        ]);
        assert_decode_refuses(&unsorted);

        // Only item_id and version belong in an item.
        for extra in ["owner", "incarnation", "created_at_ms", "in_use", "extra"] {
            let mut value = statement_value();
            value["items"][0][extra] = json!("00000000000000000000000000000001");
            assert_decode_refuses(&value);
        }
        for missing in ["item_id", "version"] {
            let mut value = statement_value();
            value["items"][0].as_object_mut().unwrap().remove(missing);
            assert_decode_refuses(&value);
        }
    }

    #[test]
    fn v3_builder_refuses_bad_ids_expiry_and_names_preserving_name_limit_error() {
        for bad_request in [
            "",
            &REQUEST_ID[..25],
            "01HF7YAT0000000000000000011",
            "81HF7YAT000000000000000001",
            "01hf7yat000000000000000001",
            "01HF7YAT00000000000000000I",
            "01HF7YAT00000000000000000U",
        ] {
            assert_eq!(
                DeleteStatementV3::new(bad_request, MEMBER, NAME, COMPUTER, &items(), EXPIRY),
                Err(SecretError::InvalidParams),
                "{bad_request}"
            );
        }
        for good_request in ["0".repeat(26), "7".repeat(26)] {
            assert!(DeleteStatementV3::new(
                &good_request,
                MEMBER,
                NAME,
                COMPUTER,
                &items(),
                EXPIRY
            )
            .is_ok());
        }

        for bad_computer in [
            "",
            "fed-computer:",
            "33333333333333333333333333333333",
            "fed-computer:3333333333333333333333333333333",
            "fed-computer:333333333333333333333333333333333",
            "fed-computer:3333333333333333333333333333333A",
            "fed-computer:3333333333333333333333333333333G",
            "FED-COMPUTER:33333333333333333333333333333333",
        ] {
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, bad_computer, &items(), EXPIRY),
                Err(SecretError::InvalidParams),
                "{bad_computer}"
            );
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, bad_computer, NAME, COMPUTER, &items(), EXPIRY),
                Err(SecretError::InvalidParams),
                "member {bad_computer}"
            );
        }

        for expiry in [-1, MAX_SECRET_JSON_INTEGER as i64 + 1, i64::MAX, i64::MIN] {
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &items(), expiry),
                Err(SecretError::InvalidParams)
            );
        }
        for expiry in [0, 1, MAX_SECRET_JSON_INTEGER as i64] {
            assert!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, NAME, COMPUTER, &items(), expiry)
                    .is_ok()
            );
        }

        let max_name = "a".repeat(64);
        let max_name_statement =
            DeleteStatementV3::new(REQUEST_ID, MEMBER, &max_name, COMPUTER, &items(), EXPIRY)
                .unwrap();
        assert_eq!(max_name_statement.name(), max_name);
        assert_eq!(
            DeleteStatementV3::decode(&max_name_statement.canonical_bytes().unwrap()),
            Ok(max_name_statement)
        );
        assert_eq!(
            DeleteStatementV3::new(
                REQUEST_ID,
                MEMBER,
                &"a".repeat(65),
                COMPUTER,
                &items(),
                EXPIRY
            ),
            Err(SecretError::LimitExceeded)
        );
        for bad_name in [
            "",
            "-sudo",
            ".sudo",
            "sudo!",
            "sudo name",
            "süd",
            "sudo\u{200b}",
            "\u{200b}sudo",
            "sudo\u{ad}",
            "sudo\u{feff}",
            "sudo\u{202e}",
            "sudo\u{2060}",
            "sudo\n",
            "sudo\t",
            "sudo\0",
        ] {
            assert_eq!(
                DeleteStatementV3::new(REQUEST_ID, MEMBER, bad_name, COMPUTER, &items(), EXPIRY),
                Err(SecretError::InvalidParams),
                "{bad_name:?}"
            );
        }
    }

    #[test]
    fn v3_decoder_refuses_wrong_tag_all_computers_extra_and_missing_members() {
        for tag in [
            "ck-secret-delete-statement/v1",
            "ck-secret-delete-statement/v2",
            "ck-secret-delete-statement/v4",
            "ck-secret-delete-statement/V3",
            "ck-secret-delete-statement/v3 ",
            "ck-secret-delete-statement",
            "ck-secret-use-statement/v1",
            USE_STATEMENT_V3,
            "",
        ] {
            let mut value = statement_value();
            value["v"] = json!(tag);
            assert_decode_refuses(&value);
        }
        for bad in [json!(false), json!(null), json!(1), json!("true")] {
            let mut value = statement_value();
            value["all_computers"] = bad;
            assert_decode_refuses(&value);
        }

        // incarnations, caller labels and material never belong to a v3 statement.
        for extra in [
            "incarnation",
            "asking_member_id",
            "durations",
            "use",
            "scope",
            "agent_id",
            "coverage",
            "mode",
            "computer_name",
            "display_name",
            "material",
            "sign_in",
            "extra",
        ] {
            let mut value = statement_value();
            value[extra] = json!("00000000000000000000000000000149");
            assert_decode_refuses(&value);
        }
        for key in [
            "all_computers",
            "items",
            "member_id",
            "request_expires_at_ms",
            "request_id",
            "secret",
            "v",
        ] {
            let mut value = statement_value();
            value.as_object_mut().unwrap().remove(key);
            assert_decode_refuses(&value);
        }

        for extra in [
            "incarnation",
            "computer_name",
            "display_name",
            "material",
            "owner",
            "asking_member_id",
            "fingerprint",
            "extra",
        ] {
            let mut value = statement_value();
            value["secret"][extra] = json!("00000000000000000000000000000149");
            assert_decode_refuses(&value);
        }
        for key in ["computer", "kind", "name"] {
            let mut value = statement_value();
            value["secret"].as_object_mut().unwrap().remove(key);
            assert_decode_refuses(&value);
        }

        for kind in [
            "agent_api_key",
            "site_login",
            "local_program_v2",
            "",
            "SUDO",
        ] {
            let mut value = statement_value();
            value["secret"]["kind"] = json!(kind);
            assert_decode_refuses(&value);
        }
        for bad in [
            json!(null),
            json!(1),
            json!(true),
            json!(["sudo"]),
            json!({"x":1}),
        ] {
            let mut value = statement_value();
            value["secret"]["kind"] = bad.clone();
            assert_decode_refuses(&value);
            let mut value = statement_value();
            value["secret"]["name"] = bad;
            assert_decode_refuses(&value);
        }
    }

    #[test]
    fn v3_decoder_refuses_invisible_or_invalid_name_and_invalid_ids_expiry() {
        for bad_name in [
            String::new(),
            "-sudo".into(),
            "sudo!".into(),
            "süd".into(),
            "a".repeat(65),
            "sudo\u{200b}".into(),
            "sudo\u{ad}".into(),
            "sudo\u{feff}".into(),
            "sudo\u{202e}".into(),
            "sudo\n".into(),
            "sudo\u{85}".into(),
        ] {
            let mut value = statement_value();
            value["secret"]["name"] = json!(bad_name);
            assert_decode_refuses(&value);
        }
        for bad_name in [
            "sudo\u{200b}",
            "sudo\u{ad}",
            "sudo\u{feff}",
            "sudo\u{202e}",
            "süd",
        ] {
            // Build raw JSON with canonical string escaping for the invisible name.
            let encoded_name = serde_json::to_string(bad_name).unwrap();
            let raw = String::from_utf8(canonical_bytes())
                .unwrap()
                .replace("\"name\":\"sudo\"", &format!("\"name\":{encoded_name}"));
            assert_ne!(raw.as_bytes(), canonical_bytes());
            assert_eq!(
                DeleteStatementV3::decode(raw.as_bytes()),
                Err(SecretError::ApprovalInvalid),
                "{bad_name:?}"
            );
        }

        for bad_computer in [
            "33333333333333333333333333333333",
            "fed-computer:3333333333333333333333333333333A",
            "fed-computer:3333333333333333333333333333333",
            "fed-computer:333333333333333333333333333333333",
            "",
        ] {
            let mut value = statement_value();
            value["secret"]["computer"] = json!(bad_computer);
            assert_decode_refuses(&value);
            let mut value = statement_value();
            value["member_id"] = json!(bad_computer);
            assert_decode_refuses(&value);
        }

        for bad_request in [
            "",
            "01HF7YAT00000000000000000",
            "01HF7YAT0000000000000000011",
            "81HF7YAT000000000000000001",
            "01hf7yat000000000000000001",
        ] {
            let mut value = statement_value();
            value["request_id"] = json!(bad_request);
            assert_decode_refuses(&value);
        }

        for bad_expiry in [json!(-1), json!(MAX_SECRET_JSON_INTEGER + 1), json!(null)] {
            let mut value = statement_value();
            value["request_expires_at_ms"] = bad_expiry;
            assert_decode_refuses(&value);
        }
        for good_expiry in [json!(0), json!(MAX_SECRET_JSON_INTEGER)] {
            let mut value = statement_value();
            value["request_expires_at_ms"] = good_expiry;
            assert!(DeleteStatementV3::decode(&canonical_value_bytes(value)).is_ok());
        }

        // Non-integer JSON numbers are refused at every numeric position.
        let text = String::from_utf8(canonical_bytes()).unwrap();
        for mutated in [
            text.replace("\"version\":3", "\"version\":3.0"),
            text.replace("\"version\":3", "\"version\":3e0"),
            text.replace("\"version\":3", "\"version\":\"3\""),
            text.replace("\"version\":3", "\"version\":true"),
            text.replace(
                "\"request_expires_at_ms\":1700000600000",
                "\"request_expires_at_ms\":1700000600000.0",
            ),
            text.replace(
                "\"request_expires_at_ms\":1700000600000",
                "\"request_expires_at_ms\":1700000600000e0",
            ),
        ] {
            assert_ne!(mutated, text, "replacement must change the fixture");
            assert_eq!(
                DeleteStatementV3::decode(mutated.as_bytes()),
                Err(SecretError::ApprovalInvalid)
            );
        }
    }

    #[test]
    fn v3_decoder_refuses_noncanonical_bytes_even_when_json_is_equal() {
        let bytes = canonical_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let canonical_value: Value = serde_json::from_slice(&bytes).unwrap();

        let mut variants = vec![
            format!(" {text}"),
            format!("{text}\n"),
            serde_json::to_string_pretty(&canonical_value).unwrap(),
            format!("{text} "),
        ];
        // Top-level keys in reverse alphabetical order, same values.
        variants.push(format!(
            "{{\"v\":\"{DELETE_STATEMENT_V3}\",\"secret\":{secret},\"request_id\":\"{REQUEST_ID}\",\"request_expires_at_ms\":{EXPIRY},\"member_id\":\"{MEMBER}\",\"items\":{items},\"all_computers\":true}}",
            secret = serde_json::to_string(&canonical_value["secret"]).unwrap(),
            items = serde_json::to_string(&canonical_value["items"]).unwrap(),
        ));
        // Nested secret keys in non-sorted order.
        variants.push(text.replace(
            &format!(
                "\"secret\":{}",
                serde_json::to_string(&canonical_value["secret"]).unwrap()
            ),
            &format!(
                "\"secret\":{{\"name\":\"{NAME}\",\"kind\":\"local_program\",\"computer\":\"{COMPUTER}\"}}"
            ),
        ));
        // Item keys in non-sorted order.
        variants.push(text.replace(
            "\"item_id\":\"000000000000000000000000000000a1\",\"version\":3",
            "\"version\":3,\"item_id\":\"000000000000000000000000000000a1\"",
        ));
        // Non-canonical escapes that decode to the same strings.
        variants.push(text.replace(
            "\"ck-secret-delete-statement/v3\"",
            "\"ck-secret-delete-statement\\/v3\"",
        ));
        variants.push(text.replace("\"name\":\"sudo\"", "\"name\":\"\\u0073udo\""));
        variants.push(text.replacen("\"v\":", "\"\\u0076\":", 1));

        for variant in variants {
            assert_ne!(variant.as_bytes(), bytes);
            assert_eq!(
                serde_json::from_slice::<Value>(variant.as_bytes()).unwrap(),
                canonical_value,
                "variant must decode to the identical JSON value: {variant}"
            );
            assert_eq!(
                DeleteStatementV3::decode(variant.as_bytes()),
                Err(SecretError::ApprovalInvalid),
                "{variant}"
            );
        }

        for raw in [
            Vec::new(),
            b"\xff".to_vec(),
            b"null".to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            b"true".to_vec(),
            format!("{text}{text}").into_bytes(),
        ] {
            assert_eq!(
                DeleteStatementV3::decode(&raw),
                Err(SecretError::ApprovalInvalid)
            );
        }
    }

    #[test]
    fn v3_decoder_refuses_duplicate_keys_at_every_level() {
        let text = String::from_utf8(canonical_bytes()).unwrap();
        let cases = [
            // Top-level duplicate, different value first then last.
            text.replacen(
                &format!("\"request_id\":\"{REQUEST_ID}\""),
                &format!("\"request_id\":\"01HF7YAT000000000000000002\",\"request_id\":\"{REQUEST_ID}\""),
                1,
            ),
            text.replacen(
                &format!("\"request_id\":\"{REQUEST_ID}\""),
                &format!("\"request_id\":\"{REQUEST_ID}\",\"request_id\":\"01HF7YAT000000000000000002\""),
                1,
            ),
            // Duplicate with identical values still refuses.
            text.replacen(
                "\"all_computers\":true",
                "\"all_computers\":true,\"all_computers\":true",
                1,
            ),
            // Escaped key spelling is still the same member name.
            text.replacen("\"v\":", "\"v\":\"ck-secret-delete-statement/v3\",\"\\u0076\":", 1),
            // Nested secret duplicate.
            text.replacen(
                "\"kind\":\"local_program\"",
                "\"kind\":\"local_program\",\"kind\":\"local_program\"",
                1,
            ),
            text.replacen(
                "\"name\":\"sudo\"",
                "\"name\":\"other\",\"name\":\"sudo\"",
                1,
            ),
            // Item duplicate, same and conflicting values.
            text.replacen("\"version\":3", "\"version\":3,\"version\":3", 1),
            text.replacen("\"version\":3", "\"version\":99,\"version\":3", 1),
            text.replacen(
                "\"item_id\":\"000000000000000000000000000000a1\"",
                "\"item_id\":\"000000000000000000000000000000b2\",\"item_id\":\"000000000000000000000000000000a1\"",
                1,
            ),
        ];
        for case in cases {
            assert_ne!(case, text, "duplicate fixture must be modified");
            assert!(
                serde_json::from_str::<Value>(&case).is_ok(),
                "plain Value parser drops duplicates, which is why struct decoding is required: {case}"
            );
            assert_eq!(
                DeleteStatementV3::decode(case.as_bytes()),
                Err(SecretError::ApprovalInvalid),
                "{case}"
            );
        }
    }

    #[test]
    fn v3_is_never_use_approval_and_v1_v2_and_envelope_encodings_stay_unchanged() {
        let value = statement_value();
        assert_eq!(use_statement_mode(&value), None);
        for kind in ["agent_api_key", "site_login"] {
            let mut other = value.clone();
            other["secret"]["kind"] = json!(kind);
            other["secret"]["incarnation"] = json!(INCARNATION);
            assert_decode_refuses(&other);
        }

        // A v1 delete and a v2-shaped object must not be classified as use either.
        let v1 = delete_statement(
            REQUEST_ID,
            MEMBER,
            NAME,
            "local_program",
            INCARNATION,
            EXPIRY,
        );
        assert_eq!(v1["v"], "ck-secret-delete-statement/v1");
        assert_eq!(v1["secret"]["incarnation"], INCARNATION);
        assert!(v1.get("items").is_none());
        assert!(v1.get("all_computers").is_none());
        assert_eq!(use_statement_mode(&v1), None);

        let mut v2 = v1.clone();
        v2["v"] = json!(SYNC_DELETE_STATEMENT_TAG);
        v2["items"] = json!([item("000000000000000000000000000000a1", 3)]);
        v2["all_computers"] = json!(true);
        assert_eq!(v2["v"], "ck-secret-delete-statement/v2");
        assert_eq!(use_statement_mode(&v2), None);
        // A use statement tag is still classified as use, proving the check discriminates.
        let mut use_v3 = value.clone();
        use_v3["v"] = json!(USE_STATEMENT_V3);
        assert_eq!(
            use_statement_mode(&use_v3),
            Some(UseStatementMode::Forwarded)
        );

        // The existing envelope encoding wraps a v3 statement digest unchanged.
        let bytes = canonical_bytes();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let envelope = ApprovalEnvelope {
            v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().to_owned(),
            items: vec![ApprovalItem {
                request_id: REQUEST_ID.to_owned(),
                statement_sha256: digest.clone(),
            }],
            decision: "delete".into(),
            duration: "none".into(),
            grant_expires_at_ms: EXPIRY as u64,
            device_fingerprint: FINGERPRINT.to_owned(),
            issued_at_ms: (EXPIRY - 600_000) as u64,
        };
        let envelope_bytes = envelope.canonical_bytes().unwrap();
        let parsed = ApprovalEnvelope::parse_canonical(&envelope_bytes, FINGERPRINT).unwrap();
        assert_eq!(parsed.items[0].statement_sha256, digest);
        assert_eq!(parsed.decision, "delete");
        assert_eq!(parsed.duration, "none");
    }
}
