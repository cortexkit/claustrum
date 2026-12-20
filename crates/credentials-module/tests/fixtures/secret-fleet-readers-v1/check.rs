//! Pinning for the readers-first samples of fleet secret permissions.
//!
//! Each sample is recorded from the daemon's real handlers, so request ids, record ids,
//! clocks, digests and signatures change from one recording to the next. A fixture file
//! keeps the bytes of one recording, which readers decode and replay. The tests compare
//! only what every recording shares: the members present, their order in arrays, every
//! status, code and enum value, and the decoded contents of each `*_b64url` member. Set
//! `CK_EMIT_SECRET_VECTORS=1` to write a new recording.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use std::path::Path;

const DIR: &str = "tests/fixtures/secret-fleet-readers-v1";
const HISTORICAL_FLOW_CASES: &[&str] = &[
    "connection-item",
    "declared-connection-only",
    "mixed-flow-and-connection-batch",
];

/// Compare `cases` with the recording in `file`, or write them there when emitting.
/// Refuses any recording that carries one of `secrets`, in any of the encodings a reply
/// could use. `flow-requests.json` is read-only and its fleet v1 connection cases are
/// excluded from the comparison; `connect-flow-v2` records those cases from current handlers.
pub(crate) fn pin(file: &str, cases: &Value, secrets: &[&[u8]]) {
    let mut text = serde_json::to_string_pretty(cases).unwrap();
    text.push('\n');
    assert_no_secret_value(&text, secrets);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR).join(file);
    let historical = file == "flow-requests.json";
    if !historical && std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let mut recorded: Value = serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())),
    )
    .unwrap();
    if historical {
        recorded.as_array_mut().unwrap().retain(|case| {
            case["mode"] != "fleet"
                || !HISTORICAL_FLOW_CASES.contains(&case["case"].as_str().unwrap())
        });
        assert_eq!(shape(cases), shape(&recorded), "{file}: live cases drifted");
        return;
    }
    assert_eq!(
        shape(cases),
        shape(&recorded),
        "{file} no longer matches; record it again with CK_EMIT_SECRET_VECTORS=1 and review the diff"
    );
}

fn assert_no_secret_value(text: &str, secrets: &[&[u8]]) {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
    for secret in secrets {
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut forms = vec![
            STANDARD.encode(secret),
            STANDARD_NO_PAD.encode(secret),
            URL_SAFE.encode(secret),
            URL_SAFE_NO_PAD.encode(secret),
            hex,
        ];
        if let Ok(raw) = std::str::from_utf8(secret) {
            forms.push(raw.to_owned());
        }
        for form in forms {
            assert!(!text.contains(&form), "a sample carries a secret value");
        }
    }
}

/// The parts of a recorded value that stay the same in every recording.
pub(crate) fn shape(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), member(key, value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(shape).collect()),
        Value::String(text) => {
            Value::String(text.split(':').map(token).collect::<Vec<_>>().join(":"))
        }
        // Wall-clock milliseconds; durations and counters are far smaller.
        Value::Number(number) if number.as_u64().is_some_and(|n| n >= 1_000_000_000_000) => {
            json!("<ms>")
        }
        other => other.clone(),
    }
}

fn member(key: &str, value: &Value) -> Value {
    if key.ends_with("_b64url") {
        return match value {
            Value::String(text) => encoded(text),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| item.as_str().map_or_else(|| shape(item), encoded))
                    .collect(),
            ),
            other => shape(other),
        };
    }
    // A grant container's signature covers the record's random id.
    if key == "signature" && value.is_string() {
        return json!("<signature>");
    }
    // A grant container carries its record and payload base64-encoded without the suffix.
    if let ("payload" | "record", Some(text)) = (key, value.as_str()) {
        if let Some(bytes) = base64_bytes(text) {
            if let Ok(decoded) = serde_json::from_slice::<Value>(&bytes) {
                return json!({"decoded": shape(&decoded)});
            }
        }
    }
    shape(value)
}

fn base64_bytes(text: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
    [URL_SAFE_NO_PAD, URL_SAFE, STANDARD, STANDARD_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(text).ok())
}

/// The decoded contents of a base64url member: JSON is compared as JSON, anything else
/// (a signature, a sealed blob) only as present.
fn encoded(text: &str) -> Value {
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(text) else {
        return json!("<not base64url>");
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(decoded) => json!({"decoded": shape(&decoded)}),
        Err(_) => json!("<bytes>"),
    }
}

fn token(text: &str) -> String {
    let hex = |len: usize| {
        text.len() == len
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let ulid = text.len() == 26
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase());
    if hex(32) {
        "<hex32>".into()
    } else if hex(64) {
        "<hex64>".into()
    } else if ulid {
        "<ulid>".into()
    } else {
        text.to_owned()
    }
}
