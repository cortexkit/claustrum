//! Record replies from the real handlers, then pin their bytes and compare their shape.
//! The fixtures keep one exact recording; a live run draws fresh ids and signatures.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use std::{fs, path::Path};

const DIR: &str = "tests/fixtures/secret-fleet-readers-v1.1";

pub(crate) fn pin(file: &str, cases: &Value, secrets: &[&[u8]]) {
    pin_in(DIR, file, cases, secrets);
}

/// The same for the sample set in another folder.
pub(crate) fn pin_in(folder: &str, file: &str, cases: &Value, secrets: &[&[u8]]) {
    let text = serde_json::to_string_pretty(cases).unwrap() + "\n";
    assert_no_secret_value(&text, secrets);
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(folder);
    let path = dir.join(file);
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        fs::write(&path, text).unwrap();
        return;
    }
    let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let digest: String = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expected_sum = format!("{digest}  {file}");
    assert!(
        sums.lines().any(|line| line == expected_sum),
        "{file} checksum drifted"
    );
    let recorded: Value = serde_json::from_slice(&bytes).unwrap();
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

/// Keep fields, array order, enums and decoded contents. Replace the values that can
/// change between recordings, such as ids, times, signatures and hashes.
fn shape(value: &Value) -> Value {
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
