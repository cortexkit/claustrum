//! Canonical JSON, bounded base64url and lowercase hex.

use std::fmt::Write;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::Serialize;

/// The largest integer that every JSON reader keeps exactly, 2^53 - 1.
pub(crate) const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;

pub(crate) fn canonical_bytes(value: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    // All field names are ASCII, so sorting them gives the order of RFC 8785.
    let mut value = serde_json::to_value(value)?;
    value.sort_all_objects();
    serde_json::to_vec(&value)
}

/// Decode unpadded base64url whose decoded length lies in `min_bytes..=max_bytes`.
pub fn decode_bounded(value: &str, min_bytes: usize, max_bytes: usize) -> Option<Vec<u8>> {
    // Bound the allocation before decoding even a malformed base64url value.
    if value.len() > (max_bytes * 4).div_ceil(3) {
        return None;
    }
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(value).ok()?;
    (min_bytes..=max_bytes)
        .contains(&bytes.len())
        .then_some(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Whether `value` is exactly `bytes` bytes written as lowercase hex.
pub(crate) fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
