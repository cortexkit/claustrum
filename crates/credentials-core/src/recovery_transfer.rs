//! Wire validation for vault-to-vault recovery transfers. A decoded message is not
//! an admission, approval or permission to release a key.

mod approval;
mod reply;
mod request;

pub use approval::*;
pub use reply::*;
pub use request::*;

pub use cingulate_statements::clean_computer_name;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

const COMPUTER_PREFIX: &str = "fed-computer:";
// THRESHOLD: The signed request always starts with this lifetime.
pub const TRANSFER_VALIDITY_LIMIT_MS: u64 = 3_600_000;
// THRESHOLD: A fresh timestamp may differ by this much, inclusively.
pub const TRANSFER_SKEW_LIMIT_MS: u64 = 120_000;
// THRESHOLD: Larger integers cannot round-trip through a JCS number exactly.
const MAX_TRANSFER_WIRE_TIME_MS: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractError {
    Invalid,
    Version,
    Signature,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub computer: String,
    pub machine_id: String,
    pub name: String,
}

impl Endpoint {
    pub fn is_valid(&self) -> bool {
        fingerprint(&self.computer).is_some()
            && lower_hex(&self.machine_id, 32)
            && clean_computer_name(&self.name).as_deref() == Some(&self.name)
    }
}

/// A different fingerprint does not excuse a shared machine ID, or vice versa.
pub fn distinct_computers(sender: &Endpoint, receiver: &Endpoint) -> bool {
    sender.computer != receiver.computer && sender.machine_id != receiver.machine_id
}

pub fn computer_id(static_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(static_key);
    let prefix = u128::from_be_bytes(digest[..16].try_into().expect("SHA-256 prefix"));
    format!("{COMPUTER_PREFIX}{prefix:032x}")
}

/// Display IDs for an offer, before there is a card. Use the library's `short_ids`
/// once a recovery transfer statement has been decoded.
pub fn offer_display_ids<'a>(sender: &'a str, receiver: &'a str) -> Option<(&'a str, &'a str)> {
    let (a, b) = (fingerprint(sender)?, fingerprint(receiver)?);
    let (end_a, end_b) = (&a[24..], &b[24..]);
    Some(if end_a == end_b {
        (a, b)
    } else {
        (end_a, end_b)
    })
}

fn fingerprint(computer: &str) -> Option<&str> {
    computer
        .strip_prefix(COMPUTER_PREFIX)
        .filter(|id| lower_hex(id, 32))
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn transfer_span(issued_at_ms: u64, expires_at_ms: u64) -> Option<u64> {
    span(issued_at_ms, expires_at_ms, TRANSFER_VALIDITY_LIMIT_MS)
}

fn span(issued_at_ms: u64, expires_at_ms: u64, max: u64) -> Option<u64> {
    wire_time(expires_at_ms)
        .then(|| expires_at_ms.checked_sub(issued_at_ms))
        .flatten()
        .filter(|span| (1..=max).contains(span))
}

pub fn within_transfer_skew(now_ms: u64, issued_at_ms: u64) -> bool {
    now_ms.abs_diff(issued_at_ms) <= TRANSFER_SKEW_LIMIT_MS
}

/// Answers read from a still-live request, and early cancels, have no age limit
/// of their own. Their issue time still cannot be arbitrarily far in the future.
pub fn not_too_far_ahead(now_ms: u64, issued_at_ms: u64) -> bool {
    issued_at_ms.saturating_sub(now_ms) <= TRANSFER_SKEW_LIMIT_MS
}

fn wire_time(time: u64) -> bool {
    time <= MAX_TRANSFER_WIRE_TIME_MS
}

fn require(valid: bool) -> Result<(), ContractError> {
    valid.then_some(()).ok_or(ContractError::Invalid)
}

fn decode_named_objects<T: DeserializeOwned>(wire: &[u8]) -> Result<T, ContractError> {
    // Serde also accepts positional arrays for structs, but no peer message
    // allows arrays. Check outside strings, then deserialize the original bytes
    // so duplicate fields still reach the typed decoder.
    let mut in_string = false;
    let mut escaped = false;
    for &byte in wire {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b'[' if !in_string => return Err(ContractError::Invalid),
            _ => {}
        }
    }
    serde_json::from_slice(wire).map_err(|_| ContractError::Invalid)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn decode_b64(encoded: &str, max_bytes: usize) -> Result<Vec<u8>, ContractError> {
    require(!encoded.is_empty() && encoded.len() <= (4 * max_bytes).div_ceil(3))?;
    // URL_SAFE_NO_PAD rejects padding, foreign characters and nonzero trailing bits.
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ContractError::Invalid)?;
    require(bytes.len() <= max_bytes)?;
    Ok(bytes)
}

fn decode_fixed<const N: usize>(encoded: &str) -> Result<[u8; N], ContractError> {
    decode_b64(encoded, N)?
        .try_into()
        .map_err(|_| ContractError::Invalid)
}

// A conditionally present member is never allowed to masquerade as absent with null.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[cfg(test)]
mod approval_tests;
#[cfg(test)]
mod wire_tests;
