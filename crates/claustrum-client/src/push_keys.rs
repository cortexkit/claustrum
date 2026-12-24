//! The keys that this computer seals phone alerts with: listing them, asking for the next
//! one and retiring an old one. The vault answers these operations for
//! `reserved:prefrontal` only.

use crate::*;

#[cfg(feature = "transport")]
pub(super) const PUSH_SENDER_KEYS_READ_OP: &str = "push.sender_keys_read";
#[cfg(feature = "transport")]
pub(super) const PUSH_SENDER_KEY_NEXT_OP: &str = "push.sender_key_next";
#[cfg(feature = "transport")]
pub(super) const PUSH_SENDER_KEY_RETIRE_OP: &str = "push.sender_key_retire";

/// The phone whose secret goes into an alert, for [`SealRequest::phone`].
///
/// Neither member is secret: the phone's secret stays in the vault, and `psk_id` only
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealPhone<'a> {
    /// The paired phone's raw fingerprint. The client sends it as lowercase hex.
    pub fingerprint: &'a [u8; 16],
    /// The raw id of the phone's secret for this sender key, sent as lowercase hex.
    pub psk_id: [u8; 8],
}

/// One active key for phone alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSenderKey {
    /// The vault's name of the key, `kem:mac-push:<n>`, for `seal` and for retiring it.
    pub credential_id: String,
    /// The id that an alert carries: the first 8 bytes of the public key's SHA-256.
    pub key_id: String,
    /// The X25519 public key.
    pub public_key_hex: String,
    /// Whether the vault can seal with a phone's secret under this key. A key made without
    /// that ability never gets it.
    pub has_secret: bool,
    /// When the vault made the key's row, in Unix milliseconds. An operator who replaces
    /// the key under the same name doesn't change it.
    pub created_at_ms: i64,
}

/// The key that phones should move to next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextPushSenderKey {
    pub credential_id: String,
    pub key_id: String,
    /// The X25519 public key.
    pub public_key_hex: String,
    /// False if the key was there already.
    pub created: bool,
}

/// What retiring a key for phone alerts did. A refusal to retire the newest key is an
/// error with [`VaultRefusal::PushKeyInUse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKeyRetirement {
    /// The key and every grant for it are gone.
    Retired,
    /// The vault has no such key.
    Absent,
}

fn invalid(detail: &str) -> CredentialResolverError {
    CredentialResolverError::new(
        CredentialErrorClass::InvalidResponse,
        format!("push sender key reply {detail}"),
    )
}

fn flag(row: &Value, field: &str) -> Result<bool, CredentialResolverError> {
    row.get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(&format!("has no boolean {field}")))
}

/// The `credential_id`, `key_id` and `public_key` that both kinds of reply carry.
fn public_members(row: &Value) -> Result<(String, String, String), CredentialResolverError> {
    let credential_id =
        optional_string(row, "credential_id").ok_or_else(|| invalid("has no credential_id"))?;
    let hex = |field: &str, length: usize| {
        optional_string(row, field)
            .filter(|value| valid_lower_hex(value, length))
            .ok_or_else(|| invalid(&format!("has no valid {field}")))
    };
    let key_id = hex("key_id", 16)?;
    let public_key_hex = hex("public_key", 64)?;
    if key_id != key_id_of(&public_key_hex) {
        return Err(invalid("key_id does not identify public_key"));
    }
    Ok((credential_id, key_id, public_key_hex))
}

/// Decodes a `push.sender_keys_read` response, newest key first. One unreadable entry
/// refuses the whole reply, because a caller that doesn't see a key could rotate too early.
pub fn decode_push_sender_keys_reply(
    value: Value,
) -> Result<Vec<PushSenderKey>, CredentialResolverError> {
    reply_result(value)?
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("has no keys array"))?
        .iter()
        .map(|row| {
            let (credential_id, key_id, public_key_hex) = public_members(row)?;
            Ok(PushSenderKey {
                credential_id,
                key_id,
                public_key_hex,
                has_secret: flag(row, "has_secret")?,
                created_at_ms: row
                    .get("created_at_ms")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| invalid("has no integer created_at_ms"))?,
            })
        })
        .collect()
}

/// Decodes a `push.sender_key_next` response.
pub fn decode_push_sender_key_next_reply(
    value: Value,
) -> Result<NextPushSenderKey, CredentialResolverError> {
    let result = reply_result(value)?;
    let (credential_id, key_id, public_key_hex) = public_members(&result)?;
    Ok(NextPushSenderKey {
        credential_id,
        key_id,
        public_key_hex,
        created: flag(&result, "created")?,
    })
}

/// Decodes a `push.sender_key_retire` response.
pub fn decode_push_sender_key_retire_reply(
    value: Value,
) -> Result<SenderKeyRetirement, CredentialResolverError> {
    match reply_result(value)?.get("outcome").and_then(Value::as_str) {
        Some("retired") => Ok(SenderKeyRetirement::Retired),
        Some("absent") => Ok(SenderKeyRetirement::Absent),
        _ => Err(invalid("has no known outcome")),
    }
}

#[cfg(test)]
mod tests;
