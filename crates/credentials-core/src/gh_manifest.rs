//! JSON parsing and installation permission validation used by the GitHub vocabulary.
use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

pub const MAX_MANIFEST_JSON_INTEGER: i64 = crate::agent_secret::MAX_SECRET_JSON_INTEGER as i64;

/// JSON whose object entries retain their input order, including nested objects.
#[derive(Debug, Clone, PartialEq)]
pub enum ManifestValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<ManifestValue>),
    Object(Vec<(String, ManifestValue)>),
}

impl ManifestValue {
    pub(crate) fn sort_jcs_keys(&mut self) {
        match self {
            Self::Object(entries) => {
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                for (_, value) in entries {
                    value.sort_jcs_keys();
                }
            }
            Self::Array(values) => {
                for value in values {
                    value.sort_jcs_keys();
                }
            }
            _ => {}
        }
    }
}

impl Serialize for ManifestValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(value) => value.serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Self::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ManifestValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedVisitor;

        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = ManifestValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value with unique object keys")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ManifestValue::Null)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(ManifestValue::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(ManifestValue::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ManifestValue::Number(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(ManifestValue::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ManifestValue::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(ManifestValue::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(ManifestValue::Array(values))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                let mut seen = HashSet::new();
                while let Some((key, value)) = map.next_entry::<String, ManifestValue>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    entries.push((key, value));
                }
                Ok(ManifestValue::Object(entries))
            }
        }

        deserializer.deserialize_any(OrderedVisitor)
    }
}

#[derive(Debug)]
pub enum ManifestError {
    InvalidInstallationPermissions,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInstallationPermissions => {
                formatter.write_str("invalid installation permissions")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

pub const MIN_MANIFEST_INSTALLATION_PERMISSIONS: usize = 1;
pub const MAX_MANIFEST_INSTALLATION_PERMISSIONS: usize = 64;
pub const MAX_MANIFEST_PERMISSION_NAME_BYTES: usize = 64;

/// Keep the phone's permission card unambiguous: names are bounded ASCII
/// identifiers, and every entry describes one of GitHub's three permission levels.
pub fn validate_installation_permissions(
    permissions: &BTreeMap<String, String>,
) -> Result<(), ManifestError> {
    if !(MIN_MANIFEST_INSTALLATION_PERMISSIONS..=MAX_MANIFEST_INSTALLATION_PERMISSIONS)
        .contains(&permissions.len())
        || permissions.iter().any(|(name, level)| {
            let bytes = name.as_bytes();
            bytes.len() > MAX_MANIFEST_PERMISSION_NAME_BYTES
                || !bytes.first().is_some_and(u8::is_ascii_lowercase)
                || !bytes
                    .iter()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
                || !matches!(level.as_str(), "read" | "write" | "admin")
        })
    {
        return Err(ManifestError::InvalidInstallationPermissions);
    }
    Ok(())
}
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_permissions_count_accepts_1_and_64_refuses_0_and_65() {
        for (count, accepted) in [(0, false), (1, true), (64, true), (65, false)] {
            let entries = (0..count).map(|i| (format!("permission_{i}"), "read".into()));
            assert_eq!(
                validate_installation_permissions(&entries.collect()).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn installation_permission_name_accepts_64_bytes_refuses_65() {
        for (length, accepted) in [(64, true), (65, false)] {
            let entries = BTreeMap::from([("a".repeat(length), "read".into())]);
            assert_eq!(
                validate_installation_permissions(&entries).is_ok(),
                accepted
            );
        }
    }
}
