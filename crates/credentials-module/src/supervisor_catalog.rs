//! Shared decoding for the supervisor's `catalog.list` control reply.

use serde_json::Value;

pub(crate) fn modules(reply: &Value) -> Option<&[Value]> {
    reply.get("modules")?.as_array().map(Vec::as_slice)
}

pub(crate) fn module_id(entry: &Value) -> Option<&str> {
    entry.get("module_id")?.as_str()
}

#[allow(dead_code, reason = "the CLI uses only the catalog's module IDs")]
pub(crate) fn provides(entry: &Value) -> Option<&[Value]> {
    entry
        .get("capabilities")?
        .get("provides")?
        .as_array()
        .map(Vec::as_slice)
}
