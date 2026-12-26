//! Shared decoding for the supervisor's `catalog.list` control reply.

use serde_json::Value;

pub fn modules(reply: &Value) -> Option<&[Value]> {
    reply.get("modules")?.as_array().map(Vec::as_slice)
}

pub fn module_id(entry: &Value) -> Option<&str> {
    entry.get("module_id")?.as_str()
}

#[allow(dead_code, reason = "the CLI uses only the catalog's module IDs")]
pub fn provides(entry: &Value) -> Option<&[Value]> {
    entry
        .get("capabilities")?
        .get("provides")?
        .as_array()
        .map(Vec::as_slice)
}

/// Whether the module declares every one of `required`.
pub fn declares(reply: &Value, module: &str, required: &[&str]) -> bool {
    modules(reply)
        .unwrap_or_default()
        .iter()
        .filter(|entry| module_id(entry) == Some(module))
        .filter_map(provides)
        .any(|declared| {
            required
                .iter()
                .all(|required| declared.iter().any(|one| one == *required))
        })
}
