//! Trusted desktop entry point for picking a live sync candidate.

use credentials_core::{admin_ops::AdminOpBody, store::SyncResolve};
use serde_json::Value;

pub(crate) const OP: &str = "sync.resolve";

pub(crate) fn decode(params: Value) -> Option<AdminOpBody> {
    let pick: SyncResolve = serde_json::from_value(params).ok()?;
    pick.is_valid().then(|| pick.into())
}
