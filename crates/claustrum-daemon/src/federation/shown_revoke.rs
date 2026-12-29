//! Collect a fresh status batch, then the roster, for one shown grant ID. Only the
//! store's final write transaction can turn these observations into a removal.

use super::{
    secret_grant_states::{supports_relay, wait_limit, GrantStateAsker},
    shown_grant_states::{paired_statuses, read_batch},
};
use crate::{secret_phone::REVOKE_OP, ReadRequest, OP_OPERATOR_OP};
use credentials_core::store::{
    fleet_records::ShownGroup, EncryptedStore, ShownRevokeEvidence, ShownRevokeReply,
    ShownRevokeRequest,
};
use serde::{de::IgnoredAny, Deserialize};
use std::sync::Arc;
use tokio::time::{timeout_at, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShownParams {
    pub shown: ShownRevokeRequest,
}

#[derive(Deserialize)]
struct ShownFrame {
    #[serde(rename = "method")]
    _method: String,
    params: ShownParams,
}

#[derive(Deserialize)]
struct OperatorFrame {
    #[serde(rename = "params")]
    _params: OperatorFields,
}

// Read field names, not values. The operator handler decodes the operation after
// checking its bind and request size.
#[derive(Deserialize)]
struct OperatorFields {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    #[serde(rename = "v")]
    _v: IgnoredAny,
    #[serde(rename = "grant_id")]
    _grant_id: Option<IgnoredAny>,
    #[serde(rename = "shown")]
    _shown: Option<ReferenceFields>,
}

#[derive(Deserialize)]
struct ReferenceFields {
    #[serde(rename = "grant_id")]
    _grant_id: IgnoredAny,
    #[serde(rename = "computer")]
    _computer: IgnoredAny,
    #[serde(rename = "record_digest")]
    _record_digest: IgnoredAny,
}

/// The request envelope rejects duplicate `params`, but the JSON map for its contents
/// does not. Detect duplicate revoke fields by inspecting the original bytes.
pub(crate) fn check_raw_params(body: &mut Result<ReadRequest, serde_json::Error>, raw: &[u8]) {
    let Ok(request) = body else { return };
    if request.method == REVOKE_OP
        && request.params.get("shown").is_some()
        && !serde_json::from_slice::<ShownFrame>(raw).is_ok_and(|r| r.params.shown.is_valid())
    {
        request.params = serde_json::Value::Null;
    }
    if request.method == OP_OPERATOR_OP
        && request.params.get("op").and_then(serde_json::Value::as_str)
            == Some("admin.secret_revoke_grant")
        // Leave enrollment tokens visible so the bind check can reject bearer requests.
        && request.params.get("enrollment_token").is_none()
        && serde_json::from_slice::<OperatorFrame>(raw).is_err()
    {
        request.params = serde_json::Value::Null;
    }
}

pub(crate) async fn collect(
    store: Arc<EncryptedStore>,
    request: &ShownRevokeRequest,
    machine: Option<&str>,
    now: i64,
    asker: Option<&dyn GrantStateAsker>,
) -> ShownRevokeEvidence {
    let local_request = request.clone();
    let local_machine = machine.map(str::to_owned);
    let group = match tokio::task::spawn_blocking(move || {
        store.shown_revoke_group(&local_request, local_machine.as_deref(), now)
    })
    .await
    {
        Ok(Ok(Some(group))) => group,
        Ok(Ok(None)) => return ShownRevokeEvidence::NotFound,
        _ => return ShownRevokeEvidence::StoreError,
    };
    let reply = match asker {
        Some(asker) => resolve(asker, &group, machine, wait_limit()).await,
        None => None,
    };
    ShownRevokeEvidence::Lookup { group, reply }
}

async fn resolve(
    asker: &dyn GrantStateAsker,
    group: &ShownGroup,
    machine: Option<&str>,
    limit: Instant,
) -> Option<ShownRevokeReply> {
    let remaining = || limit.saturating_duration_since(Instant::now());
    let budget = remaining();
    if budget.is_zero()
        || !supports_relay(
            &timeout_at(limit, asker.relay_catalog(budget))
                .await
                .ok()??,
        )
    {
        return None;
    }
    let grants: Vec<_> = group.members().iter().map(|m| m.grant.as_ref()).collect();
    let outcomes = read_batch(asker, &grants, limit).await?;

    // Read the roster after a batch-valid reply, not in parallel with status. Pairing may
    // have changed while status was in flight, even if the requested record was ended.
    let budget = remaining();
    if budget.is_zero() {
        return None;
    }
    let roster = timeout_at(limit, asker.shown_paired(budget)).await.ok()??;
    let statuses = paired_statuses(outcomes, Some(&roster), machine);
    Some(ShownRevokeReply { roster, statuses })
}

#[cfg(test)]
#[path = "shown_revoke_tests.rs"]
mod tests;
