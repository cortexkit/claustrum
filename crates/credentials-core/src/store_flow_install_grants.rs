//! The signed-row reply of `secret.request_flow_approval` on a `"fleet"` vault.
//!
//! Automations embeds each unsigned record in its own `flow_install` card, so the vault files
//! nothing here. The reply also names the binding in clear, copied from the same row, so a
//! reader can check that what it shows is what the record signs.

use super::{EntryApprovalSelector, EntryAsk};
use crate::agent_secret::{SecretError, SecretFlowApproval};
use crate::fleet_record_guard::{FleetRecordGuard, PreparedFlowGrant, SecretPreparation};
use crate::store::flow_entries::EntryFlowError;
use crate::store::EncryptedStore;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use claustrum_providers::catalog::ProviderCatalog;
use serde_json::{json, Map, Value};

/// The Approvals reader feature that understands signed grant rows in an install card.
pub const FLOW_INSTALL_GRANTS_FEATURE: &str = "flow-install-grants";
// THRESHOLD: maximum number of entries in a flow approval's `client_features`.
pub const MAX_CLIENT_FEATURES: usize = 16;
// THRESHOLD: maximum bytes of one `client_features` entry.
pub const MAX_CLIENT_FEATURE_BYTES: usize = 64;

/// Check a caller's `client_features` and say whether it declares the signed-row reply.
/// More than [`MAX_CLIENT_FEATURES`] entries, an entry over [`MAX_CLIENT_FEATURE_BYTES`]
/// bytes, or a repeated entry is refused.
pub fn flow_install_grants_declared(features: &[String]) -> Result<bool, SecretError> {
    let mut seen = std::collections::BTreeSet::new();
    if features.len() > MAX_CLIENT_FEATURES
        || features
            .iter()
            .any(|feature| feature.len() > MAX_CLIENT_FEATURE_BYTES || !seen.insert(feature))
    {
        return Err(SecretError::InvalidParams);
    }
    Ok(features
        .iter()
        .any(|feature| feature == FLOW_INSTALL_GRANTS_FEATURE))
}

/// How a name-only flow approval is answered.
pub enum FleetFlowApproval {
    /// The vault still forwards: answer with today's statement path.
    Forwarded,
    /// The signed-row reply.
    Reply(Value),
}

impl EncryptedStore {
    /// A name-only flow approval. In `"fleet"` it prepares one signed row for the agent
    /// secret `call.name` names, held by the flow on `machine`, this vault's Connected
    /// Devices box id. `declared` says whether the caller listed
    /// [`FLOW_INSTALL_GRANTS_FEATURE`] in `client_features`.
    pub fn request_fleet_flow_secret(
        &self,
        machine: Option<&str>,
        call: &SecretFlowApproval,
        declared: bool,
        clock: impl Fn() -> i64,
    ) -> Result<FleetFlowApproval, EntryFlowError> {
        let fleet = self
            .store
            .with_conn(crate::store::fleet_records::secrets::permission_mode_is_fleet)
            .map_err(|_| SecretError::StoreError)?;
        if !fleet {
            return Ok(FleetFlowApproval::Forwarded);
        }
        if !declared {
            return Err(EntryFlowError::ClientFeatureRequired(
                FLOW_INSTALL_GRANTS_FEATURE,
            ));
        }
        let Some(machine) = machine else {
            return Err(SecretError::NotFound.into());
        };
        let prepared = FleetRecordGuard::new(machine.into()).prepare_flow_install_grant(
            self,
            clock(),
            SecretPreparation::FlowSecret(call),
        )?;
        grant_reply(&call.name, None, &prepared).map(FleetFlowApproval::Reply)
    }

    /// A provider or saved-key flow approval. A connection item, or any item while the vault
    /// forwards, gets today's statement reply; a saved key in `"fleet"` gets the signed-row
    /// reply, prepared as for [`Self::request_fleet_flow_secret`].
    pub fn request_entry_flow_approval_on_machine(
        &self,
        machine: Option<&str>,
        call: &SecretFlowApproval,
        selector: &EntryApprovalSelector,
        declared: bool,
        catalog: ProviderCatalog<'_>,
        clock: impl Fn() -> i64,
    ) -> Result<Value, EntryFlowError> {
        let now = clock();
        match self.entry_flow_ask(call, selector, catalog, || now)? {
            EntryAsk::Filed(reply) => Ok(reply),
            EntryAsk::SavedKey {
                credential_id,
                provider,
            } => {
                if !declared {
                    return Err(EntryFlowError::ClientFeatureRequired(
                        FLOW_INSTALL_GRANTS_FEATURE,
                    ));
                }
                let Some(machine) = machine else {
                    return Err(SecretError::NotFound.into());
                };
                let prepared = FleetRecordGuard::new(machine.into()).prepare_flow_install_grant(
                    self,
                    now,
                    SecretPreparation::FlowCredential {
                        call,
                        credential_id: &credential_id,
                        provider,
                    },
                )?;
                grant_reply(&call.name, Some((&credential_id, provider)), &prepared)
            }
        }
    }
}

/// The reply members: `request_id`, `binding`, `grant {record_b64url, payload_b64url}` and the
/// record's `deliver_until_ms`. `binding` copies the holder, the destination and `methods`
/// from the payload's single row. A saved key's row signs no destination, so its binding
/// shows the reviewed host and path rule kept with the preparation.
fn grant_reply(
    name: &str,
    credential: Option<(&str, &str)>,
    prepared: &PreparedFlowGrant,
) -> Result<Value, EntryFlowError> {
    let record = &prepared.record;
    let payload: Value =
        serde_json::from_slice(&record.payload_bytes).map_err(|_| SecretError::StoreError)?;
    let Some([row]) = payload["rows"].as_array().map(Vec::as_slice) else {
        return Err(SecretError::StoreError.into());
    };
    let mut binding = Map::new();
    binding.insert("holder".into(), row["holder"].clone());
    binding.insert("name".into(), json!(name));
    let destination = match credential {
        None => row["subject"]["destination"].clone(),
        Some((id, provider)) => {
            binding.insert("credential".into(), json!(id));
            binding.insert("provider".into(), json!(provider));
            let target = &record.destination.r#use;
            json!({"kind":"agent_api_key", "use":{
                "location":target["location"],
                "rules":[{"host":target["host"], "path_prefix":target["path_prefix"]}],
            }})
        }
    };
    if !destination.is_object() {
        return Err(SecretError::StoreError.into());
    }
    binding.insert("destination".into(), destination);
    if let Some(methods) = row.get("methods").filter(|methods| !methods.is_null()) {
        binding.insert("methods".into(), methods.clone());
    }
    Ok(json!({
        "request_id": prepared.request_id,
        "binding": binding,
        "grant": {
            "record_b64url": URL_SAFE_NO_PAD.encode(&record.record_bytes),
            "payload_b64url": URL_SAFE_NO_PAD.encode(&record.payload_bytes),
        },
        "deliver_until_ms": record.deliver_until_ms,
    }))
}
