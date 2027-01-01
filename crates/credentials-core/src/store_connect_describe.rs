//! The connected flag uses local active records, without exposing inventory rows.

use super::*;
use crate::catalog::{CatalogKeyKind, ProviderCatalog};
use crate::refresh_adapters::mcp;
use std::collections::BTreeSet;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct CatalogConnections {
    pub providers: BTreeSet<String>,
    pub resources: BTreeSet<String>,
    /// Whether a key saved now is kept out of the voice-and-media group.
    pub media_keys_for_new_keys: crate::settings::MediaKeysForNewKeys,
}

impl EncryptedStore {
    pub fn connected_catalog_entries(
        &self,
        catalog: ProviderCatalog<'_>,
        providers: &[String],
        resources: &[String],
    ) -> Result<CatalogConnections, StoreOpError> {
        self.store
            .with_read(|conn| {
                self.connected_catalog_entries_conn(conn, catalog, providers, resources)
            })
            .map_err(StoreOpError::from)
    }

    pub(super) fn connected_catalog_entries_conn(
        &self,
        conn: &rusqlite::Connection,
        catalog: ProviderCatalog<'_>,
        providers: &[String],
        resources: &[String],
    ) -> rusqlite::Result<CatalogConnections> {
        let mut wanted: BTreeSet<&str> = providers
            .iter()
            .map(String::as_str)
            .filter(|provider| *provider != mcp::GENERIC_ADAPTER_NAME)
            .collect();
        let mut wanted_resources: BTreeSet<&str> = resources.iter().map(String::as_str).collect();
        let mut connected = CatalogConnections {
            providers: BTreeSet::new(),
            resources: BTreeSet::new(),
            media_keys_for_new_keys: crate::settings::SafetySettings::read(conn)?
                .media_keys_for_new_keys,
        };
        let mut stmt = conn.prepare(
            "SELECT credential_id, record_version, envelope, resource FROM credentials AS c \
             WHERE state='active' AND NOT EXISTS(\
               SELECT 1 FROM credential_gateway_settings WHERE credential_id=c.credential_id)",
        )?;
        let mut rows = stmt.query([])?;
        while !wanted.is_empty() || !wanted_resources.is_empty() {
            let Some(row) = rows.next()? else { break };
            let id: String = row.get(0)?;
            let token = catalog
                .inventory_provider(&id, None, CatalogKeyKind::TokenKey)
                .token_key
                .map(|row| row.key);
            let legacy = legacy_key(catalog, &id);
            let field = crate::catalog::field_key_provider_for_credential(&id).map(|row| row.key);
            let could_match_provider = token
                .into_iter()
                .chain(legacy)
                .chain(field)
                .any(|key| wanted.contains(key));
            let stored: Option<String> = row.get(3)?;
            let could_match_resource = stored
                .as_deref()
                .is_some_and(|url| wanted_resources.contains(url))
                || mcp::hosted_resource(&id, mcp::ADAPTER_NAME)
                    .is_some_and(|url| wanted_resources.contains(url));
            if !could_match_provider && !could_match_resource {
                continue;
            }
            let version = get_sql_uint(row, 1)?;
            let blob: Vec<u8> = row.get(2)?;
            let binding = RecordBinding {
                credential_id: &id,
                record_version: version,
            };
            let Ok(plaintext) = open_credential_envelope(&self.key, &blob, &binding) else {
                continue;
            };
            let Ok(record) = VaultRecord::decode(&plaintext) else {
                continue;
            };
            let provider = match record.kind {
                CredentialKind::ApiKey => field.or(legacy),
                CredentialKind::Oauth => legacy,
                CredentialKind::TokenKey => token,
                _ => None,
            };
            if let Some(key) = provider.filter(|key| wanted.remove(key)) {
                connected.providers.insert(key.to_owned());
            }
            if let Some(resource) =
                mcp::record_resource(&id, &record).filter(|url| wanted_resources.remove(*url))
            {
                connected.resources.insert(resource.to_owned());
            }
        }
        Ok(connected)
    }
}

fn legacy_key(catalog: ProviderCatalog<'_>, id: &str) -> Option<&'static str> {
    if id.starts_with("tokenkey:") {
        return None;
    }
    if let Some(row) = catalog
        .inventory_provider(id, None, CatalogKeyKind::Legacy)
        .api_key
    {
        return Some(row.key);
    }
    // Login rows use the same second-colon boundary as inventory: a label does
    // not change the provider, and an unrelated id sharing a prefix cannot match.
    let boundary = id
        .match_indices(':')
        .nth(1)
        .map_or(id, |(end, _)| &id[..end]);
    catalog
        .logins
        .iter()
        .find(|row| row.default_id == id || row.default_id == boundary)
        .map(|row| row.key)
}
