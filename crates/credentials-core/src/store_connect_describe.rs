//! The connected flag uses local active records, without exposing inventory rows.

use super::*;
use crate::catalog::{CatalogKeyKind, ProviderCatalog};
use std::collections::BTreeSet;

impl EncryptedStore {
    pub fn connected_catalog_providers(
        &self,
        catalog: ProviderCatalog<'_>,
        providers: &[String],
    ) -> Result<BTreeSet<String>, StoreOpError> {
        self.store
            .with_read(|conn| self.connected_catalog_providers_conn(conn, catalog, providers))
            .map_err(StoreOpError::from)
    }

    pub(super) fn connected_catalog_providers_conn(
        &self,
        conn: &rusqlite::Connection,
        catalog: ProviderCatalog<'_>,
        providers: &[String],
    ) -> rusqlite::Result<BTreeSet<String>> {
        let mut wanted: BTreeSet<&str> = providers.iter().map(String::as_str).collect();
        let mut connected = BTreeSet::new();
        let mut stmt = conn.prepare(
            "SELECT credential_id, record_version, envelope FROM credentials AS c \
             WHERE state='active' AND NOT EXISTS(\
               SELECT 1 FROM credential_gateway_settings WHERE credential_id=c.credential_id)",
        )?;
        let mut rows = stmt.query([])?;
        while !wanted.is_empty() {
            let Some(row) = rows.next()? else { break };
            let id: String = row.get(0)?;
            let token = catalog
                .inventory_provider(&id, None, CatalogKeyKind::TokenKey)
                .token_key
                .map(|row| row.key);
            let legacy = legacy_key(catalog, &id);
            if !token
                .into_iter()
                .chain(legacy)
                .any(|key| wanted.contains(key))
            {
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
                CredentialKind::ApiKey | CredentialKind::Oauth => legacy,
                CredentialKind::TokenKey => token,
                _ => None,
            };
            if let Some(key) = provider.filter(|key| wanted.remove(key)) {
                connected.insert(key.to_owned());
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
