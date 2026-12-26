use super::{
    credentials::open_credential_read_only, hex32, CredentialKind, EncryptedStore, RecordState,
    StoreOpError, VaultRecord,
};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[cfg(test)]
#[path = "store_gh_manifest_tests.rs"]
mod tests;

/// The fleet’s legacy root credential.
pub const GH_MANIFEST_ROOT_KEY_ID: &str = "signing:gh-manifest-root:1";
pub(super) const POLICY_ROOT_CREDENTIAL_SETTING: &str = "policy_root_credential";
pub(super) const POLICY_ROOT_PREFIX: &str = "signing:policy-root:";

/// Identifies the credential ids reserved from consumer signing and incoming transfers.
pub fn is_policy_root_id(id: &str) -> bool {
    id == GH_MANIFEST_ROOT_KEY_ID || id.starts_with(POLICY_ROOT_PREFIX)
}

pub(super) fn policy_root_mutation_protected(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<bool> {
    if id.starts_with(POLICY_ROOT_PREFIX) {
        return Ok(true);
    }
    if id != GH_MANIFEST_ROOT_KEY_ID {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE name = ?1 AND value = ?2)",
        [POLICY_ROOT_CREDENTIAL_SETTING, id],
        |row| row.get(0),
    )
}

fn policy_root_identity(credential_id: &str, pem: &str) -> Option<Value> {
    let public = crate::signing::ed25519_public_bytes(pem).ok()?;
    let digest = hex32(&Sha256::digest(public).into());
    // The card fingerprint is the first 32 hex digits in eight groups of four.
    let fingerprint = (0..8)
        .map(|group| &digest[group * 4..group * 4 + 4])
        .collect::<Vec<_>>()
        .join(" ");
    Some(json!({
        "credential_id": credential_id,
        "key_id": &digest[..16],
        "public_key_hex": hex32(&public),
        "fingerprint": fingerprint,
    }))
}

pub(super) struct ManifestRoot {
    pub credential_id: String,
    pub record: VaultRecord,
}

pub(super) enum ManifestRootReadError {
    Sql(rusqlite::Error),
    Unusable,
}

impl EncryptedStore {
    pub(crate) fn show_policy_root_admin(&self) -> Result<Value, StoreOpError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            Ok(match self.read_gh_manifest_root_in_tx(&tx) {
                Ok(root) => std::str::from_utf8(root.record.payload.expose())
                    .ok()
                    .and_then(|pem| policy_root_identity(&root.credential_id, pem))
                    .ok_or(StoreOpError::PolicyRootAbsent),
                Err(ManifestRootReadError::Unusable) => Err(StoreOpError::PolicyRootAbsent),
                Err(ManifestRootReadError::Sql(error)) => return Err(error),
            })
        })?
    }

    pub(super) fn read_gh_manifest_root_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> Result<ManifestRoot, ManifestRootReadError> {
        use ManifestRootReadError::{Sql, Unusable};
        let credential_id: String = tx
            .query_row(
                "SELECT value FROM settings WHERE name = ?1 AND typeof(value) = 'text'",
                [POLICY_ROOT_CREDENTIAL_SETTING],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Sql)?
            .filter(|id| is_policy_root_id(id))
            .ok_or(Unusable)?;
        let (version, state, blob): (i64, String, Vec<u8>) = tx
            .query_row(
                "SELECT record_version, state, envelope FROM credentials WHERE credential_id = ?1",
                [&credential_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(Sql)?
            .ok_or(Unusable)?;
        if RecordState::from_str(&state) != RecordState::Active {
            return Err(Unusable);
        }
        let plaintext = open_credential_read_only(&self.key, &credential_id, version, &blob)
            .map_err(|_| Unusable)?;
        let record = VaultRecord::decode(&plaintext).map_err(|_| Unusable)?;
        if record.kind != CredentialKind::SigningKey {
            return Err(Unusable);
        }
        Ok(ManifestRoot {
            credential_id,
            record,
        })
    }
}
