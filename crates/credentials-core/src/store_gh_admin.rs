use super::{
    append_audit_tx, now_ms, AuditCtx, AuditOp, AuditRecord, EncryptedStore,
    GhManifestHandoffEnvelope, GhManifestSource, GhManifestVersion, StoreOpError,
};
use crate::agent_policy::manifest_projection;
use crate::gh_manifest::GhManifest;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};

pub(super) fn sql(error: rusqlite::Error) -> StoreOpError {
    StoreOpError::Store(error.to_string())
}

fn validate_version(
    tx: &rusqlite::Transaction<'_>,
    bytes: &[u8],
) -> Result<GhManifest, StoreOpError> {
    let manifest = GhManifest::parse_reproducible(bytes)
        .map_err(|error| StoreOpError::Encode(error.to_string()))?;
    let newest: Option<i64> = tx
        .query_row("SELECT MAX(version) FROM gh_manifests", [], |row| {
            row.get(0)
        })
        .map_err(sql)?;
    if newest.is_some_and(|newest| manifest.version() <= newest) {
        return Err(StoreOpError::Encode(
            "invalid_manifest_version: version must exceed the newest stored version".into(),
        ));
    }
    Ok(manifest)
}

impl EncryptedStore {
    // Preserve domain errors while making every error abort the transaction, even
    // when approval or signature audit rows have already been appended.
    pub(super) fn manifest_admin_transaction<T>(
        &self,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StoreOpError>,
    ) -> Result<T, StoreOpError> {
        self.fenced_write_or_refuse_approved(approval, |tx| {
            Ok(super::agent_policy_migration::require_policy_editable(tx).and_then(|()| f(tx)))
        })
    }

    pub(crate) fn import_gh_manifest_admin(
        &self,
        envelope: &GhManifestHandoffEnvelope,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<Value, StoreOpError> {
        self.manifest_admin_transaction(approval, |tx| {
            if super::agent_policy::has_agent_policy_conn(tx).map_err(sql)? {
                return Err(StoreOpError::Encode("manifest_import_after_policy".into()));
            }
            let manifest = validate_version(tx, envelope.manifest_bytes.as_bytes())?;
            // Imports become trusted bases; a withdrawn root cannot restore trust.
            let root = self
                .gh_manifest_root_in_tx(tx)
                .map_err(manifest_root_error)?;
            let corrupt = || StoreOpError::Corrupt("unusable manifest signing key".into());
            let pem = std::str::from_utf8(root.record.payload.expose()).map_err(|_| corrupt())?;
            let public = crate::signing::public_key_ed25519(pem).map_err(|_| corrupt())?;
            let public_bytes = public
                .public_key_hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|hex| {
                    let text = std::str::from_utf8(hex).map_err(|_| corrupt())?;
                    u8::from_str_radix(text, 16).map_err(|_| corrupt())
                })
                .collect::<Result<Vec<_>, _>>()?;
            if envelope.key_id != crate::signing::key_id_for_public(&public_bytes) {
                return Err(StoreOpError::Encode("key_id_mismatch".into()));
            }
            let invalid_signature = || StoreOpError::Encode("invalid_manifest_signature".into());
            let raw: [u8; 64] = STANDARD
                .decode(&envelope.signature)
                .map_err(|_| invalid_signature())?
                .try_into()
                .map_err(|_| invalid_signature())?;
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public_bytes)
                .verify(envelope.manifest_bytes.as_bytes(), &raw)
                .map_err(|_| invalid_signature())?;
            let signed_at_ms = manifest
                .issued_at_unix_secs()
                .checked_mul(1000)
                .ok_or_else(|| {
                    StoreOpError::Encode("issued_at_unix_secs overflows milliseconds".into())
                })?;
            let hash = manifest.manifest_sha256();
            self.store_gh_manifest_in_tx(
                tx,
                &GhManifestVersion {
                    version: manifest.version(),
                    manifest_bytes: envelope.manifest_bytes.as_bytes(),
                    manifest_sha256: &hash,
                    key_id: &envelope.key_id,
                    signature: &raw,
                    signed_at_ms,
                    source: GhManifestSource::Import,
                    approval_audit_seq: None,
                },
                AuditCtx::route_admin(AuditOp::GhManifestStore, actor),
            )
            .map_err(sql)?;
            Ok(json!({"version": manifest.version(), "manifest_sha256": hash}))
        })
    }

    pub(crate) fn sign_gh_manifest_admin(
        &self,
        manifest_bytes: &str,
        approver: &str,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<Value, StoreOpError> {
        self.manifest_admin_transaction(approval, |tx| {
            let manifest = validate_version(tx, manifest_bytes.as_bytes())?;
            if let Some(head) = super::agent_policy::head_agent_policy_conn(tx)? {
                let projection = manifest_projection(&manifest)
                    .map_err(|error| StoreOpError::Encode(error.to_string()))?;
                if projection != head.github_projection() {
                    return Err(StoreOpError::Encode("policy_binding_conflict".into()));
                }
            }
            self.sign_gh_manifest_ceremony_in_tx(
                tx,
                &manifest,
                manifest_bytes,
                &format!("{actor}/approver:{approver}"),
            )
        })
    }

    pub(super) fn sign_gh_manifest_ceremony_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        manifest: &GhManifest,
        manifest_bytes: &str,
        actor: &str,
    ) -> Result<Value, StoreOpError> {
        let root = self
            .gh_manifest_root_in_tx(tx)
            .map_err(manifest_root_error)?;
        let hash = manifest.manifest_sha256();
        let approval = append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::Approval,
                credential_id: Some(root.credential_id),
                payload_hash: Some(hash.clone()),
                actor: actor.to_owned(),
                alarm: None,
            },
        )
        .map_err(sql)?;
        let signed = self.sign_gh_manifest(
            tx,
            manifest_bytes.as_bytes(),
            AuditCtx::route_admin(AuditOp::GhManifestSign, actor),
        )?;
        let raw: [u8; 64] = STANDARD
            .decode(&signed.signature_b64)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(|| StoreOpError::Corrupt("unusable manifest signature".into()))?;
        self.store_gh_manifest_in_tx(
            tx,
            &GhManifestVersion {
                version: manifest.version(),
                manifest_bytes: manifest_bytes.as_bytes(),
                manifest_sha256: &hash,
                key_id: &signed.key_id,
                signature: &raw,
                signed_at_ms: now_ms(),
                source: GhManifestSource::Ceremony,
                approval_audit_seq: Some(approval.seq),
            },
            AuditCtx::route_admin(AuditOp::GhManifestStore, actor),
        )
        .map_err(sql)?;
        // The caller publishes this envelope only after the transaction commits.
        Ok(
            json!({"version": manifest.version(), "manifest_sha256": hash,
            "envelope": GhManifestHandoffEnvelope {
                key_id: signed.key_id,
                manifest_bytes: manifest_bytes.into(),
                signature: signed.signature_b64,
            }}),
        )
    }
}

pub(super) fn manifest_root_error(error: StoreOpError) -> StoreOpError {
    match error {
        StoreOpError::NotFound => StoreOpError::Encode("manifest_setup_incomplete".into()),
        error => error,
    }
}

impl EncryptedStore {
    pub(crate) fn export_gh_manifest_admin(
        &self,
        version: i64,
    ) -> Result<GhManifestHandoffEnvelope, StoreOpError> {
        let row =
            self.store
                .with_conn(|conn| {
                    conn.query_row(
            "SELECT key_id, manifest_bytes, signature FROM gh_manifests WHERE version = ?1",
            [version], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?)),
        ).optional()
                })?
                .ok_or(StoreOpError::NotFound)?;
        Ok(GhManifestHandoffEnvelope {
            key_id: row.0,
            manifest_bytes: String::from_utf8(row.1)
                .map_err(|_| StoreOpError::Corrupt("manifest is not UTF-8".into()))?,
            signature: STANDARD.encode(row.2),
        })
    }

    pub(crate) fn list_gh_manifests_admin(&self) -> Result<Value, StoreOpError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let versions = tx.prepare(
                "SELECT version, source, manifest_sha256, signed_at_ms FROM gh_manifests ORDER BY version",
            )?.query_map([], |row| Ok(json!({
                "version": row.get::<_, i64>(0)?,
                "source": row.get::<_, String>(1)?,
                "manifest_sha256": row.get::<_, String>(2)?,
                "signed_at_ms": row.get::<_, i64>(3)?,
            })))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut computers = std::collections::BTreeMap::new();
            for computer in super::gh_activations::gh_manifest_expected_computers_conn(&tx)? {
                let mut item = json!(computer);
                item["expected"] = json!(true);
                item["retired_at_ms"] = Value::Null;
                computers.insert(computer.member_id, item);
            }
            // Retired computers do not count for readiness but remain visible to operators.
            let retired = tx.prepare(
                "SELECT member_id, retired_at_ms FROM gh_manifest_activations WHERE retired_at_ms IS NOT NULL",
            )?.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (member, retired_at_ms) in retired {
                let item = json!({"member_id": member, "expected": false, "version": null,
                    "payload_sha256": null, "verdict": null, "reason": null, "reported_at_ms": null,
                    "retired_at_ms": retired_at_ms});
                computers.insert(member, item);
            }
            let computers: Vec<_> = computers.into_values().collect();
            tx.commit()?;
            Ok(json!({"versions": versions, "computers": computers}))
        }).map_err(StoreOpError::from)
    }
}

#[cfg(test)]
#[path = "store_gh_admin_tests.rs"]
mod tests;
