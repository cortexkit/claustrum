use super::gh_manifests::{is_policy_root_id, POLICY_ROOT_CREDENTIAL_SETTING};
use super::github_app_store::github_app_attested_agent;
use super::policy_token::{authorization_mode, AuthorizationMode};
use super::{append_audit_tx, hex32, now_ms, payload_hash, EncryptedStore, StoreOpError};
use super::{store_agent_secrets::secret_home_role_conn, SecretHomeRole};
use crate::audit::{AuditCtx, AuditOp, AuditRecord, GhManifestAudit};
use crate::gh_manifest::{GhManifest, ManifestBindingStatement, ManifestValue};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

pub const MANIFEST_ONE_TAP_SETTING: &str = "manifest.one_tap";
pub const GH_MANIFEST_PROPOSAL_LIFETIME_LIMIT_MS: i64 = 24 * 60 * 60 * 1000;

pub(super) fn one_tap_status(conn: &Connection) -> &'static str {
    match conn
        .query_row(
            "SELECT value FROM settings WHERE name=?1",
            [MANIFEST_ONE_TAP_SETTING],
            |row| row.get::<_, String>(0),
        )
        .optional()
    {
        Ok(None) => "off",
        Ok(Some(value)) if value == "true" => "on",
        Ok(Some(value)) if value == "false" => "off",
        _ => "unreadable",
    }
}

/// Show the gate without loading secrets or acquiring the writer lease.
pub fn manifest_one_tap_status_read_only(path: &std::path::Path) -> Result<String, StoreOpError> {
    let store_error = |error: rusqlite::Error| StoreOpError::Store(error.to_string());
    if !path
        .try_exists()
        .map_err(|error| StoreOpError::Store(error.to_string()))?
    {
        return Ok("off".into());
    }
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(store_error)?;
    let has_settings: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings')",
            [],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    Ok(if has_settings {
        one_tap_status(&conn)
    } else {
        "off"
    }
    .into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhManifestProposalError {
    NotFound,
    AppNotInstalled,
    InstallationUnusable,
    IdentityMismatch,
    OneTapDisabled,
    ManifestSetupIncomplete,
    AlreadyBound {
        version: i64,
        manifest_sha256: String,
    },
    BoundToOtherAgent,
    HolderNotBound,
    FleetUnnamed,
    RepositoryPendingOtherAgent,
    RepositoryUnsupported,
    GrantsMode,
    StaleBase,
    NotReproducible,
    GithubUnavailable,
    /// Removals made while this vault was off may not have arrived yet.
    GrantRevocationsPending,
    StoreError,
}

/// Identity and installation checks belong to the caller. The repository spelling
/// and permissions here must be the installation check's full_name and permission map.
#[derive(Debug, Clone)]
pub struct GhManifestProposalInput {
    pub agent_id: String,
    pub app_id: i64,
    pub app_slug: String,
    pub repo: String,
    pub installation_permissions: BTreeMap<String, String>,
}

/// An immutable checked base. Only the store can construct one; the write path
/// rechecks its version after acquiring the writer.
#[derive(Debug, Clone)]
pub struct PreparedGhManifestProposal {
    input: GhManifestProposalInput,
    prior: GhManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhManifestProposal {
    pub proposal_id: String,
    pub agent_id: String,
    pub app_id: i64,
    pub app_slug: String,
    pub repo: String,
    pub installation_permissions: Vec<u8>,
    pub base_version: i64,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha256: String,
    pub statement_bytes: Vec<u8>,
    pub statement_sha256: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

pub(super) fn setup_root_credential_id(conn: &Connection) -> rusqlite::Result<Option<String>> {
    let id = conn.query_row(
        "SELECT root.value FROM settings AS root WHERE root.name=?1 AND typeof(root.value)='text' \
         AND EXISTS(SELECT 1 FROM credentials WHERE credential_id=root.value AND state='active') \
         AND EXISTS(SELECT 1 FROM gh_manifests) \
         AND EXISTS(SELECT 1 FROM settings WHERE name=?2 AND value != '')",
        params![POLICY_ROOT_CREDENTIAL_SETTING, crate::federation::SELF_MEMBER_SETTING],
        |row| row.get::<_, String>(0),
    ).optional()?;
    Ok(id.filter(|id| is_policy_root_id(id)))
}

/// What policy mode requires before a proposal: the one-tap switch first, then a root,
/// a manifest and this vault's own member id. Without that id, the Agent Foundational
/// Toolkit (AFT) on this computer cannot report that it uses the resulting manifest.
/// Grants mode signs no manifest, so a caller must read the mode first, in the same
/// transaction.
pub(super) fn policy_mode_refusal(
    conn: &Connection,
) -> rusqlite::Result<Option<GhManifestProposalError>> {
    if one_tap_status(conn) != "on" {
        return Ok(Some(GhManifestProposalError::OneTapDisabled));
    }
    Ok(setup_root_credential_id(conn)?
        .is_none()
        .then_some(GhManifestProposalError::ManifestSetupIncomplete))
}

fn has_ahead_activation(conn: &Connection, version: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM gh_manifest_activations WHERE retired_at_ms IS NULL AND version > ?1)",
        [version], |row| row.get(0),
    )
}

impl EncryptedStore {
    /// Read only an active GitHub App's OAuth material for proposal checks. Unlike
    /// ordinary credential reads, damaged bytes are not quarantined here: a refused
    /// proposal must leave both the credential and the audit chain unchanged.
    pub fn github_app_oauth_for_manifest_proposal(
        &self,
        record_id: &str,
        agent: &str,
    ) -> Result<crate::oauth::OAuthCredential, GhManifestProposalError> {
        use GhManifestProposalError as Error;
        if !record_id
            .strip_prefix("github_app:")
            .is_some_and(crate::agent_policy::valid_app_slug)
        {
            return Err(Error::AppNotInstalled);
        }
        let row = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT state, record_version, envelope, github_app_agent FROM credentials WHERE credential_id=?1",
                [record_id],
                |row| Ok((row.get::<_, String>(0)?, super::get_sql_uint::<u64>(row, 1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, Option<String>>(3)?)),
            ).optional().and_then(|row| Ok((row, authorization_mode(conn)?)))
        }).map_err(|_| Error::StoreError)?;
        let (Some((state, version, blob, attested_agent)), mode) = row else {
            return Err(Error::AppNotInstalled);
        };
        match mode {
            Some(AuthorizationMode::Grants) if attested_agent.as_deref() != Some(agent) => {
                return Err(Error::HolderNotBound);
            }
            Some(AuthorizationMode::Policy)
                if attested_agent.is_some_and(|current| current != agent) =>
            {
                return Err(Error::IdentityMismatch);
            }
            None => return Err(Error::StoreError),
            _ => {}
        }
        if state != super::RecordState::Active.as_str() {
            return Err(Error::InstallationUnusable);
        }
        self.open_github_app_material(record_id, version, &blob)
            .map_err(|_| Error::StoreError)?
            .ok_or(Error::InstallationUnusable)
    }

    /// Malformed or unreadable values never enable statement creation.
    pub fn manifest_one_tap_enabled(&self) -> bool {
        self.store
            .with_conn(|conn| Ok(one_tap_status(conn) == "on"))
            .unwrap_or(false)
    }

    /// Preserve the distinction between an explicit off value and unreadable data.
    pub fn manifest_one_tap_status(&self) -> String {
        self.store
            .with_conn(|conn| Ok(one_tap_status(conn).to_owned()))
            .unwrap_or_else(|_| "unreadable".into())
    }

    pub fn set_manifest_one_tap_audited(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_manifest_one_tap_audited_approved(
            enabled,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_manifest_one_tap_audited_approved(
        &self,
        enabled: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write_or_refuse_approved(approval, |tx| {
            // One-tap approval signs a list on the phone. Turning it off stays possible.
            if enabled {
                if let Err(error) = super::agent_policy_migration::refuse_in_grants_mode(tx) {
                    return Ok(Err(error));
                }
            }
            let wanted = if enabled { "true" } else { "false" };
            let old: Option<rusqlite::types::Value> = tx
                .query_row("SELECT value FROM settings WHERE name=?1", [MANIFEST_ONE_TAP_SETTING], |row| row.get(0))
                .optional()?;
            if old == Some(rusqlite::types::Value::Text(wanted.into())) {
                return Ok(Ok(false));
            }
            tx.execute(
                "INSERT INTO settings (name,value,updated_at_ms) VALUES (?1,?2,?3) \
                 ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at_ms=excluded.updated_at_ms",
                params![MANIFEST_ONE_TAP_SETTING, wanted, now_ms()],
            )?;
            let mut payload = Vec::new();
            crate::agent_secret::push_field(&mut payload, wanted.as_bytes());
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: AuditOp::GhManifestOneTapSet,
                credential_id: None,
                payload_hash: Some(hex32(&payload_hash(&payload))),
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            })?;
            Ok(Ok(true))
        })
    }

    /// Refuse a proposal before any outbound call. The mode and what policy mode
    /// requires come from one snapshot. A pass decides nothing: the write transaction
    /// reads the mode again.
    pub fn check_binding_proposal_setup(&self) -> Result<(), GhManifestProposalError> {
        let refusal = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            if authorization_mode(&tx)? == Some(AuthorizationMode::Grants) {
                return Ok(None);
            }
            policy_mode_refusal(&tx)
        });
        match refusal {
            Ok(None) => Ok(()),
            Ok(Some(error)) => Err(error),
            Err(_) => Err(GhManifestProposalError::StoreError),
        }
    }

    /// Run the local checks after identity and installation discovery, without
    /// writing anything. Binding and activation refusals precede reproducibility.
    pub fn prepare_gh_manifest_proposal(
        &self,
        input: GhManifestProposalInput,
    ) -> Result<PreparedGhManifestProposal, GhManifestProposalError> {
        self.store.with_conn(|conn| {
            use GhManifestProposalError as Error;
            // One snapshot, so a switch to grants mode cannot fall between the mode and
            // the setup that only policy mode needs.
            let conn = &conn.unchecked_transaction()?;
            let mode = authorization_mode(conn)?;
            if mode == Some(AuthorizationMode::Grants) {
                return Ok(Err(Error::GrantsMode));
            }
            if setup_root_credential_id(conn)?.is_none() {
                return Ok(Err(Error::ManifestSetupIncomplete));
            }
            if mode.is_none() {
                return Ok(Err(Error::StoreError));
            }
            let (version, bytes, hash): (i64, Vec<u8>, String) = conn.query_row(
                "SELECT version,manifest_bytes,manifest_sha256 FROM gh_manifests ORDER BY version DESC LIMIT 1",
                [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            // This decode is only for the binding lookup. The ordered parser below
            // separately proves that the original bytes can be reproduced exactly.
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(bindings) = value.get("bindings").and_then(|value| value.as_object()) {
                    if let Some((_, agent)) = bindings.iter().find(|(repo, _)| repo.eq_ignore_ascii_case(&input.repo)) {
                        return Ok(Err(if agent.as_str() == Some(&input.agent_id) {
                            Error::AlreadyBound { version, manifest_sha256: hash }
                        } else { Error::BoundToOtherAgent }));
                    }
                }
            }
            if has_ahead_activation(conn, version)? { return Ok(Err(Error::StaleBase)); }
            let prior = match GhManifest::parse_reproducible(&bytes) {
                Ok(prior) if prior.version() == version && prior.manifest_sha256() == hash => prior,
                _ => return Ok(Err(Error::NotReproducible)),
            };
            Ok(Ok(PreparedGhManifestProposal { input, prior }))
        }).map_err(|_| GhManifestProposalError::StoreError)?
    }

    /// Check admission only after holding the writer. Once admitted, the operation
    /// completes without rechecking the deadline; callers must await its result.
    pub fn propose_gh_manifest_binding(
        &self,
        prepared: &PreparedGhManifestProposal,
        actor: &str,
        before_deadline: impl FnOnce() -> bool,
        clock: impl FnOnce() -> i64,
    ) -> Result<GhManifestProposal, GhManifestProposalError> {
        self.fenced_write(|tx| {
            use GhManifestProposalError as Error;
            if !before_deadline() { return Ok(Err(Error::GithubUnavailable)); }
            match secret_home_role_conn(tx) {
                SecretHomeRole::Single | SecretHomeRole::Home { .. } => {}
                SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. } => return Ok(Err(Error::NotFound)),
                SecretHomeRole::StoreError => return Ok(Err(Error::StoreError)),
            }
            match authorization_mode(tx)? {
                Some(AuthorizationMode::Grants) => return Ok(Err(Error::GrantsMode)),
                Some(AuthorizationMode::Policy) => {}
                None => return Ok(Err(Error::StoreError)),
            }
            let now = clock();
            let base = prepared.prior.version();
            let newest: Option<i64> = tx.query_row("SELECT MAX(version) FROM gh_manifests", [], |row| row.get(0))?;
            if newest != Some(base) || has_ahead_activation(tx, base)? { return Ok(Err(Error::StaleBase)); }
            let input = &prepared.input;
            if github_app_attested_agent(tx, &format!("github_app:{}", input.app_slug))?
                .is_some_and(|agent| agent != input.agent_id) {
                return Ok(Err(Error::IdentityMismatch));
            }
            let pending = tx.query_row(
                "SELECT proposal_id,agent_id,app_id,app_slug,repo,installation_permissions,base_version, \
                 manifest_bytes,manifest_sha256,statement_bytes,statement_sha256,created_at_ms,expires_at_ms \
                 FROM gh_manifest_proposals WHERE agent_id=?1 AND lower(repo)=lower(?2) AND state='pending'",
                params![input.agent_id, input.repo], proposal_row,
            ).optional()?;
            if let Some(pending) = &pending {
                if now < pending.expires_at_ms && pending.app_id == input.app_id && pending.app_slug == input.app_slug
                    && serde_json::from_slice::<BTreeMap<String, String>>(&pending.installation_permissions)
                        .is_ok_and(|permissions| permissions == input.installation_permissions) {
                    return Ok(Ok(pending.clone()));
                }
            }
            // External checks may finish after the operator turns off new proposals.
            if one_tap_status(tx) != "on" { return Ok(Err(Error::OneTapDisabled)); }
            // Build before changing an expired row: every refusal must leave all
            // manifest tables and the audit chain unchanged.
            let proposal = match build_proposal(prepared, now) {
                Ok(proposal) => proposal,
                Err(error) => return Ok(Err(error)),
            };
            if let Some(pending) = pending {
                let state = if now >= pending.expires_at_ms { "expired" } else { "superseded" };
                tx.execute("UPDATE gh_manifest_proposals SET state=?1 WHERE proposal_id=?2", params![state, pending.proposal_id])?;
                append_audit_tx(tx, &self.audit_key, &GhManifestAudit::ProposalState {
                    proposal_id: &pending.proposal_id, from: "pending", to: state,
                }.record(actor, None))?;
            }
            tx.execute(
                "INSERT INTO gh_manifest_proposals \
                 (proposal_id,agent_id,app_id,app_slug,repo,installation_permissions,base_version, \
                  manifest_bytes,manifest_sha256,statement_bytes,statement_sha256,created_at_ms,expires_at_ms,state) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'pending')",
                params![proposal.proposal_id, proposal.agent_id, proposal.app_id, proposal.app_slug,
                    proposal.repo, proposal.installation_permissions, proposal.base_version,
                    proposal.manifest_bytes, proposal.manifest_sha256, proposal.statement_bytes,
                    proposal.statement_sha256, proposal.created_at_ms, proposal.expires_at_ms],
            )?;
            append_audit_tx(tx, &self.audit_key, &GhManifestAudit::Propose {
                proposal_id: &proposal.proposal_id, agent_id: &proposal.agent_id, repo: &proposal.repo,
                base_version: proposal.base_version, manifest_sha256: &proposal.manifest_sha256,
                statement_sha256: &proposal.statement_sha256,
            }.record(actor, None))?;
            Ok(Ok(proposal))
        }).map_err(|_| GhManifestProposalError::StoreError)?
    }
}

fn build_proposal(
    prepared: &PreparedGhManifestProposal,
    now: i64,
) -> Result<GhManifestProposal, GhManifestProposalError> {
    let error = |_| GhManifestProposalError::StoreError;
    let input = &prepared.input;
    let proposal_id = crate::agent_secret::request_id(now).map_err(error)?;
    let expires_at_ms = now
        .checked_add(GH_MANIFEST_PROPOSAL_LIFETIME_LIMIT_MS)
        .ok_or(GhManifestProposalError::StoreError)?;
    let manifest = prepared
        .prior
        .build_next(&input.repo, &input.agent_id, now / 1000)
        .map_err(|_| GhManifestProposalError::NotReproducible)?;
    let statement = ManifestBindingStatement::new(
        proposal_id.clone(),
        input.agent_id.clone(),
        input.app_slug.clone(),
        input.repo.clone(),
        input.installation_permissions.clone(),
        &manifest,
        &prepared.prior,
        expires_at_ms,
    )
    .map_err(|_| GhManifestProposalError::NotReproducible)?;
    let statement_bytes = statement
        .canonical_bytes()
        .map_err(|_| GhManifestProposalError::NotReproducible)?;
    // Extract from the canonical statement so permission keys retain JCS's UTF-16
    // order, rather than the map's native string ordering.
    let canonical: ManifestValue = serde_json::from_slice(&statement_bytes)
        .map_err(|_| GhManifestProposalError::StoreError)?;
    let installation_permissions = serde_json::to_vec(
        canonical
            .get("installation_permissions")
            .expect("statement permissions"),
    )
    .map_err(|_| GhManifestProposalError::StoreError)?;
    Ok(GhManifestProposal {
        proposal_id,
        agent_id: input.agent_id.clone(),
        app_id: input.app_id,
        app_slug: input.app_slug.clone(),
        repo: input.repo.clone(),
        installation_permissions,
        base_version: prepared.prior.version(),
        manifest_bytes: manifest.to_bytes(),
        manifest_sha256: statement.manifest_sha256,
        statement_sha256: hex32(&payload_hash(&statement_bytes)),
        statement_bytes,
        created_at_ms: now,
        expires_at_ms,
    })
}

pub(super) fn proposal_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GhManifestProposal> {
    Ok(GhManifestProposal {
        proposal_id: row.get(0)?,
        agent_id: row.get(1)?,
        app_id: row.get(2)?,
        app_slug: row.get(3)?,
        repo: row.get(4)?,
        installation_permissions: row.get(5)?,
        base_version: row.get(6)?,
        manifest_bytes: row.get(7)?,
        manifest_sha256: row.get(8)?,
        statement_bytes: row.get(9)?,
        statement_sha256: row.get(10)?,
        created_at_ms: row.get(11)?,
        expires_at_ms: row.get(12)?,
    })
}

#[cfg(test)]
#[path = "store_gh_proposal_tests.rs"]
mod tests;
