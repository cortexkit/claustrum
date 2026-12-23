use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;

use super::{
    fleet_records::FleetRecordTransaction,
    policy_token::{authorization_mode, AuthorizationMode},
    store_agent_secrets::secret_home_role_conn,
    EncryptedStore, SecretHomeRole, StoreOpError,
};
use crate::agent_policy::{
    github_default_rule_set, policy_sha256, signed_input, valid_github_app_agent,
    validate_signer_rule_sets, AgentPolicy, PolicyError, RuleSet,
};
use crate::enrollment::decode_lower_hex_32;
use crate::signing::public_key_ed25519;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgentPolicySource {
    Ceremony,
    OneTap,
}

impl AgentPolicySource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ceremony => "ceremony",
            Self::OneTap => "one_tap",
        }
    }
}

pub(crate) struct AgentPolicyVersion<'a> {
    pub version: i64,
    pub policy_bytes: &'a [u8],
    pub policy_sha256: &'a str,
    pub key_id: &'a str,
    pub signature: &'a [u8; 64],
    pub signed_at_ms: i64,
    pub source: AgentPolicySource,
    pub approval_seq: i64,
    pub manifest_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentPolicySummary {
    pub version: i64,
    pub policy_sha256: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ActiveAgentPolicy {
    pub version: i64,
    pub policy_sha256: String,
    pub manifest_version: i64,
    pub policy_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AgentPolicyRollout {
    pub manifest_version: u64,
    pub policy_version: u64,
}

#[derive(Debug)]
pub struct AgentPolicyRead<T> {
    pub role: SecretHomeRole,
    pub ready: Option<T>,
    pub rollout: Option<AgentPolicyRollout>,
}

#[derive(Debug)]
pub(crate) enum StoreAgentPolicyError {
    Policy(PolicyError),
    VersionMismatch,
    DigestMismatch,
    Root(StoreOpError),
    UnusableRoot,
    KeyIdMismatch,
    RootKeyIdMismatch,
    InvalidSignature,
    MissingManifest,
    ManifestSourceMismatch,
    ApprovalMismatch,
    Sql(rusqlite::Error),
}

impl From<PolicyError> for StoreAgentPolicyError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

impl From<rusqlite::Error> for StoreAgentPolicyError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sql(error)
    }
}

impl From<StoreAgentPolicyError> for StoreOpError {
    fn from(error: StoreAgentPolicyError) -> Self {
        use StoreAgentPolicyError::*;
        match error {
            Policy(error) => Self::Encode(error.to_string()),
            Root(error) => error,
            Sql(error) => super::gh_admin::sql(error),
            invariant => Self::Corrupt(format!("policy storage validation failed: {invariant:?}")),
        }
    }
}

pub(super) fn has_agent_policy_conn(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_policies)", [], |row| {
        row.get(0)
    })
}

pub(super) fn paired_agent_policy_conn(
    conn: &Connection,
    manifest_version: i64,
) -> rusqlite::Result<Option<AgentPolicySummary>> {
    conn.query_row(
        "SELECT version, policy_sha256 FROM agent_policies WHERE manifest_version = ?1",
        [manifest_version],
        |row| {
            Ok(AgentPolicySummary {
                version: row.get(0)?,
                policy_sha256: row.get(1)?,
            })
        },
    )
    .optional()
}

pub(super) fn head_agent_policy_conn(
    conn: &rusqlite::Connection,
) -> Result<Option<AgentPolicy>, StoreOpError> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT policy_bytes FROM agent_policies ORDER BY version DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(super::gh_admin::sql)?;
    bytes
        .map(|bytes| {
            AgentPolicy::parse_canonical(&bytes).map_err(|error| {
                StoreOpError::Corrupt(format!("stored policy is invalid: {error}"))
            })
        })
        .transpose()
}

pub(super) fn active_agent_policy_version_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<i64>> {
    Ok(active_agent_policy_summary_conn(conn)?.map(|policy| policy.version))
}

pub(super) fn active_agent_policy_summary_conn(
    conn: &Connection,
) -> rusqlite::Result<Option<AgentPolicySummary>> {
    Ok(agent_policy_fleet_conn(conn)?.ready)
}

#[derive(Default)]
pub(super) struct AgentPolicyFleet {
    pub ready: Option<AgentPolicySummary>,
    // A valid manifest report can precede the corresponding policy ceremony.
    reported: BTreeMap<i64, Option<AgentPolicySummary>>,
}

impl AgentPolicyFleet {
    /// Every reported version and the newest stored manifest must be paired
    /// before a token can be scoped. A manual sign can leave an unpaired manifest.
    pub fn covering_policies(
        &self,
        conn: &Connection,
    ) -> rusqlite::Result<Option<Vec<AgentPolicySummary>>> {
        let Some(mut policies) = self.reported.values().cloned().collect::<Option<Vec<_>>>() else {
            return Ok(None);
        };
        let Some(newest) = newest_manifest_policy_conn(conn)? else {
            return Ok(None);
        };
        if !policies.contains(&newest) {
            policies.push(newest);
        }
        Ok(Some(policies))
    }
}

fn newest_manifest_policy_conn(conn: &Connection) -> rusqlite::Result<Option<AgentPolicySummary>> {
    conn.query_row(
        "SELECT version, policy_sha256 FROM agent_policies \
         WHERE manifest_version = (SELECT MAX(version) FROM gh_manifests)",
        [],
        |row| {
            Ok(AgentPolicySummary {
                version: row.get(0)?,
                policy_sha256: row.get(1)?,
            })
        },
    )
    .optional()
}

/// Verify each computer's latest report before treating the lowest version as
/// the fleet floor. A missing, invalid or mismatched report establishes no floor.
pub(super) fn agent_policy_fleet_conn(conn: &Connection) -> rusqlite::Result<AgentPolicyFleet> {
    use super::gh_activations::{gh_manifest_expected_computers_conn, GhManifestVerdict};

    let mut digests = BTreeMap::new();
    let mut reported = BTreeMap::new();
    let computers = gh_manifest_expected_computers_conn(conn)?;
    let mut manifest_digest =
        conn.prepare_cached("SELECT manifest_sha256 FROM gh_manifests WHERE version = ?1")?;
    for computer in computers {
        let (Some(version), Some(digest), Some(GhManifestVerdict::Valid)) =
            (computer.version, computer.payload_sha256, computer.verdict)
        else {
            return Ok(AgentPolicyFleet::default());
        };
        if let std::collections::btree_map::Entry::Vacant(entry) = digests.entry(version) {
            let stored: Option<String> = manifest_digest
                .query_row([version], |row| row.get(0))
                .optional()?;
            let Some(stored) = stored else {
                return Ok(AgentPolicyFleet::default());
            };
            entry.insert(stored);
            reported.insert(version, paired_agent_policy_conn(conn, version)?);
        }
        if digests[&version] != digest {
            return Ok(AgentPolicyFleet::default());
        }
    }
    let Some((&floor, pair)) = reported.first_key_value() else {
        return Ok(AgentPolicyFleet::default());
    };
    let ready = match pair {
        Some(pair) => Some(pair.clone()),
        None => conn
            .query_row(
                "SELECT version, policy_sha256 FROM agent_policies WHERE manifest_version < ?1 \
             ORDER BY manifest_version DESC LIMIT 1",
                [floor],
                |row| {
                    Ok(AgentPolicySummary {
                        version: row.get(0)?,
                        policy_sha256: row.get(1)?,
                    })
                },
            )
            .optional()?,
    };
    Ok(AgentPolicyFleet { ready, reported })
}

impl EncryptedStore {
    /// Return the served policy's metadata for watchers.
    pub fn active_agent_policy_summary(
        &self,
    ) -> Result<(SecretHomeRole, Option<AgentPolicySummary>), StoreOpError> {
        self.active_agent_policy_summary_with_rollout()
            .map(|state| (state.role, state.ready))
    }

    pub fn active_agent_policy_summary_with_rollout(
        &self,
    ) -> Result<AgentPolicyRead<AgentPolicySummary>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                policy_read(
                    conn,
                    || {},
                    |_, ready| Ok(ready),
                    |policy| AgentPolicySummary {
                        version: policy.version,
                        policy_sha256: policy.policy_sha256,
                    },
                )
            })
            .map_err(StoreOpError::from)
    }

    /// Resolve the role, mode and served policy from the same read snapshot.
    /// Non-serving vaults return their role without reading any policy row.
    pub fn active_agent_policy(
        &self,
    ) -> Result<(SecretHomeRole, Option<ActiveAgentPolicy>), StoreOpError> {
        self.store
            .with_conn(|conn| active_agent_policy_read(conn, || {}))
            .map_err(StoreOpError::from)
    }

    pub fn active_agent_policy_with_rollout(
        &self,
    ) -> Result<AgentPolicyRead<ActiveAgentPolicy>, StoreOpError> {
        self.store
            .with_conn(|conn| policy_read(conn, || {}, read_ready_policy, |policy| policy))
            .map_err(StoreOpError::from)
    }

    pub(crate) fn prepare_github_app_manifest(
        &self,
        agent: &str,
        machine: Option<&str>,
    ) -> Result<serde_json::Value, StoreOpError> {
        if !valid_github_app_agent(agent) {
            return Err(StoreOpError::Encode(
                "agent_invalid: expected agent_ followed by 8 or 16 lowercase hex digits".into(),
            ));
        }
        let (app, policy, card_refusal) = self
            .store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                super::github_app_store::github_app_operator_role(&tx)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                let app = super::github_app_store::github_app_for_agent_conn(&tx, agent)?;
                let policy = if app.is_some() {
                    None
                } else {
                    head_agent_policy_conn(&tx).map_err(|_| rusqlite::Error::InvalidQuery)?
                };
                let card_refusal = if app.is_some() {
                    None
                } else {
                    card_refusal(self, &tx, machine)?
                };
                tx.commit()?;
                Ok((app, policy, card_refusal))
            })
            .map_err(|_| manifest_policy_unavailable())?;
        if let Some(app) = app {
            let slug = app
                .id
                .strip_prefix("github_app:")
                .ok_or_else(manifest_policy_unavailable)?;
            return Ok(serde_json::json!({
                "status": if app.pending { "pending" } else { "installed" },
                "slug": slug,
            }));
        }
        if let Some(refusal) = card_refusal {
            return Err(StoreOpError::Encode(refusal.into()));
        }
        let rules = match policy {
            Some(mut policy) => policy.rule_sets.remove("github"),
            None => Some(github_default_rule_set().map_err(|_| manifest_policy_unavailable())?),
        };

        Ok(serde_json::json!({
            "status": "absent",
            "default_permissions": github_app_manifest_permissions(rules.as_ref()),
            "default_events": ["issues", "issue_comment", "pull_request", "pull_request_review",
                "pull_request_review_comment", "release", "workflow_job", "workflow_run"],
        }))
    }

    /// Read one stored policy and check its signature again. Use this before writing what
    /// the policy states, because a row changed outside the vault can still parse.
    pub(super) fn verified_agent_policy_in_tx(
        &self,
        tx: &Transaction<'_>,
        stored: &AgentPolicySummary,
    ) -> Result<AgentPolicy, StoreAgentPolicyError> {
        let (bytes, key_id, signature): (Vec<u8>, String, [u8; 64]) = tx.query_row(
            "SELECT policy_bytes, key_id, signature FROM agent_policies WHERE version = ?1",
            [stored.version],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        self.verify_agent_policy_in_tx(
            tx,
            stored.version,
            &bytes,
            &stored.policy_sha256,
            &key_id,
            &signature,
        )
        .map(|(policy, _)| policy)
    }

    /// Check a policy's bytes, digest and signature against the current policy root.
    /// Returns the parsed policy and the root's credential id.
    fn verify_agent_policy_in_tx(
        &self,
        tx: &Transaction<'_>,
        version: i64,
        bytes: &[u8],
        sha256: &str,
        key_id: &str,
        signature: &[u8; 64],
    ) -> Result<(AgentPolicy, String), StoreAgentPolicyError> {
        use StoreAgentPolicyError::*;

        let input = signed_input(bytes)?;
        let policy = AgentPolicy::parse_canonical(bytes)?;
        if policy.version != version {
            return Err(VersionMismatch);
        }
        if policy_sha256(bytes) != sha256 {
            return Err(DigestMismatch);
        }

        let root = self.gh_manifest_root_in_tx(tx).map_err(Root)?;
        let pem = std::str::from_utf8(root.record.payload.expose()).map_err(|_| UnusableRoot)?;
        let public = public_key_ed25519(pem).map_err(|_| UnusableRoot)?;
        if key_id != public.key_id {
            return Err(KeyIdMismatch);
        }
        if policy.root_key_id != public.key_id {
            return Err(RootKeyIdMismatch);
        }
        let public_bytes = decode_lower_hex_32(&public.public_key_hex).ok_or(UnusableRoot)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_bytes)
            .verify(&input, signature)
            .map_err(|_| InvalidSignature)?;
        Ok((policy, root.credential_id))
    }

    /// Verify the exact bytes and approval against the current root and paired manifest
    /// in the caller's writer transaction. No policy row is written before every check passes.
    pub(crate) fn store_agent_policy_in_tx(
        &self,
        tx: &Transaction<'_>,
        row: &AgentPolicyVersion<'_>,
    ) -> Result<(), StoreAgentPolicyError> {
        use StoreAgentPolicyError::*;

        let (policy, root_id) = self.verify_agent_policy_in_tx(
            tx,
            row.version,
            row.policy_bytes,
            row.policy_sha256,
            row.key_id,
            row.signature,
        )?;
        validate_signer_rule_sets(&policy)?;

        let (manifest_source, manifest_digest, manifest_approval): (String, String, Option<i64>) = tx
            .query_row(
                "SELECT source, manifest_sha256, approval_audit_seq FROM gh_manifests WHERE version = ?1",
                [row.manifest_version],
                |record| Ok((record.get(0)?, record.get(1)?, record.get(2)?)),
            )
            .optional()?
            .ok_or(MissingManifest)?;
        let approved_digest = match row.source {
            AgentPolicySource::Ceremony => row.policy_sha256,
            AgentPolicySource::OneTap => {
                if manifest_source != AgentPolicySource::OneTap.as_str() {
                    return Err(ManifestSourceMismatch);
                }
                if manifest_approval != Some(row.approval_seq) {
                    return Err(ApprovalMismatch);
                }
                &manifest_digest
            }
        };
        let approved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_log \
             WHERE seq = ?1 AND op = 'approval' AND credential_id = ?2 AND payload_hash = ?3)",
            params![row.approval_seq, root_id, approved_digest],
            |record| record.get(0),
        )?;
        if !approved {
            return Err(ApprovalMismatch);
        }

        tx.execute(
            "INSERT INTO agent_policies \
             (version, policy_bytes, policy_sha256, key_id, signature, signed_at_ms, source, approval_seq, manifest_version) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.version,
                row.policy_bytes,
                row.policy_sha256,
                row.key_id,
                row.signature.as_slice(),
                row.signed_at_ms,
                row.source.as_str(),
                row.approval_seq,
                row.manifest_version,
            ],
        )?;
        Ok(())
    }
}

fn active_agent_policy_read(
    conn: &Connection,
    after_role: impl FnOnce(),
) -> rusqlite::Result<(SecretHomeRole, Option<ActiveAgentPolicy>)> {
    policy_read(conn, after_role, read_ready_policy, |policy| policy)
        .map(|state| (state.role, state.ready))
}

fn policy_read<T>(
    conn: &Connection,
    after_role: impl FnOnce(),
    project_ready: impl FnOnce(&Connection, Option<AgentPolicySummary>) -> rusqlite::Result<Option<T>>,
    project_frozen: impl FnOnce(ActiveAgentPolicy) -> T,
) -> rusqlite::Result<AgentPolicyRead<T>> {
    let tx = conn.unchecked_transaction()?;
    let role = secret_home_role_conn(&tx);
    if !matches!(role, SecretHomeRole::Single | SecretHomeRole::Home { .. }) {
        return Ok(AgentPolicyRead {
            role,
            ready: None,
            rollout: None,
        });
    }
    after_role();
    match authorization_mode(&tx)? {
        Some(AuthorizationMode::Grants) => {
            let frozen = read_frozen_policy(&tx)?.map(project_frozen);
            tx.commit()?;
            return Ok(AgentPolicyRead {
                role,
                ready: frozen,
                rollout: None,
            });
        }
        Some(AuthorizationMode::Policy) => {}
        None => return Err(rusqlite::Error::InvalidQuery),
    }
    let summary = active_agent_policy_summary_conn(&tx)?;
    let ready_version = summary
        .as_ref()
        .and_then(|summary| u64::try_from(summary.version).ok());
    // Only signed manifest-and-policy pairs live in `agent_policies`, so a newer
    // manifest still waiting for its policy is never named as the rollout pair. It
    // pauses narrowed GitHub token minting instead (see `covering_policies`).
    let rollout = tx.query_row(
        "SELECT manifest_version, version FROM agent_policies ORDER BY manifest_version DESC LIMIT 1",
        [],
        |row| Ok(AgentPolicyRollout { manifest_version: super::get_sql_uint(row, 0)?, policy_version: super::get_sql_uint(row, 1)? }),
    ).optional()?.filter(|pair| Some(pair.policy_version) != ready_version);
    let ready = project_ready(&tx, summary)?;
    tx.commit()?;
    Ok(AgentPolicyRead {
        role,
        ready,
        rollout,
    })
}

pub(super) fn active_agent_policy_conn(
    conn: &Connection,
) -> rusqlite::Result<Option<ActiveAgentPolicy>> {
    read_ready_policy(conn, active_agent_policy_summary_conn(conn)?)
}

fn read_ready_policy(
    conn: &Connection,
    summary: Option<AgentPolicySummary>,
) -> rusqlite::Result<Option<ActiveAgentPolicy>> {
    summary
        .map(|summary| read_policy(conn, summary.version))
        .transpose()
}

/// `None` only for a vault that never had a policy. If a policy or a migration is on
/// record, a missing switched policy is damage and stays an error.
fn read_frozen_policy(conn: &Connection) -> rusqlite::Result<Option<ActiveAgentPolicy>> {
    let ever_had_policy: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_policies) \
             OR EXISTS(SELECT 1 FROM agent_policy_migration)",
        [],
        |row| row.get(0),
    )?;
    if !ever_had_policy {
        return Ok(None);
    }
    let (version, digest): (i64, String) = conn.query_row(
        "SELECT policy_version, policy_sha256 FROM agent_policy_migration \
         WHERE singleton = 1 AND phase = 'switched'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let policy = read_policy(conn, version)?;
    // Both read surfaces fail closed if the frozen document can no longer be served.
    if policy.policy_sha256 != digest || policy_sha256(policy.policy_text.as_bytes()) != digest {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Some(policy))
}

fn read_policy(conn: &Connection, version: i64) -> rusqlite::Result<ActiveAgentPolicy> {
    conn.query_row(
        "SELECT version, policy_sha256, manifest_version, policy_bytes \
         FROM agent_policies WHERE version = ?1",
        [version],
        |row| {
            let bytes = row.get::<_, Vec<u8>>(3)?;
            let policy_text = String::from_utf8(bytes).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Blob,
                    Box::new(error),
                )
            })?;
            Ok(ActiveAgentPolicy {
                version: row.get(0)?,
                policy_sha256: row.get(1)?,
                manifest_version: row.get(2)?,
                policy_text,
            })
        },
    )
}

/// What a bot's approval card still lacks on a vault that uses cards. Without a fleet
/// name or this computer's id no card can be written, so the new App would stay without
/// permission. An App that is already saved may still finish its installation.
fn card_refusal(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    machine: Option<&str>,
) -> rusqlite::Result<Option<&'static str>> {
    if authorization_mode(tx)? != Some(AuthorizationMode::Grants) {
        return Ok(None);
    }
    if machine.is_none() {
        return Ok(Some(
            "machine_id_missing: this computer has no id for an approval card yet",
        ));
    }
    let unnamed = FleetRecordTransaction::for_read(tx, store)
        .current_fleet()?
        .is_empty();
    Ok(unnamed.then_some("fleet_unnamed: Connected Devices has not named the fleet yet"))
}

fn manifest_policy_unavailable() -> StoreOpError {
    StoreOpError::Encode("policy_unavailable: could not read the serving GitHub policy".into())
}

fn github_app_manifest_permissions(rules: Option<&RuleSet>) -> BTreeMap<&str, &str> {
    let mut permissions = BTreeMap::from([
        ("actions", "read"),
        ("contents", "read"),
        ("issues", "read"),
        ("pull_requests", "read"),
    ]);
    for credential in rules
        .into_iter()
        .flat_map(|rules| &rules.kinds)
        .filter_map(|kind| kind.credential.as_ref())
    {
        for (name, level) in &credential.github_permissions {
            let existing = permissions.entry(name.as_str()).or_insert(level.as_str());
            if level == "admin" || (level == "write" && *existing == "read") {
                *existing = level.as_str();
            }
        }
    }
    permissions
}

#[cfg(test)]
#[path = "store_agent_policy_tests.rs"]
mod tests;
