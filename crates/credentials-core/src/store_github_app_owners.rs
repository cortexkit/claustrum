//! Record which Fonso each hand-saved GitHub App belongs to.
//!
//! `ck auth github-app create` records the owner when it saves an App. An App saved by
//! hand has none, although the signed bot permission policy already pairs it with one
//! Fonso. This copies exactly that pairing onto the App's row and never replaces an
//! owner that is already there.

use rusqlite::{params, OptionalExtension, Transaction};
use serde::Serialize;
use serde_json::{json, Value};

use super::agent_policy::{
    active_agent_policy_summary_conn, AgentPolicySummary, StoreAgentPolicyError,
};
use super::gh_admin::sql;
use super::github_app_store::github_app_operator_role;
use super::{
    agent_moves, append_audit_tx, hex32, now_ms, AuditOp, AuditRecord, EncryptedStore, RecordState,
    StoreOpError,
};
use crate::agent_policy::{valid_github_app_agent, AgentPolicy, Binding};

#[cfg(test)]
#[path = "store_github_app_owners_tests.rs"]
mod tests;

/// Why one App was left alone. The other Apps in the same policy are still recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Refusal {
    PolicyAppHasTwoAgents,
    PolicyAgentHasTwoApps,
    AppMissing,
    OwnerDiffers,
    AppNotActive,
    AppIdentityMissing,
    AppInstallPending,
    AgentInvalid,
    AgentHasOtherApp,
    AgentMoveInProgress,
    AgentHeldElsewhere,
    AppKeyUnusable,
}

enum Verdict {
    Record {
        app_id: String,
        slug: String,
    },
    AlreadyRecorded,
    Refused {
        reason: Refusal,
        /// The recorded Fonso or the Fonso's other App, when that is what blocks this one.
        conflicts_with: Option<String>,
    },
}

impl From<Refusal> for Verdict {
    fn from(reason: Refusal) -> Self {
        Self::Refused {
            reason,
            conflicts_with: None,
        }
    }
}

impl EncryptedStore {
    /// Record the owner of every App the active signed policy binds, in one fenced
    /// transaction. A dry run gives the same report from a read and writes nothing.
    pub(crate) fn record_github_app_owners_admin(
        &self,
        dry_run: bool,
        actor: &str,
    ) -> Result<Value, StoreOpError> {
        if dry_run {
            return self.store.with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                Ok(self.record_github_app_owners_in_tx(&tx, None))
            })?;
        }
        self.fenced_write_or_refuse(|tx| Ok(self.record_github_app_owners_in_tx(tx, Some(actor))))
    }

    /// `actor` is absent for a dry run.
    fn record_github_app_owners_in_tx(
        &self,
        tx: &Transaction<'_>,
        actor: Option<&str>,
    ) -> Result<Value, StoreOpError> {
        github_app_operator_role(tx)?;
        // Recording changes an input of the frozen permission batch, so it waits like
        // every other policy change does.
        super::agent_policy_migration::require_policy_editable(tx)?;
        let (active, policy) = self.active_verified_policy(tx)?;
        let bindings: Vec<&Binding> = policy
            .bindings
            .iter()
            .filter(|binding| binding.service == "github")
            .collect();
        let apps = self.record_owners(tx, &bindings, &active, actor)?;
        let count = |outcome: &str| apps.iter().filter(|app| app["outcome"] == outcome).count();
        Ok(json!({
            "dry_run": actor.is_none(),
            "policy_version": active.version,
            "policy_sha256": active.policy_sha256,
            "recorded": count("recorded"),
            "already_recorded": count("already_recorded"),
            "refused": count("refused"),
            "apps": apps,
        }))
    }

    fn active_verified_policy(
        &self,
        tx: &Transaction<'_>,
    ) -> Result<(AgentPolicySummary, AgentPolicy), StoreOpError> {
        let active = active_agent_policy_summary_conn(tx)
            .map_err(sql)?
            .ok_or_else(|| {
                StoreOpError::Encode(
                    "policy_not_converged: no signed bot permission policy is active on every computer"
                        .into(),
                )
            })?;
        let policy =
            self.verified_agent_policy_in_tx(tx, &active)
                .map_err(|error| match error {
                    StoreAgentPolicyError::Sql(error) => sql(error),
                    StoreAgentPolicyError::Root(error @ StoreOpError::Store(_)) => error,
                    _ => StoreOpError::Encode(
                        "policy_unavailable: the active bot permission policy did not verify"
                            .into(),
                    ),
                })?;
        Ok((active, policy))
    }

    fn record_owners(
        &self,
        tx: &Transaction<'_>,
        bindings: &[&Binding],
        policy: &AgentPolicySummary,
        actor: Option<&str>,
    ) -> Result<Vec<Value>, StoreOpError> {
        let now = now_ms();
        bindings
            .iter()
            .map(|binding| {
                let mut item = json!({
                    "credential_id": binding.identity,
                    "agent": binding.agent,
                });
                match self.owner_verdict(tx, bindings, binding)? {
                    Verdict::Record { app_id, slug } => {
                        if let Some(actor) = actor {
                            self.write_owner(tx, binding, (&app_id, &slug), policy, actor, now)?;
                        }
                        item["outcome"] = json!("recorded");
                    }
                    Verdict::AlreadyRecorded => item["outcome"] = json!("already_recorded"),
                    Verdict::Refused {
                        reason,
                        conflicts_with,
                    } => {
                        item["outcome"] = json!("refused");
                        item["reason"] = json!(reason);
                        if let Some(other) = conflicts_with {
                            item["conflicts_with"] = json!(other);
                        }
                    }
                }
                Ok(item)
            })
            .collect()
    }

    fn write_owner(
        &self,
        tx: &Transaction<'_>,
        binding: &Binding,
        (app_id, slug): (&str, &str),
        policy: &AgentPolicySummary,
        actor: &str,
        now: i64,
    ) -> Result<(), StoreOpError> {
        let changed = tx
            .execute(
                "UPDATE credentials SET github_app_created_at_ms = ?2, github_app_agent = ?3
                 WHERE credential_id = ?1 AND github_app_agent IS NULL",
                params![binding.identity, now, binding.agent],
            )
            .map_err(sql)?;
        if changed != 1 {
            return Err(StoreOpError::CasMismatch);
        }
        let input = serde_json::to_vec(&(
            app_id,
            slug,
            &binding.agent,
            policy.version,
            &policy.policy_sha256,
        ))
        .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::GitHubAppOwnerRecord,
                credential_id: Some(binding.identity.clone()),
                payload_hash: Some(hex32(&crate::audit::payload_fingerprint(
                    &self.audit_key,
                    &input,
                ))),
                actor: format!("{actor}/owner:{}", binding.agent),
                alarm: None,
            },
        )
        .map_err(sql)?;
        Ok(())
    }

    fn owner_verdict(
        &self,
        tx: &Transaction<'_>,
        bindings: &[&Binding],
        binding: &Binding,
    ) -> Result<Verdict, StoreOpError> {
        // The policy parser refuses both kinds of doubled pairing today. Checking here
        // keeps the first of two pairings from winning if a later policy version allows
        // them.
        let doubled = |same: fn(&Binding) -> &str, other: fn(&Binding) -> &str| {
            bindings
                .iter()
                .any(|row| same(row) == same(binding) && other(row) != other(binding))
        };
        if doubled(|row| &row.identity, |row| &row.agent) {
            return Ok(Refusal::PolicyAppHasTwoAgents.into());
        }
        if doubled(|row| &row.agent, |row| &row.identity) {
            return Ok(Refusal::PolicyAgentHasTwoApps.into());
        }

        type AppRow = (String, Option<String>, Option<String>, Option<String>, bool);
        let row: Option<AppRow> = tx
            .query_row(
                "SELECT state, github_app_id, github_app_slug, github_app_agent,
                        github_app_install_pending
                 FROM credentials WHERE credential_id = ?1",
                [&binding.identity],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(sql)?;
        let Some((state, app_id, slug, owner, install_pending)) = row else {
            return Ok(Refusal::AppMissing.into());
        };
        if let Some(owner) = owner {
            return Ok(if owner == binding.agent {
                Verdict::AlreadyRecorded
            } else {
                Verdict::Refused {
                    reason: Refusal::OwnerDiffers,
                    conflicts_with: Some(owner),
                }
            });
        }
        if RecordState::from_str(&state) != RecordState::Active {
            return Ok(Refusal::AppNotActive.into());
        }
        let Some((app_id, slug)) = app_id.zip(slug) else {
            return Ok(Refusal::AppIdentityMissing.into());
        };
        if install_pending {
            return Ok(Refusal::AppInstallPending.into());
        }
        // Moving a Fonso to another computer fails outright on an owner id in any other
        // form, so an older name in the policy must not become a recorded owner.
        if !valid_github_app_agent(&binding.agent) {
            return Ok(Refusal::AgentInvalid.into());
        }
        let other_app: Option<String> = tx
            .query_row(
                "SELECT credential_id FROM credentials WHERE github_app_agent = ?1",
                [&binding.agent],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        if other_app.is_some() {
            return Ok(Verdict::Refused {
                reason: Refusal::AgentHasOtherApp,
                conflicts_with: other_app,
            });
        }
        if let Some(refusal) = move_refusal(agent_moves::check_agent_mutation(tx, &binding.agent))?
        {
            return Ok(refusal.into());
        }
        if let Some(refusal) = move_refusal(agent_moves::check_app_mutation(tx, &binding.identity))?
        {
            return Ok(refusal.into());
        }
        // A move carries an owned App with its key, and fails if the key can't be used.
        // Without an owner the Fonso still moves, only without this App.
        match self.require_active_github_app(tx, &binding.identity) {
            Ok(()) => Ok(Verdict::Record { app_id, slug }),
            Err(StoreOpError::Encode(_) | StoreOpError::Decrypt(_) | StoreOpError::Corrupt(_)) => {
                Ok(Refusal::AppKeyUnusable.into())
            }
            Err(error) => Err(error),
        }
    }
}

/// A move in progress, or a Fonso that left this computer, refuses only its own App.
fn move_refusal(check: Result<(), StoreOpError>) -> Result<Option<Refusal>, StoreOpError> {
    match check {
        Ok(()) => Ok(None),
        Err(StoreOpError::Encode(message)) if message.starts_with("agent_held_elsewhere:") => {
            Ok(Some(Refusal::AgentHeldElsewhere))
        }
        Err(StoreOpError::Encode(message)) if message.starts_with("invalid_state:") => {
            Ok(Some(Refusal::AgentMoveInProgress))
        }
        Err(error) => Err(error),
    }
}
