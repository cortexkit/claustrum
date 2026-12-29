//! Select only effective, accepted rows. Callers must still check the concrete use.

use super::secret_preparation::{action_survives, is_checked_use, serves_on, signs_in};
use super::{effect, FleetRecordGuard, FleetSecretUse};
use crate::agent_secret::{FlowIdentity, SecretScope, UseTarget};
use crate::store::fleet_records::{
    secrets::{PreparedSecret, SecretPin},
    AcceptedGrant, FleetRecordTransaction, GrantRow,
};
use crate::store::secret_coverage::Coverage;
use cingulate_grant::{SecretDestination, SecretKind};

impl FleetRecordGuard {
    /// Binding and target checks belong after this filter and before marking use or drift.
    pub(crate) fn fleet_secret_use_candidates(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: u64,
        includes: impl Fn(&AcceptedGrant, &GrantRow) -> bool,
    ) -> rusqlite::Result<Vec<FleetSecretUse>> {
        self.fleet_secret_use_candidates_in(tx, &tx.current_fleet()?, now, includes)
    }

    /// The same rows among the records of `fleet`. Only those of the current fleet may be
    /// used; a former fleet's are read to ask the person whether to keep them.
    pub(super) fn fleet_secret_use_candidates_in(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        now: u64,
        includes: impl Fn(&AcceptedGrant, &GrantRow) -> bool,
    ) -> rusqlite::Result<Vec<FleetSecretUse>> {
        if !tx.permission_mode_is_fleet()? || tx.computer_was_removed()? {
            return Ok(Vec::new());
        }
        let grants = tx.accepted_grants(fleet)?;
        let replacements = effect::replacements(&grants);
        let mut actions = effect::surviving_actions(tx, fleet, &grants, now)?;
        effect::subtract_local_removals(tx, fleet, &mut actions)?;
        let mut candidates = Vec::new();
        for grant in &grants {
            if !serves_on(tx, grant, self.machine_id(), now)?
                || replacements.contains_key(grant.key.id.as_str())
            {
                continue;
            }
            for row in &grant.rows {
                if !includes(grant, row)
                    || !is_checked_use(row)
                    || !action_survives(&actions, &grant.key.id, row)
                {
                    continue;
                }
                if let Some(stored) = tx.accepted_secret_use(&grant.key.id, &row.row_key)? {
                    candidates.push(FleetSecretUse {
                        row: row.clone(),
                        destination: stored.binding.destination,
                        methods: stored.methods,
                        binding_name: stored.binding.binding_name,
                        resolved_provider: stored.binding.resolved_provider,
                        key: grant.key.clone(),
                        pin: stored.binding.subject,
                        first_released: stored.first_released,
                        expires_at_ms: grant.expires_at_ms,
                        covered: stored.binding.covered,
                    });
                }
            }
        }
        Ok(candidates)
    }
}

pub(crate) fn flow_matches(row: &GrantRow, flow: &FlowIdentity, machine: &str) -> bool {
    let holder = &row.holder;
    holder["kind"] == "flow"
        && holder["machine_id"] == machine
        && holder["flow_id"] == flow.flow_id
        && holder["install_id"] == flow.install_id
        && holder["version"].as_u64() == Some(flow.version)
        && holder["code_hash"] == flow.code_hash
}

impl FleetSecretUse {
    /// Whether the person's yes also covers pressing the website's sign-in button.
    pub(crate) fn signs_in(&self) -> bool {
        signs_in(&self.row)
    }

    pub(super) fn binding(&self) -> PreparedSecret {
        PreparedSecret {
            answer_request_id: None,
            binding_name: self.binding_name.clone(),
            subject: self.pin.clone(),
            destination: self.destination.clone(),
            resolved_provider: self.resolved_provider.clone(),
            covered: self.covered.clone(),
        }
    }

    pub(crate) fn matches_secret(&self, name: &str, incarnation: &str, target: &UseTarget) -> bool {
        self.binding_name == name
            && self.row.subject["id"] == name
            && matches!(&self.pin, SecretPin::Secret(pin) if pin == incarnation)
            && signed_scope(&self.destination).is_some_and(|scope| target.matches(&scope))
    }

    pub(crate) fn coverage(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        scope: &SecretScope,
        target: &UseTarget,
    ) -> rusqlite::Result<Coverage> {
        let SecretPin::Secret(incarnation) = &self.pin else {
            return Ok(Coverage::Unavailable);
        };
        tx.secret_coverage(
            incarnation,
            scope,
            &self.destination,
            self.covered.as_deref(),
            Some(target),
        )
    }

    pub(crate) fn hold(&self, tx: &FleetRecordTransaction<'_, '_>) -> rusqlite::Result<()> {
        tx.hold_changed_secret_use(&self.key.id, &self.row.row_key)
    }

    pub(crate) fn mark_released(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: i64,
    ) -> rusqlite::Result<()> {
        tx.mark_secret_use(&self.key.id, &self.row.row_key, now)
    }
}

pub(crate) fn signed_scope(destination: &SecretDestination) -> Option<SecretScope> {
    let kind = match destination.kind {
        SecretKind::AgentApiKey => "agent_api_key",
        SecretKind::SiteLogin => "site_login",
        _ => return None,
    };
    SecretScope::from_use(kind, &destination.r#use).ok()
}
