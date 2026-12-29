//! The yes to a Fonso's new GitHub App, asked before the person goes to GitHub.
//!
//! GitHub makes the App as soon as the person confirms its form. A refusal after that
//! would leave an App there whose key nobody has. So the vault asks first and keeps the yes
//! until GitHub's code arrives. It is kept in memory only, and a completion without a yes
//! that counts is asked for as if nobody had been asked before.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V1},
    admin_widening::WideningEffects,
    agent_policy::valid_github_app_agent,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;

use super::{
    approval_unavailable, preparation_refusal, refused, AdminOutcome, AdminSurface, DirectApproval,
    ROUTE_ADMIN_ACTOR,
};

/// GitHub's code for a new App works for an hour, so a later completion can't succeed anyway.
const APP_APPROVAL_LIFETIME_LIMIT_MS: u64 = 3_600_000;

struct Approval {
    id: String,
    actor: &'static str,
    effects: WideningEffects,
    given_at: Instant,
}

impl Approval {
    fn fits(&self, id: &str, actor: &str) -> bool {
        self.id == id && self.actor == actor
    }
}

/// At most one approval for each Fonso. All of them are for completing a GitHub App.
pub(super) struct AppApprovals {
    by_agent: Mutex<HashMap<String, Approval>>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}

impl Default for AppApprovals {
    fn default() -> Self {
        Self {
            by_agent: Mutex::default(),
            clock: Box::new(|| tokio::time::Instant::now().into_std()),
        }
    }
}

impl AppApprovals {
    /// The approvals that still count.
    fn open(&self) -> (Instant, MutexGuard<'_, HashMap<String, Approval>>) {
        let mut by_agent = self.by_agent.lock().unwrap_or_else(|p| p.into_inner());
        let now = (self.clock)();
        let limit = Duration::from_millis(APP_APPROVAL_LIFETIME_LIMIT_MS);
        by_agent.retain(|_, approval| now.duration_since(approval.given_at) < limit);
        (now, by_agent)
    }

    fn keep(
        &self,
        agent: String,
        actor: &'static str,
        effects: WideningEffects,
    ) -> Result<String, ring::error::Unspecified> {
        let mut id = [0; 16];
        SystemRandom::new().fill(&mut id)?;
        let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let (given_at, mut by_agent) = self.open();
        by_agent.insert(
            agent,
            Approval {
                id: id.clone(),
                actor,
                effects,
                given_at,
            },
        );
        Ok(id)
    }

    fn holds(&self, agent: &str, actor: &str, id: &str) -> bool {
        let (_, by_agent) = self.open();
        by_agent
            .get(agent)
            .is_some_and(|approval| approval.fits(id, actor))
    }

    /// Hand out what was approved, once.
    fn take(&self, agent: &str, actor: &str, id: &str) -> Option<WideningEffects> {
        let (_, mut by_agent) = self.open();
        by_agent
            .get(agent)
            .filter(|approval| approval.fits(id, actor))?;
        by_agent.remove(agent).map(|approval| approval.effects)
    }
}

/// The op whose question is asked early. Its check depends on the Fonso alone.
fn completion(agent: String) -> AdminOpBody {
    AdminOpBody::GitHubAppCreateComplete {
        v: ADMIN_OP_SCHEMA_V1,
        code: String::new(),
        agent,
        slot: None,
        approval_id: None,
    }
}

/// What a preview of `op` has to plan.
pub(super) fn asked_op(op: AdminOpBody) -> AdminOpBody {
    match op {
        AdminOpBody::GitHubAppCreateApprove { agent, .. } => completion(agent),
        op => op,
    }
}

impl AdminSurface {
    /// Ask whether a GitHub App may be made for this Fonso. `approval_id` is `null` when
    /// this safety level asks nobody.
    pub(super) async fn approve_github_app(
        &self,
        agent: String,
        channel: u16,
        epoch: u32,
    ) -> AdminOutcome {
        if !valid_github_app_agent(&agent) {
            return refused("agent_invalid", "permanent", None);
        }
        let approval = match self
            .prepare_admin(completion(agent.clone()), channel, epoch)
            .await
        {
            Ok((_, approval)) => approval,
            Err(failure) => return preparation_refusal(failure, false),
        };
        if approval.effects.is_empty() {
            return AdminOutcome::Ok(json!({ "approval_id": null }));
        }
        let kept = self.while_direct(channel, epoch, || {
            self.github_app_approvals
                .keep(agent, ROUTE_ADMIN_ACTOR, approval.effects)
        });
        match kept {
            Some(Ok(id)) => AdminOutcome::Ok(json!({ "approval_id": id })),
            Some(Err(_)) => refused("store_error", "transient", None),
            None => approval_unavailable("route_closed"),
        }
    }

    /// Whether `op` brings a yes that still counts. A preview must not use it up.
    pub(super) fn github_app_was_approved(&self, op: &AdminOpBody) -> bool {
        matches!(op, AdminOpBody::GitHubAppCreateComplete { agent, approval_id: Some(id), .. }
            if self.github_app_approvals.holds(agent, ROUTE_ADMIN_ACTOR, id))
    }

    /// The yes that `op` brings, for this one completion. The write still checks that it
    /// covers everything the op would add.
    pub(super) fn take_github_app_approval(
        &self,
        op: &AdminOpBody,
        channel: u16,
        epoch: u32,
    ) -> Option<DirectApproval> {
        let AdminOpBody::GitHubAppCreateComplete {
            agent,
            approval_id: Some(id),
            ..
        } = op
        else {
            return None;
        };
        let effects = self
            .github_app_approvals
            .take(agent, ROUTE_ADMIN_ACTOR, id)?;
        Some(DirectApproval {
            channel,
            epoch,
            effects,
            flow_pins: None,
            account_approval: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };

    use super::*;

    const AGENT: &str = "agent_0123456789abcdef";
    const OTHER: &str = "agent_0000000000000001";

    fn clocked() -> (AppApprovals, Arc<AtomicU64>) {
        let start = Instant::now();
        let elapsed_ms = Arc::new(AtomicU64::new(0));
        let clock_ms = Arc::clone(&elapsed_ms);
        let approvals = AppApprovals {
            clock: Box::new(move || {
                start + Duration::from_millis(clock_ms.load(Ordering::Relaxed))
            }),
            ..AppApprovals::default()
        };
        (approvals, elapsed_ms)
    }

    fn keep(approvals: &AppApprovals, agent: &str) -> String {
        approvals
            .keep(agent.into(), ROUTE_ADMIN_ACTOR, WideningEffects::new())
            .unwrap()
    }

    #[test]
    fn an_app_approval_counts_at_3599999_ms_and_not_at_3600000_ms() {
        let (approvals, elapsed_ms) = clocked();
        let id = keep(&approvals, AGENT);
        elapsed_ms.store(3_599_999, Ordering::Relaxed);
        assert!(approvals.holds(AGENT, ROUTE_ADMIN_ACTOR, &id));
        elapsed_ms.store(3_600_000, Ordering::Relaxed);
        assert!(!approvals.holds(AGENT, ROUTE_ADMIN_ACTOR, &id));
        assert!(approvals.take(AGENT, ROUTE_ADMIN_ACTOR, &id).is_none());
        assert!(approvals.by_agent.lock().unwrap().is_empty());
    }

    #[test]
    fn an_app_approval_serves_once_and_only_its_own_fonso_actor_and_id() {
        let (approvals, _) = clocked();
        let id = keep(&approvals, AGENT);
        assert_eq!(id.len(), 32);
        for (agent, actor, id) in [
            (OTHER, ROUTE_ADMIN_ACTOR, id.as_str()),
            (AGENT, "another-actor", id.as_str()),
            (AGENT, ROUTE_ADMIN_ACTOR, "00000000000000000000000000000000"),
        ] {
            assert!(!approvals.holds(agent, actor, id));
            assert!(approvals.take(agent, actor, id).is_none());
        }
        // The wrong attempts used nothing up, and looking doesn't either.
        assert!(approvals.holds(AGENT, ROUTE_ADMIN_ACTOR, &id));
        assert!(approvals.take(AGENT, ROUTE_ADMIN_ACTOR, &id).is_some());
        assert!(approvals.take(AGENT, ROUTE_ADMIN_ACTOR, &id).is_none());
    }

    #[test]
    fn a_newer_app_approval_replaces_the_older_one_of_the_same_fonso() {
        let (approvals, _) = clocked();
        let old = keep(&approvals, AGENT);
        let other = keep(&approvals, OTHER);
        let new = keep(&approvals, AGENT);
        assert_ne!(old, new);
        assert!(approvals.take(AGENT, ROUTE_ADMIN_ACTOR, &old).is_none());
        assert!(approvals.take(AGENT, ROUTE_ADMIN_ACTOR, &new).is_some());
        assert!(approvals.take(OTHER, ROUTE_ADMIN_ACTOR, &other).is_some());
    }
}
