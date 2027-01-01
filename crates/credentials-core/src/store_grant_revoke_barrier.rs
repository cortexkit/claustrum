//! In-memory readiness for delayed grant removals in a serving store.

use super::{EncryptedStore, GrantOperation, ReadGrant, SelectorKind};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

// Long enough for the bus to connect and drain, so an ordinary restart reports nothing.
// Removals that stay unread this long degrade health.
const MAX_UNREPORTED_PENDING: Duration = Duration::from_secs(60);

/// A drain observation must belong to this exact authenticated bus binding.
#[derive(Clone)]
pub struct RevokeBinding(Arc<str>);

#[derive(Default)]
enum State {
    #[default]
    Inactive,
    AwaitingAccount,
    ReadyWithoutBus,
    Bound {
        binding: RevokeBinding,
        ready: bool,
    },
}

pub struct GrantRevokeBarrier {
    armed: AtomicBool,
    closed: AtomicBool,
    closed_since: Mutex<Option<Instant>>,
    state: watch::Sender<State>,
}

impl Default for GrantRevokeBarrier {
    fn default() -> Self {
        Self {
            armed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            closed_since: Mutex::new(None),
            state: watch::channel(State::Inactive).0,
        }
    }
}

pub struct GrantRevokeChanges(watch::Receiver<State>);

impl GrantRevokeChanges {
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.0.changed().await
    }
}

impl GrantRevokeBarrier {
    /// Staying closed across a new account keeps the first time, so reconnecting to a bus
    /// that never drains cannot postpone the report.
    fn set_closed(&self, closed: bool) {
        self.closed.store(closed, Ordering::Release);
        let mut since = self.closed_since.lock().unwrap_or_else(|e| e.into_inner());
        *since = closed.then(|| since.unwrap_or_else(Instant::now));
    }

    /// The pending removals could not be read for so long that a person should know:
    /// permissions given on an approval card are refused until they are.
    pub fn overdue(&self) -> bool {
        self.closed_since
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|since| since.elapsed() >= MAX_UNREPORTED_PENDING)
    }

    /// Armed at start when the vault consumes removals from the bus, before serving any route.
    pub fn arm(&self) {
        self.state.send_if_modified(|state| {
            if matches!(state, State::Inactive) {
                self.set_closed(true);
                self.armed.store(true, Ordering::Release);
                *state = State::AwaitingAccount;
                true
            } else {
                false
            }
        });
    }

    /// Open without a drain after the supervisor confirms that no bus is installed and
    /// Approvals is absent or declares it can operate without one. This has no account.
    pub fn open_without_bus(&self) {
        self.state.send_if_modified(|state| {
            if matches!(
                state,
                State::AwaitingAccount | State::Bound { ready: false, .. }
            ) {
                *state = State::ReadyWithoutBus;
                self.set_closed(false);
                true
            } else {
                false
            }
        });
    }

    /// Bind an authenticated box account. A same-account reconnect or the first binding
    /// after a catalog-proven bus absence keeps readiness.
    pub fn bind(&self, account: &str) -> Option<RevokeBinding> {
        if account.is_empty() {
            return None;
        }
        let mut result = None;
        self.state.send_if_modified(|state| {
            let ready = match state {
                State::Inactive => return false,
                State::Bound { binding, .. } if &*binding.0 == account => {
                    result = Some(binding.clone());
                    return false;
                }
                State::ReadyWithoutBus => true,
                _ => false,
            };
            self.set_closed(!ready);
            let binding = RevokeBinding(Arc::from(account));
            result = Some(binding.clone());
            *state = State::Bound { binding, ready };
            true
        });
        result
    }

    /// A drain can open the barrier only for the current authenticated binding.
    pub fn drained(&self, observed: &RevokeBinding) {
        self.state.send_if_modified(|state| match state {
            State::Bound { binding, ready } if !*ready && Arc::ptr_eq(&binding.0, &observed.0) => {
                *ready = true;
                self.set_closed(false);
                true
            }
            _ => false,
        });
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    pub fn subscribe(&self) -> GrantRevokeChanges {
        GrantRevokeChanges(self.state.subscribe())
    }
}

impl EncryptedStore {
    pub fn grant_revoke_barrier(&self) -> &GrantRevokeBarrier {
        &self.grant_revoke_barrier
    }
}

pub(super) fn lasting_grant_is_gated(provenance: &str) -> bool {
    !matches!(provenance, "operator" | "built_in_default")
}

/// Whether a secret or saved-key grant must wait for removals that are still on their way:
/// those of the durable removal queue, or those of a fleet whose shared permissions are paused.
pub(super) fn fleet_grant_is_gated(
    tx: &rusqlite::Transaction<'_>,
    store: &EncryptedStore,
    key: &super::fleet_records::RecordKey,
) -> rusqlite::Result<bool> {
    Ok(fleet_grant_admission(tx, store, key)? != FleetGrantAdmission::Allowed)
}

#[derive(PartialEq, Eq)]
pub(super) enum FleetGrantAdmission {
    Allowed,
    FleetPaused,
    QueuePending,
}

/// A fleet pause and an unread local queue are different decisions. Callers must not use a
/// paused shared permission, even if they can ask for a new local one.
pub(super) fn fleet_grant_admission(
    tx: &rusqlite::Transaction<'_>,
    store: &EncryptedStore,
    key: &super::fleet_records::RecordKey,
) -> rusqlite::Result<FleetGrantAdmission> {
    let fleet = super::fleet_guard_state::current_fleet(tx)?.unwrap_or_default();
    if !store.shared_fleet_allowed_in(tx, &fleet)? {
        return Ok(FleetGrantAdmission::FleetPaused);
    }
    Ok(
        if fleet_grant_is_gated_in_snapshot(tx, store.grant_revoke_barrier().is_closed(), key)? {
            FleetGrantAdmission::QueuePending
        } else {
            FleetGrantAdmission::Allowed
        },
    )
}

/// The local revocation queue alone. Callers handle the shared-fleet pause according to
/// whether they are deciding use or projecting inventory.
pub(super) fn fleet_grant_is_gated_in_snapshot(
    conn: &rusqlite::Connection,
    closed: bool,
    key: &super::fleet_records::RecordKey,
) -> rusqlite::Result<bool> {
    if !closed {
        return Ok(false);
    }
    conn.query_row(
        "SELECT provenance FROM fleet_accepted_grants WHERE grant_id=?1 AND record_digest=?2",
        rusqlite::params![key.id, key.digest],
        |r| Ok(lasting_grant_is_gated(&r.get::<_, String>(0)?)),
    )
}

#[derive(PartialEq, Eq)]
pub(super) enum Admission {
    Absent,
    Allowed,
    Pending,
}

pub(super) fn reserved_exact_admission(
    conn: &rusqlite::Connection,
    closed: bool,
    module: &str,
    selector: &str,
    operation: GrantOperation,
) -> rusqlite::Result<Admission> {
    use rusqlite::OptionalExtension;
    let closed = closed && !selector.starts_with("signing:") && !selector.starts_with("kem:");
    let provenance = if closed { "provenance" } else { "'operator'" };
    let stored = conn
        .query_row(
            &format!(
                "SELECT {provenance} FROM read_grants WHERE principal_kind='reserved'
                   AND principal_id=?1 AND selector_kind='exact' AND selector=?2 AND operation=?3"
            ),
            [module, selector, operation.as_str()],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(Admission::Absent);
    };
    if lasting_grant_is_gated(&stored) {
        use super::store_agent_secrets::credential_permissions::MODULE_RUNTIME_CATEGORY;
        let runtime = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM credential_categories WHERE credential_id=?1 AND category=?2
                 UNION SELECT 1 FROM remote_record_categories WHERE credential_id=?1 AND category=?2)",
            [selector, MODULE_RUNTIME_CATEGORY], |r| r.get::<_, bool>(0),
        )?;
        if !runtime {
            return Ok(Admission::Pending);
        }
    }
    Ok(Admission::Allowed)
}

pub(super) fn partition_read_grants(
    conn: &rusqlite::Connection,
    principal: (&str, &str),
    schema: u32,
    grants: &mut Vec<ReadGrant>,
) -> rusqlite::Result<Vec<ReadGrant>> {
    use super::store_agent_secrets::credential_permissions::{is_listed_grant, runtime_ids};
    if grants.is_empty() {
        return Ok(Vec::new());
    }
    let runtime = if grants
        .iter()
        .any(|g| g.selector_kind == SelectorKind::Exact)
    {
        runtime_ids(conn)?
    } else {
        BTreeSet::new()
    };
    let exempt = if schema >= super::GRANT_REVOCATION_SCHEMA_VERSION {
        let mut stmt = conn.prepare(
            "SELECT selector_kind, selector, operation FROM read_grants
             WHERE principal_kind = ?1 AND principal_id = ?2
             AND provenance IN ('operator', 'built_in_default')",
        )?;
        let rows = stmt.query_map([principal.0, principal.1], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect::<rusqlite::Result<BTreeSet<(String, String, String)>>>()?
    } else {
        BTreeSet::new()
    };
    let mut gated = Vec::new();
    grants.retain(|grant| {
        if !is_listed_grant(grant, &runtime)
            || exempt.contains(&(
                grant.selector_kind.as_str().to_owned(),
                grant.selector.clone(),
                grant.operation.as_str().to_owned(),
            ))
        {
            true
        } else {
            gated.push(grant.clone());
            false
        }
    });
    Ok(gated)
}

pub(super) fn could_cover(grant: &ReadGrant, selector: &str, operation: GrantOperation) -> bool {
    grant.operation == operation
        && match grant.selector_kind {
            SelectorKind::Audience => operation.uses_audience() && grant.selector == selector,
            SelectorKind::Exact => !operation.uses_audience() && grant.selector == selector,
            SelectorKind::Category => {
                !operation.uses_audience() && !super::grants::exact_only_key(selector)
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_revoke_barrier_exempts_only_operator_and_built_in_grants() {
        for (provenance, gated) in [
            ("operator", false),
            ("built_in_default", false),
            ("card", true),
            ("legacy_unproved", true),
        ] {
            assert_eq!(lasting_grant_is_gated(provenance), gated, "{provenance}");
        }
    }

    #[test]
    fn grant_revoke_barrier_keeps_bus_absence_readiness_only_for_the_first_binding() {
        let barrier = GrantRevokeBarrier::default();
        barrier.arm();
        barrier.open_without_bus();
        assert!(!barrier.is_closed());

        let first = barrier.bind("box_a").unwrap();
        assert!(!barrier.is_closed(), "the first account is not a switch");
        barrier.bind("box_a").unwrap();
        assert!(!barrier.is_closed());

        let second = barrier.bind("box_b").unwrap();
        assert!(
            barrier.is_closed(),
            "a different account needs its own drain"
        );
        barrier.drained(&first);
        assert!(barrier.is_closed());
        barrier.drained(&second);
        assert!(!barrier.is_closed());

        barrier.open_without_bus();
        barrier.bind("box_a").unwrap();
        assert!(
            barrier.is_closed(),
            "a prior drain keeps its account binding"
        );
    }

    #[tokio::test]
    async fn grant_revoke_barrier_requires_a_fresh_drain_each_time_the_account_changes() {
        let barrier = GrantRevokeBarrier::default();
        assert!(!barrier.is_closed());
        assert!(barrier.bind("box_a").is_none());
        barrier.arm();
        assert!(barrier.is_closed());
        let mut changes = barrier.subscribe();
        let first = barrier.bind("box_a").unwrap();
        barrier.drained(&first);
        changes.changed().await.unwrap();
        assert!(!barrier.is_closed());
        let reconnected = barrier.bind("box_a").unwrap();
        assert!(Arc::ptr_eq(&first.0, &reconnected.0));
        assert!(!barrier.is_closed());

        let second = barrier.bind("box_b").unwrap();
        changes.changed().await.unwrap();
        assert!(barrier.is_closed());
        barrier.drained(&second);
        changes.changed().await.unwrap();
        let third = barrier.bind("box_a").unwrap();
        changes.changed().await.unwrap();
        barrier.drained(&first);
        assert!(barrier.is_closed());
        barrier.drained(&third);
        changes.changed().await.unwrap();
        assert!(!barrier.is_closed());
    }
}
