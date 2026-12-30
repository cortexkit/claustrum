//! The binding rules for automation grants. A binding is one manifest entry of one install,
//! keyed by (`install_id`, entry `name`). This module decides which accepted record a new
//! preparation for a binding replaces, retires preparations whose named predecessor is no
//! longer the binding's applied record, and keeps a flow's selectors served by one source:
//! one binding per (flow identity, provider), and either a local connection or a fleet grant
//! per binding, never both.

use super::{
    effect,
    secret_preparation::{action_survives, is_checked_use, serves_on},
};
use crate::agent_secret::FlowIdentity;
use crate::store::{
    fleet_records::{flow_bindings::holder_flow, AcceptedGrant, FleetRecordTransaction},
    flow_entries::EntryPin,
};

/// An accepted flow row that still has effect on this computer.
pub(crate) struct AppliedFlowRow {
    pub record_id: String,
    pub row_key: String,
    pub flow: FlowIdentity,
    pub binding_name: String,
    pub provider: Option<String>,
}

/// Whether an accepted grant can still serve. Every accepted secret grant lists exactly the
/// computer it was accepted on, so a caller without this computer's box id passes `None` and
/// counts every grant that is otherwise in force.
fn in_force(
    tx: &FleetRecordTransaction<'_, '_>,
    grant: &AcceptedGrant,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<bool> {
    match machine {
        Some(machine) => serves_on(tx, grant, machine, now),
        None => Ok(!grant.display_mismatch && grant.expires_at_ms.is_none_or(|end| now < end)),
    }
}

/// Every accepted flow row, of `install_id` or of every install, that is in effect: not
/// superseded, not removed or locally narrowed, and still in force. A held row (its
/// destination changed) still counts; it is the record the binding's next preparation
/// replaces.
pub(crate) fn applied_flow_rows(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    install_id: Option<&str>,
    now: u64,
) -> rusqlite::Result<Vec<AppliedFlowRow>> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() {
        return Ok(Vec::new());
    }
    let grants = tx.accepted_grants(&fleet)?;
    let replacements = effect::replacements(&grants);
    let mut actions = effect::surviving_actions(tx, &fleet, &grants, now)?;
    effect::subtract_local_removals(tx, &fleet, &mut actions)?;
    let mut applied = Vec::new();
    for grant in &grants {
        if !in_force(tx, grant, machine, now)? || replacements.contains_key(grant.key.id.as_str()) {
            continue;
        }
        for row in &grant.rows {
            if install_id.is_some_and(|install| row.holder["install_id"] != install)
                || !is_checked_use(row)
                || !action_survives(&actions, &grant.key.id, row)
            {
                continue;
            }
            let Some(flow) = holder_flow(&row.holder) else {
                continue;
            };
            let Some((binding_name, provider)) =
                tx.accepted_secret_binding(&grant.key.id, &row.row_key)?
            else {
                continue;
            };
            applied.push(AppliedFlowRow {
                record_id: grant.key.id.clone(),
                row_key: row.row_key.clone(),
                flow,
                binding_name,
                provider,
            });
        }
    }
    Ok(applied)
}

/// The applied rows of every install that still hold this pin, even if a changed
/// destination prevents their use. Carrying the pin must not clear that hold.
pub(crate) fn flow_rows_with_pin(
    tx: &FleetRecordTransaction<'_, '_>,
    pin: &EntryPin,
    now: u64,
) -> rusqlite::Result<Vec<(AppliedFlowRow, bool)>> {
    if !tx.permission_mode_is_fleet()? || tx.computer_was_removed()? {
        return Ok(Vec::new());
    }
    let pinned = tx.uses_with_pin(pin)?;
    if pinned.is_empty() {
        return Ok(Vec::new());
    }
    Ok(applied_flow_rows(tx, None, None, now)?
        .into_iter()
        .filter_map(|row| {
            let held = pinned.get(&(row.record_id.clone(), row.row_key.clone()))?;
            Some((row, *held))
        })
        .collect())
}

/// The version and record id of the binding's applied record, if any. Off-target copies are
/// stored apart from accepted grants, so they are never a binding's applied record.
pub(super) fn applied_flow_binding(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    install_id: &str,
    name: &str,
    now: u64,
) -> rusqlite::Result<Option<(u64, String)>> {
    Ok(applied_flow_rows(tx, machine, Some(install_id), now)?
        .into_iter()
        .find(|row| row.binding_name == name)
        .map(|row| (row.flow.version, row.record_id)))
}

/// Deactivate each preparation, of `install_id` or of every install, whose `replaces` no
/// longer names its binding's applied record, because that record was applied, superseded or
/// removed since. A delivery of such a preparation would be refused `not_prepared`;
/// deactivating it now means it no longer counts as the binding's preparation, and a repeat
/// request prepares a fresh record naming the right predecessor.
pub(super) fn retire_stale_flow_preparations(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    install_id: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    if !tx.secret_permission_tables_present()? {
        return Ok(());
    }
    let preparations = tx.active_flow_preparations(install_id, now)?;
    if preparations.is_empty() {
        return Ok(());
    }
    let applied = applied_flow_rows(tx, machine, install_id, now)?;
    for preparation in preparations {
        let predecessor: Vec<String> = applied
            .iter()
            .find(|row| {
                row.flow.install_id == preparation.flow.install_id
                    && row.binding_name == preparation.binding_name
            })
            .map(|row| row.record_id.clone())
            .into_iter()
            .collect();
        if preparation.replaces != predecessor {
            tx.deactivate_preparation(&preparation.record_id)?;
        }
    }
    Ok(())
}

/// Whether a binding other than `name` holds the selector (`flow`, `provider`): an applied
/// fleet row or an active preparation for the same flow identity resolved to the same
/// provider. The caller retires stale preparations first.
pub(super) fn other_binding_holds_selector(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    flow: &FlowIdentity,
    name: &str,
    provider: &str,
    now: u64,
) -> rusqlite::Result<bool> {
    let holds = |row_flow: &FlowIdentity, row_name: &str, row_provider: Option<&str>| {
        row_name != name && row_flow == flow && row_provider == Some(provider)
    };
    if applied_flow_rows(tx, machine, Some(&flow.install_id), now)?
        .iter()
        .any(|row| holds(&row.flow, &row.binding_name, row.provider.as_deref()))
    {
        return Ok(true);
    }
    Ok(tx
        .active_flow_preparations(Some(&flow.install_id), now)?
        .iter()
        .any(|row| holds(&row.flow, &row.binding_name, row.provider.as_deref())))
}

/// Whether a fleet source holds either fence key of a local connection for this flow: the
/// binding key (`install_id`, `name`), or (`flow`, `provider`). Applied fleet rows always
/// count; active preparations count only when `include_preparations` is set, because a
/// committed connection row retires them instead. Stale preparations are retired first.
pub(crate) fn fleet_holds_connection_fence(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    flow: &FlowIdentity,
    name: &str,
    provider: &str,
    now: u64,
    include_preparations: bool,
) -> rusqlite::Result<bool> {
    let holds = |row_flow: &FlowIdentity, row_name: &str, row_provider: Option<&str>| {
        row_name == name || (row_flow == flow && row_provider == Some(provider))
    };
    if !tx.secret_permission_tables_present()? {
        return Ok(false);
    }
    retire_stale_flow_preparations(tx, machine, Some(&flow.install_id), now)?;
    if applied_flow_rows(tx, machine, Some(&flow.install_id), now)?
        .iter()
        .any(|row| holds(&row.flow, &row.binding_name, row.provider.as_deref()))
    {
        return Ok(true);
    }
    Ok(include_preparations
        && tx
            .active_flow_preparations(Some(&flow.install_id), now)?
            .iter()
            .any(|row| holds(&row.flow, &row.binding_name, row.provider.as_deref())))
}
