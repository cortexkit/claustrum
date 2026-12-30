//! Removing secret grants after this vault's switch to fleet permissions. A removal names a
//! grant id; it resolves against this computer's accepted secret grants and the inert copies
//! it keeps for other computers, then queues one whole-grant revoke. An own grant stops
//! serving at once and its revoke lists this computer. The revoke of another computer's grant
//! is addressed to the whole fleet, the only other scope Connected Devices takes. Connected
//! Devices has it signed with this vault's key and delivers it; the target applies it when it
//! next connects, and keeps serving until then.

use std::collections::BTreeSet;

use super::{
    effect, fixed_ids,
    flow_bindings::applied_flow_rows,
    off_target::list_inert_secret_copies_with_history,
    secret_preparation::{action_survives, is_checked_use},
};
use crate::store::fleet_records::{AcceptedGrant, FleetRecordTransaction, SecretCatchUpStatus};

/// What a removal by grant id did.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SecretRemoval {
    /// No live secret grant or copy has this id; nothing changed.
    NotFound,
    /// The id names grants of more than one target computer; nothing changed.
    Ambiguous,
    /// The revoke is queued. An own grant has no effect here from now on.
    Removed,
    /// The id names another computer's grant whose removal has already started; nothing
    /// changed.
    AlreadyStarted,
}

/// This computer's accepted secret grants that can still be removed: not replaced, expired,
/// cancelled by a signed revoke or narrowed by an earlier local removal. Keep grants whose
/// start is ahead of the clock here so a removal can stop them before they start serving.
pub(super) fn live_own_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    now: u64,
) -> rusqlite::Result<Vec<(AcceptedGrant, Vec<String>)>> {
    let grants = tx.accepted_grants(fleet)?;
    let replacements = effect::replacements(&grants);
    let mut actions = effect::surviving_actions(tx, fleet, &grants, now)?;
    effect::subtract_local_removals(tx, fleet, &mut actions)?;
    let mut live = Vec::new();
    for grant in &grants {
        if grant.display_mismatch
            || grant.expires_at_ms.is_some_and(|end| now >= end)
            || replacements.contains_key(grant.key.id.as_str())
        {
            continue;
        }
        let rows: Vec<String> = grant
            .rows
            .iter()
            .filter(|row| is_checked_use(row) && action_survives(&actions, &grant.key.id, row))
            .map(|row| row.row_key.clone())
            .collect();
        if !rows.is_empty() {
            live.push((grant.clone(), rows));
        }
    }
    Ok(live)
}

/// Remove the secret grant `id` as a whole. An own grant stops serving here before this
/// returns and its revoke joins this computer's revoke queue (built once the box id is
/// known when `machine` is `None`). Another computer's grant is queued as an off-target
/// removal, and serves there until that computer has the signed revoke. Every digest
/// variant of the id on that target is covered. Nothing changes when the id is unknown,
/// names grants of two targets, or names a copy whose removal has already started.
pub(crate) fn remove_secret_grant(
    tx: &FleetRecordTransaction<'_, '_>,
    id: &str,
    machine: Option<&str>,
    now: u64,
    history_rows: Option<&mut Vec<serde_json::Value>>,
) -> rusqlite::Result<SecretRemoval> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() || !tx.permission_mode_is_fleet()? {
        return Ok(SecretRemoval::NotFound);
    }
    let own = live_own_grants(tx, &fleet, now)?
        .into_iter()
        .find(|(grant, _)| grant.key.id == id);
    let (started, open): (Vec<_>, Vec<_>) =
        list_inert_secret_copies_with_history(tx, &fleet, history_rows.is_some())?
            .into_iter()
            .filter(|copy| copy.key.id == id)
            .partition(|copy| copy.removed);
    let copy_targets: BTreeSet<String> = open
        .iter()
        .map(|copy| copy.target_computer_id.clone())
        .collect();
    match (own, copy_targets.len()) {
        // The page lists such a copy until its computer reports it gone, so a second
        // removal is expected and succeeds without another record.
        (None, 0) if !started.is_empty() => Ok(SecretRemoval::AlreadyStarted),
        (None, 0) => Ok(SecretRemoval::NotFound),
        (Some(_), 1..) | (None, 2..) => Ok(SecretRemoval::Ambiguous),
        (Some((grant, rows)), 0) => {
            tx.queue_local_grant_revoke(&fleet, &grant.key.id, &rows, new_id()?, machine, now)?;
            Ok(SecretRemoval::Removed)
        }
        (None, 1) => {
            let target = copy_targets.first().expect("one target");
            tx.queue_off_target_removal(&fleet, target, id, None, &new_id()?, now)?;
            if let Some(history) = history_rows {
                let mut seen = BTreeSet::new();
                let mut open = open;
                open.sort_by_key(|copy| {
                    std::cmp::Reverse(
                        copy.rows
                            .iter()
                            .filter_map(|row| {
                                row.history_row.as_ref()?.get("granted_at_ms")?.as_u64()
                            })
                            .max(),
                    )
                });
                for copy in open.into_iter().filter(|copy| {
                    copy.expires_at_ms
                        .is_none_or(|end| u64::try_from(end).is_ok_and(|end| now < end))
                }) {
                    for row in copy.rows.into_iter().filter(|row| !row.removed) {
                        if let Some(rendered) = row.history_row.filter(|_| seen.insert(row.row_key))
                        {
                            history.push(rendered);
                        }
                    }
                }
            }
            Ok(SecretRemoval::Removed)
        }
    }
}

/// Remove the `permissions.list` row `id` (`fleet:` followed by a row key): every accepted
/// secret grant of this computer that still allows use through that row stops serving here
/// before this returns, and each gets one queued whole-grant revoke, the same way as
/// [`remove_secret_grant`]. Inert copies of other computers' grants are never matched,
/// even when they carry the same row key.
///
/// A secret grant this vault accepts always has exactly one row: preparation builds a
/// single row, and delivery finalizes a record with any other row count as `not_prepared`.
/// So cancelling such a grant as a whole removes exactly the listed row and nothing
/// beside it. A matching grant with more than one row would break that, so it refuses
/// `Ambiguous` and changes nothing rather than cancel sibling rows too. `NotFound` means
/// no own secret grant carries the row; the caller then tries the bot-grant rows.
pub(crate) fn remove_secret_row(
    tx: &FleetRecordTransaction<'_, '_>,
    id: &str,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<SecretRemoval> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() || !tx.permission_mode_is_fleet()? {
        return Ok(SecretRemoval::NotFound);
    }
    let matching: Vec<_> = live_own_grants(tx, &fleet, now)?
        .into_iter()
        .filter(|(_, rows)| {
            rows.iter()
                .any(|row_key| super::fleet_permission_id(row_key) == id)
        })
        .collect();
    if matching.is_empty() {
        return Ok(SecretRemoval::NotFound);
    }
    if matching.iter().any(|(grant, _)| grant.rows.len() != 1) {
        return Ok(SecretRemoval::Ambiguous);
    }
    for (grant, rows) in matching {
        tx.queue_local_grant_revoke(&fleet, &grant.key.id, &rows, new_id()?, machine, now)?;
    }
    Ok(SecretRemoval::Removed)
}

/// Remove every accepted fleet grant this computer holds for an install of a flow, of one
/// version or all versions, the same way as [`remove_secret_grant`]. Other computers'
/// grants for the same install are left alone. Returns how many grants were removed.
pub(crate) fn remove_flow_install_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    install_id: &str,
    version: Option<u64>,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<usize> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() || !tx.permission_mode_is_fleet()? {
        return Ok(0);
    }
    let records: BTreeSet<String> = applied_flow_rows(tx, machine, Some(install_id), now)?
        .into_iter()
        .filter(|row| version.is_none_or(|version| row.flow.version == version))
        .map(|row| row.record_id)
        .collect();
    let mut removed = 0;
    for (grant, rows) in live_own_grants(tx, &fleet, now)? {
        if records.contains(&grant.key.id) {
            tx.queue_local_grant_revoke(&fleet, &grant.key.id, &rows, new_id()?, machine, now)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// This computer's live grants that deleting the saved secret with this `incarnation` ends. A
/// grant for another secret, for an earlier one of the same name or for a credential isn't
/// among them. Empty outside fleet permission mode.
pub(crate) fn grants_ended_with_secret(
    tx: &FleetRecordTransaction<'_, '_>,
    incarnation: &str,
    now: u64,
) -> rusqlite::Result<Vec<(AcceptedGrant, Vec<String>)>> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() || !tx.permission_mode_is_fleet()? {
        return Ok(Vec::new());
    }
    live_among(tx, &fleet, &tx.grants_of_secret(incarnation)?, now)
}

/// Remove every accepted fleet grant this computer holds for a saved secret that is being
/// deleted, the same way as [`remove_secret_grant`]. No later secret gets this `incarnation`,
/// so such a grant could never be used again and would stay listed until a person removes it.
/// Other computers do the same for their own grants when the deletion reaches them.
pub(crate) fn remove_deleted_secret_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    incarnation: &str,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    let ended = grants_ended_with_secret(tx, incarnation, now)?;
    end_grants(tx, ended, machine, now)
}

/// Apply the same whole-grant revoke as deletion, but only to grants that lost their last rule.
pub(crate) fn remove_emptied_secret_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    incarnation: &str,
    emptied: &BTreeSet<String>,
    now: u64,
) -> rusqlite::Result<()> {
    if emptied.is_empty() {
        return Ok(());
    }
    let mut ended = grants_ended_with_secret(tx, incarnation, now)?;
    ended.retain(|(grant, _)| emptied.contains(&grant.key.id));
    end_grants(tx, ended, None, now)
}

/// Remove every accepted fleet grant this computer holds for a key under Sign-ins & keys that
/// is being removed, the same way as [`remove_deleted_secret_grants`]. A key saved later under
/// the same id gets its own incarnation, so none of these grants could be used again. That
/// also goes for the grants which an earlier replacement of the key had already stopped, so
/// they end here too.
pub(crate) fn remove_deleted_credential_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    credential_id: &str,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    if !tx.permission_mode_is_fleet()? {
        return Ok(());
    }
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() {
        return Ok(());
    }
    let ended = live_among(tx, &fleet, &tx.grants_of_credential(credential_id)?, now)?;
    end_grants(tx, ended, machine, now)
}

/// Whether the switch to fleet permissions is done and the fleet's records are here.
pub(super) fn leftovers_can_end(tx: &FleetRecordTransaction<'_, '_>) -> rusqlite::Result<bool> {
    let fleet = tx.current_fleet()?;
    fleet_secret_records_ready(tx, &fleet)
}

/// A fleet page's unchecked rows and leftover removals both require completed catch-up
/// for a named fleet that is not paused.
pub(crate) fn fleet_secret_records_ready(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
) -> rusqlite::Result<bool> {
    Ok(!fleet.is_empty()
        && tx.secret_catch_up_status()? == SecretCatchUpStatus::Complete
        && !tx.fleet_is_paused(fleet)?)
}

/// Remove, in the same way, the grants of secrets that an earlier version of the vault deleted
/// without ending them. Returns `false`, with nothing changed, while this computer still waits
/// for the fleet's records: a signed revoke among them may end such a grant already.
pub(super) fn remove_leftover_secret_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<bool> {
    if !leftovers_can_end(tx)? {
        return Ok(false);
    }
    let fleet = tx.current_fleet()?;
    let left = live_among(tx, &fleet, &tx.grants_of_missing_secrets()?, now)?;
    end_grants(tx, left, machine, now)?;
    Ok(true)
}

fn live_among(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    ids: &BTreeSet<String>,
    now: u64,
) -> rusqlite::Result<Vec<(AcceptedGrant, Vec<String>)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut live = live_own_grants(tx, fleet, now)?;
    live.retain(|(grant, _)| ids.contains(&grant.key.id));
    Ok(live)
}

/// Queue one whole-grant revoke for each of these grants of the current fleet. An accepted
/// secret grant has exactly one row, so no row for another secret goes with it.
fn end_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    grants: Vec<(AcceptedGrant, Vec<String>)>,
    machine: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    if grants.is_empty() {
        return Ok(());
    }
    let fleet = tx.current_fleet()?;
    for (grant, rows) in grants {
        tx.queue_local_grant_revoke(&fleet, &grant.key.id, &rows, new_id()?, machine, now)?;
    }
    Ok(())
}

fn new_id() -> rusqlite::Result<String> {
    fixed_ids::record_id().map_err(|_| rusqlite::Error::InvalidQuery)
}
