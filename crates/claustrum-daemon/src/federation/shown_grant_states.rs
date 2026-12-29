//! One page's Connected Devices evidence for unchecked candidates. Nothing from this
//! pass is a direct vault report or is kept for another page.

use std::collections::BTreeMap;

use credentials_core::store::fleet_records::{RecordKey, ShownGrant, ShownGroup, ShownStatus};
use serde_json::Value;
use tokio::time::{timeout_at, Instant};

use super::secret_grant_states::{
    permanent_refusal, status_request, valid_status_integer, GrantStateAsker,
    MAX_RELAY_STATUS_RECORDS,
};

#[derive(Default)]
pub(super) struct Evidence {
    pub groups: Vec<ShownGroup>,
    pub statuses: BTreeMap<RecordKey, ShownStatus>,
}

pub(super) fn batches(groups: Vec<ShownGroup>) -> Vec<Vec<ShownGroup>> {
    let mut batches = Vec::new();
    let mut batch = Vec::new();
    let mut count = 0;
    for group in groups.into_iter().filter(ShownGroup::can_query) {
        let size = group.members().len();
        if count + size > MAX_RELAY_STATUS_RECORDS {
            batches.push(std::mem::take(&mut batch));
            count = 0;
        }
        count += size;
        batch.push(group);
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

#[derive(Clone, Copy)]
pub(super) enum TargetStatus {
    Applied,
    Ended,
    Undecided,
}

fn target_status(grant: &ShownGrant, row: &Value) -> Option<TargetStatus> {
    if !row.get("known")?.as_bool()?
        || row.get("kind")?.as_str()? != "fleet-grant/v1"
        || !row.get("targets_complete")?.as_bool()?
    {
        return None;
    }
    let [target] = row.get("targets")?.as_array()?.as_slice() else {
        return None;
    };
    if target.get("machine_id")?.as_str()? != grant.target
        || !valid_status_integer(target.get("revision"))
        || !valid_status_integer(target.get("result_at_ms"))
    {
        return None;
    }
    let reason = match target.get("reason") {
        Some(reason) => Some(reason.as_str()?),
        None => None,
    };
    match target.get("state")?.as_str()? {
        "applied" | "applied_overridden" => Some(TargetStatus::Applied),
        "removed" | "expired" | "superseded" => Some(TargetStatus::Ended),
        "refused" if reason.is_some_and(permanent_refusal) => Some(TargetStatus::Ended),
        _ => None,
    }
}

fn parse_batch<'a>(
    grants: &[&'a ShownGrant],
    reply: &Value,
) -> Option<Vec<(&'a ShownGrant, TargetStatus)>> {
    let rows = reply.get("records")?.as_array()?;
    if reply.get("error").is_some() || rows.len() != grants.len() {
        return None;
    }
    let mut requested: BTreeMap<_, _> = grants
        .iter()
        .map(|&grant| ((grant.key.id.as_str(), grant.key.digest.as_str()), grant))
        .collect();
    rows.iter()
        .map(|row| {
            let key = (row.get("id")?.as_str()?, row.get("digest")?.as_str()?);
            // Removing the exact key detects duplicates and unrequested rows. Equal row counts
            // then guarantee that no requested pair is missing.
            let grant = requested.remove(&key)?;
            Some((
                grant,
                target_status(grant, row).unwrap_or(TargetStatus::Undecided),
            ))
        })
        .collect()
}

pub(super) async fn read_batch<'a>(
    asker: &dyn GrantStateAsker,
    grants: &[&'a ShownGrant],
    limit: Instant,
) -> Option<Vec<(&'a ShownGrant, TargetStatus)>> {
    let budget = limit.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return None;
    }
    let request = status_request(grants.iter().map(|grant| &grant.key));
    let reply = timeout_at(limit, asker.relay_status(request, budget))
        .await
        .ok()??;
    parse_batch(grants, &reply)
}

pub(super) fn paired_statuses(
    outcomes: Vec<(&ShownGrant, TargetStatus)>,
    roster: Option<&BTreeMap<String, String>>,
    machine: Option<&str>,
) -> BTreeMap<RecordKey, ShownStatus> {
    outcomes
        .into_iter()
        .map(|(grant, status)| {
            let evidence = match status {
                TargetStatus::Ended => ShownStatus::Ended,
                TargetStatus::Applied if machine != Some(grant.target.as_str()) => roster
                    .and_then(|paired| paired.get(&grant.target))
                    .cloned()
                    .map_or(ShownStatus::Undecided, ShownStatus::Applied),
                _ => ShownStatus::Undecided,
            };
            (grant.key.clone(), evidence)
        })
        .collect()
}

pub(super) async fn collect(
    asker: &dyn GrantStateAsker,
    batches: Vec<Vec<ShownGroup>>,
    machine: Option<&str>,
    limit: Instant,
) -> Evidence {
    let remaining = || limit.saturating_duration_since(Instant::now());
    let mut accepted = Vec::new();
    let mut outcomes = Vec::new();
    for batch in &batches {
        if remaining().is_zero() {
            break;
        }
        let grants: Vec<_> = batch
            .iter()
            .flat_map(|group| group.members())
            .map(|member| member.grant.as_ref())
            .collect();
        if let Some(rows) = read_batch(asker, &grants, limit).await {
            accepted.push(true);
            outcomes.extend(rows);
        } else {
            accepted.push(false);
        }
    }

    let budget = remaining();
    let roster = if !budget.is_zero()
        && outcomes
            .iter()
            .any(|(_, status)| matches!(status, TargetStatus::Applied))
    {
        timeout_at(limit, asker.shown_paired(budget))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let statuses = paired_statuses(outcomes, roster.as_ref(), machine);
    let groups = batches
        .into_iter()
        .zip(accepted)
        .filter(|(_, ok)| *ok)
        .flat_map(|(groups, _)| groups)
        .collect();
    Evidence { groups, statuses }
}

#[cfg(test)]
#[path = "shown_grant_states_tests.rs"]
mod tests;
