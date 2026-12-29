//! One page's Connected Devices evidence for unchecked candidates. Nothing from this
//! pass is a direct vault report or is kept for another page.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use credentials_core::{
    store::fleet_records::{RecordKey, ShownGrant, ShownGroup, ShownRevokeProbe, ShownStatus},
    EncryptedStore,
};
use serde_json::Value;
use tokio::time::{timeout_at, Instant};

use super::{
    hub_binding::{shown_pairings, ShownPairings},
    secret_grant_states::{
        permanent_refusal, status_request, valid_status_integer, GrantStateAsker,
        MAX_RELAY_STATUS_RECORDS, STATUS_METHOD,
    },
};

type AppliedRevokes = BTreeSet<(String, RecordKey)>;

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

fn exact_revoke_applied(probe: &ShownRevokeProbe, row: &Value) -> Option<()> {
    if row.get("error").is_some()
        || !row.get("known")?.as_bool()?
        || row.get("kind")?.as_str()? != "fleet-revoke/v1"
        || !row.get("targets_complete")?.as_bool()?
    {
        return None;
    }
    let mut matched =
        row.get("targets")?.as_array()?.iter().filter(|target| {
            target.get("machine_id").and_then(Value::as_str) == Some(&probe.target)
        });
    let target = matched.next()?;
    (matched.next().is_none()
        && target.get("state")?.as_str()? == "applied"
        && valid_status_integer(target.get("revision"))
        && valid_status_integer(target.get("result_at_ms"))
        && target
            .get("fingerprint")
            .is_none_or(|value| value.as_str() == Some(&probe.fingerprint)))
    .then_some(())
}

fn exact_status_rows<'a>(
    keys: &[&RecordKey],
    reply: &'a Value,
) -> Option<BTreeMap<RecordKey, &'a Value>> {
    let rows = reply.get("records")?.as_array()?;
    if reply.get("error").is_some() || rows.len() != keys.len() {
        return None;
    }
    let mut requested: BTreeMap<_, _> = keys
        .iter()
        .map(|&key| ((key.id.as_str(), key.digest.as_str()), key))
        .collect();
    rows.iter()
        .map(|row| {
            let pair = (row.get("id")?.as_str()?, row.get("digest")?.as_str()?);
            Some((requested.remove(&pair)?.clone(), row))
        })
        .collect()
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

fn probe_keys<'a>(probes: &'a [&'a ShownRevokeProbe]) -> impl Iterator<Item = &'a RecordKey> {
    probes.iter().filter_map(|probe| probe.revoke.as_ref())
}

pub(super) fn settle(
    store: &EncryptedStore,
    probes: &[ShownRevokeProbe],
    roster: Option<&ShownPairings>,
    applied: &AppliedRevokes,
    now: u64,
) {
    let ended = probes
        .iter()
        .filter(|probe| {
            roster.is_some_and(|roster| roster.pairing_ended(&probe.target, &probe.fingerprint))
        })
        .map(|probe| (probe.target.clone(), probe.fingerprint.clone()))
        .collect();
    // On a failed write the kept rows still describe unconfirmed revocations.
    let _ = store.settle_shown_revokes(
        probes,
        roster.map(|roster| &roster.unique),
        &ended,
        applied,
        now,
    );
}

/// Background passes rotate the bounded batch so one offline target cannot starve the
/// next batch. The revoke sender runs this on reconnect and at its status deadline.
pub(crate) async fn poll(
    callosum: &crate::callosum_fleet::Callosum,
    store: Arc<EncryptedStore>,
    after: &mut Option<(String, String)>,
    clock: fn() -> u64,
) -> bool {
    let snapshot = Arc::clone(&store);
    let Ok(Ok(probes)) =
        tokio::task::spawn_blocking(move || snapshot.fleet_shown_revoke_probes()).await
    else {
        return true;
    };
    if probes.is_empty() {
        *after = None;
        return false;
    }
    let now = clock();
    let start = after.as_ref().map_or(0, |(id, target)| {
        probes.partition_point(|probe| (&probe.grant_id, &probe.target) <= (id, target))
    });
    let batch: Vec<_> = probes[start..]
        .iter()
        .chain(&probes[..start])
        .filter(|probe| {
            probe.revoke.is_some() && probe.expires_at_ms.is_none_or(|expires| expires > now)
        })
        .take(MAX_RELAY_STATUS_RECORDS)
        .collect();
    let asked = !batch.is_empty();
    let mut applied = BTreeSet::new();
    if let Some(last) = batch.last() {
        *after = Some((last.grant_id.clone(), last.target.clone()));
        let keys: Vec<_> = probe_keys(&batch).collect();
        let request = status_request(keys.iter().copied());
        if let Ok(reply) = callosum
            .request(STATUS_METHOD, request["params"].clone())
            .await
        {
            if let Some(rows) = exact_status_rows(&keys, &reply) {
                applied = applied_revokes(&batch, &rows);
            }
        }
    }
    let roster = callosum
        .request("callosum.peer_keys_read", serde_json::json!({}))
        .await
        .ok()
        .and_then(|reply| shown_pairings(&reply));
    tokio::task::spawn_blocking(move || {
        settle(&store, &probes, roster.as_ref(), &applied, clock());
        // A press just after the last confirmation must still respect the batch interval.
        asked
            || store
                .fleet_shown_revoke_probes()
                .map_or(true, |remaining| !remaining.is_empty())
    })
    .await
    .unwrap_or(true)
}

fn applied_revokes(
    probes: &[&ShownRevokeProbe],
    rows: &BTreeMap<RecordKey, &Value>,
) -> AppliedRevokes {
    probes
        .iter()
        .filter_map(|probe| {
            let key = probe.revoke.as_ref()?;
            exact_revoke_applied(probe, rows.get(key)?)?;
            Some((probe.target.clone(), key.clone()))
        })
        .collect()
}

fn kept_covers_group(group: &ShownGroup, probes: &[ShownRevokeProbe], now: u64) -> bool {
    group.members().iter().any(|member| {
        probes.iter().any(|probe| {
            probe.grant_id == member.grant.key.id
                && probe.target == member.grant.target
                && probe.expires_at_ms.is_none_or(|expires| expires > now)
        })
    })
}

/// With pending revokes, use the existing bounded batch for both kinds of record. A shown
/// group uses space only if every candidate fits, since a partial group can't settle it.
pub(super) async fn collect_with_revokes(
    asker: &dyn GrantStateAsker,
    probes: &[ShownRevokeProbe],
    mut groups: Vec<ShownGroup>,
    machine: Option<&str>,
    status_supported: bool,
    now: u64,
    limit: Instant,
) -> (Evidence, Option<ShownPairings>, AppliedRevokes) {
    groups.retain(|group| !kept_covers_group(group, probes, now));
    let active: Vec<_> = probes
        .iter()
        .filter(|probe| {
            probe.revoke.is_some() && probe.expires_at_ms.is_none_or(|expires| expires > now)
        })
        .take(MAX_RELAY_STATUS_RECORDS)
        .collect();
    let remaining = || limit.saturating_duration_since(Instant::now());
    if active.is_empty() {
        let evidence = if status_supported {
            collect(asker, batches(groups), machine, limit).await
        } else {
            Evidence::default()
        };
        let roster = if remaining().is_zero() {
            None
        } else {
            timeout_at(limit, asker.shown_pairings(remaining()))
                .await
                .ok()
                .flatten()
        };
        return (evidence, roster, BTreeSet::new());
    }
    let mut budget = MAX_RELAY_STATUS_RECORDS - active.len();
    groups.retain(|group| {
        if let Some(left) = budget.checked_sub(group.members().len()) {
            budget = left;
            true
        } else {
            false
        }
    });
    let grants: Vec<_> = groups
        .iter()
        .flat_map(|group| group.members())
        .map(|member| member.grant.as_ref())
        .collect();
    let keys: Vec<_> = probe_keys(&active)
        .chain(grants.iter().map(|grant| &grant.key))
        .collect();
    let reply = if status_supported && !remaining().is_zero() {
        timeout_at(
            limit,
            asker.relay_status(status_request(keys.iter().copied()), remaining()),
        )
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    // Read the roster after the status, even on failure, so an ended pairing can be
    // distinguished from a target that simply hasn't reported the revoke yet.
    let roster = if remaining().is_zero() {
        None
    } else {
        timeout_at(limit, asker.shown_pairings(remaining()))
            .await
            .ok()
            .flatten()
    };
    let Some(rows) = reply
        .as_ref()
        .and_then(|reply| exact_status_rows(&keys, reply))
    else {
        return (Evidence::default(), roster, BTreeSet::new());
    };
    let applied = applied_revokes(&active, &rows);
    let outcomes = grants
        .into_iter()
        .map(|grant| {
            (
                grant,
                target_status(grant, rows[&grant.key]).unwrap_or(TargetStatus::Undecided),
            )
        })
        .collect();
    let statuses = paired_statuses(
        outcomes,
        roster.as_ref().map(|roster| &roster.unique),
        machine,
    );
    (Evidence { groups, statuses }, roster, applied)
}

#[cfg(test)]
#[path = "shown_grant_states_tests.rs"]
mod tests;
