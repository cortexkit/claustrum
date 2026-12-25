use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{
    effective, Cancel, Computers, EffectiveSet, GrantFacts, Kind, RemovalFacts, RowFacts,
};

use super::{
    answer, applied, delivery::app_id, secret_delivery::is_secret_row, vocabulary_support,
    Evaluation, Vocabulary,
};
use crate::agent_policy::github_vocabulary::{GithubActionSupport, DEFAULT_GITHUB_VOCABULARY};
use crate::store::fleet_records::{
    AcceptedGrant, FleetRecordTransaction, GrantRow, RecordAnswer, RecordPhase, StoredAction,
};

pub(super) fn fleet_gate(fleet: &str, record_fleet: &str) -> Option<&'static str> {
    if fleet.is_empty() {
        Some("no_current_fleet")
    } else if fleet != record_fleet {
        Some("fleet_mismatch")
    } else {
        None
    }
}

pub(super) fn accepted_answers(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
) -> rusqlite::Result<EffectiveSet> {
    let mut in_effect = EffectiveSet::default();
    let mut by_fleet = BTreeSet::new();
    for held in tx
        .held_records()?
        .into_iter()
        .filter(|held| held.phase == RecordPhase::Accepted)
    {
        if held.header.kind == Kind::Revoke {
            let result = fleet_gate(env.fleet, &held.header.fleet_id).map_or_else(applied, answer);
            tx.update_answer(&held.header.key, &result)?;
        } else {
            by_fleet.insert(held.header.fleet_id);
        }
    }
    for fleet in by_fleet {
        let mut grants = tx.accepted_grants(&fleet)?;
        let mut unresolved = BTreeSet::new();
        for grant in &mut grants {
            if !expand_groups(grant, env.vocabulary) {
                unresolved.insert(grant.key.id.clone());
            }
        }
        let (survivors, superseded_by, gate) = if let Some(code) = fleet_gate(env.fleet, &fleet) {
            (EffectiveSet::default(), BTreeMap::new(), Some(code))
        } else {
            (
                surviving_actions(tx, &fleet, &grants, env.now)?,
                replacements(&grants),
                None,
            )
        };
        for grant in &grants {
            let replacement = superseded_by.get(grant.key.id.as_str()).map(|(_, id)| *id);
            let result = evaluate_grant(
                tx,
                env,
                grant,
                gate,
                replacement,
                (!unresolved.contains(&grant.key.id)).then_some(&survivors),
                &mut in_effect,
            )?;
            tx.update_answer(&grant.key, &result)?;
        }
    }
    // Local enforcement does not change the answer reported for a signed record.
    subtract_local_removals(tx, env.fleet, &mut in_effect)?;
    if tx.fleet_is_paused(env.fleet)? || tx.computer_was_removed()? {
        return Ok(EffectiveSet::default());
    }
    Ok(in_effect)
}

fn subject(row: &GrantRow) -> rusqlite::Result<&str> {
    row.subject
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or(rusqlite::Error::InvalidQuery)
}

/// The GitHub App id of a bot row's subject.
pub(super) fn bot_app_id(row: &GrantRow) -> Option<&str> {
    app_id(subject(row).ok()?)
}

pub(super) fn agent_holder(row: &GrantRow) -> Option<&str> {
    if row.holder.get("kind")?.as_str()? != "agent" {
        return None;
    }
    row.holder.get("agent_id")?.as_str()
}

pub(super) fn repository(row: &GrantRow) -> rusqlite::Result<&str> {
    row.resource
        .get("key")
        .and_then(serde_json::Value::as_str)
        .ok_or(rusqlite::Error::InvalidQuery)
}

pub(super) fn holder_refusal(
    tx: &FleetRecordTransaction<'_, '_>,
    row: &GrantRow,
) -> rusqlite::Result<Option<&'static str>> {
    let id = app_id(subject(row)?).ok_or(rusqlite::Error::InvalidQuery)?;
    let Some(agent) = tx.active_app_agent(id)? else {
        return Ok(Some("subject_unknown"));
    };
    Ok(agent
        .as_deref()
        .is_none_or(|agent| agent_holder(row) != Some(agent))
        .then_some("holder_not_bound"))
}

pub(super) fn replacements(grants: &[AcceptedGrant]) -> BTreeMap<&str, (u64, &str)> {
    let mut superseded_by = BTreeMap::new();
    for grant in grants {
        for id in &grant.replaces {
            let candidate = (grant.issued_at_ms, grant.key.id.as_str());
            let selected = superseded_by.entry(id.as_str()).or_insert(candidate);
            *selected = (*selected).min(candidate);
        }
    }
    superseded_by
}

pub(super) fn expand_groups(grant: &mut AcceptedGrant, vocabulary: &Vocabulary) -> bool {
    // Resolve the whole record before expanding any row. An unresolved group
    // prevents effect, but does not undo an accepted grant's replacements.
    let mut expanded = Vec::new();
    for (index, row) in grant.rows.iter().enumerate() {
        if row.groups.is_empty() {
            continue;
        }
        let mut members = Vec::new();
        for group in &row.groups {
            let Some(actions) = vocabulary.group_actions(&group.id, &group.digest) else {
                return false;
            };
            members.extend(actions.into_iter().map(|action| StoredAction {
                id: action.id,
                definition_digest: action.definition_digest,
                label: action.label,
                effect: action.effect.as_str().into(),
                checked: true,
            }));
        }
        expanded.push((index, members));
    }
    for (index, members) in expanded {
        let row = &mut grant.rows[index];
        row.actions.extend(members);
        row.actions
            .sort_by(|a, b| (&a.id, &a.definition_digest).cmp(&(&b.id, &b.definition_digest)));
        row.actions
            .dedup_by(|a, b| a.id == b.id && a.definition_digest == b.definition_digest);
    }
    true
}

pub(super) fn surviving_actions(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    grants: &[AcceptedGrant],
    now: u64,
) -> rusqlite::Result<EffectiveSet> {
    surviving_actions_with(tx, fleet, grants, now, action_ids)
}

fn surviving_actions_with(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    grants: &[AcceptedGrant],
    now: u64,
    actions: impl Fn(&GrantRow) -> BTreeSet<String>,
) -> rusqlite::Result<EffectiveSet> {
    let (secret, other): (Vec<_>, Vec<_>) = grants
        .iter()
        .partition(|grant| grant.rows.iter().any(is_secret_row));
    let facts = other
        .iter()
        .map(|grant| grant_facts(grant, &actions))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let stored = tx.removals(fleet)?;
    let removals = stored
        .iter()
        .map(|r| RemovalFacts {
            id: r.key.id.clone(),
            issued_at_ms: r.issued_at_ms,
            cancels: r.cancels.clone(),
        })
        .collect::<Vec<_>>();
    let mut set = effective(&facts, &removals, now);
    // A secret grant is cut back only by a removal that names its own id and is addressed to
    // the whole fleet or to exactly the grant's target computers. Subject cancels, cancels of
    // an ancestor it replaced, and revokes addressed to other computers have no effect on it.
    // Replacement is still decided across every grant, as the evaluator does.
    let replaced: BTreeSet<&str> = grants
        .iter()
        .flat_map(|grant| grant.replaces.iter().map(String::as_str))
        .collect();
    for grant in secret {
        if replaced.contains(grant.key.id.as_str()) {
            continue;
        }
        let own = stored
            .iter()
            .filter(|r| {
                r.computers == Computers::Fleet || same_computers(&r.computers, &grant.computers)
            })
            .map(|r| RemovalFacts {
                id: r.key.id.clone(),
                issued_at_ms: r.issued_at_ms,
                cancels: r
                    .cancels
                    .iter()
                    .filter(|c| matches!(c, Cancel::Grant { grant_id, .. } if grant_id == &grant.key.id))
                    .cloned()
                    .collect(),
            })
            .filter(|r| !r.cancels.is_empty())
            .collect::<Vec<_>>();
        let mut facts = grant_facts(grant, &actions)?;
        facts.replaces.clear();
        for (row, by_action) in effective(&[facts], &own, now).0 {
            let into = set.0.entry(row).or_default();
            for (action, ids) in by_action {
                into.entry(action).or_default().extend(ids);
            }
        }
    }
    Ok(set)
}

/// Whether two record scopes list the same computers, in any order.
fn same_computers(a: &Computers, b: &Computers) -> bool {
    match (a, b) {
        (Computers::Listed(a), Computers::Listed(b)) => {
            let (mut a, mut b) = (a.clone(), b.clone());
            a.sort_unstable();
            b.sort_unstable();
            a == b
        }
        _ => a == b,
    }
}

pub(super) fn has_holder_conflict(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    now: u64,
    incoming: &BTreeMap<&str, &str>,
) -> rusqlite::Result<bool> {
    let grants = tx.accepted_grants(fleet)?;
    let replaced = replacements(&grants);
    let mut reserved = surviving_actions_with(tx, fleet, &grants, now, potential_action_ids)?;
    subtract_local_removals(tx, fleet, &mut reserved)?;
    for grant in &grants {
        if grant.expires_at_ms.is_some_and(|end| now >= end)
            || replaced.contains_key(grant.key.id.as_str())
        {
            continue;
        }
        for row in grant.rows.iter().filter(|row| !is_secret_row(row)) {
            let repo = repository(row)?;
            // An accepted row reserves its repository even if a holder or
            // vocabulary change has temporarily taken the row out of effect.
            if incoming
                .get(repo)
                .is_some_and(|holder| agent_holder(row) != Some(*holder))
                && reserved
                    .0
                    .get(&row.row_key)
                    .is_some_and(|actions| actions.values().any(|ids| ids.contains(&grant.key.id)))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn action_ids(row: &GrantRow) -> BTreeSet<String> {
    row.actions.iter().map(|action| action.id.clone()).collect()
}

fn potential_action_ids(row: &GrantRow) -> BTreeSet<String> {
    let mut actions = action_ids(row);
    for group in &row.groups {
        // Reservations and reviewed removals use all GitHub vocabulary versions the
        // vault recognizes so a signed cancellation can remove any group's last action.
        if let Some(group) = DEFAULT_GITHUB_VOCABULARY.find_group(&group.id, &group.digest) {
            actions.extend(group.members.iter().map(|member| member.id.to_owned()));
        } else {
            // A whole-row or whole-grant removal can still clear an unknown group.
            // No valid action id is empty, so a per-action removal cannot clear it.
            actions.insert(String::new());
        }
    }
    actions
}

/// A durable removal must still find an accepted pair while its display or authorization
/// is temporarily unavailable. Only conclusive cancellation, replacement, expiry or
/// local narrowing counts as absence here. With an `action`, only the grants that still
/// give this action count.
pub(crate) fn effective_revoke_pairs(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    row_key: &str,
    action: Option<&str>,
    now: u64,
) -> rusqlite::Result<Vec<AcceptedGrant>> {
    revoke_pairs(tx, fleet, row_key, action, now, false)
}

/// Local narrowing does not make an otherwise eligible pair absent for a reviewed revoke.
pub(crate) fn reviewable_revoke_pairs(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    row_key: &str,
    now: u64,
) -> rusqlite::Result<Vec<AcceptedGrant>> {
    revoke_pairs(tx, fleet, row_key, None, now, true)
}

fn revoke_pairs(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    row_key: &str,
    action: Option<&str>,
    now: u64,
    include_narrowed: bool,
) -> rusqlite::Result<Vec<AcceptedGrant>> {
    if fleet.is_empty() {
        return Ok(Vec::new());
    }
    let grants = tx.accepted_grants(fleet)?;
    let mut survivors = surviving_actions_with(tx, fleet, &grants, now, potential_action_ids)?;
    if !include_narrowed {
        subtract_local_removals(tx, fleet, &mut survivors)?;
    }
    let Some(actions) = survivors.0.remove(row_key) else {
        return Ok(Vec::new());
    };
    let candidates: BTreeSet<_> = actions
        .into_iter()
        .filter(|(id, _)| action.is_none_or(|action| action == id))
        .flat_map(|(_, grants)| grants)
        .collect();
    let replaced: BTreeSet<_> = replacements(&grants)
        .into_keys()
        .map(str::to_owned)
        .collect();
    Ok(grants
        .into_iter()
        .filter(|grant| {
            grant.expires_at_ms.is_none_or(|end| now < end)
                && !replaced.contains(&grant.key.id)
                && candidates.contains(&grant.key.id)
        })
        .collect())
}

pub(super) fn subtract_local_removals(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    actions: &mut EffectiveSet,
) -> rusqlite::Result<()> {
    for (grant_id, row_key) in tx.local_removals(fleet)? {
        if let Some(row) = actions.0.get_mut(&row_key) {
            row.retain(|_, grants| {
                grants.remove(&grant_id);
                !grants.is_empty()
            });
            if row.is_empty() {
                actions.0.remove(&row_key);
            }
        }
    }
    for (grant_id, row_key, action_id) in tx.local_action_removals(fleet)? {
        if let Some(row) = actions.0.get_mut(&row_key) {
            if let Some(grants) = row.get_mut(&action_id) {
                grants.remove(&grant_id);
                if grants.is_empty() {
                    row.remove(&action_id);
                }
            }
            if row.is_empty() {
                actions.0.remove(&row_key);
            }
        }
    }
    Ok(())
}

pub(super) fn includes_action(
    actions: &EffectiveSet,
    grant: &str,
    row: &str,
    action: &str,
) -> bool {
    actions
        .0
        .get(row)
        .and_then(|row| row.get(action))
        .is_some_and(|ids| ids.contains(grant))
}

fn grant_facts(
    grant: &AcceptedGrant,
    actions: impl Fn(&GrantRow) -> BTreeSet<String>,
) -> rusqlite::Result<GrantFacts> {
    Ok(GrantFacts {
        grant_id: grant.key.id.clone(),
        issued_at_ms: grant.issued_at_ms,
        // Distinguish cancellation from expiry: the latter is checked below, after
        // the pinned evaluator selects survivors of replacement and removal.
        expires_at_ms: None,
        replaces: grant.replaces.clone(),
        rows: grant
            .rows
            .iter()
            .map(|row| {
                Ok(RowFacts {
                    row_key: row.row_key.clone(),
                    subject: format!(
                        "{}:{}",
                        row.subject["kind"]
                            .as_str()
                            .ok_or(rusqlite::Error::InvalidQuery)?,
                        subject(row)?
                    ),
                    actions: actions(row),
                })
            })
            .collect::<rusqlite::Result<_>>()?,
    })
}

fn evaluate_grant(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    grant: &AcceptedGrant,
    gate: Option<&str>,
    replacement: Option<&str>,
    surviving: Option<&EffectiveSet>,
    in_effect: &mut EffectiveSet,
) -> rusqlite::Result<RecordAnswer> {
    if grant.display_mismatch {
        return Ok(answer("display_mismatch"));
    }
    if !display_checks(grant, env.vocabulary, |row, action| {
        tx.mark_action_checked(&grant.key, &row.row_key, &action.id)
    })? {
        tx.mark_display_mismatch(&grant.key)?;
        return Ok(answer("display_mismatch"));
    }
    if let Some(code) = gate {
        return Ok(answer(code));
    }
    if let Some(id) = replacement {
        return Ok(RecordAnswer {
            superseded_by: Some(id.into()),
            ..answer("replaced")
        });
    }
    let Some(surviving) = surviving else {
        return Ok(answer("vocabulary_unknown"));
    };

    collect_grant_actions(tx, env.vocabulary, env.now, grant, surviving, in_effect)
}

pub(super) fn display_checks(
    grant: &AcceptedGrant,
    vocabulary: &Vocabulary,
    mut matched: impl FnMut(&GrantRow, &StoredAction) -> rusqlite::Result<()>,
) -> rusqlite::Result<bool> {
    for row in &grant.rows {
        for action in row.actions.iter().filter(|a| !a.checked) {
            match vocabulary_support(vocabulary, action) {
                GithubActionSupport::DisplayMismatch => return Ok(false),
                GithubActionSupport::Matched => matched(row, action)?,
                GithubActionSupport::Unknown => (),
            }
        }
    }
    Ok(true)
}

pub(super) fn collect_grant_actions(
    tx: &FleetRecordTransaction<'_, '_>,
    vocabulary: &Vocabulary,
    now: u64,
    grant: &AcceptedGrant,
    surviving: &EffectiveSet,
    in_effect: &mut EffectiveSet,
) -> rusqlite::Result<RecordAnswer> {
    visit_effective_pairs(tx, vocabulary, now, grant, surviving, |row, action| {
        in_effect
            .0
            .entry(row.row_key.clone())
            .or_default()
            .entry(action.id.clone())
            .or_default()
            .insert(grant.key.id.clone());
    })
}

pub(super) fn visit_effective_pairs(
    tx: &FleetRecordTransaction<'_, '_>,
    vocabulary: &Vocabulary,
    now: u64,
    grant: &AcceptedGrant,
    surviving: &EffectiveSet,
    mut add_pair: impl FnMut(&GrantRow, &StoredAction),
) -> rusqlite::Result<RecordAnswer> {
    let mut first_reason = None;
    let mut applied_action = false;
    for row in &grant.rows {
        let actions = row
            .actions
            .iter()
            .filter(|action| includes_action(surviving, &grant.key.id, &row.row_key, &action.id));
        let mut actions = actions.peekable();
        if actions.peek().is_none() {
            continue;
        }
        if grant.expires_at_ms.is_some_and(|end| now >= end) {
            return Ok(answer("expired"));
        }
        if is_secret_row(row) {
            // Report the accepted secret record without exposing it through the bot action set.
            // Its use state belongs to the secret release path, not the GitHub holder checks.
            applied_action |= actions.any(|action| action.checked);
            continue;
        }
        if let Some(reason) = holder_refusal(tx, row)? {
            first_reason.get_or_insert(reason);
            continue;
        }
        for action in actions {
            if vocabulary_support(vocabulary, action) != GithubActionSupport::Matched {
                first_reason.get_or_insert("vocabulary_unknown");
                continue;
            }
            applied_action = true;
            add_pair(row, action);
        }
    }
    Ok(if applied_action {
        applied()
    } else {
        answer(first_reason.unwrap_or("cancelled"))
    })
}
