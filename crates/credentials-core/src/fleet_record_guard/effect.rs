use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{effective, EffectiveSet, GrantFacts, Kind, RemovalFacts, RowFacts};

use super::{answer, applied, delivery::app_id, vocabulary_support, Evaluation};
use crate::agent_policy::github_vocabulary::GithubActionSupport;
use crate::store::fleet_records::{
    AcceptedGrant, FleetRecordTransaction, GrantRow, RecordAnswer, RecordPhase,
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
        let grants = tx.accepted_grants(&fleet)?;
        let mut superseded_by = BTreeMap::new();
        let (survivors, gate) = if let Some(code) = fleet_gate(env.fleet, &fleet) {
            (EffectiveSet::default(), Some(code))
        } else {
            for grant in &grants {
                for id in &grant.replaces {
                    let candidate = (grant.issued_at_ms, grant.key.id.as_str());
                    let selected = superseded_by.entry(id.as_str()).or_insert(candidate);
                    *selected = (*selected).min(candidate);
                }
            }
            let facts = grants
                .iter()
                .map(grant_facts)
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let removals = tx
                .removals(&fleet)?
                .into_iter()
                .map(|r| RemovalFacts {
                    id: r.key.id,
                    issued_at_ms: r.issued_at_ms,
                    cancels: r.cancels,
                })
                .collect::<Vec<_>>();
            (effective(&facts, &removals, env.now), None)
        };
        for grant in &grants {
            let replacement = superseded_by.get(grant.key.id.as_str()).map(|(_, id)| *id);
            let result = evaluate_grant(
                tx,
                env,
                grant,
                gate,
                replacement,
                &survivors,
                &mut in_effect,
            )?;
            tx.update_answer(&grant.key, &result)?;
        }
    }
    Ok(in_effect)
}

fn subject(row: &GrantRow) -> rusqlite::Result<&str> {
    row.subject
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or(rusqlite::Error::InvalidQuery)
}

fn grant_facts(grant: &AcceptedGrant) -> rusqlite::Result<GrantFacts> {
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
                    subject: format!("bot:{}", subject(row)?),
                    actions: row
                        .actions
                        .iter()
                        .map(|a| a.id.clone())
                        .collect::<BTreeSet<_>>(),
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
    surviving: &EffectiveSet,
    in_effect: &mut EffectiveSet,
) -> rusqlite::Result<RecordAnswer> {
    if grant.display_mismatch {
        return Ok(answer("display_mismatch"));
    }
    for row in &grant.rows {
        for action in row.actions.iter().filter(|a| !a.checked) {
            match vocabulary_support(env.vocabulary, action) {
                GithubActionSupport::DisplayMismatch => {
                    tx.mark_display_mismatch(&grant.key)?;
                    return Ok(answer("display_mismatch"));
                }
                GithubActionSupport::Matched => {
                    tx.mark_action_checked(&grant.key, &row.row_key, &action.id)?
                }
                GithubActionSupport::Unknown => (),
            }
        }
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

    let mut first_reason = None;
    let mut applied_action = false;
    for row in &grant.rows {
        let actions = row.actions.iter().filter(|action| {
            surviving
                .0
                .get(&row.row_key)
                .and_then(|row| row.get(&action.id))
                .is_some_and(|ids| ids.contains(&grant.key.id))
        });
        let mut actions = actions.peekable();
        if actions.peek().is_none() {
            continue;
        }
        if grant.expires_at_ms.is_some_and(|end| env.now >= end) {
            return Ok(answer("expired"));
        }
        let id = app_id(subject(row)?).ok_or(rusqlite::Error::InvalidQuery)?;
        let Some(agent) = tx.active_app_agent(id)? else {
            first_reason.get_or_insert("subject_unknown");
            continue;
        };
        if agent.as_deref().is_none_or(|agent| {
            row.holder.get("kind").and_then(serde_json::Value::as_str) != Some("agent")
                || row
                    .holder
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    != Some(agent)
        }) {
            first_reason.get_or_insert("holder_not_bound");
            continue;
        }
        for action in actions {
            if vocabulary_support(env.vocabulary, action) != GithubActionSupport::Matched {
                first_reason.get_or_insert("vocabulary_unknown");
                continue;
            }
            applied_action = true;
            in_effect
                .0
                .entry(row.row_key.clone())
                .or_default()
                .entry(action.id.clone())
                .or_default()
                .insert(grant.key.id.clone());
        }
    }
    Ok(if applied_action {
        applied()
    } else {
        answer(first_reason.unwrap_or("cancelled"))
    })
}
