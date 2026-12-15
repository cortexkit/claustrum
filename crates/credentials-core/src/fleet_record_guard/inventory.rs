use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{Computers, EffectiveSet};
use serde_json::{json, Value};

use super::{effect, DEFAULT_GITHUB_VOCABULARY};
use crate::store::fleet_records::{FleetRecordTransaction, GrantRow, RecordKey};

#[derive(Debug)]
pub struct FleetInventoryPair {
    pub key: RecordKey,
    /// The stored row with only the actions that remain in the inventory.
    pub row: GrantRow,
    pub accepted_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub computers: Computers,
}

/// List the current fleet's surviving pairs without consulting its pause or changing record state.
pub fn fleet_inventory(
    tx: &FleetRecordTransaction<'_, '_>,
    now: u64,
) -> rusqlite::Result<Vec<FleetInventoryPair>> {
    let fleet = tx.current_fleet()?;
    fleet_inventory_for(tx, &fleet, now)
}

pub(crate) fn fleet_inventory_for(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    now: u64,
) -> rusqlite::Result<Vec<FleetInventoryPair>> {
    if fleet.is_empty() {
        return Ok(Vec::new());
    }
    let grants = tx.accepted_grants(fleet)?;
    let survivors = effect::surviving_actions(tx, fleet, &grants, now)?;
    let replacements = effect::replacements(&grants);
    let vocabulary = &DEFAULT_GITHUB_VOCABULARY;
    let mut actions = EffectiveSet::default();
    for grant in &grants {
        if replacements.contains_key(grant.key.id.as_str())
            || grant.display_mismatch
            || !effect::display_checks(grant, vocabulary, |_, _| Ok(()))?
        {
            continue;
        }
        effect::collect_grant_actions(tx, vocabulary, now, grant, &survivors, &mut actions)?;
    }
    effect::subtract_local_removals(tx, fleet, &mut actions)?;

    let mut pairs = Vec::new();
    for grant in grants {
        for mut row in grant.rows {
            row.actions.retain(|action| {
                effect::includes_action(&actions, &grant.key.id, &row.row_key, &action.id)
            });
            if !row.actions.is_empty() {
                pairs.push(FleetInventoryPair {
                    key: grant.key.clone(),
                    row,
                    accepted_at_ms: grant.accepted_at_ms,
                    expires_at_ms: grant.expires_at_ms,
                    computers: grant.computers.clone(),
                });
            }
        }
    }
    Ok(pairs)
}

const FLEET_PERMISSION_PREFIX: &str = "fleet:";

pub fn fleet_permission_id(row_key: &str) -> String {
    format!("{FLEET_PERMISSION_PREFIX}{row_key}")
}

pub fn is_fleet_permission_id(id: &str) -> bool {
    id.starts_with(FLEET_PERMISSION_PREFIX)
}

pub(crate) fn fleet_permission_rows(
    tx: &FleetRecordTransaction<'_, '_>,
    agent_id: Option<&str>,
    now: u64,
) -> rusqlite::Result<Vec<Value>> {
    let pairs = fleet_inventory(tx, now)?;
    let mut rows = BTreeMap::<_, PermissionRow<'_>>::new();
    for pair in &pairs {
        let row = rows
            .entry(pair.row.row_key.as_str())
            .or_insert_with(|| PermissionRow {
                primary: pair,
                actions: BTreeSet::new(),
            });
        let primary = row.primary;
        if (pair.accepted_at_ms, &pair.key.id) > (primary.accepted_at_ms, &primary.key.id) {
            row.primary = pair;
        }
        for action in &pair.row.actions {
            row.actions
                .insert((action.id.as_str(), action.label.as_str()));
        }
    }
    rows.into_values()
        .filter_map(|row| row.render(agent_id).transpose())
        .collect()
}

struct PermissionRow<'a> {
    primary: &'a FleetInventoryPair,
    actions: BTreeSet<(&'a str, &'a str)>,
}

impl PermissionRow<'_> {
    fn render(self, filter: Option<&str>) -> rusqlite::Result<Option<Value>> {
        let primary = self.primary;
        let agent_id = effect::agent_holder(&primary.row).ok_or(rusqlite::Error::InvalidQuery)?;
        if filter.is_some_and(|id| id != agent_id) {
            return Ok(None);
        }
        let subject_label = primary
            .row
            .resource
            .get("key")
            .and_then(Value::as_str)
            .and_then(|key| key.strip_prefix("github:"))
            .ok_or(rusqlite::Error::InvalidQuery)?;
        let Computers::Listed(computers) = &primary.computers else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        let mut computers = computers.clone();
        computers.sort_unstable();
        let mut seen = BTreeSet::new();
        let labels: Vec<_> = self
            .actions
            .into_iter()
            .filter_map(|(_, label)| seen.insert(label).then_some(label))
            .collect();
        let mut row = json!({
            "module": "claustrum",
            "id": fleet_permission_id(&primary.row.row_key),
            "holder": {"kind": "agent", "agent_id": agent_id},
            "agent_id": agent_id,
            "subject_label": subject_label,
            "scope_label": labels.join(", "),
            "scope": "fleet-grant",
            "granted_at_ms": primary.accepted_at_ms,
            "fleet": {
                "grant_id": primary.key.id,
                "record_digest": primary.key.digest,
                "row_key": primary.row.row_key,
                "computers": computers,
            },
        });
        if let Some(expires_at_ms) = primary.expires_at_ms {
            row["expires_at_ms"] = json!(expires_at_ms);
        }
        Ok(Some(row))
    }
}
