use std::collections::{BTreeMap, BTreeSet};

use cingulate_grant::Effect;
use cortexkit_fleet_records::Computers;
use serde_json::{json, Value};

use super::{effect, Vocabulary, DEFAULT_GITHUB_VOCABULARY};
use crate::agent_policy::github_vocabulary::{
    DELETE_COMMENTS_GROUP, DELETE_ISSUE_ACTION, DELETE_REVIEW_ACTION, LABEL_ISSUES_ACTION,
    LABEL_ISSUES_GROUP, START_RUNS_ACTION, START_RUNS_GROUP,
};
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
    inventory_with_vocabulary(tx, fleet, now, &DEFAULT_GITHUB_VOCABULARY)
}

pub(super) fn inventory_with_vocabulary(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    now: u64,
    vocabulary: &Vocabulary,
) -> rusqlite::Result<Vec<FleetInventoryPair>> {
    if fleet.is_empty() {
        return Ok(Vec::new());
    }
    let mut grants = tx.accepted_grants(fleet)?;
    let unresolved: BTreeSet<_> = grants
        .iter_mut()
        .filter_map(|grant| {
            (!effect::expand_groups(grant, vocabulary)).then(|| grant.key.id.clone())
        })
        .collect();
    let survivors = effect::surviving_actions(tx, fleet, &grants, now)?;
    let replacements = effect::replacements(&grants);
    let removed: BTreeSet<_> = tx.local_removals(fleet)?.into_iter().collect();
    let removed_actions: BTreeSet<_> = tx.local_action_removals(fleet)?.into_iter().collect();
    let mut pairs = Vec::new();
    for grant in &grants {
        if replacements.contains_key(grant.key.id.as_str())
            || unresolved.contains(&grant.key.id)
            || grant.display_mismatch
            || !effect::display_checks(grant, vocabulary, |_, _| Ok(()))?
        {
            continue;
        }
        let mut actions_by_row = BTreeMap::<_, Vec<_>>::new();
        // Signed removals cancel by action id. Keep the exact pairs that pass
        // the vocabulary check, rather than recovering them from surviving ids.
        effect::visit_effective_pairs(tx, vocabulary, now, grant, &survivors, |row, action| {
            let pair = (grant.key.id.clone(), row.row_key.clone(), action.id.clone());
            if !removed_actions.contains(&pair) {
                actions_by_row
                    .entry(row.row_key.clone())
                    .or_default()
                    .push(action.clone());
            }
        })?;
        for row in &grant.rows {
            if let Some(actions) = actions_by_row.remove(&row.row_key) {
                if removed.contains(&(grant.key.id.clone(), row.row_key.clone())) {
                    continue;
                }
                let mut row = row.clone();
                row.actions = actions;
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
    withhold_uncovered_fallbacks(&mut pairs, vocabulary);
    Ok(pairs)
}

/// Remove a fallback action from every row whose grants together don't cover the
/// other read actions. A caller that drops some of the listed pairs before
/// authorizing a request must apply this again to the pairs it keeps.
pub(crate) fn withhold_uncovered_fallbacks(
    pairs: &mut Vec<FleetInventoryPair>,
    vocabulary: &Vocabulary,
) {
    let mut granted = BTreeMap::<&str, BTreeSet<(&str, &str)>>::new();
    for pair in pairs.iter() {
        granted
            .entry(&pair.row.row_key)
            .or_default()
            .extend(action_pairs(&pair.row));
    }
    let withheld: BTreeSet<_> = granted
        .iter()
        .flat_map(|(row_key, actions)| {
            actions
                .iter()
                .filter(|(id, digest)| !vocabulary.fallback_is_covered(id, digest, actions))
                .map(|(id, digest)| (row_key.to_string(), id.to_string(), digest.to_string()))
        })
        .collect();
    for (row_key, id, digest) in &withheld {
        for pair in pairs.iter_mut().filter(|pair| &pair.row.row_key == row_key) {
            pair.row
                .actions
                .retain(|action| &action.id != id || &action.definition_digest != digest);
        }
    }
    pairs.retain(|pair| !pair.row.actions.is_empty());
}

fn action_pairs(row: &GrantRow) -> impl Iterator<Item = (&str, &str)> {
    row.actions
        .iter()
        .map(|action| (action.id.as_str(), action.definition_digest.as_str()))
}

const FLEET_PERMISSION_PREFIX: &str = "fleet:";

pub fn fleet_permission_id(row_key: &str) -> String {
    format!("{FLEET_PERMISSION_PREFIX}{row_key}")
}

pub fn is_fleet_permission_id(id: &str) -> bool {
    id.starts_with(FLEET_PERMISSION_PREFIX)
}

/// A group that a person can remove independently of the bot's main row.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SplitPermissionGroup {
    StartRuns,
    DeleteComments,
    LabelIssues,
}

impl SplitPermissionGroup {
    const ALL: [Self; 3] = [Self::StartRuns, Self::DeleteComments, Self::LabelIssues];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::StartRuns => START_RUNS_GROUP,
            Self::DeleteComments => DELETE_COMMENTS_GROUP,
            Self::LabelIssues => LABEL_ISSUES_GROUP,
        }
    }

    fn actions(self) -> &'static [&'static str] {
        match self {
            Self::StartRuns => &[START_RUNS_ACTION],
            Self::DeleteComments => &[DELETE_ISSUE_ACTION, DELETE_REVIEW_ACTION],
            Self::LabelIssues => &[LABEL_ISSUES_ACTION],
        }
    }

    pub(crate) fn for_action(action: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|group| group.actions().contains(&action))
    }

    pub(crate) fn permission_id(self, row_key: &str) -> String {
        format!("{}#{}", fleet_permission_id(row_key), self.id())
    }
}

pub(crate) enum FleetPermissionTarget<'a> {
    Row {
        row_key: &'a str,
        group: Option<SplitPermissionGroup>,
    },
    Unknown,
}

/// `None` means the id does not belong to fleet permissions. Fleet ids with unknown
/// suffixes stay in the fleet namespace but never resolve to a removable row.
pub(crate) fn fleet_permission_target(id: &str) -> Option<FleetPermissionTarget<'_>> {
    let row = id.strip_prefix(FLEET_PERMISSION_PREFIX)?;
    Some(match row.split_once('#') {
        Some((row_key, suffix)) => match SplitPermissionGroup::ALL
            .into_iter()
            .find(|group| group.id() == suffix)
        {
            Some(group) => FleetPermissionTarget::Row {
                row_key,
                group: Some(group),
            },
            None => FleetPermissionTarget::Unknown,
        },
        None => FleetPermissionTarget::Row {
            row_key: row,
            group: None,
        },
    })
}

/// Whole-row removal includes even the actions shown on split rows. Split removal
/// names individual live actions so the signed cancellation matches expanded grants.
pub(crate) fn permission_cancel_actions(
    group: Option<SplitPermissionGroup>,
) -> impl Iterator<Item = Option<&'static str>> {
    group.is_none().then_some(None).into_iter().chain(
        group
            .into_iter()
            .flat_map(|group| group.actions().iter().copied().map(Some)),
    )
}

pub(crate) fn fleet_permission_rows(
    tx: &FleetRecordTransaction<'_, '_>,
    agent_id: Option<&str>,
    now: u64,
) -> rusqlite::Result<Vec<Value>> {
    let pairs = fleet_inventory(tx, now)?;
    render_permission_rows(tx, agent_id, &pairs)
}

pub(super) fn render_permission_rows(
    tx: &FleetRecordTransaction<'_, '_>,
    agent_id: Option<&str>,
    pairs: &[FleetInventoryPair],
) -> rusqlite::Result<Vec<Value>> {
    let mut rows = BTreeMap::<_, PermissionRow<'_>>::new();
    for (pair, action) in pairs
        .iter()
        .flat_map(|pair| pair.row.actions.iter().map(move |action| (pair, action)))
    {
        let group = SplitPermissionGroup::for_action(&action.id);
        let row = rows
            .entry((pair.row.row_key.as_str(), group))
            .or_insert_with(|| PermissionRow {
                primary: pair,
                group,
                actions: BTreeSet::new(),
                groups: BTreeSet::new(),
            });
        let primary = row.primary;
        if (pair.accepted_at_ms, &pair.key.id) > (primary.accepted_at_ms, &primary.key.id) {
            row.primary = pair;
        }
        row.actions.insert((
            action.id.as_str(),
            action.label.as_str(),
            action.definition_digest.as_str(),
        ));
        for group in &pair.row.groups {
            row.groups
                .insert((group.id.as_str(), group.digest.as_str()));
        }
    }
    rows.iter()
        .filter_map(|(&(key, group), row)| {
            let linked = group.is_some() && rows.contains_key(&(key, None));
            row.render(tx, agent_id, linked).transpose()
        })
        .collect()
}

struct PermissionRow<'a> {
    /// The latest accepted of the grants that give the row an action.
    primary: &'a FleetInventoryPair,
    group: Option<SplitPermissionGroup>,
    actions: BTreeSet<(&'a str, &'a str, &'a str)>,
    groups: BTreeSet<(&'a str, &'a str)>,
}

impl PermissionRow<'_> {
    fn scope_label(&self) -> String {
        let mut covered = BTreeSet::new();
        let mut labels = Vec::new();
        if !self.groups.is_empty() {
            let surviving: BTreeSet<_> = self
                .actions
                .iter()
                .map(|&(id, _, digest)| (id, digest))
                .collect();
            let mut groups: Vec<_> = self
                .groups
                .iter()
                .filter_map(|(id, digest)| DEFAULT_GITHUB_VOCABULARY.find_group(id, digest))
                .collect();
            groups.sort_by_key(|group| match group.effect {
                Effect::Read => 0,
                Effect::Change => 1,
                Effect::Send => 2,
            });
            for group in groups {
                let pairs = || {
                    group
                        .members
                        .iter()
                        .map(|m| (m.id, m.definition_digest.as_str()))
                };
                if pairs().all(|pair| surviving.contains(&pair)) {
                    covered.extend(pairs());
                    labels.push(group.label);
                }
            }
        }
        labels.extend(self.actions.iter().filter_map(|&(id, label, digest)| {
            (!covered.contains(&(id, digest))).then_some(label)
        }));
        let mut seen = BTreeSet::new();
        labels.retain(|label| seen.insert(*label));
        labels.join(", ")
    }

    fn render(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        filter: Option<&str>,
        linked: bool,
    ) -> rusqlite::Result<Option<Value>> {
        let primary = self.primary;
        let agent_id = effect::agent_holder(&primary.row).ok_or(rusqlite::Error::InvalidQuery)?;
        if filter.is_some_and(|id| id != agent_id) {
            return Ok(None);
        }
        let repository = effect::repository(&primary.row)?
            .strip_prefix("github:")
            .ok_or(rusqlite::Error::InvalidQuery)?;
        let bot = match effect::bot_app_id(&primary.row) {
            Some(app_id) => tx.bot_name(app_id)?,
            None => None,
        };
        let subject_label = match bot {
            Some(bot) => format!("{bot} in {repository}"),
            None => repository.to_owned(),
        };
        let Computers::Listed(computers) = &primary.computers else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        let mut computers = computers.clone();
        computers.sort_unstable();
        let key = &primary.row.row_key;
        let id = match self.group {
            Some(group) => group.permission_id(key),
            None => fleet_permission_id(key),
        };
        let mut row = json!({
            "module": "claustrum",
            "service": "github",
            "id": id,
            "holder": {"kind": "agent", "agent_id": agent_id},
            "agent_id": agent_id,
            "subject_label": subject_label,
            "scope_label": self.scope_label(),
            "scope": "fleet-grant",
            "granted_at_ms": primary.accepted_at_ms,
        });
        // A separate action can outlive the main row. Only link rows in this list.
        if linked {
            row["ends_with_row"] = json!(fleet_permission_id(key));
        }
        // Without this member Approvals offers "Remove" and not "On all computers".
        if self.group.is_none() {
            row["fleet"] = json!({
                "grant_id": primary.key.id,
                "record_digest": primary.key.digest,
                "row_key": primary.row.row_key,
                "computers": computers,
            });
        }
        if let Some(expires_at_ms) = primary.expires_at_ms {
            row["expires_at_ms"] = json!(expires_at_ms);
        }
        Ok(Some(row))
    }
}
