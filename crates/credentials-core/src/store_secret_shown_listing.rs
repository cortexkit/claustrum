//! The separately reported, unchecked grants on the fleet Secrets page.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use super::{EncryptedStore, FleetPageInputs};
use crate::store::fleet_records::{
    pending_shown::{KeptShownRows, ShownDisplay, ShownRow},
    shown::ShownRetirement,
    FleetRecordTransaction, ShownGrant, ShownStatus,
};

impl EncryptedStore {
    pub(super) fn project_shown_grants(
        &self,
        tx: &rusqlite::Transaction<'_>,
        page: FleetPageInputs<'_>,
        now: i64,
        reply: &mut Value,
    ) {
        if reply["mode"] != "fleet" {
            return;
        }
        let now = u64::try_from(now).unwrap_or_default();
        let records = FleetRecordTransaction::for_read(tx, self);
        // A failure reading this optional projection must not replace the checked page.
        let mut kept = KeptShownRows::default();
        if records.kept_shown_rows(now, &mut kept).is_err() || kept.incomplete {
            reply["shown_grants_incomplete"] = json!(true);
        }
        let statuses = page
            .shown_statuses
            .filter(|_| !page.shown_groups.is_empty());
        if statuses.is_some() {
            if let Ok(rows) = shown_rows(&records, page, now, &kept.covered) {
                kept.rows.extend(rows);
            }
        }
        if !kept.rows.is_empty() {
            kept.rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            reply["shown_grants"] =
                Value::Array(kept.rows.into_iter().map(|(_, row)| row).collect());
        }
    }

    pub(super) fn attach_shown_grants(
        &self,
        tx: &rusqlite::Transaction<'_>,
        page: FleetPageInputs<'_>,
        now: i64,
        reply: &mut Value,
    ) -> Option<ShownRetirement<'_>> {
        self.project_shown_grants(tx, page, now, reply);
        if reply["mode"] != "fleet" || page.shown_groups.is_empty() {
            return None;
        }
        FleetRecordTransaction::for_read(tx, self)
            .shown_retirement(self, page.machine, page.shown_groups, page.shown_statuses?)
            .ok()
            .flatten()
    }
}

// The intent index includes the original target before the grant ID. A removal covers
// all targets, so scan open intents once and retain only matches for this bounded page.
fn removing_ids(
    records: &FleetRecordTransaction<'_, '_>,
    applied: &BTreeMap<&str, &ShownGrant>,
) -> rusqlite::Result<BTreeSet<String>> {
    let Some(first) = applied.values().next() else {
        return Ok(BTreeSet::new());
    };
    let mut statement = records.connection().prepare(
        "SELECT grant_id, row_key FROM fleet_secret_off_target_removal_intents
         WHERE fleet_id = ?1 AND open_request IS NOT NULL",
    )?;
    let mut rows = statement.query([&first.fleet])?;
    let mut removing = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let Some(grant) = applied.get(id.as_str()) else {
            continue;
        };
        let selector: Option<String> = row.get(1)?;
        if selector.as_ref().is_none_or(|key| key == &grant.row_key) {
            removing.insert(id);
        }
    }
    Ok(removing)
}

fn shown_rows(
    records: &FleetRecordTransaction<'_, '_>,
    page: FleetPageInputs<'_>,
    now: u64,
    kept: &BTreeSet<(String, String)>,
) -> rusqlite::Result<Vec<ShownRow>> {
    let Some(statuses) = page.shown_statuses else {
        return Ok(Vec::new());
    };
    if !statuses
        .values()
        .any(|s| matches!(s, ShownStatus::Applied(_)))
    {
        return Ok(Vec::new());
    }
    let queried: BTreeMap<_, _> = page
        .shown_groups
        .iter()
        .filter_map(|group| Some((group.members().first()?.grant.key.id.as_str(), group)))
        .collect();
    let current = records.shown_groups(page.machine, now)?;
    let mut applied = BTreeMap::new();
    for group in &current {
        let Some(old) = queried.get(group.members()[0].grant.key.id.as_str()) else {
            continue;
        };
        if !group.same_candidates(old) {
            continue;
        }
        let Some(member) = group.applied_member(statuses) else {
            continue;
        };
        let grant = member.grant.as_ref();
        if !kept.contains(&(grant.key.id.clone(), grant.target.clone())) {
            applied.insert(grant.key.id.as_str(), grant);
        }
    }
    let pending = removing_ids(records, &applied)?;
    let mut rows = Vec::new();
    for grant in applied.into_values() {
        let Some(ShownStatus::Applied(fingerprint)) = statuses.get(&grant.key) else {
            continue;
        };
        let removing = pending.contains(&grant.key.id);
        let mut listed = ShownDisplay::from_grant(grant).grant(&grant.key, grant.expires_at_ms);
        if removing {
            listed["removing"] = json!(true);
        }
        let computer = format!("{}{fingerprint}", crate::federation::MEMBER_ID_PREFIX);
        let sort_key = (computer, grant.name.clone(), grant.key.clone());
        let entry = json!({
            "computer": sort_key.0,
            "name": grant.name,
            "grant": listed,
            "can_revoke": !removing,
        });
        rows.push((sort_key, entry));
    }
    Ok(rows)
}

#[cfg(test)]
#[path = "store_secret_shown_listing_tests.rs"]
mod tests;
