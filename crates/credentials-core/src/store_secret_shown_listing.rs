//! The separately reported, unchecked grants on the fleet Secrets page.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{EncryptedStore, FleetPageInputs};
use crate::fleet_record_guard::record_duration;
use crate::store::fleet_records::{shown::ShownRetirement, FleetRecordTransaction, ShownStatus};

impl EncryptedStore {
    pub(super) fn attach_shown_grants(
        &self,
        tx: &rusqlite::Transaction<'_>,
        page: FleetPageInputs<'_>,
        now: i64,
        reply: &mut Value,
    ) -> Option<ShownRetirement<'_>> {
        let statuses = page.shown_statuses?;
        if page.shown_groups.is_empty() {
            return None;
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        // A failure reading this optional projection must not replace the checked page.
        let rows = shown_rows(&records, page, u64::try_from(now).unwrap_or_default()).ok()?;
        if !rows.is_empty() {
            reply["shown_grants"] = Value::Array(rows);
        }
        records
            .shown_retirement(self, page.machine, page.shown_groups, statuses)
            .ok()
            .flatten()
    }
}

fn shown_rows(
    records: &FleetRecordTransaction<'_, '_>,
    page: FleetPageInputs<'_>,
    now: u64,
) -> rusqlite::Result<Vec<Value>> {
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
    if current.is_empty() {
        return Ok(Vec::new());
    }
    // The intent cancels all versions of the ID in the fleet. Its stored target is only
    // for the outbox; an applied version on a different computer is still removing.
    let mut is_removing = records.connection().prepare(
        "SELECT EXISTS(SELECT 1 FROM fleet_secret_off_target_removal_intents
         WHERE fleet_id = ?1 AND grant_id = ?2 AND completed_at_ms IS NULL
         AND (row_key IS NULL OR row_key = ?3))",
    )?;
    let mut rows = Vec::new();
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
        let grant = &member.grant;
        let Some(ShownStatus::Applied(fingerprint)) = statuses.get(&grant.key) else {
            continue;
        };
        let removing: bool =
            is_removing.query_row([&grant.fleet, &grant.key.id, &grant.row_key], |r| r.get(0))?;
        let holder = json!(grant.holder);
        let mut listed = json!({
            "grant_id": grant.key.id,
            "record_digest": grant.key.digest,
            "duration": record_duration(&holder, grant.expires_at_ms),
            "holder": holder,
            "state": "live",
        });
        if let Some(expires_at_ms) = grant.expires_at_ms {
            listed["expires_at_ms"] = json!(expires_at_ms);
        }
        if let Some(methods) = &grant.methods {
            listed["methods"] = json!(methods);
        }
        if grant.sign_in {
            listed["sign_in"] = json!(true);
        }
        if removing {
            listed["removing"] = json!(true);
        }
        let computer = format!("{}{fingerprint}", crate::federation::MEMBER_ID_PREFIX);
        let sort_key = (computer, &grant.name, &grant.key);
        let entry = json!({
            "computer": sort_key.0,
            "name": grant.name,
            "grant": listed,
            "can_revoke": !removing,
        });
        rows.push((sort_key, entry));
    }
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(rows.into_iter().map(|(_, entry)| entry).collect())
}

#[cfg(test)]
#[path = "store_secret_shown_listing_tests.rs"]
mod tests;
