use super::{canonical_rules, mint_rule_id, rusqlite_err, EncryptedStore, SecretScope};
use crate::store::fleet_records::FleetRecordTransaction;
use crate::store::secret_coverage::{covered_column, decode_set};
use rusqlite::{params, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// Keep the identities of unchanged rules. An absent scope discards every rule before
/// renewal; the new incarnation then gets creation rules rather than edit-added rules.
pub(super) fn change(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: Option<&SecretScope>,
    now: i64,
) -> rusqlite::Result<()> {
    let old = {
        let mut stmt =
            tx.prepare("SELECT rule, local_id FROM agent_secret_rules WHERE incarnation=?1")?;
        let rows = stmt.query_map([incarnation], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<BTreeMap<String, String>>>()?
    };
    let wanted: BTreeSet<_> = scope
        .map(canonical_rules)
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .collect();
    let removed: BTreeSet<_> = old
        .iter()
        .filter(|(rule, _)| !wanted.contains(*rule))
        .map(|(_, id)| id.clone())
        .collect();
    if !removed.is_empty() {
        reduce_reviews(store, tx, incarnation, &removed, now)?;
        for id in removed {
            tx.execute("DELETE FROM agent_secret_rules WHERE local_id=?1", [id])?;
        }
    }
    for rule in wanted.iter().filter(|rule| !old.contains_key(*rule)) {
        tx.execute(
            "INSERT INTO agent_secret_rules (incarnation, local_id, rule, sync_id) VALUES (?1, ?2, ?3, ?4)",
            params![incarnation, mint_rule_id()?, rule, mint_rule_id()?],
        )?;
    }
    Ok(())
}

fn reduce_reviews(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    incarnation: &str,
    removed: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<()> {
    for table in [
        "secret_grants",
        "secret_flow_grants",
        "retired_secret_grants",
        "retired_secret_flow_grants",
    ] {
        for rowid in reduce(tx, table, "incarnation=?1", incarnation, removed)? {
            tx.execute(&format!("DELETE FROM {table} WHERE rowid=?1"), [rowid])?;
        }
    }
    // Reduce dependent copies before cancelling preparations or queuing revokes.
    reduce(tx, "secret_switch_run_records", "record_id IN (
           SELECT record_id FROM secret_prepared_records WHERE incarnation=?1 AND credential_id IS NULL)",
           incarnation, removed)?;
    reduce(
        tx,
        "fleet_join_keep",
        "kind='secret' AND EXISTS (
           SELECT 1 FROM fleet_secret_covered c WHERE c.incarnation=?1
           AND c.grant_id=fleet_join_keep.grant_id AND c.row_key=fleet_join_keep.row_key)",
        incarnation,
        removed,
    )?;

    let mut ended = BTreeSet::new();
    for rowid in reduce(
        tx,
        "fleet_secret_covered",
        "incarnation=?1",
        incarnation,
        removed,
    )? {
        ended.insert(tx.query_row(
            "SELECT grant_id FROM fleet_secret_covered WHERE rowid=?1",
            [rowid],
            |r| r.get::<_, String>(0),
        )?);
    }
    for id in &ended {
        cancel_preparation(tx, id, now)?;
    }
    crate::fleet_record_guard::remove_emptied_secret_grants(
        &FleetRecordTransaction::for_read(tx, store),
        incarnation,
        &ended,
        u64::try_from(now).unwrap_or_default(),
    )?;

    for rowid in reduce(
        tx,
        "secret_prepared_records",
        "incarnation=?1 AND credential_id IS NULL",
        incarnation,
        removed,
    )? {
        let id: String = tx.query_row(
            "SELECT record_id FROM secret_prepared_records WHERE rowid=?1",
            [rowid],
            |r| r.get(0),
        )?;
        cancel_preparation(tx, &id, now)?;
    }
    for table in ["secret_pending_requests", "secret_agent_cards"] {
        for rowid in reduce(tx, table, "incarnation=?1", incarnation, removed)? {
            let id: String = tx.query_row(
                &format!("SELECT request_id FROM {table} WHERE rowid=?1"),
                [rowid],
                |r| r.get(0),
            )?;
            super::super::secret_edit_init::end_request(tx, &id, now)?;
        }
    }
    Ok(())
}

/// Update only a readable set that actually lost an ID. Missing and malformed sets
/// refuse use but are not evidence that a grant should be ended.
fn reduce(
    tx: &Transaction<'_>,
    table: &str,
    subject: &str,
    incarnation: &str,
    removed: &BTreeSet<String>,
) -> rusqlite::Result<Vec<i64>> {
    let mut stmt = tx.prepare(&format!(
        "SELECT rowid, covered FROM {table} WHERE {subject} AND covered IS NOT NULL"
    ))?;
    let rows = stmt
        .query_map([incarnation], |r| {
            Ok((r.get::<_, i64>(0)?, covered_column(r, 1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut emptied = Vec::new();
    let mut update = tx.prepare(&format!("UPDATE {table} SET covered=?2 WHERE rowid=?1"))?;
    for (rowid, covered) in rows {
        let Some(mut set) = decode_set(covered.as_deref()) else {
            continue;
        };
        let before = set.len();
        set.retain(|id| !removed.contains(id));
        if set.len() != before {
            let json = serde_json::to_string(&set)
                .map_err(|_| rusqlite_err("website review encoding failed"))?;
            update.execute(params![rowid, json])?;
            if set.is_empty() {
                emptied.push(rowid);
            }
        }
    }
    Ok(emptied)
}

fn cancel_preparation(tx: &Transaction<'_>, id: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                SELECT record_id, ?2 FROM secret_prepared_records WHERE record_id=?1",
        params![id, now],
    )?;
    tx.execute(
        "UPDATE secret_prepared_records SET active=0 WHERE record_id=?1 AND active=1",
        [id],
    )?;
    Ok(())
}

pub(super) fn cancel_incarnation_preparations(
    tx: &Transaction<'_>,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                SELECT record_id, ?2 FROM secret_prepared_records WHERE incarnation=?1 AND credential_id IS NULL",
                params![incarnation, now])?;
    Ok(())
}
